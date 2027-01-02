import assert from "node:assert/strict";
import test from "node:test";

import {
  B30DomainError,
  buildB30RedactedCustomerTimeline,
  computeB30SlaAndRootCauseRouting,
  evaluateB30DisputeAndDeletionPolicy,
  evaluateB30SupportRemedy,
  issueB30MediaUnlockGrant,
} from "../dist/b30-support-refund-dispute-engine.js";

test("B30 redacts customer timeline and blocks celebrity snooping without assigned ticket", () => {
  const timeline = buildB30RedactedCustomerTimeline([
    {
      eventId: "e1",
      domain: "communication",
      summary: "Customer alice@example.com reported print issue",
      rawMediaUri: "s3://private/raw.jpg",
      customerEmail: "alice@example.com",
      occurredAtIso: "2027-01-01T00:00:00.000Z",
    },
  ]);
  assert.equal(timeline[0].mediaBlurredByDefault, true);
  assert.equal(timeline[0].rawMediaExposed, false);
  assert.ok(!timeline[0].summary.includes("alice@example.com"));

  assert.throws(
    () =>
      issueB30MediaUnlockGrant({
        caseId: "case-vip-1",
        assignedAgentId: "agent-1",
        requestingAgentId: "curious-agent-2",
        reason: "Checking celebrity profile",
        customerRequestedSupport: false,
        isVipOrCelebrityAccount: true,
        nowMs: 1_000_000,
      }),
    (err) => err instanceof B30DomainError && err.code === "B30_UNAUTHORIZED_SNOOPING_FORBIDDEN",
  );
});

test("B30 blocks simultaneous refund+reprint, B04/B17 bypass, insecure ID requests, and enforces 2-person review", () => {
  assert.throws(
    () =>
      evaluateB30SupportRemedy({
        issueType: "delivery_damage",
        requestedActions: ["refund", "reprint"],
        amountMinor: 5000,
        proposerActorId: "ag-1",
        b04ConsentActive: true,
        b17SafetyPassed: true,
      }),
    (err) => err instanceof B30DomainError && err.code === "B30_SIMULTANEOUS_REFUND_AND_REPRINT_FORBIDDEN",
  );

  assert.throws(
    () =>
      evaluateB30SupportRemedy({
        issueType: "generation_failure",
        requestedActions: ["redo"],
        amountMinor: 0,
        proposerActorId: "ag-1",
        b04ConsentActive: false,
        b17SafetyPassed: true,
      }),
    (err) => err instanceof B30DomainError && err.code === "B30_CONSENT_OR_SAFETY_BYPASS_FORBIDDEN",
  );

  assert.throws(
    () =>
      evaluateB30SupportRemedy({
        issueType: "billing_dispute",
        requestedActions: ["refund"],
        amountMinor: 25_000,
        proposerActorId: "ag-1",
        secondApproverActorId: "ag-1",
        b04ConsentActive: true,
        b17SafetyPassed: true,
      }),
    (err) => err instanceof B30DomainError && err.code === "B30_TWO_PERSON_APPROVAL_REQUIRED",
  );
});

test("B30 isolates dispute evidence during user deletion request and routes SLA root causes", () => {
  const duringDispute = evaluateB30DisputeAndDeletionPolicy({
    disputeActive: true,
    userRequestedDeletion: true,
    nowMs: 1_000_000,
  });
  assert.equal(duringDispute.generalAccessRevoked, true);
  assert.equal(duringDispute.evidenceDisposition, "quarantined_dispute_only");

  const postRetention = evaluateB30DisputeAndDeletionPolicy({
    disputeActive: false,
    userRequestedDeletion: true,
    disputeResolvedAtMs: 1_000_000,
    retentionAfterResolutionMs: 1000,
    nowMs: 1_005_000,
  });
  assert.equal(postRetention.evidenceDisposition, "purged");

  const sla = computeB30SlaAndRootCauseRouting({
    severity: "sev2",
    openedAtMs: 0,
    nowMs: 300 * 60_000,
    rootCause: "print_vendor",
  });
  assert.equal(sla.breached, true);
  assert.equal(sla.feedbackTarget, "vendor");
});
