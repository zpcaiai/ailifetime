import assert from "node:assert/strict";
import test from "node:test";
import {
  B45_OVERFLOW_TAG_BUCKET,
  B45_SERVICE_JOURNEYS,
  buildB45UnifiedOperationsDashboard,
  evaluateB45AlertRoutingAndSuppression,
  evaluateB45CapacityAndSafeDegradationPlan,
  evaluateB45ServiceSloAndErrorBudget,
  validateAndScrubB45TelemetryEnvelope,
  validateB45HttpsRunbookUrl,
} from "../dist/b45-observability-slo-cost-engine.js";

test("B45-R01, Constraint 1 & Negative Case 2: unified correlation IDs, zero-sensitive-payload firewall (photos, prompts, B23 dialogues, PANs), and high-cardinality tag explosion containment", () => {
  const existingSets = {
    provider_id: new Set(["prov_a", "prov_b", "prov_c"]),
  };

  const valid = validateAndScrubB45TelemetryEnvelope({
    signalKind: "trace",
    journey: "generation",
    operationName: "age_timeline.render_milestone",
    occurredAtIso: "2027-01-05T08:00:00.000Z",
    correlation: {
      trace_id: "trc_20270105_0001",
      workflow_id: "wf_age_0001",
      job_id: "job_gen_0001",
      order_id: "ord_paid_0001",
      tenant_id: "tenant_alpha",
      provider_call_id: "pcall_seedream_01",
      partner_id: "partner_studio_1",
      contract_id: "contract_2027_gold",
    },
    outcome: "ok",
    httpStatus: 200,
    durationMs: 1420.45,
    qualityEvaluated: true,
    qualityPassed: true,
    qualityScoreBps: 9400,
    costMinor: 35,
    summaryMessage: "Milestone age=60 rendered cleanly for contact ops@example.com",
    tags: {
      provider_id: "prov_new_overflow",
      region: "cn-east-1",
      user_id: "usr_high_card_999999",
      session_uuid: "550e8400-e29b-41d4-a716-446655440002",
      error_code: "req_987654321_dynamic",
    },
    maxDistinctValuesPerTagKey: 3,
    existingDimensionValueSets: existingSets,
  });

  assert.equal(valid.containsSensitivePayload, false);
  assert.equal(valid.correlation.trace_id, "trc_20270105_0001");
  assert.equal(valid.correlation.workflow_id, "wf_age_0001");
  assert.equal(valid.correlation.job_id, "job_gen_0001");
  assert.equal(valid.correlation.order_id, "ord_paid_0001");
  assert.equal(valid.correlation.tenant_id, "tenant_alpha");
  assert.equal(valid.correlation.provider_call_id, "pcall_seedream_01");
  assert.ok(!valid.summaryMessage.includes("ops@example.com"));
  assert.ok(valid.summaryMessage.includes("[REDACTED_EMAIL]"));

  // Negative Case 2: Non-allowlisted dynamic keys stripped & distinct-cap / high-entropy values bucketed
  assert.deepEqual(valid.droppedHighCardinalityTagKeys, ["session_uuid", "user_id"]);
  assert.equal(valid.metricDimensions.provider_id, B45_OVERFLOW_TAG_BUCKET);
  assert.equal(valid.metricDimensions.error_code, B45_OVERFLOW_TAG_BUCKET);
  assert.equal(valid.metricDimensions.region, "cn-east-1");
  assert.equal(valid.cardinalityOverflowTriggered, true);

  // Constraint 1: Reject raw photo data URI, full prompt, B23 private dialogue, and Luhn credit card PAN
  const baseCorr = {
    trace_id: "trc_1",
    tenant_id: "tenant_alpha",
  };

  assert.throws(
    () =>
      validateAndScrubB45TelemetryEnvelope({
        signalKind: "log",
        journey: "upload",
        operationName: "photo.upload",
        occurredAtIso: "2027-01-05T08:00:00.000Z",
        correlation: baseCorr,
        outcome: "ok",
        durationMs: 50,
        attributes: { preview: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/" },
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "SENSITIVE_TELEMETRY_MEDIA_FORBIDDEN",
  );

  assert.throws(
    () =>
      validateAndScrubB45TelemetryEnvelope({
        signalKind: "log",
        journey: "generation",
        operationName: "gen.prompt",
        occurredAtIso: "2027-01-05T08:00:00.000Z",
        correlation: baseCorr,
        outcome: "ok",
        durationMs: 50,
        attributes: { rawPrompt: "Full user sensitive prompt content" },
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "SENSITIVE_TELEMETRY_PAYLOAD_FORBIDDEN",
  );

  assert.throws(
    () =>
      validateAndScrubB45TelemetryEnvelope({
        signalKind: "log",
        journey: "dialogue",
        operationName: "b23.turn",
        occurredAtIso: "2027-01-05T08:00:00.000Z",
        correlation: baseCorr,
        outcome: "ok",
        durationMs: 50,
        attributes: { dialogueTranscript: "Dear future me, private therapy thoughts..." },
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "SENSITIVE_TELEMETRY_PAYLOAD_FORBIDDEN",
  );

  assert.throws(
    () =>
      validateAndScrubB45TelemetryEnvelope({
        signalKind: "log",
        journey: "payment",
        operationName: "checkout.charge",
        occurredAtIso: "2027-01-05T08:00:00.000Z",
        correlation: baseCorr,
        outcome: "error",
        durationMs: 90,
        summaryMessage: "Declined card 4532-0151-1283-0366 on gateway",
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "SENSITIVE_TELEMETRY_PAYMENT_PAN_FORBIDDEN",
  );

  // P0-3: Reject RFC 2397 parameterized data URIs, SVG utf8 data URIs, prefixed base64 chunks, and compound sensitive keys
  for (const badMedia of [
    "data:image/jpeg;charset=utf-8;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/",
    "data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg'></svg>",
    "frame_payload=iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    `img_b64:${"A".repeat(130)}==`,
  ]) {
    assert.throws(
      () =>
        validateAndScrubB45TelemetryEnvelope({
          signalKind: "log",
          journey: "upload",
          operationName: "photo.upload",
          occurredAtIso: "2027-01-05T08:00:00.000Z",
          correlation: baseCorr,
          outcome: "ok",
          durationMs: 50,
          attributes: { payloadHint: badMedia },
        }),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "SENSITIVE_TELEMETRY_MEDIA_FORBIDDEN",
    );
  }

  for (const compoundKey of [
    "llmPrompt",
    "generationPrompt",
    "dialogueTurn",
    "transcript",
    "futureSelfMessage",
    "imageBase64",
    "cardCvv",
    "apiKey",
    "clientSecret",
    "authorization",
  ]) {
    assert.throws(
      () =>
        validateAndScrubB45TelemetryEnvelope({
          signalKind: "log",
          journey: "generation",
          operationName: "gen.step",
          occurredAtIso: "2027-01-05T08:00:00.000Z",
          correlation: baseCorr,
          outcome: "ok",
          durationMs: 40,
          attributes: { [compoundKey]: "redacted_candidate" },
        }),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "SENSITIVE_TELEMETRY_PAYLOAD_FORBIDDEN",
    );
  }

  // Reject runbook URLs carrying query strings or embedded credentials
  assert.throws(
    () => validateB45HttpsRunbookUrl("https://runbooks.internal.ltm/b45/gen?token=secret123"),
    (err) => err.code === "VALIDATION_FAILED",
  );
});

test("B45-R02, B45-R03 & Negative Case 3: all 8 journeys SLI/SLO evaluation, silent quality drop with normal latency burning error budget, and 8-panel unified dashboard", () => {
  assert.deepEqual(B45_SERVICE_JOURNEYS, [
    "upload",
    "generation",
    "payment",
    "download",
    "partner_api",
    "deletion",
    "printing",
    "dialogue",
  ]);

  const evals = B45_SERVICE_JOURNEYS.map((journey) => {
    const isSilentQualityDrop = journey === "generation";
    return evaluateB45ServiceSloAndErrorBudget({
      spec: {
        objectiveId: `slo_${journey}`,
        journey,
        partnerId: null,
        contractId: null,
        targetAvailabilityRatio: 0.99,
        targetLatencyP95Ms: 2500,
        targetQualityPassRatio: 0.95,
        evaluationWindowMinutes: 60,
        fastBurnThreshold: 5,
        slowBurnThreshold: 2,
        minSampleCount: 20,
        runbookId: `rb_${journey}`,
        policyVersion: "ltm.b45.ops.v1",
      },
      sample: {
        totalRequests: 100,
        successfulRequests: 100, // 100% HTTP 200 OK!
        latencyGoodRequests: 100, // 100% fast latency!
        latencySamplesMs: [420, 510, 620, 790, 910],
        qualityEvaluatedCount: isSilentQualityDrop ? 100 : 0,
        qualityPassedCount: isSilentQualityDrop ? 62 : 0, // Severe quality drop (62% < 95%) while latency is normal!
      },
    });
  });

  const genEval = evals.find((e) => e.journey === "generation");
  assert.ok(genEval);
  assert.equal(genEval.availabilitySli, 1);
  assert.ok(genEval.latencyP95Ms <= 2500);
  assert.equal(genEval.qualityPassSli, 0.62);
  assert.equal(genEval.silentQualityDegradationDetected, true);
  assert.equal(genEval.sloBreached, true);
  assert.equal(genEval.errorBudgetRemainingRatio, 0);
  assert.equal(genEval.userImpactLevel, "sev1_high");
  assert.ok(
    genEval.breachReasons.includes("SILENT_PROVIDER_QUALITY_DROP_WITH_NORMAL_LATENCY"),
  );

  const dashboard = buildB45UnifiedOperationsDashboard({
    generatedAtIso: "2027-01-05T08:30:00.000Z",
    tenantId: "tenant_alpha",
    partnerScopeId: null,
    sloEvaluations: evals,
    providerCallStats: [
      { providerId: "seedream_primary", totalCalls: 500, errorCalls: 15, avgLatencyMs: 680 },
    ],
    openB15QualityRemediationsCount: 4,
    openB17SafetyCircuitsCount: 0,
    queueStats: {
      queuedJobsCount: 850,
      oldestQueuedAgeSeconds: 95,
      deadLetterCount: 1,
      maxSafeQueueDepth: 1000,
    },
    commerceRefundStats: {
      totalPaidOrdersCount: 200,
      refundCount: 6,
      refundAmountMinor: 18_000,
      grossRevenueMinor: 600_000,
    },
    generationCostStats: {
      completedGenerationsCount: 1000,
      totalGenerationCostMinor: 145_000,
      dailyBudgetMinor: 200_000,
    },
    settlementAnomalyStats: {
      unreconciledSettlementsCount: 2,
      totalCostDriftMinor: 3_500,
      partnerAnomalyCount: 1,
    },
  });

  assert.equal(dashboard.overallHealth, "critical");
  assert.equal(dashboard.availability.overallAvailabilityRatio, 1);
  assert.deepEqual(dashboard.qualityFailures.silentQualityDropJourneys, ["generation"]);
  assert.equal(dashboard.providerErrors.errorRateBps, 300);
  assert.equal(dashboard.queueBacklog.backpressureActive, true);
  assert.equal(dashboard.refunds.refundRateBps, 300);
  assert.equal(dashboard.costPerGeneration.avgCostPerGenerationMinor, 145);
  assert.equal(dashboard.settlementAnomalies.anomalyStatus, "attention_required");

  // P0-1: Zero-revenue or loss-making cost runs report genuine negative gross margin (-10000 bps), never fake +50%
  const lossDashboard = buildB45UnifiedOperationsDashboard({
    generatedAtIso: "2027-01-05T08:30:00.000Z",
    tenantId: "tenant_alpha",
    partnerScopeId: null,
    sloEvaluations: evals,
    providerCallStats: [],
    openB15QualityRemediationsCount: 0,
    openB17SafetyCircuitsCount: 0,
    queueStats: { queuedJobsCount: 0, oldestQueuedAgeSeconds: 0, deadLetterCount: 0, maxSafeQueueDepth: 1000 },
    commerceRefundStats: { totalPaidOrdersCount: 0, refundCount: 0, refundAmountMinor: 0, grossRevenueMinor: 0 },
    generationCostStats: { completedGenerationsCount: 50, totalGenerationCostMinor: 7_500, dailyBudgetMinor: 100_000 },
    settlementAnomalyStats: { unreconciledSettlementsCount: 0, totalCostDriftMinor: 0, partnerAnomalyCount: 0 },
  });
  assert.equal(lossDashboard.costPerGeneration.estimatedGrossMarginBps, -10_000);
});

test("B45-R04, B45-R05 & Constraint 3: alert dedup/suppression/escalation with mandatory runbook & recent change binding, and 6-domain capacity degradation preserving safety/consent/AI labels", () => {
  const runbooks = {
    rb_gen: {
      runbookId: "rb_gen",
      journey: "generation",
      title: "AI Media Quality & Provider Burn Runbook",
      runbookUrl: "https://runbooks.internal.ltm/b45/generation-quality-burn",
      onCallTeam: "sre-ai-media-pipeline",
    },
    rb_dl: {
      runbookId: "rb_dl",
      journey: "download",
      title: "Object Storage Delivery Runbook",
      runbookUrl: "https://runbooks.internal.ltm/b45/download-delivery",
      onCallTeam: "sre-delivery-storage",
    },
  };
  const deployments = [
    {
      deploymentId: "dep_20270105_01",
      commitSha: "9702382991bec34c920deba994c64e3d37857ab5",
      serviceComponent: "services/api",
      deployedAtIso: "2027-01-05T07:45:00.000Z",
      summary: "Wave-17 provider adapter update",
    },
  ];

  // High-priority alert without runbook/recent deployment must fail closed
  assert.throws(
    () =>
      evaluateB45AlertRoutingAndSuppression({
        tenantId: "tenant_alpha",
        evaluatedAtIso: "2027-01-05T08:30:00.000Z",
        candidates: [
          {
            candidateId: "cand_missing_rb",
            journey: "payment",
            alertCode: "PAYMENT_FAST_BURN",
            severity: "sev0_critical",
            sampleCount: 50,
            summary: "Payment gateway fast burn",
          },
        ],
        runbooksById: runbooks,
        recentDeployments: deployments,
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "HIGH_PRIORITY_ALERT_MISSING_RUNBOOK_OR_RECENT_CHANGE",
  );

  // P1-1: Explicit runbookId belonging to a mismatched journey fails closed
  assert.throws(
    () =>
      evaluateB45AlertRoutingAndSuppression({
        tenantId: "tenant_alpha",
        evaluatedAtIso: "2027-01-05T08:30:00.000Z",
        candidates: [
          {
            candidateId: "cand_wrong_rb_journey",
            journey: "payment",
            alertCode: "PAYMENT_FAST_BURN",
            severity: "sev0_critical",
            sampleCount: 50,
            runbookId: "rb_dl",
            summary: "Payment gateway fast burn with wrong download runbook",
          },
        ],
        runbooksById: runbooks,
        recentDeployments: deployments,
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "RUNBOOK_JOURNEY_MISMATCH",
  );

  const routed = evaluateB45AlertRoutingAndSuppression({
    tenantId: "tenant_alpha",
    evaluatedAtIso: "2027-01-05T08:30:00.000Z",
    candidates: [
      {
        candidateId: "cand_1_fire",
        journey: "generation",
        alertCode: "SILENT_QUALITY_DROP",
        severity: "sev1_high",
        sampleCount: 100,
        summary: "Generation quality SLI fell to 62% with normal p95 latency",
      },
      {
        candidateId: "cand_2_dup",
        journey: "generation",
        alertCode: "SILENT_QUALITY_DROP",
        severity: "sev1_high",
        sampleCount: 110,
        summary: "Duplicate quality drop signal in same window",
      },
      {
        candidateId: "cand_3_parent_suppressed",
        journey: "download",
        alertCode: "DOWNLOAD_LATENCY_SPIKE",
        severity: "sev2_medium",
        sampleCount: 40,
        parentIncidentCode: "INC_OBJECT_STORAGE_REGIONAL",
        summary: "Downstream download spike during regional storage incident",
      },
      {
        candidateId: "cand_4_low_sample",
        journey: "download",
        alertCode: "DOWNLOAD_TRANSIENT_BLIP",
        severity: "sev3_low",
        sampleCount: 2,
        minActionableSamples: 10,
        summary: "Two slow downloads",
      },
      {
        candidateId: "cand_5_escalated",
        journey: "generation",
        alertCode: "GPU_QUOTA_EXHAUSTION",
        severity: "sev0_critical",
        sampleCount: 80,
        unacknowledgedMinutes: 35,
        summary: "Unacknowledged GPU saturation > 30m",
      },
    ],
    runbooksById: runbooks,
    recentDeployments: deployments,
    activeParentIncidentCodes: ["INC_OBJECT_STORAGE_REGIONAL"],
  });

  assert.equal(routed[0].disposition, "fired");
  assert.equal(routed[0].pagingChannel, "pager_immediate");
  assert.equal(routed[0].runbookId, "rb_gen");
  assert.equal(routed[0].linkedRecentDeployment?.deploymentId, "dep_20270105_01");
  assert.equal(routed[1].disposition, "deduplicated");
  assert.equal(routed[1].occurrenceCount, 2);
  assert.equal(routed[2].disposition, "suppressed_by_parent_incident");
  assert.equal(routed[3].disposition, "suppressed_non_actionable");
  assert.equal(routed[4].disposition, "escalated");
  assert.equal(routed[4].escalationTier, 3);

  // Constraint 3: Attempting to disable safety moderation, consent, or AI labels during degradation fails closed!
  assert.throws(
    () =>
      evaluateB45CapacityAndSafeDegradationPlan({
        evaluatedAtIso: "2027-01-05T08:30:00.000Z",
        campaignPeak: { currentRps: 950, projectedCampaignPeakRps: 1100, maxProvisionedRps: 1000 },
        videoGpuAndProviderQuota: { gpuUtilizationBps: 9600, providerQuotaUsedBps: 9100, videoQueueWaitSeconds: 180 },
        objectStorage: { usedBytes: 800, capacityBytes: 1000, writeIopsUtilizationBps: 7000 },
        database: { poolUtilizationBps: 7200, cpuUtilizationBps: 6800, replicationLagMs: 120 },
        queue: { depth: 920, maxSafeDepth: 1000, consumerLagSeconds: 140 },
        partnerBulkOrders: { inflightBulkItems: 4800, maxConcurrentBulkItems: 5000, activeBurstPartnersCount: 4 },
        requestedOverrides: { disableSafetyModeration: true },
      }),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "UNSAFE_DEGRADATION_BYPASS_FORBIDDEN",
  );

  const plan = evaluateB45CapacityAndSafeDegradationPlan({
    evaluatedAtIso: "2027-01-05T08:30:00.000Z",
    campaignPeak: { currentRps: 950, projectedCampaignPeakRps: 1100, maxProvisionedRps: 1000 },
    videoGpuAndProviderQuota: { gpuUtilizationBps: 9600, providerQuotaUsedBps: 9100, videoQueueWaitSeconds: 180 },
    objectStorage: { usedBytes: 800, capacityBytes: 1000, writeIopsUtilizationBps: 7000 },
    database: { poolUtilizationBps: 7200, cpuUtilizationBps: 6800, replicationLagMs: 120 },
    queue: { depth: 920, maxSafeDepth: 1000, consumerLagSeconds: 140 },
    partnerBulkOrders: { inflightBulkItems: 4800, maxConcurrentBulkItems: 5000, activeBurstPartnersCount: 4 },
  });

  assert.equal(plan.degradationTier, "tier3_emergency_brownout");
  assert.equal(plan.domainScores.length, 6);
  assert.equal(plan.partnerBulkOrderAdmission, "throttle_new_bulk_batches");
  assert.equal(plan.mandatoryTrustInvariants.safetyModerationEnabled, true);
  assert.equal(plan.mandatoryTrustInvariants.participantConsentEnforced, true);
  assert.equal(plan.mandatoryTrustInvariants.aiSyntheticLabelsEnforced, true);
  assert.equal(plan.mandatoryTrustInvariants.childSafeguardsEnforced, true);
});
