import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { LifeTimeMachineRuntime } from "@ltm/core";
import { B17_RISK_CIRCUITS_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import { B18_SETTLEMENTS_COLLECTION } from "../dist/b18-cost-quota-cache-service.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";
import {
  B45_OVERFLOW_TAG_BUCKET,
} from "../dist/b45-observability-slo-cost-engine.js";
import {
  createB45ObservabilitySloCostService,
} from "../dist/b45-observability-slo-cost-service.js";

function makeAdminActor(overrides = {}) {
  return {
    actorId: "ops_platform_admin_1",
    tenantId: "tenant_b45_svc",
    identityKind: "platform_operations",
    roles: ["platform_admin"],
    permissions: ["*"],
    purpose: "product_operation",
    requestId: `req-b45-admin-${Math.random().toString(36).slice(2, 8)}`,
    stepUp: true,
    stepUpIssuedAt: "2027-01-05T08:00:00.000Z",
    stepUpExpiresAt: "2027-01-05T08:14:00.000Z",
    ...overrides,
  };
}

function makePartnerActor(partnerId, overrides = {}) {
  return {
    actorId: `partner_user_${partnerId}`,
    tenantId: "tenant_b45_svc",
    partnerId,
    identityKind: "partner_employee",
    roles: ["partner_admin"],
    permissions: ["record:read", "record:create"],
    purpose: "partner_control",
    requestId: `req-b45-partner-${partnerId}`,
    stepUp: false,
    ...overrides,
  };
}

async function withB45Harness(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b45-svc-"));
  let currentMs = Date.parse("2027-01-05T08:05:00.000Z");
  const clock = () => new Date(currentMs);

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "ltm.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
  });

  const svcSeeder = {
    actorId: "svc_b45_seeder",
    tenantId: "tenant_b45_svc",
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: ["*"],
    purpose: "product_operation",
    requestId: "req-b45-seed",
    stepUp: true,
  };

  try {
    const b45 = createB45ObservabilitySloCostService(runtime, { now: clock });
    await fn({ runtime, svcSeeder, b45, clock, advanceMs: (d) => { currentMs += d; } });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B45-R01, Constraint 1 & Negative Cases 1..2: telemetry backend outage ring-spool & lossless recovery flush, sensitive payload block, and stateful cardinality overflow bucketing", async () => {
  await withB45Harness(async ({ b45 }) => {
    const admin = makeAdminActor();
    const consumer = {
      actorId: "u_consumer_1",
      tenantId: "tenant_b45_svc",
      identityKind: "consumer",
      roles: ["consumer"],
      permissions: ["record:read", "record:create"],
      purpose: "product_operation",
      requestId: "req-cons",
    };

    // Consumers are strictly barred from B45 operations endpoints
    await assert.rejects(
      () => b45.getUnifiedOperationsDashboard(consumer),
      (err) => err.code === "AUTH_FORBIDDEN",
    );

    // Put telemetry backend into outage mode with maxSpoolCapacity = 4
    const outageState = await b45.setTelemetryBackendHealth(
      admin,
      {
        status: "outage",
        maxSpoolCapacity: 4,
        reason: "Simulated OTel collector regional outage drill",
        caseTicketId: "OPS-B45-101",
      },
      "idem_b45_outage_on",
    );
    assert.equal(outageState.value.status, "outage");

    // Ingest 6 events during outage -> first 2 evict into overflow counters (preserving SLO request math!) and latest 4 stay in ring spool!
    for (let i = 1; i <= 6; i += 1) {
      const ing = await b45.ingestTelemetryEvent(
        admin,
        {
          eventId: `tev_outage_${i}`,
          signalKind: "trace",
          journey: "upload",
          operationName: "media.upload_chunk",
          occurredAtIso: "2027-01-05T08:05:00.000Z",
          correlation: {
            trace_id: `trc_outage_${i}`,
            workflow_id: `wf_up_${i}`,
            job_id: null,
            order_id: null,
            tenant_id: "tenant_b45_svc",
            provider_call_id: null,
          },
          outcome: "ok",
          durationMs: 240,
          tags: {
            provider_id: `prov_val_${i}`,
            dynamic_user_tag: `user_${i}`,
          },
          maxDistinctValuesPerTagKey: 3,
        },
        `idem_b45_ing_outage_${i}`,
      );
      assert.equal(ing.value.storageDisposition, "buffered_in_outage_spool");
      assert.deepEqual(ing.value.event.droppedHighCardinalityTagKeys, ["dynamic_user_tag"]);
      if (i > 3) {
        // Stateful cardinality cap (3 distinct values) buckets 4th+ distinct provider_id into __overflow_other__!
        assert.equal(ing.value.event.metricDimensions.provider_id, B45_OVERFLOW_TAG_BUCKET);
      }
    }

    // Flushing while backend is still in outage fails retryably (503) without losing spooled data
    await assert.rejects(
      () => b45.flushBufferedTelemetryOutageSpool(admin, {}, "idem_b45_flush_still_down"),
      (err) =>
        err.code === "DEPENDENCY_UNAVAILABLE" &&
        err.details?.reasonCode === "TELEMETRY_BACKEND_STILL_UNAVAILABLE",
    );

    // Even mid-outage, SLO report reflects all 6 upload requests (4 spooled + 2 overflow-counted)!
    const midOutageSlo = await b45.getPartnerIsolatedSloReport(admin);
    const upMid = midOutageSlo.evaluations.find((e) => e.journey === "upload");
    assert.equal(upMid.totalRequests, 6);
    assert.equal(midOutageSlo.bufferedOutageEventsIncludedCount, 4);

    // Restore backend to healthy and flush spool -> 4 events promoted, 2 overflow counters preserved, 0 remaining in spool
    await b45.setTelemetryBackendHealth(
      admin,
      {
        status: "healthy",
        maxSpoolCapacity: 128,
        reason: "OTel collector recovered",
        caseTicketId: "OPS-B45-102",
      },
      "idem_b45_outage_recovered",
    );

    const flushed = await b45.flushBufferedTelemetryOutageSpool(
      admin,
      {},
      "idem_b45_flush_recovered",
    );
    assert.equal(flushed.value.flushedCount, 4);
    assert.equal(flushed.value.preservedOverflowCounterEventsCount, 2);
    assert.equal(flushed.value.remainingSpoolCount, 0);

    const postFlushSlo = await b45.getPartnerIsolatedSloReport(admin);
    const upPost = postFlushSlo.evaluations.find((e) => e.journey === "upload");
    assert.equal(upPost.totalRequests, 6);
    assert.equal(postFlushSlo.bufferedOutageEventsIncludedCount, 0);
  });
});

test("B45-R02, B45-R03, Constraint 2 & Negative Case 3: partner-contract SLO boundary isolation, wholesale cost redaction for partners, and live cross-batch B09/B17/B18 aggregation", async () => {
  await withB45Harness(async ({ runtime, svcSeeder, b45 }) => {
    const admin = makeAdminActor();
    const partnerA = makePartnerActor("partner_studio_alpha");
    const partnerB = makePartnerActor("partner_kiosk_beta");

    await b45.upsertServiceSloSpec(
      admin,
      {
        objectiveId: "slo_pa_api_gold",
        journey: "partner_api",
        partnerId: "partner_studio_alpha",
        contractId: "contract_alpha_2027",
        targetAvailabilityRatio: 0.995,
        targetLatencyP95Ms: 800,
        targetQualityPassRatio: 0.98,
        minSampleCount: 5,
        runbookId: "rb_partner_api",
        reason: "Bind Partner Alpha gold SLA contract",
        caseTicketId: "OPS-B45-201",
      },
      "idem_b45_slo_pa",
    );

    await b45.upsertServiceSloSpec(
      admin,
      {
        objectiveId: "slo_pb_api_std",
        journey: "partner_api",
        partnerId: "partner_kiosk_beta",
        contractId: "contract_beta_2027",
        targetAvailabilityRatio: 0.99,
        targetLatencyP95Ms: 1200,
        targetQualityPassRatio: 0.95,
        minSampleCount: 5,
        runbookId: "rb_partner_api",
        reason: "Bind Partner Beta standard SLA contract",
        caseTicketId: "OPS-B45-202",
      },
      "idem_b45_slo_pb",
    );

    // Partner A emits 6 healthy partner_api calls; Partner B emits 6 failing partner_api calls
    for (let i = 1; i <= 6; i += 1) {
      await b45.ingestTelemetryEvent(
        partnerA,
        {
          signalKind: "metric",
          journey: "partner_api",
          operationName: "partner.orders.create",
          occurredAtIso: "2027-01-05T08:05:00.000Z",
          correlation: {
            trace_id: `trc_pa_${i}`,
            tenant_id: "tenant_b45_svc",
            partner_id: "partner_studio_alpha",
            contract_id: "contract_alpha_2027",
          },
          outcome: "ok",
          durationMs: 220,
        },
        `idem_b45_pa_ev_${i}`,
      );
      await b45.ingestTelemetryEvent(
        partnerB,
        {
          signalKind: "metric",
          journey: "partner_api",
          operationName: "partner.orders.create",
          occurredAtIso: "2027-01-05T08:05:00.000Z",
          correlation: {
            trace_id: `trc_pb_${i}`,
            tenant_id: "tenant_b45_svc",
            partner_id: "partner_kiosk_beta",
            contract_id: "contract_beta_2027",
          },
          outcome: "error",
          httpStatus: 502,
          durationMs: 900,
        },
        `idem_b45_pb_ev_${i}`,
      );
    }

    // Constraint 2: Partner A cannot spoof telemetry for Partner B, view Partner B's SLO report, or query Partner B's contractId!
    await assert.rejects(
      () =>
        b45.ingestTelemetryEvent(
          partnerA,
          {
            signalKind: "log",
            journey: "partner_api",
            operationName: "spoof.attempt",
            occurredAtIso: "2027-01-05T08:05:00.000Z",
            correlation: {
              trace_id: "trc_spoof",
              tenant_id: "tenant_b45_svc",
              partner_id: "partner_kiosk_beta",
            },
            outcome: "ok",
            durationMs: 50,
          },
          "idem_b45_pa_spoof_pb",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "CROSS_PARTNER_TELEMETRY_SPOOFING_FORBIDDEN",
    );

    await assert.rejects(
      () =>
        b45.getPartnerIsolatedSloReport(partnerA, { partnerId: "partner_kiosk_beta" }),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "CROSS_PARTNER_SLO_BOUNDARY_FORBIDDEN",
    );

    await assert.rejects(
      () =>
        b45.getPartnerIsolatedSloReport(partnerA, { contractId: "contract_beta_2027" }),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "CROSS_PARTNER_CONTRACT_SLO_FORBIDDEN",
    );

    // Partner A's report shows 100% availability (6/6) completely unpolluted by Partner B's 0/6 outage!
    const paReport = await b45.getPartnerIsolatedSloReport(partnerA, {
      contractId: "contract_alpha_2027",
    });
    assert.equal(paReport.scopeKind, "partner_contract_isolated");
    assert.equal(paReport.partnerId, "partner_studio_alpha");
    const paApiEval = paReport.evaluations.find((e) => e.journey === "partner_api");
    assert.equal(paApiEval.totalRequests, 6);
    assert.equal(paApiEval.availabilitySli, 1);
    assert.equal(paApiEval.sloBreached, false);

    // Partner A's dashboard redacts internal wholesale provider cost margins
    const paDash = await b45.getUnifiedOperationsDashboard(partnerA);
    assert.equal(
      paDash.costPerGeneration.internalPlatformWholesaleCostRedactedForPartner,
      true,
    );

    // Seed live B09 queued job, B17 open risk circuit, B18 settlement with drift, and Negative Case 3 silent quality drop on generation
    await runtime.createRecord(svcSeeder, {
      collection: GENERATION_JOBS_COLLECTION,
      id: "b09_job_queued_1",
      processingPurpose: "product_operation",
      ownerActorId: "u_1",
      participantIds: [],
      data: {
        job: {
          jobId: "b09_job_queued_1",
          state: "queued",
          createdAt: "2027-01-05T08:01:00.000Z",
        },
      },
      idempotencyKey: "seed_b09_q1",
    });
    await runtime.createRecord({ ...svcSeeder, purpose: "age_transformation" }, {
      collection: B17_RISK_CIRCUITS_COLLECTION,
      id: "b17_circ_open_1",
      processingPurpose: "age_transformation",
      ownerActorId: "svc",
      participantIds: [],
      data: { circuitId: "b17_circ_open_1", status: "open" },
      idempotencyKey: "seed_b17_open",
    });
    await runtime.createRecord({ ...svcSeeder, purpose: "finance_operations" }, {
      collection: B18_SETTLEMENTS_COLLECTION,
      id: "b18_settle_drift_1",
      processingPurpose: "finance_operations",
      ownerActorId: "svc",
      participantIds: [],
      data: {
        actualTotalCostMinor: 4_200,
        recognizedRevenueMinor: 12_000,
        costDriftMinor: 900,
        anomalyFlagged: true,
      },
      idempotencyKey: "seed_b18_settle",
    });

    for (let i = 1; i <= 8; i += 1) {
      await b45.ingestTelemetryEvent(
        admin,
        {
          signalKind: "trace",
          journey: "generation",
          operationName: "timeline.generate",
          occurredAtIso: "2027-01-05T08:05:00.000Z",
          correlation: {
            trace_id: `trc_qdrop_${i}`,
            job_id: `job_qdrop_${i}`,
            tenant_id: "tenant_b45_svc",
            provider_call_id: `pcall_${i}`,
          },
          outcome: "ok",
          durationMs: 650, // Fast normal latency!
          qualityEvaluated: true,
          qualityPassed: i <= 3, // Only 3/8 (37.5%) pass quality!
          tags: { provider_id: "seedream_v2" },
        },
        `idem_b45_qdrop_${i}`,
      );
    }

    const adminDash = await b45.getUnifiedOperationsDashboard(admin);
    assert.equal(adminDash.overallHealth, "critical");
    assert.deepEqual(adminDash.qualityFailures.silentQualityDropJourneys, ["generation"]);
    assert.equal(adminDash.providerErrors.openB17SafetyCircuitsCount, 1);
    assert.equal(adminDash.queueBacklog.queuedJobsCount, 1);
    assert.ok(adminDash.queueBacklog.oldestQueuedAgeSeconds >= 240);
    assert.equal(adminDash.settlementAnomalies.totalCostDriftMinor, 900);
  });
});

test("B45-R04, B45-R05 & Constraint 3: auto-synthesized silent-quality-drop alerts with runbook & recent deployment linkage, and 6-domain capacity degradation preserving safety/consent/AI labels", async () => {
  await withB45Harness(async ({ b45 }) => {
    const admin = makeAdminActor();

    // Emit 8 normal-latency, low-quality generation events -> triggers silent quality drop SLO breach
    for (let i = 1; i <= 8; i += 1) {
      await b45.ingestTelemetryEvent(
        admin,
        {
          signalKind: "trace",
          journey: "generation",
          operationName: "timeline.generate",
          occurredAtIso: "2027-01-05T08:05:00.000Z",
          correlation: {
            trace_id: `trc_alrt_${i}`,
            tenant_id: "tenant_b45_svc",
          },
          outcome: "ok",
          durationMs: 520,
          qualityEvaluated: true,
          qualityPassed: i <= 2,
        },
        `idem_b45_alrt_ev_${i}`,
      );
    }

    // Evaluating alerts before registering runbook & recent deployment fails closed on high-priority alert!
    await assert.rejects(
      () => b45.evaluateAndRouteAlerts(admin, {}, "idem_b45_alrt_no_rb"),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "HIGH_PRIORITY_ALERT_MISSING_RUNBOOK_OR_RECENT_CHANGE",
    );

    // Register runbook + recent deployment
    const rbDep = await b45.upsertRunbookAndRecentDeployment(
      admin,
      {
        runbook: {
          runbookId: "rb_generation_quality",
          journey: "generation",
          title: "Generation Silent Quality Drop & Provider Rollback Runbook",
          runbookUrl: "https://runbooks.internal.ltm/b45/generation-silent-quality-drop",
          onCallTeam: "sre-ai-media-pipeline",
        },
        deployment: {
          deploymentId: "dep_wave17_01",
          commitSha: "9702382991bec34c920deba994c64e3d37857ab5",
          serviceComponent: "services/api",
          deployedAtIso: "2027-01-05T07:55:00.000Z",
          summary: "Rollout model adapter weights v2.4",
        },
        reason: "Register generation quality runbook and latest deployment metadata",
        caseTicketId: "OPS-B45-301",
      },
      "idem_b45_reg_rb_dep",
    );
    assert.equal(rbDep.value.runbook?.runbookId, "rb_generation_quality");
    assert.equal(rbDep.value.deployment?.deploymentId, "dep_wave17_01");

    const routed1 = await b45.evaluateAndRouteAlerts(admin, {}, "idem_b45_route_1");
    assert.equal(routed1.value.firedOrEscalatedCount, 1);
    assert.equal(routed1.value.decisions[0].alertCode, "SLO_SILENT_QUALITY_DROP_GENERATION");
    assert.equal(routed1.value.decisions[0].runbookId, "rb_generation_quality");
    assert.equal(
      routed1.value.decisions[0].linkedRecentDeployment?.deploymentId,
      "dep_wave17_01",
    );

    // Re-evaluating against open alert deduplicates!
    const routed2 = await b45.evaluateAndRouteAlerts(admin, {}, "idem_b45_route_2");
    assert.equal(routed2.value.deduplicatedCount, 1);
    assert.equal(routed2.value.decisions[0].disposition, "deduplicated");

    // Constraint 3: Capacity degradation plan rejects disabling AI labels, consent, or safety moderation
    await assert.rejects(
      () =>
        b45.evaluateAndRecordCapacityDegradationPlan(
          admin,
          {
            campaignPeak: { currentRps: 900, projectedCampaignPeakRps: 1000, maxProvisionedRps: 1000 },
            videoGpuAndProviderQuota: { gpuUtilizationBps: 9200, providerQuotaUsedBps: 8900, videoQueueWaitSeconds: 130 },
            objectStorage: { usedBytes: 500, capacityBytes: 1000, writeIopsUtilizationBps: 6000 },
            database: { poolUtilizationBps: 6500, cpuUtilizationBps: 6000, replicationLagMs: 80 },
            queue: { depth: 800, maxSafeDepth: 1000, consumerLagSeconds: 60 },
            partnerBulkOrders: { inflightBulkItems: 4200, maxConcurrentBulkItems: 5000, activeBurstPartnersCount: 2 },
            requestedOverrides: { disableAiSyntheticLabels: true },
            reason: "Unsafe attempt",
            caseTicketId: "OPS-B45-302",
          },
          "idem_b45_unsafe_cap_reject",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "UNSAFE_DEGRADATION_BYPASS_FORBIDDEN",
    );

    const capPlan = await b45.evaluateAndRecordCapacityDegradationPlan(
      admin,
      {
        planId: "cap_plan_peak_ny2027",
        campaignPeak: { currentRps: 820, projectedCampaignPeakRps: 860, maxProvisionedRps: 1000 },
        videoGpuAndProviderQuota: { gpuUtilizationBps: 9100, providerQuotaUsedBps: 8800, videoQueueWaitSeconds: 90 },
        objectStorage: { usedBytes: 500, capacityBytes: 1000, writeIopsUtilizationBps: 6000 },
        database: { poolUtilizationBps: 6500, cpuUtilizationBps: 6000, replicationLagMs: 80 },
        queue: { depth: 780, maxSafeDepth: 1000, consumerLagSeconds: 50 },
        partnerBulkOrders: { inflightBulkItems: 4100, maxConcurrentBulkItems: 5000, activeBurstPartnersCount: 2 },
        reason: "New Year campaign GPU peak capacity shaping",
        caseTicketId: "OPS-B45-303",
      },
      "idem_b45_safe_cap_ok",
    );
    assert.equal(capPlan.value.plan.degradationTier, "tier2_protective_shedding");
    assert.equal(capPlan.value.plan.mandatoryTrustInvariants.safetyModerationEnabled, true);
    assert.equal(capPlan.value.plan.mandatoryTrustInvariants.participantConsentEnforced, true);
    assert.equal(capPlan.value.plan.mandatoryTrustInvariants.aiSyntheticLabelsEnforced, true);
  });
});
