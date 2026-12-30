import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { PostgresLifeTimeMachineRuntime } from "@ltm/core";
import { B15_REMEDIATIONS_COLLECTION } from "../dist/b15-quality-remediation-gate.js";
import { B17_RISK_CIRCUITS_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import {
  B18_RESERVATIONS_COLLECTION,
  B18_SETTLEMENTS_COLLECTION,
} from "../dist/b18-cost-quota-cache-service.js";
import { B44_RELEASE_DECISIONS_COLLECTION } from "../dist/b44-privacy-security-compliance-service.js";
import { B45_OVERFLOW_TAG_BUCKET } from "../dist/b45-observability-slo-cost-engine.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";
import { PHOTO_PURCHASE_COLLECTION } from "../dist/photo-purchases.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  platformAdmin: "b45-pg-platform-admin-0000001",
  platformAdminNoStepUp: "b45-pg-admin-nostepup-000002",
  partnerAlphaAdmin: "b45-pg-partner-alpha-00000003",
  partnerBetaAdmin: "b45-pg-partner-beta-000000004",
  partnerUnbound: "b45-pg-partner-unbound-000005",
  auditorReadOnly: "b45-pg-auditor-readonly-00006",
  consumerBlocked: "b45-pg-consumer-blocked-00007",
  anonGuest: "b45-pg-anonymous-guest-000008",
  tenantBAdmin: "b45-pg-tenant-b-admin-0000009",
};

test(
  "B45 PostgreSQL 17 FORCE RLS + Live HTTP E2E: B45-R01..R05, Constraints 1..3, Negative Cases 1..3 (Telemetry Outage Spool & Flush, High-Cardinality Tag Containment, Normal Latency + Silent Quality Drop Burn & Alerting), Partner-Contract SLO Isolation, Cross-Batch Dashboard, 6-Domain Safe Capacity Degradation, Fencing, Cross-Tenant RLS, Legacy /v1/capabilities/B45, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B45 PostgreSQL 17 HTTP verification",
    );

    let currentMs = Date.parse("2027-01-06T09:00:00.000Z");
    const clock = () => new Date(currentMs);

    const connectRuntime = (appName) =>
      PostgresLifeTimeMachineRuntime.connect({
        connectionString,
        poolMax: 20,
        connectionTimeoutMs: 30_000,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        clock: { now: clock },
      });

    let runtime = await connectRuntime("ltm-b45-pg17-primary");
    const registry = createCapabilityRegistry();
    const b45LegacyPerm = registry.get("B45").permission;

    const tenantA = `tenant-b45-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b45-b-${randomUUID().slice(0, 12)}`;

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.platformAdmin,
          actorId: "b45-pg-ops-admin",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          permissions: ["*", "outbox:read", b45LegacyPerm],
          allowedPurposes: ["product_operation", "compliance_audit", "finance_operations"],
          stepUp: true,
        },
        {
          token: TOKENS.platformAdminNoStepUp,
          actorId: "b45-pg-ops-nostepup",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          permissions: ["*"],
          allowedPurposes: ["product_operation"],
          stepUp: false,
        },
        {
          token: TOKENS.partnerAlphaAdmin,
          actorId: "b45-pg-pa-admin",
          tenantId: tenantA,
          partnerId: "partner_studio_alpha",
          identityKind: "partner_employee",
          roles: ["partner_admin"],
          permissions: ["record:read", "record:create"],
          allowedPurposes: ["partner_control", "partner_contract_execution"],
          stepUp: false,
        },
        {
          token: TOKENS.partnerBetaAdmin,
          actorId: "b45-pg-pb-admin",
          tenantId: tenantA,
          partnerId: "partner_kiosk_beta",
          identityKind: "partner_employee",
          roles: ["partner_admin"],
          permissions: ["record:read", "record:create"],
          allowedPurposes: ["partner_control", "partner_contract_execution"],
          stepUp: false,
        },
        {
          token: TOKENS.partnerUnbound,
          actorId: "b45-pg-partner-no-binding",
          tenantId: tenantA,
          identityKind: "partner_employee",
          roles: ["partner_admin"],
          permissions: ["record:read", "record:create"],
          allowedPurposes: ["partner_control"],
          stepUp: false,
        },
        {
          token: TOKENS.auditorReadOnly,
          actorId: "b45-pg-auditor",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["auditor"],
          permissions: ["record:read", "outbox:read"],
          allowedPurposes: ["compliance_audit", "product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.consumerBlocked,
          actorId: "b45-pg-consumer",
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer"],
          permissions: ["record:read", "record:create"],
          allowedPurposes: ["product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b45-pg-anon",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          permissions: ["record:read", "record:create"],
          allowedPurposes: ["product_operation"],
        },
        {
          token: TOKENS.tenantBAdmin,
          actorId: "b45-pg-tb-admin",
          tenantId: tenantB,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          permissions: ["*"],
          allowedPurposes: ["product_operation"],
          stepUp: true,
        },
      ]);

    const startHttpServer = async (rt) => {
      const srv = createApiServer({
        runtime: rt,
        authenticator: buildAuthenticator(),
        capabilityRegistry: registry,
        staticDirectory: null,
        appEnvironment: "test",
        clock,
      });
      srv.listen(0, "127.0.0.1");
      await once(srv, "listening");
      const addr = srv.address();
      return { server: srv, baseUrl: `http://127.0.0.1:${addr.port}` };
    };

    let { server, baseUrl } = await startHttpServer(runtime);
    const closeServer = async (srv) =>
      new Promise((resolve) => {
        srv.close(() => resolve());
      });

    t.after(async () => {
      await closeServer(server).catch(() => {});
      await runtime.close().catch(() => {});
    });

    async function callHttp(
      method,
      path,
      {
        token = TOKENS.platformAdmin,
        purpose = "product_operation",
        idem,
        body,
      } = {},
    ) {
      const headers = {
        authorization: `Bearer ${token}`,
        "x-purpose": purpose,
        ...(idem === undefined ? {} : { "idempotency-key": idem }),
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      };
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = { raw: text };
      }
      return { status: res.status, headers: res.headers, json };
    }

    // 1. Verify PostgreSQL 17 FORCE ROW LEVEL SECURITY on underlying tables
    const pgPool = new pg.Pool({ connectionString, max: 2 });
    t.after(async () => {
      await pgPool.end().catch(() => {});
    });
    const rlsRes = await pgPool.query(
      `SELECT relname, relrowsecurity, relforcerowsecurity
       FROM pg_class
       WHERE relname IN ('records', 'consents', 'outbox')`,
    );
    assert.ok(rlsRes.rows.length >= 2);
    for (const row of rlsRes.rows) {
      assert.equal(row.relrowsecurity, true);
      assert.equal(row.relforcerowsecurity, true);
    }

    // 2. Pre-route Auth, Role, Step-Up & Partner-Binding Guards (403 before 409 idempotency check!)
    const anonRes = await callHttp("POST", "/v1/observability/b45/slo/specs", {
      token: TOKENS.anonGuest,
      body: {},
    });
    assert.equal(anonRes.status, 403);

    const consumerRes = await callHttp("GET", "/v1/observability/b45/dashboard", {
      token: TOKENS.consumerBlocked,
    });
    assert.equal(consumerRes.status, 403);

    const auditorWriteRes = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      token: TOKENS.auditorReadOnly,
      purpose: "compliance_audit",
      body: {},
    });
    assert.equal(auditorWriteRes.status, 403);

    const noStepUpRes = await callHttp("POST", "/v1/observability/b45/slo/specs", {
      token: TOKENS.platformAdminNoStepUp,
      body: {},
    });
    assert.equal(noStepUpRes.status, 403);
    assert.equal(noStepUpRes.json.error.details?.reasonCode, "STEP_UP_REQUIRED");

    const unboundPartnerRes = await callHttp("GET", "/v1/observability/b45/slo/report", {
      token: TOKENS.partnerUnbound,
      purpose: "partner_control",
    });
    assert.equal(unboundPartnerRes.status, 403);
    assert.equal(
      unboundPartnerRes.json.error.details?.reasonCode,
      "PARTNER_CONTEXT_BINDING_REQUIRED",
    );

    const partnerAdminMutateRej = await callHttp("POST", "/v1/observability/b45/backend-health", {
      token: TOKENS.partnerAlphaAdmin,
      purpose: "partner_control",
      body: {},
    });
    assert.equal(partnerAdminMutateRej.status, 403);

    const policyRes = await callHttp("GET", "/v1/observability/b45/policy");
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.headers.get("cache-control"), "private, no-store, must-revalidate");
    assert.equal(policyRes.json.data.serviceJourneys.length, 8);

    // 3. B45-R01 + Constraint 1 + Negative Cases 1 & 2:
    //    Sensitive payload rejections, high-cardinality tag containment, and outage ring-spool & flush
    const rawPhotoRej = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      idem: "idem_pg_b45_raw_photo_rej",
      body: {
        signalKind: "log",
        journey: "upload",
        operationName: "upload.face",
        occurredAtIso: clock().toISOString(),
        correlation: { trace_id: "trc_bad_1", tenant_id: tenantA },
        outcome: "ok",
        durationMs: 40,
        attributes: { sample: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUA" },
      },
    });
    assert.equal(rawPhotoRej.status, 422);
    assert.equal(
      rawPhotoRej.json.error.details?.reasonCode,
      "SENSITIVE_TELEMETRY_MEDIA_FORBIDDEN",
    );

    const promptRej = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      idem: "idem_pg_b45_prompt_rej",
      body: {
        signalKind: "log",
        journey: "generation",
        operationName: "gen.prompt",
        occurredAtIso: clock().toISOString(),
        correlation: { trace_id: "trc_bad_2", tenant_id: tenantA },
        outcome: "ok",
        durationMs: 40,
        attributes: { fullPrompt: "Secret user prompt" },
      },
    });
    assert.equal(promptRej.status, 422);

    const dialogueRej = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      idem: "idem_pg_b45_dialogue_rej",
      body: {
        signalKind: "log",
        journey: "dialogue",
        operationName: "b23.turn",
        occurredAtIso: clock().toISOString(),
        correlation: { trace_id: "trc_bad_3", tenant_id: tenantA },
        outcome: "ok",
        durationMs: 40,
        attributes: { conversationTranscript: "Private future-self therapy turn" },
      },
    });
    assert.equal(dialogueRej.status, 422);

    const panRej = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      idem: "idem_pg_b45_pan_rej",
      body: {
        signalKind: "log",
        journey: "payment",
        operationName: "pay.charge",
        occurredAtIso: clock().toISOString(),
        correlation: { trace_id: "trc_bad_4", tenant_id: tenantA },
        outcome: "error",
        durationMs: 80,
        summaryMessage: "Failed charge on 4532-0151-1283-0366",
      },
    });
    assert.equal(panRej.status, 422);

    // P0-3 Adversarial Scrubber Checks over HTTP: RFC 2397 parameterized data: URI, prefixed base64 blob, compound key llmPrompt, and query-param runbookUrl
    const rfc2397ParamMediaRej = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      idem: "idem_pg_b45_rfc2397_rej",
      body: {
        signalKind: "log",
        journey: "upload",
        operationName: "upload.param_uri",
        occurredAtIso: clock().toISOString(),
        correlation: { trace_id: "trc_bad_5", tenant_id: tenantA },
        outcome: "ok",
        durationMs: 35,
        attributes: {
          preview: "data:image/jpeg;charset=utf-8;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/",
        },
      },
    });
    assert.equal(rfc2397ParamMediaRej.status, 422);
    assert.equal(
      rfc2397ParamMediaRej.json.error.details?.reasonCode,
      "SENSITIVE_TELEMETRY_MEDIA_FORBIDDEN",
    );

    const prefixedB64Rej = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      idem: "idem_pg_b45_prefixed_b64_rej",
      body: {
        signalKind: "log",
        journey: "upload",
        operationName: "upload.prefixed_blob",
        occurredAtIso: clock().toISOString(),
        correlation: { trace_id: "trc_bad_6", tenant_id: tenantA },
        outcome: "ok",
        durationMs: 35,
        summaryMessage:
          "frame_payload=iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
      },
    });
    assert.equal(prefixedB64Rej.status, 422);
    assert.equal(
      prefixedB64Rej.json.error.details?.reasonCode,
      "SENSITIVE_TELEMETRY_MEDIA_FORBIDDEN",
    );

    const compoundKeyRej = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      idem: "idem_pg_b45_compound_key_rej",
      body: {
        signalKind: "log",
        journey: "generation",
        operationName: "gen.llm",
        occurredAtIso: clock().toISOString(),
        correlation: { trace_id: "trc_bad_7", tenant_id: tenantA },
        outcome: "ok",
        durationMs: 35,
        attributes: { llmPrompt: "Hidden user family memoir text" },
      },
    });
    assert.equal(compoundKeyRej.status, 422);
    assert.equal(
      compoundKeyRej.json.error.details?.reasonCode,
      "SENSITIVE_TELEMETRY_PAYLOAD_FORBIDDEN",
    );

    const queryUrlRunbookRej = await callHttp("POST", "/v1/observability/b45/ops-catalog", {
      idem: "idem_pg_b45_rb_query_rej",
      body: {
        runbook: {
          runbookId: "rb_pg_bad_query",
          journey: "generation",
          title: "Runbook With Query Param",
          runbookUrl: "https://runbooks.internal.ltm/b45/gen?token=secret123",
          onCallTeam: "sre-ai-media-pipeline",
        },
        reason: "Verify runbookUrl query-string rejection",
        caseTicketId: "PG-B45-099",
      },
    });
    assert.equal(queryUrlRunbookRej.status, 422);

    // Negative Case 1: Activate telemetry backend outage (maxSpoolCapacity = 4)
    const setOutage = await callHttp("POST", "/v1/observability/b45/backend-health", {
      idem: "idem_pg_b45_outage_on",
      body: {
        status: "outage",
        maxSpoolCapacity: 4,
        reason: "Regional OTel collector outage resilience test",
        caseTicketId: "PG-B45-101",
      },
    });
    assert.equal(setOutage.status, 200);
    assert.equal(setOutage.json.data.status, "outage");

    for (let i = 1; i <= 6; i += 1) {
      const spooled = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
        idem: `idem_pg_b45_spool_${i}`,
        body: {
          eventId: `pg_tev_spool_${i}`,
          signalKind: "trace",
          journey: "upload",
          operationName: "media.upload",
          occurredAtIso: clock().toISOString(),
          correlation: {
            trace_id: `trc_pg_up_${i}`,
            workflow_id: `wf_pg_up_${i}`,
            job_id: `job_pg_${i}`,
            order_id: `ord_pg_${i}`,
            tenant_id: tenantA,
            provider_call_id: `pcall_pg_${i}`,
          },
          outcome: "ok",
          durationMs: 310,
          tags: {
            provider_id: `prov_card_${i}`,
            session_id: `550e8400-e29b-41d4-a716-44665544000${i}`,
          },
          maxDistinctValuesPerTagKey: 3,
        },
      });
      assert.equal(spooled.status, 201);
      assert.equal(spooled.json.data.storageDisposition, "buffered_in_outage_spool");
      assert.deepEqual(spooled.json.data.event.droppedHighCardinalityTagKeys, ["session_id"]);
      if (i > 3) {
        assert.equal(
          spooled.json.data.event.metricDimensions.provider_id,
          B45_OVERFLOW_TAG_BUCKET,
        );
      }
    }

    const flushWhileDown = await callHttp("POST", "/v1/observability/b45/telemetry/flush-spool", {
      idem: "idem_pg_b45_flush_down",
      body: {},
    });
    assert.equal(flushWhileDown.status, 503);

    const recoverBackend = await callHttp("POST", "/v1/observability/b45/backend-health", {
      idem: "idem_pg_b45_outage_off",
      body: {
        status: "healthy",
        maxSpoolCapacity: 128,
        reason: "Regional OTel collector restored",
        caseTicketId: "PG-B45-102",
      },
    });
    assert.equal(recoverBackend.status, 200);

    const flushOk = await callHttp("POST", "/v1/observability/b45/telemetry/flush-spool", {
      idem: "idem_pg_b45_flush_ok",
      body: {},
    });
    assert.equal(flushOk.status, 200);
    assert.equal(flushOk.json.data.flushedCount, 4);
    assert.equal(flushOk.json.data.preservedOverflowCounterEventsCount, 2);
    assert.equal(flushOk.json.data.remainingSpoolCount, 0);

    // 4. B45-R02 + Constraint 2 + Negative Case 3:
    //    Partner-contract-isolated SLO specs & reports + normal latency / severe quality drop detection
    const paSpec = await callHttp("POST", "/v1/observability/b45/slo/specs", {
      idem: "idem_pg_b45_spec_pa",
      body: {
        objectiveId: "pg_slo_pa_api",
        journey: "partner_api",
        partnerId: "partner_studio_alpha",
        contractId: "contract_pg_alpha",
        targetAvailabilityRatio: 0.995,
        targetLatencyP95Ms: 900,
        targetQualityPassRatio: 0.98,
        minSampleCount: 5,
        runbookId: "rb_pg_partner_api",
        reason: "Partner Alpha SLA contract",
        caseTicketId: "PG-B45-201",
      },
    });
    assert.equal(paSpec.status, 201);

    const pbSpec = await callHttp("POST", "/v1/observability/b45/slo/specs", {
      idem: "idem_pg_b45_spec_pb",
      body: {
        objectiveId: "pg_slo_pb_api",
        journey: "partner_api",
        partnerId: "partner_kiosk_beta",
        contractId: "contract_pg_beta",
        targetAvailabilityRatio: 0.99,
        targetLatencyP95Ms: 1200,
        targetQualityPassRatio: 0.95,
        minSampleCount: 5,
        runbookId: "rb_pg_partner_api",
        reason: "Partner Beta SLA contract",
        caseTicketId: "PG-B45-202",
      },
    });
    assert.equal(pbSpec.status, 201);

    // Partner Alpha emits 6 healthy calls; Partner Beta emits 6 failing calls
    for (let i = 1; i <= 6; i += 1) {
      const rA = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
        token: TOKENS.partnerAlphaAdmin,
        purpose: "partner_control",
        idem: `idem_pg_b45_pa_ev_${i}`,
        body: {
          signalKind: "metric",
          journey: "partner_api",
          operationName: "partner.orders.submit",
          occurredAtIso: clock().toISOString(),
          correlation: {
            trace_id: `trc_pg_pa_${i}`,
            tenant_id: tenantA,
            partner_id: "partner_studio_alpha",
            contract_id: "contract_pg_alpha",
          },
          outcome: "ok",
          durationMs: 190,
        },
      });
      assert.equal(rA.status, 201);

      const rB = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
        token: TOKENS.partnerBetaAdmin,
        purpose: "partner_control",
        idem: `idem_pg_b45_pb_ev_${i}`,
        body: {
          signalKind: "metric",
          journey: "partner_api",
          operationName: "partner.orders.submit",
          occurredAtIso: clock().toISOString(),
          correlation: {
            trace_id: `trc_pg_pb_${i}`,
            tenant_id: tenantA,
            partner_id: "partner_kiosk_beta",
            contract_id: "contract_pg_beta",
          },
          outcome: "error",
          httpStatus: 503,
          durationMs: 850,
        },
      });
      assert.equal(rB.status, 201);
    }

    // Cross-partner spoofing & SLO report snooping fail closed (403)
    const crossPartnerReportRej = await callHttp(
      "GET",
      "/v1/observability/b45/slo/report?partnerId=partner_kiosk_beta",
      { token: TOKENS.partnerAlphaAdmin, purpose: "partner_control" },
    );
    assert.equal(crossPartnerReportRej.status, 403);

    const crossContractReportRej = await callHttp(
      "GET",
      "/v1/observability/b45/slo/report?contractId=contract_pg_beta",
      { token: TOKENS.partnerAlphaAdmin, purpose: "partner_control" },
    );
    assert.equal(crossContractReportRej.status, 403);

    // P0-2 #2: Partner Beta emits telemetry on an UN-SPECCED contract_id ('contract_pg_beta_unspecced');
    // Partner Alpha probing that un-specced contract_id MUST still fail closed with 403!
    const pbUnspeccedEv = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
      token: TOKENS.partnerBetaAdmin,
      purpose: "partner_control",
      idem: "idem_pg_b45_pb_unspecced_1",
      body: {
        signalKind: "metric",
        journey: "upload",
        operationName: "partner.upload.asset",
        occurredAtIso: clock().toISOString(),
        correlation: {
          trace_id: "trc_pg_pb_unspecced_1",
          tenant_id: tenantA,
          partner_id: "partner_kiosk_beta",
          contract_id: "contract_pg_beta_unspecced",
        },
        outcome: "ok",
        durationMs: 140,
      },
    });
    assert.equal(pbUnspeccedEv.status, 201);

    const crossUnspeccedContractRej = await callHttp(
      "GET",
      "/v1/observability/b45/slo/report?contractId=contract_pg_beta_unspecced",
      { token: TOKENS.partnerAlphaAdmin, purpose: "partner_control" },
    );
    assert.equal(crossUnspeccedContractRej.status, 403);
    assert.equal(
      crossUnspeccedContractRej.json.error.details?.reasonCode,
      "CROSS_PARTNER_CONTRACT_SLO_FORBIDDEN",
    );

    const paSloReport = await callHttp(
      "GET",
      "/v1/observability/b45/slo/report?contractId=contract_pg_alpha",
      { token: TOKENS.partnerAlphaAdmin, purpose: "partner_control" },
    );
    assert.equal(paSloReport.status, 200);
    assert.equal(paSloReport.json.data.scopeKind, "partner_contract_isolated");
    const paApiSlo = paSloReport.json.data.evaluations.find((e) => e.journey === "partner_api");
    assert.equal(paApiSlo.totalRequests, 6);
    assert.equal(paApiSlo.availabilitySli, 1);
    assert.equal(paApiSlo.sloBreached, false);

    // Partner dashboard redacts internal platform wholesale cost margins
    const paDashRes = await callHttp("GET", "/v1/observability/b45/dashboard", {
      token: TOKENS.partnerAlphaAdmin,
      purpose: "partner_control",
    });
    assert.equal(paDashRes.status, 200);
    assert.equal(
      paDashRes.json.data.costPerGeneration.internalPlatformWholesaleCostRedactedForPartner,
      true,
    );

    // Negative Case 3: Normal provider latency (480ms <= 4000ms) & 100% HTTP 200 OK, but severe quality drop (3/10 = 30% < 95%)
    for (let i = 1; i <= 10; i += 1) {
      const qEv = await callHttp("POST", "/v1/observability/b45/telemetry/events", {
        idem: `idem_pg_b45_qdrop_${i}`,
        body: {
          signalKind: "trace",
          journey: "generation",
          operationName: "age_timeline.render",
          occurredAtIso: clock().toISOString(),
          correlation: {
            trace_id: `trc_pg_qdrop_${i}`,
            job_id: `job_pg_qdrop_${i}`,
            tenant_id: tenantA,
            provider_call_id: `pcall_seedream_${i}`,
          },
          outcome: "ok",
          durationMs: 480,
          qualityEvaluated: true,
          qualityPassed: i <= 3,
          costMinor: 40,
          tags: { provider_id: "seedream_primary" },
        },
      });
      assert.equal(qEv.status, 201);
    }

    // Cross-tenant PG17 FORCE RLS isolation: Tenant B sees 0 Tenant A telemetry requests
    const tenantBSlo = await callHttp("GET", "/v1/observability/b45/slo/report", {
      token: TOKENS.tenantBAdmin,
    });
    assert.equal(tenantBSlo.status, 200);
    const tbGen = tenantBSlo.json.data.evaluations.find((e) => e.journey === "generation");
    assert.equal(tbGen.totalRequests, 0);

    // 5. B45-R03: Seed live upstream B09, B15, B17, B18, B44, and purchase refund state -> verify all 8 dashboard panels
    const svcSeeder = {
      actorId: "svc-b45-pg-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      permissions: ["*"],
      purpose: "product_operation",
      requestId: "req-b45-pg-seed",
      stepUp: true,
    };

    await runtime.createRecord(svcSeeder, {
      collection: GENERATION_JOBS_COLLECTION,
      id: "pg_b09_queued_1",
      processingPurpose: "product_operation",
      ownerActorId: "u_1",
      participantIds: [],
      data: {
        job: { jobId: "pg_b09_queued_1", state: "queued", createdAt: "2027-01-06T08:55:00.000Z" },
      },
      idempotencyKey: "seed_pg_b09_q",
    });
    // P2-1: Terminal user 'failed' B09 job MUST NOT count as poison deadLetterCount
    await runtime.createRecord(svcSeeder, {
      collection: GENERATION_JOBS_COLLECTION,
      id: "pg_b09_failed_hist_1",
      processingPurpose: "product_operation",
      ownerActorId: "u_1",
      participantIds: [],
      data: {
        job: {
          jobId: "pg_b09_failed_hist_1",
          state: "failed",
          createdAt: "2027-01-06T08:40:00.000Z",
        },
      },
      idempotencyKey: "seed_pg_b09_failed_hist",
    });
    // P0-1 #4: Real B15RemediationCaseRecord schema uses `state` ('awaiting_human_review' open vs 'passed_ready' closed)
    await runtime.createRecord(svcSeeder, {
      collection: B15_REMEDIATIONS_COLLECTION,
      id: "pg_b15_rem_open_1",
      processingPurpose: "product_operation",
      ownerActorId: "svc",
      participantIds: [],
      data: { caseId: "pg_b15_rem_open_1", state: "awaiting_human_review" },
      idempotencyKey: "seed_pg_b15_rem_open",
    });
    await runtime.createRecord(svcSeeder, {
      collection: B15_REMEDIATIONS_COLLECTION,
      id: "pg_b15_rem_closed_1",
      processingPurpose: "product_operation",
      ownerActorId: "svc",
      participantIds: [],
      data: { caseId: "pg_b15_rem_closed_1", state: "passed_ready" },
      idempotencyKey: "seed_pg_b15_rem_closed",
    });
    // P0-2 #1: Real B17RiskCircuitRecord scoped to partner_kiosk_beta (must NOT leak onto Partner Alpha dashboard!)
    await runtime.createRecord(
      { ...svcSeeder, purpose: "age_transformation" },
      {
        collection: B17_RISK_CIRCUITS_COLLECTION,
        id: "pg_b17_circ_1",
        processingPurpose: "age_transformation",
        ownerActorId: "svc",
        participantIds: [],
        data: {
          circuitKey: "partner:partner_kiosk_beta",
          scopeKind: "partner",
          scopeId: "partner_kiosk_beta",
          status: "open_tripped",
        },
        idempotencyKey: "seed_pg_b17_circ",
      },
    );
    // P0-1 #2 & #3: Real B18ReservationRecord ('active_reserved' > 30m) + loss-making B18SettlementRecord (reconciliation.*)
    await runtime.createRecord(
      { ...svcSeeder, purpose: "finance_operations" },
      {
        collection: B18_RESERVATIONS_COLLECTION,
        id: "pg_b18_res_1",
        processingPurpose: "finance_operations",
        ownerActorId: "svc",
        participantIds: [],
        data: {
          reservationId: "pg_b18_res_1",
          status: "active_reserved",
          createdAt: "2027-01-06T08:15:00.000Z",
          debitedScopes: [{ scopeKind: "partner", scopeId: "partner_kiosk_beta" }],
        },
        idempotencyKey: "seed_pg_b18_res",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "finance_operations" },
      {
        collection: B18_SETTLEMENTS_COLLECTION,
        id: "pg_b18_settle_1",
        processingPurpose: "finance_operations",
        ownerActorId: "svc",
        participantIds: [],
        data: {
          settlementId: "pg_b18_settle_1",
          reservationId: "pg_b18_res_1",
          orderId: "ord_pg_loss_1",
          reconciliation: {
            actualTotalCostMinor: 12_000,
            grossOrderRevenueMinor: 8_000,
            refundedAmountMinor: 0,
            netRecognizedRevenueMinor: 8_000,
            estimationVarianceMinor: 750,
            lossMakingAlert: true,
          },
          refundAdjustments: [],
        },
        idempotencyKey: "seed_pg_b18_settle",
      },
    );
    // P0-1 #5: Real PhotoPurchaseService schema (paymentState + scope.amountMinor)
    await runtime.createRecord(svcSeeder, {
      collection: PHOTO_PURCHASE_COLLECTION,
      id: "pg_purchase_refund_1",
      processingPurpose: "product_operation",
      ownerActorId: "u_1",
      participantIds: [],
      data: {
        kind: "photo_purchase.v1",
        paymentState: "refunded",
        scope: { sku: "timeline_hd", amountMinor: 2_900, priceVersion: "v1" },
      },
      idempotencyKey: "seed_pg_refund",
    });
    // P0-1 #6: Real B44ReleaseDecisionRecord schema (decision.passed + decision.evaluatedAt)
    await runtime.createRecord(
      { ...svcSeeder, purpose: "compliance_audit" },
      {
        collection: B44_RELEASE_DECISIONS_COLLECTION,
        id: "pg_b44_dec_1",
        processingPurpose: "compliance_audit",
        ownerActorId: "svc",
        participantIds: [],
        data: {
          decisionId: "pg_b44_dec_1",
          decision: {
            passed: true,
            gateStatus: "approved",
            evaluatedAt: "2027-01-06T08:50:00.000Z",
          },
          createdAt: "2027-01-06T08:50:00.000Z",
        },
        idempotencyKey: "seed_pg_b44_dec",
      },
    );

    const adminDash = await callHttp("GET", "/v1/observability/b45/dashboard");
    assert.equal(adminDash.status, 200);
    assert.equal(adminDash.json.data.overallHealth, "critical");
    assert.deepEqual(adminDash.json.data.qualityFailures.silentQualityDropJourneys, [
      "generation",
    ]);
    assert.equal(adminDash.json.data.qualityFailures.openB15RemediationsCount, 1);
    assert.equal(adminDash.json.data.providerErrors.openB17SafetyCircuitsCount, 1);
    assert.equal(adminDash.json.data.queueBacklog.queuedJobsCount, 1);
    assert.equal(adminDash.json.data.queueBacklog.deadLetterCount, 0);
    assert.equal(adminDash.json.data.refunds.refundCount, 1);
    assert.ok(adminDash.json.data.costPerGeneration.avgCostPerGenerationMinor > 0);
    // P0-1 #1: Loss-making settlement (cost 12,400 > net revenue 8,000) reports genuine negative gross margin (< 0 bps)!
    assert.ok(
      adminDash.json.data.costPerGeneration.estimatedGrossMarginBps < 0,
      `Expected negative gross margin bps, got ${adminDash.json.data.costPerGeneration.estimatedGrossMarginBps}`,
    );
    assert.equal(adminDash.json.data.settlementAnomalies.unreconciledSettlementsCount, 1);
    assert.equal(adminDash.json.data.settlementAnomalies.totalCostDriftMinor, 750);
    assert.equal(adminDash.json.data.settlementAnomalies.partnerAnomalyCount, 1);
    assert.equal(adminDash.json.data.latestB44ComplianceGatePassed, true);

    // P0-2 #1: Partner Alpha's dashboard is completely isolated from Partner Beta's tripped B17 circuit and loss-making settlement!
    const paDashIsolated = await callHttp("GET", "/v1/observability/b45/dashboard", {
      token: TOKENS.partnerAlphaAdmin,
      purpose: "partner_control",
    });
    assert.equal(paDashIsolated.status, 200);
    assert.equal(paDashIsolated.json.data.providerErrors.openB17SafetyCircuitsCount, 0);
    assert.equal(paDashIsolated.json.data.settlementAnomalies.partnerAnomalyCount, 0);
    assert.equal(paDashIsolated.json.data.overallHealth, "healthy");

    // 6. B45-R04: High-priority alert fails closed without runbook + deployment, then fires, deduplicates, suppresses & escalates
    const alertMissingRb = await callHttp("POST", "/v1/observability/b45/alerts/evaluate", {
      idem: "idem_pg_b45_alert_no_rb",
      body: {},
    });
    assert.equal(alertMissingRb.status, 422);
    assert.equal(
      alertMissingRb.json.error.details?.reasonCode,
      "HIGH_PRIORITY_ALERT_MISSING_RUNBOOK_OR_RECENT_CHANGE",
    );

    const regCatalog = await callHttp("POST", "/v1/observability/b45/ops-catalog", {
      idem: "idem_pg_b45_ops_cat_1",
      body: {
        runbook: {
          runbookId: "rb_pg_gen_quality",
          journey: "generation",
          title: "Generation Silent Quality Drop Runbook",
          runbookUrl: "https://runbooks.internal.ltm/b45/pg-generation-quality",
          onCallTeam: "sre-ai-media-pipeline",
        },
        deployment: {
          deploymentId: "dep_pg_wave17_01",
          commitSha: "9702382991bec34c920deba994c64e3d37857ab5",
          serviceComponent: "services/api",
          deployedAtIso: "2027-01-06T08:45:00.000Z",
          summary: "Wave-17 model pipeline rollout",
        },
        reason: "Register generation runbook and deployment",
        caseTicketId: "PG-B45-301",
      },
    });
    assert.equal(regCatalog.status, 201);

    const regPartnerRb = await callHttp("POST", "/v1/observability/b45/ops-catalog", {
      idem: "idem_pg_b45_ops_cat_2",
      body: {
        runbook: {
          runbookId: "rb_pg_partner_api",
          journey: "partner_api",
          title: "Partner API Error Budget Burn Runbook",
          runbookUrl: "https://runbooks.internal.ltm/b45/pg-partner-api-slo",
          onCallTeam: "sre-partner-platform",
        },
        reason: "Register partner_api high-priority SLO runbook",
        caseTicketId: "PG-B45-302",
      },
    });
    assert.equal(regPartnerRb.status, 201);

    const alertEval1 = await callHttp("POST", "/v1/observability/b45/alerts/evaluate", {
      idem: "idem_pg_b45_alert_eval_1",
      body: {
        activeParentIncidentCodes: ["INC_STORAGE_REGIONAL"],
        candidates: [
          {
            candidateId: "cand_pg_child_dl",
            journey: "download",
            alertCode: "DOWNLOAD_LATENCY",
            severity: "sev2_medium",
            sampleCount: 30,
            parentIncidentCode: "INC_STORAGE_REGIONAL",
            summary: "Downstream download latency during storage incident",
          },
          {
            candidateId: "cand_pg_unack_esc",
            journey: "generation",
            alertCode: "GPU_SATURATION_PROLONGED",
            severity: "sev0_critical",
            sampleCount: 60,
            unacknowledgedMinutes: 32,
            summary: "GPU saturation unacknowledged > 30 minutes",
          },
        ],
      },
    });
    assert.equal(alertEval1.status, 200);
    // Fires: platform partner_api burn + partner_kiosk_beta contract partner_api burn + generation silent quality drop + escalated GPU alert = 4
    assert.equal(alertEval1.json.data.firedOrEscalatedCount, 4);
    assert.equal(alertEval1.json.data.suppressedCount, 1);

    const autoQualityAlert = alertEval1.json.data.decisions.find(
      (d) => d.alertCode === "SLO_SILENT_QUALITY_DROP_GENERATION",
    );
    assert.ok(autoQualityAlert);
    assert.equal(autoQualityAlert.disposition, "fired");
    assert.equal(autoQualityAlert.runbookId, "rb_pg_gen_quality");
    assert.equal(autoQualityAlert.linkedRecentDeployment.deploymentId, "dep_pg_wave17_01");

    const autoPartnerBetaAlert = alertEval1.json.data.decisions.find(
      (d) =>
        d.partnerId === "partner_kiosk_beta" &&
        d.alertCode === "SLO_PARTNER_BUDGET_BURN_PARTNER_API",
    );
    assert.ok(autoPartnerBetaAlert, "Partner Beta contract SLO breach must auto-synthesize alert");
    assert.equal(autoPartnerBetaAlert.disposition, "fired");

    const alertEval2 = await callHttp("POST", "/v1/observability/b45/alerts/evaluate", {
      idem: "idem_pg_b45_alert_eval_2",
      body: {},
    });
    assert.equal(alertEval2.status, 200);
    assert.equal(alertEval2.json.data.deduplicatedCount, 3);

    // P1-1: Advance clock 31 minutes (> 30m unacknowledged, still inside 60m rolling SLO window) -> auto-escalates to Tier 3, then resolve Partner Beta alert!
    currentMs += 31 * 60_000;
    const alertEval3 = await callHttp("POST", "/v1/observability/b45/alerts/evaluate", {
      idem: "idem_pg_b45_alert_eval_3",
      body: {},
    });
    assert.equal(alertEval3.status, 200);
    const pbEscalated = alertEval3.json.data.decisions.find(
      (d) =>
        d.partnerId === "partner_kiosk_beta" &&
        d.alertCode === "SLO_PARTNER_BUDGET_BURN_PARTNER_API",
    );
    assert.ok(pbEscalated);
    assert.equal(pbEscalated.disposition, "escalated");
    assert.equal(pbEscalated.escalationTier, 3);

    const resolvePbAlert = await callHttp("POST", "/v1/observability/b45/alerts/resolve", {
      idem: "idem_pg_b45_alert_resolve_pb",
      body: {
        dedupFingerprintSha256: pbEscalated.dedupFingerprintSha256,
        resolutionNote: "Partner Beta upstream kiosk gateway failover verified",
        reason: "Acknowledge and resolve Partner Beta contract SLO alert",
        caseTicketId: "PG-B45-303",
      },
    });
    assert.equal(resolvePbAlert.status, 200);
    assert.equal(resolvePbAlert.json.data.status, "resolved");

    // 7. B45-R05 + Constraint 3: 6-Domain capacity model & non-bypassable safety/consent/AI-label degradation guard
    const unsafeCapRej = await callHttp("POST", "/v1/observability/b45/capacity-plans", {
      idem: "idem_pg_b45_cap_unsafe",
      body: {
        campaignPeak: { currentRps: 920, projectedCampaignPeakRps: 1050, maxProvisionedRps: 1000 },
        videoGpuAndProviderQuota: { gpuUtilizationBps: 9500, providerQuotaUsedBps: 9100, videoQueueWaitSeconds: 150 },
        objectStorage: { usedBytes: 700, capacityBytes: 1000, writeIopsUtilizationBps: 6500 },
        database: { poolUtilizationBps: 7000, cpuUtilizationBps: 6500, replicationLagMs: 100 },
        queue: { depth: 890, maxSafeDepth: 1000, consumerLagSeconds: 110 },
        partnerBulkOrders: { inflightBulkItems: 4600, maxConcurrentBulkItems: 5000, activeBurstPartnersCount: 3 },
        requestedOverrides: { disableParticipantConsent: true },
        reason: "Attempt unsafe bypass",
        caseTicketId: "PG-B45-401",
      },
    });
    assert.equal(unsafeCapRej.status, 422);
    assert.equal(
      unsafeCapRej.json.error.details?.reasonCode,
      "UNSAFE_DEGRADATION_BYPASS_FORBIDDEN",
    );

    const safeCapOk = await callHttp("POST", "/v1/observability/b45/capacity-plans", {
      idem: "idem_pg_b45_cap_safe",
      body: {
        planId: "pg_cap_plan_ny2027",
        campaignPeak: { currentRps: 920, projectedCampaignPeakRps: 1050, maxProvisionedRps: 1000 },
        videoGpuAndProviderQuota: { gpuUtilizationBps: 9500, providerQuotaUsedBps: 9100, videoQueueWaitSeconds: 150 },
        objectStorage: { usedBytes: 700, capacityBytes: 1000, writeIopsUtilizationBps: 6500 },
        database: { poolUtilizationBps: 7000, cpuUtilizationBps: 6500, replicationLagMs: 100 },
        queue: { depth: 890, maxSafeDepth: 1000, consumerLagSeconds: 110 },
        partnerBulkOrders: { inflightBulkItems: 4600, maxConcurrentBulkItems: 5000, activeBurstPartnersCount: 3 },
        reason: "Campaign peak safe degradation plan",
        caseTicketId: "PG-B45-402",
      },
    });
    assert.equal(safeCapOk.status, 201);
    assert.equal(safeCapOk.json.data.plan.degradationTier, "tier3_emergency_brownout");
    assert.equal(safeCapOk.json.data.plan.domainScores.length, 6);
    assert.equal(safeCapOk.json.data.plan.mandatoryTrustInvariants.safetyModerationEnabled, true);
    assert.equal(
      safeCapOk.json.data.plan.mandatoryTrustInvariants.participantConsentEnforced,
      true,
    );
    assert.equal(
      safeCapOk.json.data.plan.mandatoryTrustInvariants.aiSyntheticLabelsEnforced,
      true,
    );

    // 8. Collection & Outbox Fencing via /v1/commands & /v1/queries
    const cmdBypass1 = await callHttp("POST", "/v1/commands", {
      idem: "idem_pg_b45_fence_1",
      body: {
        command: "record.create",
        input: {
          collection: "observability.b45-slo-specs",
          id: "forged_slo",
          processingPurpose: "product_operation",
          data: {},
        },
      },
    });
    assert.equal(cmdBypass1.status, 403);

    const cmdBypass2 = await callHttp("POST", "/v1/commands", {
      idem: "idem_pg_b45_fence_2",
      body: {
        command: "record.create",
        input: {
          collection: "operations.service-objectives",
          id: "forged_leg_slo",
          processingPurpose: "product_operation",
          data: {},
        },
      },
    });
    assert.equal(cmdBypass2.status, 403);

    const queryBypass = await callHttp("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "observability.b45-telemetry-events" },
      },
    });
    assert.equal(queryBypass.status, 403);

    const outboxList = await callHttp("POST", "/v1/queries", {
      body: { query: "outbox.list", input: { limit: 200 } },
    });
    assert.equal(outboxList.status, 200);
    assert.equal(
      outboxList.json.data.some((ev) =>
        String(ev.aggregateType).startsWith("observability.b45-"),
      ),
      false,
    );

    // 9. Tamper-evident Audit Chain + Legacy POST /v1/capabilities/B45 Compatibility + PG17 Pool Restart Durability
    const auditChain = await runtime.verifyAuditChain(svcSeeder);
    assert.equal(auditChain.valid, true);
    const auditEntries = await runtime.listAudit(svcSeeder, 200);
    assert.equal(
      auditEntries.some((a) => String(a.action).startsWith("b45.")),
      true,
    );

    const legacyB45 = await callHttp("POST", "/v1/capabilities/B45", {
      idem: "idem_pg_legacy_b45",
      body: {
        objectiveId: "leg_b45_obj_01",
        service: "generation",
        indicator: "availability_and_quality_sli",
        target: 0.99,
        errorBudget: 0.01,
        runbookId: "rb_pg_gen_quality",
        capacityPlan: { maxGpuRps: 1000, safeDegrade: "async_queue" },
        containsSensitivePayload: false,
      },
    });
    assert.equal(legacyB45.status, 200);
    assert.equal(legacyB45.json.data.batchId, "B45");
    assert.equal(legacyB45.json.data.recordId, "leg_b45_obj_01");

    // Restart HTTP server and reconnect fresh PG17 pool -> verify durable SLO report survives!
    await closeServer(server);
    await runtime.close();
    runtime = await connectRuntime("ltm-b45-pg17-restarted");
    ({ server, baseUrl } = await startHttpServer(runtime));

    const sloAfterRestart = await callHttp("GET", "/v1/observability/b45/slo/report");
    assert.equal(sloAfterRestart.status, 200);
    const genAfterRestart = sloAfterRestart.json.data.evaluations.find(
      (e) => e.journey === "generation",
    );
    assert.equal(genAfterRestart.totalRequests, 10);
    assert.equal(genAfterRestart.silentQualityDegradationDetected, true);

    // P1-1: Advance clock another 35 minutes (total +66m > 60m rolling evaluationWindowMinutes) -> aged telemetry rotates out of rolling SLO window
    currentMs += 35 * 60_000;
    const pbAgedSlo = await callHttp(
      "GET",
      "/v1/observability/b45/slo/report?contractId=contract_pg_beta",
      { token: TOKENS.partnerBetaAdmin, purpose: "partner_control" },
    );
    assert.equal(pbAgedSlo.status, 200);
    const pbApiAged = pbAgedSlo.json.data.evaluations.find((e) => e.journey === "partner_api");
    assert.equal(pbApiAged.totalRequests, 0);
    assert.equal(pbApiAged.sloBreached, false);
  },
);
