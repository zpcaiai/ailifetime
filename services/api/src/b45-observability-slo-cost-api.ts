import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B45ObservabilitySloCostService,
  assertAuthenticatedB45Actor,
} from "./b45-observability-slo-cost-service.js";

export interface B45ObservabilitySloCostHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B45HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const B45_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, must-revalidate",
  "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
});

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of url.searchParams.keys()) {
    if (!allowedSet.has(key) || url.searchParams.getAll(key).length > 1) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Unexpected or duplicate query parameter '${key}' on ${label}`,
      );
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..128 chars) is required for B45 observability, SLO, and capacity mutations",
    );
  }
  return key.trim();
}

function withB45Headers(
  extra?: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  return extra ? { ...B45_SECURITY_HEADERS, ...extra } : B45_SECURITY_HEADERS;
}

export async function handleB45ObservabilitySloCostRequest(
  input: B45ObservabilitySloCostHttpInput,
): Promise<B45HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/observability/b45" && !path.startsWith("/v1/observability/b45/")) {
    return undefined;
  }

  const nowMs = (input.now === undefined ? new Date() : input.now()).getTime();
  const accessMode =
    method === "GET"
      ? "read"
      : method === "POST" && path === "/v1/observability/b45/telemetry/events"
        ? "telemetry_ingest"
        : "admin_mutate";

  // Always enforce authentication, role, partner binding, purpose, and step-up BEFORE query/idempotency/body parsing!
  assertAuthenticatedB45Actor(context, accessMode, nowMs);

  const service = new B45ObservabilitySloCostService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy descriptor
  if (
    method === "GET" &&
    (path === "/v1/observability/b45" || path === "/v1/observability/b45/policy")
  ) {
    assertAllowedQueryParams(url, [], "GET /v1/observability/b45/policy");
    return Object.freeze({
      status: 200,
      headers: withB45Headers(),
      data: service.getPolicyDescriptor(context),
    });
  }

  // 2. Telemetry backend health state (Negative Case 1 simulation & circuit control)
  if (method === "POST" && path === "/v1/observability/b45/backend-health") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/backend-health");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.setTelemetryBackendHealth(context, body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 3. Telemetry event ingestion (B45-R01 + Constraint 1 + Negative Cases 1 & 2)
  if (method === "POST" && path === "/v1/observability/b45/telemetry/events") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/telemetry/events");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.ingestTelemetryEvent(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 4. Flush buffered telemetry outage spool after backend recovery (Negative Case 1)
  if (method === "POST" && path === "/v1/observability/b45/telemetry/flush-spool") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/telemetry/flush-spool");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.flushBufferedTelemetryOutageSpool(context, body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 5. Upsert SLO specification (B45-R02)
  if (method === "POST" && path === "/v1/observability/b45/slo/specs") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/slo/specs");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertServiceSloSpec(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 6. Partner-contract-isolated SLO report (B45-R02 + Constraint 2 + Negative Case 3)
  if (method === "GET" && path === "/v1/observability/b45/slo/report") {
    assertAllowedQueryParams(
      url,
      ["partnerId", "contractId"],
      "GET /v1/observability/b45/slo/report",
    );
    const partnerId = url.searchParams.get("partnerId") ?? undefined;
    const contractId = url.searchParams.get("contractId") ?? undefined;
    const report = await service.getPartnerIsolatedSloReport(context, {
      ...(partnerId === undefined ? {} : { partnerId }),
      ...(contractId === undefined ? {} : { contractId }),
    });
    return Object.freeze({
      status: 200,
      headers: withB45Headers(),
      data: report,
    });
  }

  // 7. Unified 8-dimension operations & FinOps dashboard (B45-R03 + Constraint 2)
  if (method === "GET" && path === "/v1/observability/b45/dashboard") {
    assertAllowedQueryParams(
      url,
      ["partnerId", "contractId"],
      "GET /v1/observability/b45/dashboard",
    );
    const partnerId = url.searchParams.get("partnerId") ?? undefined;
    const contractId = url.searchParams.get("contractId") ?? undefined;
    const dashboard = await service.getUnifiedOperationsDashboard(context, {
      ...(partnerId === undefined ? {} : { partnerId }),
      ...(contractId === undefined ? {} : { contractId }),
    });
    return Object.freeze({
      status: 200,
      headers: withB45Headers(),
      data: dashboard,
    });
  }

  // 8. Runbook & recent deployment catalog registration (B45-R04)
  if (method === "POST" && path === "/v1/observability/b45/ops-catalog") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/ops-catalog");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertRunbookAndRecentDeployment(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 9. Actionable alert evaluation, deduplication, suppression & escalation (B45-R04)
  if (method === "POST" && path === "/v1/observability/b45/alerts/evaluate") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/alerts/evaluate");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.evaluateAndRouteAlerts(context, body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  if (method === "POST" && path === "/v1/observability/b45/alerts/resolve") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/alerts/resolve");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.resolveOpenAlert(context, body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 10. 6-Domain capacity modeling & safe degradation plan (B45-R05 + Constraint 3)
  if (method === "POST" && path === "/v1/observability/b45/capacity-plans") {
    assertAllowedQueryParams(url, [], "POST /v1/observability/b45/capacity-plans");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.evaluateAndRecordCapacityDegradationPlan(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB45Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  throw new DomainError(
    "RESOURCE_NOT_FOUND",
    `B45 observability and SLO route not found: ${method} ${path}`,
  );
}
