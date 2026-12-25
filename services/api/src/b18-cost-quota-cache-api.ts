import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B18_CACHE_KEY_VERSION,
  B18_COST_STEP_CATEGORIES,
  B18_CURRENCIES,
  B18_PLAN_TIERS,
  B18_QUOTA_SCOPES,
  B18_RESOLUTION_TIERS,
  B18_SAFE_CACHE_STAGES,
} from "./b18-cost-quota-cache-engine.js";
import { B18CostQuotaCacheService } from "./b18-cost-quota-cache-service.js";

export interface B18CostQuotaCacheHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B18CostQuotaCacheHttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,119}";
const PRICING_ITEM_ROUTE = new RegExp(`^/v1/cost/b18/pricing-profiles/(${ID})/(${ID})$`, "u");
const RESERVATION_ITEM_ROUTE = new RegExp(`^/v1/cost/b18/reservations/(${ID})$`, "u");
const RESERVATION_CANCEL_ROUTE = new RegExp(`^/v1/cost/b18/reservations/(${ID})/cancel$`, "u");
const RESERVATION_STEP_ROUTE = new RegExp(`^/v1/cost/b18/reservations/(${ID})/step-usage$`, "u");
const RESERVATION_SETTLE_ROUTE = new RegExp(`^/v1/cost/b18/reservations/(${ID})/settle$`, "u");
const SETTLEMENT_ITEM_ROUTE = new RegExp(`^/v1/cost/b18/settlements/(${ID})$`, "u");
const SETTLEMENT_REFUND_ROUTE = new RegExp(`^/v1/cost/b18/settlements/(${ID})/refunds$`, "u");
const ROUTE_TELEMETRY_ROUTE = new RegExp(`^/v1/cost/b18/routes/(${ID})/telemetry$`, "u");

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  for (const key of url.searchParams.keys()) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}' on ${label}`);
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 200) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..200 chars) is required for B18 cost/quota/cache mutations",
    );
  }
  return key.trim();
}

export async function handleB18CostQuotaCacheRequest(
  input: B18CostQuotaCacheHttpInput,
): Promise<B18CostQuotaCacheHttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/cost/b18" && !path.startsWith("/v1/cost/b18/")) {
    return undefined;
  }

  const allowedPurposes = new Set([
    "age_transformation",
    "product_operation",
    "partner_contract_execution",
    "compliance_audit",
  ]);
  if (!allowedPurposes.has(context.purpose)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B18 cost/quota/cache routes require authorized purpose, received '${context.purpose}'`,
    );
  }

  const service = new B18CostQuotaCacheService(runtime, input.now ?? (() => new Date()));

  // 1. Governance Policy & Invariant Metadata
  if (method === "GET" && path === "/v1/cost/b18/policy") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    if (context.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot query B18 cost policy");
    }
    return {
      status: 200,
      data: {
        currencies: B18_CURRENCIES,
        unit: "minor",
        resolutionTiers: B18_RESOLUTION_TIERS,
        planTiers: B18_PLAN_TIERS,
        quotaScopes: B18_QUOTA_SCOPES,
        safeCacheStages: B18_SAFE_CACHE_STAGES,
        costStepCategories: B18_COST_STEP_CATEGORIES,
        cacheKeyVersion: B18_CACHE_KEY_VERSION,
        invariants: {
          freePreviewHardBudgetAndAntiAbuse: true,
          estimateAndSettlementUnitParity: true,
          cacheKeyZeroPlaintextPii: true,
          crossUserFaceCacheReuseForbidden: true,
          routingNeverBypassesQualitySafetyRegionOrConsent: true,
        },
      },
    };
  }

  // 2. Provider Pricing Catalog & Spike Governance (B18-R01, Negative Case 1)
  if (method === "POST" && path === "/v1/cost/b18/pricing-profiles") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const pricingProfile = await service.upsertProviderPricingProfile(context, body, key);
    return { status: 201, data: { pricingProfile } };
  }

  const pricingItemMatch = PRICING_ITEM_ROUTE.exec(path);
  if (method === "GET" && pricingItemMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const pricingProfile = await service.getProviderPricingProfile(
      context,
      pricingItemMatch[1]!,
      pricingItemMatch[2]!,
    );
    return { status: 200, data: { pricingProfile } };
  }

  // 3. Multi-Level Quota Policy Configuration (B18-R02, Constraint 1)
  if (method === "POST" && path === "/v1/cost/b18/quota-policies") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const quotaPolicy = await service.configureQuotaPolicy(context, body, key);
    return { status: 201, data: { quotaPolicy } };
  }

  // 4. Cost Estimation, Quota Reservation & Cancellation (B18-R01, B18-R02, Negative Case 3)
  if (method === "POST" && path === "/v1/cost/b18/reservations") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const reservation = await service.createCostEstimateAndReservation(context, body, key);
    return {
      status: reservation.status === "queued_backpressure" ? 202 : 201,
      headers: {
        "x-ltm-cost-currency": reservation.currency,
        "x-ltm-cost-unit": "minor",
        "x-ltm-admission-decision": reservation.admissionDecision,
      },
      data: { reservation },
    };
  }

  const reservationItemMatch = RESERVATION_ITEM_ROUTE.exec(path);
  if (method === "GET" && reservationItemMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const reservation = await service.getReservation(context, reservationItemMatch[1]!);
    return { status: 200, data: { reservation } };
  }

  const cancelMatch = RESERVATION_CANCEL_ROUTE.exec(path);
  if (method === "POST" && cancelMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const reservation = await service.cancelReservation(context, cancelMatch[1]!, body, key);
    return { status: 200, data: { reservation } };
  }

  // 5. Step-Level Actual Cost Ledger & Order/Refund Reconciliation (B18-R04, Constraint 2)
  const stepMatch = RESERVATION_STEP_ROUTE.exec(path);
  if (method === "POST" && stepMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const result = await service.recordStepUsageCost(context, stepMatch[1]!, body, key);
    return { status: 201, data: result };
  }

  const settleMatch = RESERVATION_SETTLE_ROUTE.exec(path);
  if (method === "POST" && settleMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const settlement = await service.settleReservationWithOrderLedger(context, settleMatch[1]!, body, key);
    return { status: 201, data: { settlement } };
  }

  const settlementItemMatch = SETTLEMENT_ITEM_ROUTE.exec(path);
  if (method === "GET" && settlementItemMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const settlement = await service.getSettlement(context, settlementItemMatch[1]!);
    return { status: 200, data: { settlement } };
  }

  const refundMatch = SETTLEMENT_REFUND_ROUTE.exec(path);
  if (method === "POST" && refundMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const settlement = await service.recordOrderRefundAttribution(context, refundMatch[1]!, body, key);
    return { status: 200, data: { settlement } };
  }

  // 6. Subject-Scoped PII-Free Safe Intermediate Cache (B18-R03, Constraint 3, Negative Case 2)
  if (method === "POST" && path === "/v1/cost/b18/cache/store") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const cacheEntry = await service.putSafeIntermediateCacheEntry(context, body, key);
    return { status: 201, data: { cacheEntry } };
  }

  if (method === "POST" && path === "/v1/cost/b18/cache/lookup") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const body = await input.readBody();
    const lookup = await service.lookupSafeIntermediateCacheEntry(context, body);
    return { status: 200, data: lookup };
  }

  // 7. P50/P95/P99 Latency & Cost-Regression Compliant Routing (B18-R05)
  if (method === "POST" && path === "/v1/cost/b18/routes") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const routeProfile = await service.upsertRouteProfile(context, body, key);
    return { status: 201, data: { routeProfile } };
  }

  const telemetryMatch = ROUTE_TELEMETRY_ROUTE.exec(path);
  if (method === "POST" && telemetryMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const telemetry = await service.recordRouteTelemetrySample(context, telemetryMatch[1]!, body, key);
    return { status: 200, data: telemetry };
  }

  if (method === "POST" && path === "/v1/cost/b18/routes/select") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const body = await input.readBody();
    const selection = await service.selectOptimalGenerationRoute(context, body);
    return { status: 200, data: selection };
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `Unknown B18 cost/quota/cache route '${method} ${path}'`);
}
