import {
  PartnerMeteringSettlement,
  emptyPartnerDeveloperPlatformState,
  sha256,
  stableJson,
  type DetailGranularity,
  type PaidOrderRecord,
  type PartnerSettlementRepository,
  type RateContract,
  type UsageEvent,
} from "@ltm/partner-channel-platform";
import { DomainError, hasPermission, type ActorContext } from "@ltm/core";
import { assertPartnerEnrolledInTenant, mapPartnerPlatformError } from "./partner-developer-api.js";

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,199}";
const STATEMENT_ROUTE = new RegExp(
  `^/v1/partners/settlement/statements/(${ID})(?:/(detail|artifact|accounting-export|disputes|adjustments|lock|late-refunds|late-events|anomalies/propose|anomalies/confirm))?$`,
  "u",
);
const DISPUTE_RESOLVE_ROUTE = new RegExp(`^/v1/partners/settlement/disputes/(${ID})/resolve$`, "u");
const ADJUSTMENT_ROUTE = new RegExp(`^/v1/partners/settlement/adjustments/(${ID})/(approve|apply)$`, "u");

const FINANCE_ROLES = ["finance_operator", "platform_admin"];
const PARTNER_READ_ROLES = ["partner_admin", "finance_operator", "platform_admin", "auditor"];
const INTERNAL_READ_ROLES = ["finance_operator", "platform_admin", "auditor"];
const BLOCKED_ROLES = ["consumer", "anonymous_guest", "guest", "studio_operator"];

function hasAnyRole(context: ActorContext, roles: readonly string[]): boolean {
  return context.roles.some((role) => roles.includes(role));
}

function requireNotConsumer(context: ActorContext): void {
  if (hasAnyRole(context, BLOCKED_ROLES) && !hasAnyRole(context, [...FINANCE_ROLES, "partner_admin", "service_account"])) {
    throw new DomainError("AUTH_FORBIDDEN", "Partner settlement APIs are not available to consumer or store-operator principals");
  }
}

function requireFinance(context: ActorContext): void {
  requireNotConsumer(context);
  if (!hasAnyRole(context, FINANCE_ROLES) && !(hasPermission(context, "partner.settlement.manage") && !hasAnyRole(context, ["partner_admin", "partner_employee"]))) {
    throw new DomainError("AUTH_FORBIDDEN", "Operation requires internal finance_operator or platform_admin authority");
  }
}

function requireIngest(context: ActorContext): void {
  requireNotConsumer(context);
  if (!hasAnyRole(context, [...FINANCE_ROLES, "service_account"])) {
    throw new DomainError("AUTH_FORBIDDEN", "Usage ingestion requires a service account or internal finance authority");
  }
}

function requirePartnerRead(context: ActorContext): void {
  requireNotConsumer(context);
  if (!hasAnyRole(context, PARTNER_READ_ROLES)) {
    throw new DomainError("AUTH_FORBIDDEN", "Principal lacks partner settlement read authority");
  }
}

function requireDisputeSubmitter(context: ActorContext): void {
  requireNotConsumer(context);
  if (!hasAnyRole(context, ["partner_admin", ...FINANCE_ROLES])) {
    throw new DomainError("AUTH_FORBIDDEN", "Disputes may be submitted by partner_admin or internal finance only");
  }
}

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function allowKeys(record: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
  }
}

function str(record: Record<string, unknown>, key: string, max = 512): string {
  const value = record[key];
  if (typeof value !== "string" || value.trim() === "" || value.length > max) {
    throw new DomainError("VALIDATION_FAILED", `${key} must be a non-empty string`);
  }
  return value.trim();
}

function optStr(record: Record<string, unknown>, key: string, max = 512): string | undefined {
  return record[key] === undefined ? undefined : str(record, key, max);
}

function num(record: Record<string, unknown>, key: string): number {
  const value = record[key];
  if (typeof value !== "number" || !Number.isFinite(value)) throw new DomainError("VALIDATION_FAILED", `${key} must be a number`);
  return value;
}

function partnerIdFrom(source: Record<string, unknown>): string {
  return str(source, "partnerId", 200);
}

const USAGE_KEYS = ["partnerId", "id", "storeId", "customerPseudonym", "sku", "model", "unit", "quantity", "costMinor", "revenueMinor", "orderId", "currency", "occurredAt"] as const;

function parseUsage(body: Record<string, unknown>, extraKeys: readonly string[] = []): Omit<UsageEvent, "previousSha256" | "eventSha256"> {
  allowKeys(body, [...USAGE_KEYS, ...extraKeys], "usage event body");
  return {
    id: str(body, "id", 200),
    partnerId: partnerIdFrom(body),
    storeId: str(body, "storeId", 200),
    customerPseudonym: str(body, "customerPseudonym", 128),
    sku: str(body, "sku", 200),
    model: str(body, "model", 200),
    unit: str(body, "unit", 200),
    quantity: num(body, "quantity"),
    costMinor: num(body, "costMinor"),
    revenueMinor: num(body, "revenueMinor"),
    orderId: str(body, "orderId", 200),
    currency: str(body, "currency", 3),
    occurredAt: str(body, "occurredAt", 64),
  };
}

function parseContract(body: Record<string, unknown>): RateContract {
  allowKeys(
    body,
    ["partnerId", "id", "currency", "version", "effectiveFrom", "effectiveUntil", "saasMinor", "includedUnits", "perUnitMinor", "minimumCommitmentMinor", "tiers", "channelCommissionBasisPoints", "physicalRevenueShareBasisPoints", "detailGranularity"],
    "rate contract body",
  );
  const rawTiers = body.tiers;
  if (!Array.isArray(rawTiers) || rawTiers.length > 64) throw new DomainError("VALIDATION_FAILED", "tiers must be an array of at most 64 entries");
  const tiers = rawTiers.map((entry, index) => {
    const tier = plainObject(entry, `tiers[${index}]`);
    allowKeys(tier, ["throughUnits", "perUnitMinor"], `tiers[${index}]`);
    return { throughUnits: num(tier, "throughUnits"), perUnitMinor: num(tier, "perUnitMinor") };
  });
  const effectiveUntil = optStr(body, "effectiveUntil", 64);
  const granularity = optStr(body, "detailGranularity", 16);
  return {
    id: str(body, "id", 200),
    partnerId: partnerIdFrom(body),
    currency: str(body, "currency", 3),
    version: num(body, "version"),
    effectiveFrom: str(body, "effectiveFrom", 64),
    ...(effectiveUntil === undefined ? {} : { effectiveUntil }),
    saasMinor: num(body, "saasMinor"),
    includedUnits: num(body, "includedUnits"),
    perUnitMinor: num(body, "perUnitMinor"),
    minimumCommitmentMinor: num(body, "minimumCommitmentMinor"),
    tiers,
    channelCommissionBasisPoints: num(body, "channelCommissionBasisPoints"),
    physicalRevenueShareBasisPoints: num(body, "physicalRevenueShareBasisPoints"),
    ...(granularity === undefined ? {} : { detailGranularity: granularity as DetailGranularity }),
  };
}

function parsePaidOrders(value: unknown): readonly PaidOrderRecord[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > 1_000) throw new DomainError("VALIDATION_FAILED", "paidOrders must be an array of at most 1000 entries");
  return value.map((entry, index) => {
    const order = plainObject(entry, `paidOrders[${index}]`);
    allowKeys(order, ["orderId", "currency", "paidMinor", "refundedMinor", "kind"], `paidOrders[${index}]`);
    const kind = optStr(order, "kind", 16);
    return {
      orderId: str(order, "orderId", 200),
      currency: str(order, "currency", 3),
      paidMinor: num(order, "paidMinor"),
      ...(order.refundedMinor === undefined ? {} : { refundedMinor: num(order, "refundedMinor") }),
      ...(kind === undefined ? {} : { kind: kind as "digital" | "print" }),
    };
  });
}

/**
 * Settlement rows are stored under a tenant-qualified key. Partner ids are only unique inside a tenant hierarchy,
 * so the raw partner id must never address shared storage: another tenant can neither read, write nor squat it.
 */
function tenantScopedRepository(inner: PartnerSettlementRepository, tenantId: string): PartnerSettlementRepository {
  const rowKey = (partnerId: string): string => `b34:${sha256(`${tenantId}\u0000${partnerId}`)}`;
  return {
    transaction: (partnerId, work) => inner.transaction(rowKey(partnerId), work),
    read: (partnerId, work) => inner.read(rowKey(partnerId), work),
  };
}

type HttpResult = Readonly<{ status: number; data: unknown }>;

async function idempotent(
  repository: PartnerSettlementRepository,
  scope: { partnerId: string; tenantId: string; key: string; method: string; path: string; body: unknown; now: () => Date },
  execute: () => Promise<HttpResult>,
): Promise<HttpResult> {
  const ledgerKey = `settlement:${scope.tenantId}:${sha256(`${scope.method} ${scope.path}`)}:${scope.key}`;
  const requestSha256 = sha256(stableJson({ method: scope.method, path: scope.path, body: scope.body }));
  const prior = await repository.read(scope.partnerId, (state) => state.developerPlatformControlPlane?.idempotencyLedger[ledgerKey]);
  if (prior !== undefined) {
    if (prior.requestSha256 !== requestSha256) throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key was reused with a different request");
    const stored = prior.response as { data: Record<string, unknown> };
    return { status: 200, data: { ...stored.data, replayed: true } };
  }
  const result = await execute();
  const recordedAt = scope.now().toISOString();
  await repository.transaction(scope.partnerId, (state) => {
    const cp = (state.developerPlatformControlPlane ??= emptyPartnerDeveloperPlatformState());
    cp.idempotencyLedger[ledgerKey] = Object.freeze({ requestSha256, response: Object.freeze({ status: result.status, data: result.data as Record<string, unknown> }), recordedAt });
  });
  return result;
}

export async function handlePartnerSettlementRequest(input: {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly repository: PartnerSettlementRepository;
  readonly now?: () => Date;
}): Promise<HttpResult | undefined> {
  const { method, path, context, repository } = input;
  if (!path.startsWith("/v1/partners/settlement")) return undefined;
  const clock = input.now ?? (() => new Date());
  const scoped = tenantScopedRepository(repository, context.tenantId);
  const service = new PartnerMeteringSettlement(scoped, clock);
  const internalReader = hasAnyRole(context, INTERNAL_READ_ROLES);

  function requireKey(): string {
    const key = input.idempotencyKey;
    if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 200) {
      throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key header (8..200 chars) is required for partner settlement mutations");
    }
    return key.trim();
  }

  async function guarded(partnerId: string): Promise<void> {
    await assertPartnerEnrolledInTenant(repository, partnerId, context.tenantId);
  }

  async function mutate(partnerId: string, body: unknown, execute: () => Promise<HttpResult>): Promise<HttpResult> {
    const key = requireKey();
    await guarded(partnerId);
    return idempotent(scoped, { partnerId, tenantId: context.tenantId, key, method, path, body, now: clock }, execute);
  }

  function readPartnerQuery(): string {
    for (const key of input.url.searchParams.keys()) {
      if (key !== "partnerId") throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}'`);
    }
    return partnerIdFrom({ partnerId: input.url.searchParams.get("partnerId") ?? undefined });
  }

  try {
    if (method === "POST" && path === "/v1/partners/settlement/usage") {
      requireIngest(context);
      const body = plainObject(await input.readBody(), "usage event body");
      const event = parseUsage(body);
      return await mutate(event.partnerId, body, async () => {
        const ingested = await service.ingestOnce(event);
        return { status: ingested.replayed ? 200 : 201, data: { event: ingested.event, replayed: ingested.replayed } };
      });
    }

    if (method === "POST" && path === "/v1/partners/settlement/contracts") {
      requireFinance(context);
      const body = plainObject(await input.readBody(), "rate contract body");
      const contract = parseContract(body);
      return await mutate(contract.partnerId, body, async () => {
        const published = await service.publishContractOnce(contract);
        return { status: published.replayed ? 200 : 201, data: { contract: published.contract, replayed: published.replayed } };
      });
    }

    if (method === "POST" && path === "/v1/partners/settlement/statements") {
      requireFinance(context);
      const body = plainObject(await input.readBody(), "settlement request body");
      allowKeys(body, ["partnerId", "statementId", "currency", "period", "contractId", "contractVersion", "paymentsMinor", "refundsMinor", "chargebacksMinor", "printMinor", "taxMinor", "paidOrders"], "settlement request body");
      const partnerId = partnerIdFrom(body);
      const paidOrders = parsePaidOrders(body.paidOrders);
      return await mutate(partnerId, body, async () => {
        const settled = await service.settle({
          statementId: str(body, "statementId", 200),
          partnerId,
          currency: str(body, "currency", 3),
          period: str(body, "period", 16),
          contractId: str(body, "contractId", 200),
          contractVersion: num(body, "contractVersion"),
          paymentsMinor: num(body, "paymentsMinor"),
          refundsMinor: num(body, "refundsMinor"),
          chargebacksMinor: num(body, "chargebacksMinor"),
          printMinor: num(body, "printMinor"),
          taxMinor: num(body, "taxMinor"),
          ...(paidOrders === undefined ? {} : { paidOrders }),
        });
        return { status: 201, data: { statement: settled.statement, anomalies: settled.anomalies } };
      });
    }

    const statementMatch = STATEMENT_ROUTE.exec(path);
    if (statementMatch !== null) {
      const statementId = statementMatch[1]!;
      const action = statementMatch[2];

      if (method === "GET") {
        requirePartnerRead(context);
        const partnerId = readPartnerQuery();
        await guarded(partnerId);
        if (action === undefined) return { status: 200, data: internalReader ? await service.statementView(statementId, partnerId) : await service.partnerStatementView(statementId, partnerId) };
        if (action === "detail") return { status: 200, data: { detail: await service.detail(statementId, partnerId) } };
        if (action === "artifact") return { status: 200, data: await service.statementArtifact(statementId, partnerId, internalReader ? "internal" : "partner") };
        if (action === "accounting-export") {
          requireFinance(context);
          return { status: 200, data: await service.accountingExport(partnerId, statementId) };
        }
      }

      if (method === "POST" && action !== undefined) {
        if (action === "disputes") {
          requireDisputeSubmitter(context);
          const body = plainObject(await input.readBody(), "dispute body");
          allowKeys(body, ["partnerId", "id", "reason", "attachmentSha256"], "dispute body");
          const partnerId = partnerIdFrom(body);
          return await mutate(partnerId, body, async () => {
            const id = str(body, "id", 200);
            const existing = (await service.partnerStatementView(statementId, partnerId)).disputes.find((item) => item.id === id);
            const reason = str(body, "reason", 2000);
            const attachmentSha256 = str(body, "attachmentSha256", 64);
            if (existing !== undefined) {
              if (existing.reason !== reason || existing.attachmentSha256 !== attachmentSha256) throw new DomainError("IDEMPOTENCY_CONFLICT", "dispute id was reused with a different payload");
              return { status: 200, data: { dispute: existing, replayed: true } };
            }
            return { status: 201, data: { dispute: await service.submitDispute({ id, statementId, partnerId, reason, attachmentSha256 }) } };
          });
        }

        if (action === "late-events") requireIngest(context);
        else requireFinance(context);
        const body = plainObject(await input.readBody(), `${action} body`);
        const partnerId = partnerIdFrom(body);

        if (action === "adjustments") {
          allowKeys(body, ["partnerId", "id", "amountMinor", "reason", "attachmentSha256"], "adjustment body");
          return await mutate(partnerId, body, async () => {
            const adjustment = { id: str(body, "id", 200), statementId, amountMinor: num(body, "amountMinor"), reason: str(body, "reason", 2000), attachmentSha256: str(body, "attachmentSha256", 64), proposedBy: context.actorId };
            await service.proposeAdjustment(partnerId, adjustment);
            return { status: 201, data: { adjustmentId: adjustment.id, state: "proposed", approvalsRequired: 2 } };
          });
        }

        if (action === "anomalies/propose") {
          allowKeys(body, ["partnerId", "anomaly", "decision", "reason", "evidenceSha256", "waiverExpiresAt"], "anomaly proposal body");
          return await mutate(partnerId, body, async () => {
            const waiverExpiresAt = optStr(body, "waiverExpiresAt", 64);
            const decision = str(body, "decision", 16);
            const pending = await service.proposeAnomalyDecision(partnerId, { statementId, anomaly: str(body, "anomaly", 400), decision: decision as "resolved" | "waived", reason: str(body, "reason", 2000), evidenceSha256: str(body, "evidenceSha256", 64), ...(waiverExpiresAt === undefined ? {} : { waiverExpiresAt }), proposedBy: context.actorId });
            return { status: 201, data: { pending } };
          });
        }

        if (action === "anomalies/confirm") {
          allowKeys(body, ["partnerId", "anomaly"], "anomaly confirmation body");
          return await mutate(partnerId, body, async () => ({ status: 200, data: { decision: await service.confirmAnomalyDecision(partnerId, { statementId, anomaly: str(body, "anomaly", 400), confirmedBy: context.actorId }) } }));
        }

        if (action === "lock") {
          allowKeys(body, ["partnerId", "accountingExportSha256"], "lock body");
          return await mutate(partnerId, body, async () => ({ status: 200, data: { statement: await service.lock(partnerId, statementId, str(body, "accountingExportSha256", 64)) } }));
        }

        if (action === "late-refunds") {
          allowKeys(body, ["partnerId", "id", "orderId", "amountMinor", "currency", "reason", "mode"], "late refund body");
          return await mutate(partnerId, body, async () => {
            const mode = str(body, "mode", 16);
            const refund = await service.lateRefund({ id: str(body, "id", 200), partnerId, statementId, orderId: str(body, "orderId", 200), amountMinor: num(body, "amountMinor"), currency: str(body, "currency", 3), reason: str(body, "reason", 2000), mode: mode as "next_period" | "reopen" });
            return { status: 201, data: { refund } };
          });
        }

        if (action === "late-events") {
          const lateBody = body;
          const event = parseUsage(lateBody, ["mode"]);
          const mode = str(lateBody, "mode", 16);
          return await mutate(partnerId, lateBody, async () => {
            await service.lateEvent(event, statementId, mode as "next_period" | "reopen");
            return { status: 201, data: { eventId: event.id, mode } };
          });
        }
      }
    }

    const disputeMatch = DISPUTE_RESOLVE_ROUTE.exec(path);
    if (method === "POST" && disputeMatch !== null) {
      requireFinance(context);
      const body = plainObject(await input.readBody(), "dispute resolution body");
      allowKeys(body, ["partnerId", "resolution"], "dispute resolution body");
      const partnerId = partnerIdFrom(body);
      return await mutate(partnerId, body, async () => ({ status: 200, data: { dispute: await service.resolveDispute(partnerId, disputeMatch[1]!, ["settlement_dispute_resolve"], str(body, "resolution", 2000)) } }));
    }

    const adjustmentMatch = ADJUSTMENT_ROUTE.exec(path);
    if (method === "POST" && adjustmentMatch !== null) {
      requireFinance(context);
      const body = plainObject(await input.readBody(), "adjustment action body");
      allowKeys(body, ["partnerId"], "adjustment action body");
      const partnerId = partnerIdFrom(body);
      const adjustmentId = adjustmentMatch[1]!;
      if (adjustmentMatch[2] === "approve") {
        return await mutate(partnerId, body, async () => ({ status: 200, data: { adjustmentId, approvals: await service.approveAdjustment(partnerId, adjustmentId, context.actorId) } }));
      }
      return await mutate(partnerId, body, async () => ({ status: 200, data: { statement: await service.applyAdjustment(partnerId, adjustmentId, context.actorId) } }));
    }

    throw new DomainError("RESOURCE_NOT_FOUND", "Partner settlement route was not found");
  } catch (error) {
    mapPartnerPlatformError(error);
  }
}
