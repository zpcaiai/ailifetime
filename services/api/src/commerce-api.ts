import {
  CatalogPricingService,
  CommerceError,
  PRODUCT_KINDS,
  type CartCheckoutLineInput,
  type CommerceFinanceRepository,
  type EntitlementSnapshot,
  type FreeTierPolicy,
  type PriceVersion,
  type ProductKind,
  type Promotion,
  type SkuVersion,
} from "@ltm/commerce-platform";
import { DomainError, hasPermission, type ActorContext } from "@ltm/core";

export interface CommerceHttpDispatchInput {
  readonly method: string;
  readonly path: string;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly repository: CommerceFinanceRepository;
  readonly now?: () => Date;
}

const DEFAULT_ENTITLEMENT: EntitlementSnapshot = Object.freeze({
  ageNodes: 10,
  participants: 1,
  resolution: "2k",
  redoCount: 1,
  retentionDays: 30,
  exportAllowed: true,
  printAllowed: false,
  supportTier: "standard",
});

export function mapCommerceError(error: unknown): never {
  if (error instanceof DomainError) throw error;
  if (error instanceof CommerceError) {
    switch (error.code) {
      case "VALIDATION":
        throw new DomainError("VALIDATION_FAILED", error.message);
      case "AUTHORIZATION":
        throw new DomainError("AUTH_FORBIDDEN", error.message);
      case "NOT_FOUND":
        throw new DomainError("RESOURCE_NOT_FOUND", error.message);
      case "CONFLICT":
        throw new DomainError("VERSION_CONFLICT", error.message);
      case "RATE_LIMIT":
        throw new DomainError("PROCESSING_RESTRICTED", error.message, { httpStatus: 429, retryable: true });
      case "DEPENDENCY":
        throw new DomainError("DEPENDENCY_UNAVAILABLE", error.message, { retryable: true });
    }
  }
  throw error;
}

function requireObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function requireCatalogManagePermission(context: ActorContext): void {
  const allowedByRole = context.roles.some((role) =>
    ["platform_admin", "commerce_admin", "pricing_operator", "pricing_approver", "service_account"].includes(role),
  );
  if (!hasPermission(context, "commerce.catalog.manage") && !allowedByRole) {
    throw new DomainError("AUTH_FORBIDDEN", "commerce catalog and pricing administration requires commerce.catalog.manage");
  }
}

function normalizeSkuCode(raw: string): string {
  const normalized = raw.trim().toUpperCase().replace(/[^A-Z0-9_-]/gu, "_");
  return normalized.length >= 2 ? normalized : `SKU_${normalized || "DEFAULT"}`;
}

function parseQuoteVersionNumber(quoteVersion: string): number {
  const match = /^v?(\d+)/iu.exec(quoteVersion.trim());
  const parsed = match?.[1] === undefined ? 1 : Number(match[1]);
  return Number.isSafeInteger(parsed) && parsed >= 1 ? parsed : 1;
}

/**
 * Synchronizes an authenticated B25 `publishPrice` capability invocation into the durable
 * CatalogPricingService backed by PostgreSQL `CommerceFinanceRepository`.
 */
export async function syncB25CapabilityToDurableCatalog(
  repository: CommerceFinanceRepository,
  context: ActorContext,
  capabilityData: unknown,
  now: () => Date = () => new Date(),
): Promise<Readonly<{ sku: string; priceVersion: number; persisted: true }>> {
  const record = requireObject(capabilityData, "B25 capability result");
  const payload =
    record.record !== null && typeof record.record === "object" && !Array.isArray(record.record)
      ? requireObject((record.record as Record<string, unknown>).data ?? record, "B25 record data")
      : record;
  const rawSku = typeof payload.sku === "string" ? payload.sku : "SKU_DEFAULT";
  const skuCode = normalizeSkuCode(rawSku);
  const priceMinor = typeof payload.priceMinor === "number" ? payload.priceMinor : 1;
  const currency = typeof payload.currency === "string" ? payload.currency.toUpperCase() : "USD";
  const region = typeof payload.region === "string" ? payload.region : "GLOBAL";
  const quoteVersion = typeof payload.quoteVersion === "string" ? payload.quoteVersion : "1.0.0";
  const versionNum = parseQuoteVersionNumber(quoteVersion);
  const effectiveAtRaw = typeof payload.effectiveAt === "string" ? payload.effectiveAt : now().toISOString();
  const effectiveAt = new Date(Date.parse(effectiveAtRaw)).toISOString();

  const catalog = new CatalogPricingService(now);
  try {
    await catalog.hydrateFromRepository(repository, context.tenantId);
    const existingState = catalog.exportTenantState(context.tenantId);
    const hasSku = existingState.skus.some((item) => item.sku === skuCode && item.version === 1);
    if (!hasSku) {
      catalog.publishSku({
        sku: skuCode,
        version: 1,
        tenantId: context.tenantId,
        kind: "one_time_artwork",
        title: `Catalog SKU ${rawSku}`,
        activeFrom: now().toISOString() < effectiveAt ? now().toISOString() : effectiveAt,
        entitlement: DEFAULT_ENTITLEMENT,
      });
    }
    const priceId = `b25:${skuCode}:${quoteVersion}:${region}:${currency}`;
    const hasPrice = existingState.prices.some(
      (item) =>
        item.id === priceId ||
        (item.sku === skuCode &&
          item.skuVersion === 1 &&
          item.version === versionNum &&
          item.region === region &&
          item.currency === currency &&
          item.channel === "web"),
    );
    if (!hasPrice) {
      const freeTierPolicy: FreeTierPolicy | undefined =
        priceMinor === 0
          ? {
              dailyBudgetCostMinor:
                typeof payload.freeTierDailyBudgetMinor === "number" ? payload.freeTierDailyBudgetMinor : 100,
              maxClaimsPerActorPerDay:
                typeof payload.maxClaimsPerActor === "number" ? payload.maxClaimsPerActor : 1,
              maxClaimsPerDevicePerDay:
                typeof payload.maxClaimsPerActor === "number" ? payload.maxClaimsPerActor : 1,
            }
          : undefined;
      catalog.publishPrice({
        id: priceId,
        tenantId: context.tenantId,
        sku: skuCode,
        skuVersion: 1,
        version: versionNum,
        region,
        currency,
        channel: "web",
        unitAmountMinor: priceMinor,
        estimatedCostMinor: 0,
        taxBasisPoints: 0,
        activeFrom: effectiveAt,
        ...(freeTierPolicy === undefined ? {} : { freeTierPolicy }),
      });
    }
    await catalog.persistToRepository(repository, context.tenantId);
    return Object.freeze({ sku: skuCode, priceVersion: versionNum, persisted: true });
  } catch (error) {
    mapCommerceError(error);
  }
}

function parseEntitlement(raw: unknown): EntitlementSnapshot {
  const obj = requireObject(raw, "entitlement");
  const supportTier = obj.supportTier;
  if (supportTier !== "standard" && supportTier !== "priority" && supportTier !== "managed") {
    throw new DomainError("VALIDATION_FAILED", "entitlement.supportTier must be standard, priority, or managed");
  }
  if (
    typeof obj.ageNodes !== "number" ||
    typeof obj.participants !== "number" ||
    typeof obj.resolution !== "string" ||
    typeof obj.redoCount !== "number" ||
    typeof obj.retentionDays !== "number" ||
    typeof obj.exportAllowed !== "boolean" ||
    typeof obj.printAllowed !== "boolean"
  ) {
    throw new DomainError("VALIDATION_FAILED", "entitlement fields are incomplete or invalid");
  }
  return {
    ageNodes: obj.ageNodes,
    participants: obj.participants,
    resolution: obj.resolution,
    redoCount: obj.redoCount,
    retentionDays: obj.retentionDays,
    exportAllowed: obj.exportAllowed,
    printAllowed: obj.printAllowed,
    supportTier,
  };
}

function parseFreeTierPolicy(raw: unknown): FreeTierPolicy | undefined {
  if (raw === undefined) return undefined;
  const obj = requireObject(raw, "freeTierPolicy");
  if (
    typeof obj.dailyBudgetCostMinor !== "number" ||
    typeof obj.maxClaimsPerActorPerDay !== "number" ||
    typeof obj.maxClaimsPerDevicePerDay !== "number"
  ) {
    throw new DomainError("VALIDATION_FAILED", "freeTierPolicy fields must be integers");
  }
  return {
    dailyBudgetCostMinor: obj.dailyBudgetCostMinor,
    maxClaimsPerActorPerDay: obj.maxClaimsPerActorPerDay,
    maxClaimsPerDevicePerDay: obj.maxClaimsPerDevicePerDay,
  };
}

function parsePriceProposalBody(body: Record<string, unknown>, tenantId: string): PriceVersion {
  if (body.tenantId !== undefined && body.tenantId !== tenantId) {
    throw new DomainError("TENANT_SCOPE_MISMATCH", "price proposal tenantId must match authenticated tenant");
  }
  if (
    typeof body.id !== "string" ||
    typeof body.sku !== "string" ||
    typeof body.skuVersion !== "number" ||
    typeof body.version !== "number" ||
    typeof body.region !== "string" ||
    typeof body.currency !== "string" ||
    typeof body.channel !== "string" ||
    typeof body.unitAmountMinor !== "number" ||
    typeof body.estimatedCostMinor !== "number" ||
    typeof body.taxBasisPoints !== "number" ||
    typeof body.activeFrom !== "string"
  ) {
    throw new DomainError("VALIDATION_FAILED", "price proposal fields are incomplete or invalid");
  }
  if (
    body.currencyDecimals !== undefined &&
    body.currencyDecimals !== 0 &&
    body.currencyDecimals !== 2 &&
    body.currencyDecimals !== 3
  ) {
    throw new DomainError("VALIDATION_FAILED", "currencyDecimals must be 0, 2, or 3");
  }
  const freeTierPolicy = parseFreeTierPolicy(body.freeTierPolicy);
  const pricingDimensions =
    body.pricingDimensions === undefined ? undefined : requireObject(body.pricingDimensions, "pricingDimensions");
  return {
    id: body.id,
    tenantId,
    sku: body.sku,
    skuVersion: body.skuVersion,
    version: body.version,
    region: body.region,
    currency: body.currency.toUpperCase(),
    ...(body.currencyDecimals === undefined ? {} : { currencyDecimals: body.currencyDecimals }),
    ...(typeof body.displayMajorAmount === "string" ? { displayMajorAmount: body.displayMajorAmount } : {}),
    channel: body.channel,
    ...(typeof body.partnerAgreementId === "string" ? { partnerAgreementId: body.partnerAgreementId } : {}),
    unitAmountMinor: body.unitAmountMinor,
    estimatedCostMinor: body.estimatedCostMinor,
    taxBasisPoints: body.taxBasisPoints,
    activeFrom: body.activeFrom,
    ...(typeof body.activeUntil === "string" ? { activeUntil: body.activeUntil } : {}),
    ...(freeTierPolicy === undefined ? {} : { freeTierPolicy }),
    ...(pricingDimensions === undefined ? {} : { pricingDimensions }),
  };
}

export async function handleCommerceApiRequest(
  input: CommerceHttpDispatchInput,
): Promise<{ readonly status: number; readonly data: unknown } | undefined> {
  const { method, path, context, repository } = input;
  if (!path.startsWith("/v1/commerce/")) return undefined;

  const now = input.now ?? (() => new Date());
  const catalog = new CatalogPricingService(now);

  try {
    // 1. POST /v1/commerce/catalog/skus
    if (method === "POST" && path === "/v1/commerce/catalog/skus") {
      requireCatalogManagePermission(context);
      const body = requireObject(await input.readBody(), "SKU request body");
      if (body.tenantId !== undefined && body.tenantId !== context.tenantId) {
        throw new DomainError("TENANT_SCOPE_MISMATCH", "SKU tenantId must match authenticated tenant");
      }
      if (
        typeof body.sku !== "string" ||
        typeof body.version !== "number" ||
        typeof body.kind !== "string" ||
        !PRODUCT_KINDS.includes(body.kind as ProductKind) ||
        typeof body.title !== "string" ||
        typeof body.activeFrom !== "string"
      ) {
        throw new DomainError("VALIDATION_FAILED", "SKU definition fields are invalid");
      }
      const skuVersion: SkuVersion = {
        sku: body.sku,
        version: body.version,
        tenantId: context.tenantId,
        kind: body.kind as ProductKind,
        title: body.title,
        activeFrom: body.activeFrom,
        ...(typeof body.activeUntil === "string" ? { activeUntil: body.activeUntil } : {}),
        entitlement: parseEntitlement(body.entitlement),
        ...(body.metadata === undefined ? {} : { metadata: requireObject(body.metadata, "SKU metadata") }),
      };
      await catalog.hydrateFromRepository(repository, context.tenantId);
      catalog.publishSku(skuVersion);
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 201, data: skuVersion };
    }

    // 2. POST /v1/commerce/catalog/skus/:sku/delist
    const delistMatch = /^\/v1\/commerce\/catalog\/skus\/([A-Za-z0-9_-]+)\/delist$/u.exec(path);
    if (method === "POST" && delistMatch?.[1] !== undefined) {
      requireCatalogManagePermission(context);
      const body = requireObject(await input.readBody(), "delist SKU request body");
      if (typeof body.reason !== "string" || typeof body.ticketId !== "string") {
        throw new DomainError("VALIDATION_FAILED", "SKU delisting requires reason and ticketId");
      }
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const updated = catalog.delistSku({
        tenantId: context.tenantId,
        sku: decodeURIComponent(delistMatch[1]),
        ...(typeof body.skuVersion === "number" ? { skuVersion: body.skuVersion } : {}),
        actorId: context.actorId,
        reason: body.reason,
        ticketId: body.ticketId,
      });
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 200, data: { delisted: updated } };
    }

    // 3. POST /v1/commerce/catalog/promotions
    if (method === "POST" && path === "/v1/commerce/catalog/promotions") {
      requireCatalogManagePermission(context);
      const body = requireObject(await input.readBody(), "promotion request body");
      if (body.tenantId !== undefined && body.tenantId !== context.tenantId) {
        throw new DomainError("TENANT_SCOPE_MISMATCH", "promotion tenantId must match authenticated tenant");
      }
      if (
        typeof body.id !== "string" ||
        (body.kind !== "coupon" &&
          body.kind !== "referral" &&
          body.kind !== "partner_contract" &&
          body.kind !== "bundle") ||
        typeof body.discountMinor !== "number" ||
        typeof body.stackingGroup !== "string" ||
        !Array.isArray(body.combinableWith) ||
        typeof body.startsAt !== "string" ||
        typeof body.endsAt !== "string" ||
        typeof body.maximumUses !== "number"
      ) {
        throw new DomainError("VALIDATION_FAILED", "promotion fields are invalid");
      }
      const freeTierPolicy = parseFreeTierPolicy(body.freeTierPolicy);
      const eligibilityRules =
        body.eligibilityRules === undefined
          ? undefined
          : requireObject(body.eligibilityRules, "promotion eligibilityRules");
      const promotion: Promotion = {
        id: body.id,
        tenantId: context.tenantId,
        kind: body.kind,
        ...(typeof body.codeHash === "string" ? { codeHash: body.codeHash } : {}),
        discountMinor: body.discountMinor,
        ...(typeof body.discountBasisPoints === "number" ? { discountBasisPoints: body.discountBasisPoints } : {}),
        stackingGroup: body.stackingGroup,
        combinableWith: body.combinableWith.map(String),
        startsAt: body.startsAt,
        endsAt: body.endsAt,
        maximumUses: body.maximumUses,
        uses: typeof body.uses === "number" ? body.uses : 0,
        ...(freeTierPolicy === undefined ? {} : { freeTierPolicy }),
        ...(eligibilityRules === undefined ? {} : { eligibilityRules }),
      };
      await catalog.hydrateFromRepository(repository, context.tenantId);
      catalog.publishPromotion(promotion);
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 201, data: promotion };
    }

    // 4. POST /v1/commerce/prices/proposals
    if (method === "POST" && path === "/v1/commerce/prices/proposals") {
      requireCatalogManagePermission(context);
      const body = requireObject(await input.readBody(), "price proposal body");
      const proposalObj = requireObject(body.proposal ?? body, "proposal");
      const proposal = parsePriceProposalBody(proposalObj, context.tenantId);
      if (typeof body.reason !== "string" || typeof body.ticketId !== "string") {
        throw new DomainError("VALIDATION_FAILED", "price change proposal requires reason and ticketId");
      }
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const change = catalog.proposePrice({
        proposal,
        proposedBy: context.actorId,
        reason: body.reason,
        ticketId: body.ticketId,
      });
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 201, data: change };
    }

    // 5. POST /v1/commerce/prices/proposals/:changeId/approvals
    const approveMatch = /^\/v1\/commerce\/prices\/proposals\/([a-f0-9]{64})\/approvals$/u.exec(path);
    if (method === "POST" && approveMatch?.[1] !== undefined) {
      requireCatalogManagePermission(context);
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const updated = catalog.approvePrice(approveMatch[1], context.actorId);
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 200, data: updated };
    }

    // 6. POST /v1/commerce/prices/proposals/:changeId/apply
    const applyMatch = /^\/v1\/commerce\/prices\/proposals\/([a-f0-9]{64})\/apply$/u.exec(path);
    if (method === "POST" && applyMatch?.[1] !== undefined) {
      requireCatalogManagePermission(context);
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const applied = catalog.applyPrice(applyMatch[1], context.actorId);
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 200, data: { change: applied, audit: catalog.audit() } };
    }

    // 7. POST /v1/commerce/quotes
    if (method === "POST" && path === "/v1/commerce/quotes") {
      const body = requireObject(await input.readBody(), "quote request body");
      if (body.tenantId !== undefined && body.tenantId !== context.tenantId) {
        throw new DomainError("TENANT_SCOPE_MISMATCH", "quote tenantId must match authenticated tenant");
      }
      if (
        typeof body.sku !== "string" ||
        typeof body.skuVersion !== "number" ||
        typeof body.priceVersion !== "number" ||
        typeof body.region !== "string" ||
        typeof body.currency !== "string" ||
        typeof body.channel !== "string"
      ) {
        throw new DomainError("VALIDATION_FAILED", "quote dimensions are incomplete or invalid");
      }
      const promotionIds = Array.isArray(body.promotionIds) ? body.promotionIds.map(String) : [];
      const ttlSeconds = typeof body.ttlSeconds === "number" ? body.ttlSeconds : 900;
      if (
        body.expectedCurrencyDecimals !== undefined &&
        body.expectedCurrencyDecimals !== 0 &&
        body.expectedCurrencyDecimals !== 2 &&
        body.expectedCurrencyDecimals !== 3
      ) {
        throw new DomainError("VALIDATION_FAILED", "expectedCurrencyDecimals must be 0, 2, or 3");
      }
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const issued = catalog.quote({
        tenantId: context.tenantId,
        sku: body.sku,
        skuVersion: body.skuVersion,
        priceVersion: body.priceVersion,
        region: body.region,
        currency: body.currency.toUpperCase(),
        ...(body.expectedCurrencyDecimals === undefined
          ? {}
          : { expectedCurrencyDecimals: body.expectedCurrencyDecimals }),
        channel: body.channel,
        ...(typeof body.partnerAgreementId === "string" ? { partnerAgreementId: body.partnerAgreementId } : {}),
        promotionIds,
        ttlSeconds,
        actorId: context.actorId,
        ...(typeof body.deviceId === "string" ? { deviceId: body.deviceId } : {}),
        ...(body.customerContext === undefined
          ? {}
          : { customerContext: requireObject(body.customerContext, "customerContext") }),
      });
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 201, data: issued };
    }

    // 8. GET /v1/commerce/quotes/:quoteId
    const getQuoteMatch = /^\/v1\/commerce\/quotes\/([a-f0-9]{64})$/u.exec(path);
    if (method === "GET" && getQuoteMatch?.[1] !== undefined) {
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const snapshot = catalog.quoteSnapshot(getQuoteMatch[1]);
      if (snapshot.tenantId !== context.tenantId) {
        throw new DomainError("RESOURCE_NOT_FOUND", "quote does not exist");
      }
      return { status: 200, data: snapshot };
    }

    // 9. POST /v1/commerce/cart/validate
    if (method === "POST" && path === "/v1/commerce/cart/validate") {
      const body = requireObject(await input.readBody(), "cart validation body");
      if (!Array.isArray(body.lines)) {
        throw new DomainError("VALIDATION_FAILED", "cart validation requires a lines array");
      }
      const lines: CartCheckoutLineInput[] = body.lines.map((rawLine, idx) => {
        const lineObj = requireObject(rawLine, `cart line ${idx}`);
        if (
          typeof lineObj.cartLineId !== "string" ||
          typeof lineObj.quoteId !== "string" ||
          typeof lineObj.displayedTotalMinor !== "number" ||
          typeof lineObj.displayedCurrency !== "string"
        ) {
          throw new DomainError("VALIDATION_FAILED", `cart line ${idx} is missing required fields`);
        }
        return {
          cartLineId: lineObj.cartLineId,
          quoteId: lineObj.quoteId,
          displayedTotalMinor: lineObj.displayedTotalMinor,
          displayedCurrency: lineObj.displayedCurrency.toUpperCase(),
          ...(typeof lineObj.displayedMajorAmount === "string"
            ? { displayedMajorAmount: lineObj.displayedMajorAmount }
            : {}),
          ...(typeof lineObj.reconfirmedQuoteSnapshotSha256 === "string"
            ? { reconfirmedQuoteSnapshotSha256: lineObj.reconfirmedQuoteSnapshotSha256 }
            : {}),
        };
      });
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const validated = catalog.validateCartForCheckout({ tenantId: context.tenantId, lines });
      return { status: 200, data: validated };
    }

    // 10. POST /v1/commerce/orders/:orderId/entitlement-snapshot
    const lockOrderMatch = /^\/v1\/commerce\/orders\/([A-Za-z0-9._:-]+)\/entitlement-snapshot$/u.exec(path);
    if (method === "POST" && lockOrderMatch?.[1] !== undefined) {
      const body = requireObject(await input.readBody(), "paid order snapshot body");
      if (typeof body.paymentId !== "string" || typeof body.quoteId !== "string") {
        throw new DomainError("VALIDATION_FAILED", "paid order snapshot requires paymentId and quoteId");
      }
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const locked = catalog.lockPaidOrderSnapshot({
        tenantId: context.tenantId,
        orderId: decodeURIComponent(lockOrderMatch[1]),
        paymentId: body.paymentId,
        quoteId: body.quoteId,
      });
      await catalog.persistToRepository(repository, context.tenantId);
      return { status: 201, data: locked };
    }

    // 11. GET /v1/commerce/orders/:orderId/entitlement
    const getOrderEntMatch = /^\/v1\/commerce\/orders\/([A-Za-z0-9._:-]+)\/entitlement$/u.exec(path);
    if (method === "GET" && getOrderEntMatch?.[1] !== undefined) {
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const orderId = decodeURIComponent(getOrderEntMatch[1]);
      const snapshot = catalog.paidOrderSnapshot(context.tenantId, orderId);
      const entitlement = catalog.resolveGenerationEntitlement(context.tenantId, orderId);
      return {
        status: 200,
        data: {
          orderId,
          tenantId: context.tenantId,
          paymentId: snapshot.paymentId,
          quoteId: snapshot.quoteId,
          priceVersion: snapshot.priceVersion,
          totalMinor: snapshot.totalMinor,
          currency: snapshot.currency,
          snapshotSha256: snapshot.snapshotSha256,
          entitlement,
        },
      };
    }

    return undefined;
  } catch (error) {
    mapCommerceError(error);
  }
}
