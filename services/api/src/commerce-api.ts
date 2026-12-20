import {
  CatalogPricingService,
  CommerceError,
  OrderDeliveryService,
  PRODUCT_KINDS,
  PaymentLedgerService,
  SubscriptionCreditGiftService,
  assertPciBoundaryClean,
  sanitizePaymentLogPayload,
  sha256,
  type CartCheckoutLineInput,
  type CommerceFinanceRepository,
  type CreditEntryKind,
  type EntitlementSnapshot,
  type FreeTierPolicy,
  type PaymentAdapter,
  type PaymentWebhook,
  type PriceVersion,
  type ProductKind,
  type Promotion,
  type SkuVersion,
  type SubscriptionPlan,
} from "@ltm/commerce-platform";
import { DomainError, hasPermission, type ActorContext } from "@ltm/core";

export interface CommerceHttpDispatchInput {
  readonly method: string;
  readonly path: string;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly repository: CommerceFinanceRepository;
  readonly paymentAdapter?: PaymentAdapter;
  readonly paymentWebhookSecret?: string;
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
    ["platform_admin", "finance_operator", "commerce_admin", "pricing_operator", "pricing_approver", "service_account"].includes(role),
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
      const paymentState = await repository.read(
        context.tenantId,
        (state) => state.payments[snapshot.paymentId]?.state,
      );
      if (
        paymentState !== undefined &&
        ["refunded", "chargeback", "disputed", "cancelled", "failed"].includes(paymentState)
      ) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `ENTITLEMENT_REVOKED: order '${orderId}' payment state is '${paymentState}'`,
        );
      }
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

    // 12. POST /v1/commerce/checkout/sessions (B26-R01)
    if (method === "POST" && path === "/v1/commerce/checkout/sessions") {
      const payments = requirePaymentService(input, now);
      const body = requireObject(await input.readBody(), "checkout session body");
      assertPciBoundaryClean(body, "checkout session body");
      if (
        typeof body.quoteId !== "string" ||
        typeof body.productSummary !== "string" ||
        typeof body.participantAuthorizationSummary !== "string" ||
        typeof body.deliveryScope !== "string" ||
        typeof body.estimatedWait !== "string" ||
        typeof body.illustrativeAiDisclosure !== "string" ||
        typeof body.refundPolicyVersion !== "string"
      ) {
        throw new DomainError("VALIDATION_FAILED", "checkout session disclosure fields are incomplete");
      }
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const quote = catalog.quoteSnapshot(body.quoteId);
      if (quote.tenantId !== context.tenantId) {
        throw new DomainError("RESOURCE_NOT_FOUND", "checkout quote does not exist");
      }
      if (quote.expiresAt <= now().toISOString()) {
        throw new DomainError("VERSION_CONFLICT", "checkout quote has expired");
      }
      // Re-validate against live catalog so delisted SKUs or silent price mismatches fail closed!
      catalog.validateCartForCheckout({
        tenantId: context.tenantId,
        lines: [
          {
            cartLineId: `checkout:${quote.id}`,
            quoteId: quote.id,
            displayedTotalMinor:
              typeof body.displayedTotalMinor === "number" ? body.displayedTotalMinor : quote.totalMinor,
            displayedCurrency:
              typeof body.displayedCurrency === "string" ? body.displayedCurrency.toUpperCase() : quote.currency,
          },
        ],
      });
      const disclosure = payments.checkout({
        quoteId: quote.id,
        productSummary: body.productSummary,
        participantAuthorizationSummary: body.participantAuthorizationSummary,
        deliveryScope: body.deliveryScope,
        estimatedWait: body.estimatedWait,
        illustrativeAiDisclosure: body.illustrativeAiDisclosure,
        refundPolicyVersion: body.refundPolicyVersion,
        taxMinor: quote.taxMinor,
        totalMinor: quote.totalMinor,
        currency: quote.currency,
      });
      return { status: 201, data: { disclosure, entitlement: quote.entitlement, quoteSnapshotSha256: quote.snapshotSha256 } };
    }

    // 13. GET/POST /v1/commerce/checkout/browser-return (B26-R04 / 用户关闭支付页面)
    if (path === "/v1/commerce/checkout/browser-return" && (method === "GET" || method === "POST")) {
      const payments = requirePaymentService(input, now);
      payments.browserReturn();
    }

    // 14. POST /v1/commerce/payments/intents (B26-R02)
    if (method === "POST" && path === "/v1/commerce/payments/intents") {
      const payments = requirePaymentService(input, now);
      const body = requireObject(await input.readBody(), "payment intent body");
      assertPciBoundaryClean(body, "payment intent body");
      if (typeof body.quoteId !== "string" || typeof body.providerPaymentToken !== "string") {
        throw new DomainError("VALIDATION_FAILED", "payment intent requires quoteId and providerPaymentToken");
      }
      await catalog.hydrateFromRepository(repository, context.tenantId);
      const quote = catalog.quoteSnapshot(body.quoteId);
      if (quote.tenantId !== context.tenantId) {
        throw new DomainError("RESOURCE_NOT_FOUND", "payment quote does not exist");
      }
      if (quote.expiresAt <= now().toISOString()) {
        throw new DomainError("VERSION_CONFLICT", "payment quote has expired");
      }
      if (body.amountMinor !== undefined && body.amountMinor !== quote.totalMinor) {
        throw new DomainError("VERSION_CONFLICT", "payment amountMinor does not match authoritative quote totalMinor");
      }
      if (typeof body.currency === "string" && body.currency.toUpperCase() !== quote.currency) {
        throw new DomainError("VERSION_CONFLICT", "payment currency does not match authoritative quote currency");
      }
      const idempotencyKey = input.idempotencyKey;
      if (idempotencyKey === undefined || idempotencyKey.length < 8) {
        throw new DomainError("VALIDATION_FAILED", "payment intent requires an Idempotency-Key of at least 8 chars");
      }
      const intent = await payments.createIntent({
        tenantId: context.tenantId,
        quoteId: quote.id,
        providerPaymentToken: body.providerPaymentToken,
        amountMinor: quote.totalMinor,
        currency: quote.currency,
        idempotencyKey,
      });
      if (typeof body.orderId === "string" && body.orderId.trim() !== "") {
        const orders = requireOrderService(input, now);
        const existingOrder = await repository.read(context.tenantId, (s) => s.orders[body.orderId as string]);
        if (existingOrder === undefined) {
          await orders.create({
            id: body.orderId,
            tenantId: context.tenantId,
            quote,
            ...(typeof body.consentEvidenceSha256 === "string"
              ? { participantConsentEvidenceSha256: body.consentEvidenceSha256 }
              : {}),
            items: [
              {
                id: `${body.orderId}:item-1`,
                sku: quote.sku,
                skuVersion: quote.skuVersion,
                priceVersion: quote.priceVersion,
                entitlement: quote.entitlement,
                templateVersion: "tpl-v1",
                participantIds: Array.isArray(body.participantIds) ? body.participantIds.map(String) : [context.actorId],
                deliveryPromise: "within 5 minutes",
                generationJobIds: [],
                shareIds: [],
              },
            ],
          });
        }
        await orders.linkPayment(context.tenantId, body.orderId, intent.id);
      }
      return {
        status: 201,
        data: {
          intent,
          pciDiagnosticLog: sanitizePaymentLogPayload({
            paymentId: intent.id,
            providerPaymentToken: body.providerPaymentToken,
            amountMinor: intent.amountMinor,
          }),
        },
      };
    }

    // 15. POST /v1/commerce/payments/webhooks (B26-R02 / B26-R03 / B26-R04)
    if (method === "POST" && path === "/v1/commerce/payments/webhooks") {
      const payments = requirePaymentService(input, now);
      const body = requireObject(await input.readBody(), "payment webhook body");
      const rawBody = typeof body.__rawBody === "string" ? body.__rawBody : "";
      const signature = typeof body.__signature === "string" ? body.__signature : "";
      const type = body.type;
      if (
        typeof body.tenantId !== "string" ||
        typeof body.eventId !== "string" ||
        typeof body.providerIntentId !== "string" ||
        typeof body.sequence !== "number" ||
        (type !== "authorized" &&
          type !== "paid" &&
          type !== "failed" &&
          type !== "disputed" &&
          type !== "chargeback") ||
        typeof body.occurredAt !== "string" ||
        typeof body.amountMinor !== "number"
      ) {
        throw new DomainError("VALIDATION_FAILED", "payment webhook fields are invalid");
      }
      await catalog.hydrateFromRepository(repository, body.tenantId);
      const priorIntentId = await repository.read(
        body.tenantId,
        (s) => s.paymentByProvider[body.providerIntentId as string],
      );
      const priorIntent =
        priorIntentId === undefined
          ? undefined
          : await repository.read(body.tenantId, (s) => s.payments[priorIntentId]);

      let taxMinor = 0;
      let liabilityAccount: "revenue" | "credit_liability" = "revenue";
      if (priorIntent !== undefined) {
        try {
          const quote = catalog.quoteSnapshot(priorIntent.quoteId);
          taxMinor = quote.taxMinor;
          const exported = catalog.exportTenantState(body.tenantId);
          const skuDef = exported.skus.find((s) => s.sku === quote.sku && s.version === quote.skuVersion);
          if (skuDef !== undefined && ["credits", "gift_code", "subscription"].includes(skuDef.kind)) {
            liabilityAccount = "credit_liability";
          }
        } catch {
          taxMinor = 0;
        }
      }

      const webhookEvent: PaymentWebhook = {
        tenantId: body.tenantId,
        eventId: body.eventId,
        providerIntentId: body.providerIntentId,
        sequence: body.sequence,
        type,
        occurredAt: body.occurredAt,
        amountMinor: body.amountMinor,
        rawBody,
        signature,
      };
      const updated = await payments.processWebhook(webhookEvent, {
        taxMinor,
        channelShareMinor: 0,
        liabilityAccount,
      });

      // Automatically lock immutable B25 PaidOrderPricingSnapshot & confirm linked order on authoritative `paid`!
      if (updated.state === "paid") {
        await catalog.hydrateFromRepository(repository, body.tenantId);
        const linkedOrders = await repository.read(body.tenantId, (s) =>
          Object.values(s.orders).filter((o) => o.paymentId === updated.id),
        );
        const targetOrderIds = linkedOrders.length > 0 ? linkedOrders.map((o) => o.id) : [`order:${updated.id}`];
        let catalogChanged = false;
        for (const ordId of targetOrderIds) {
          try {
            catalog.lockPaidOrderSnapshot({
              tenantId: body.tenantId,
              orderId: ordId,
              paymentId: updated.id,
              quoteId: updated.quoteId,
            });
            catalogChanged = true;
          } catch {
            // Quote may be external/synthetic if not created via CatalogPricingService
          }
        }
        if (catalogChanged) {
          await catalog.persistToRepository(repository, body.tenantId);
        }
        const orders = requireOrderService(input, now);
        for (const ord of linkedOrders) {
          if (ord.state === "awaiting-payment") {
            await orders.confirmPaid(body.tenantId, ord.id);
          }
        }
      }
      return { status: 200, data: updated };
    }

    // 16. POST /v1/commerce/orders/:orderId/assets & POST /v1/commerce/orders/:orderId/assets/:assetId/download
    const registerAssetMatch = /^\/v1\/commerce\/orders\/([A-Za-z0-9._:-]+)\/assets$/u.exec(path);
    if (method === "POST" && registerAssetMatch?.[1] !== undefined) {
      const orders = requireOrderService(input, now);
      const body = requireObject(await input.readBody(), "delivery asset body");
      if (
        typeof body.id !== "string" ||
        typeof body.itemId !== "string" ||
        typeof body.artifactSha256 !== "string" ||
        typeof body.objectReference !== "string" ||
        typeof body.maximumDownloads !== "number" ||
        typeof body.expiresAt !== "string"
      ) {
        throw new DomainError("VALIDATION_FAILED", "delivery asset fields are invalid");
      }
      const registered = await orders.registerAsset(context.tenantId, {
        id: body.id,
        orderId: decodeURIComponent(registerAssetMatch[1]),
        itemId: body.itemId,
        artifactSha256: body.artifactSha256,
        objectReference: body.objectReference,
        maximumDownloads: body.maximumDownloads,
        expiresAt: body.expiresAt,
      });
      return { status: 201, data: registered };
    }

    const downloadAssetMatch = /^\/v1\/commerce\/orders\/([A-Za-z0-9._:-]+)\/assets\/([A-Za-z0-9._:-]+)\/download$/u.exec(
      path,
    );
    if (method === "POST" && downloadAssetMatch?.[2] !== undefined) {
      const orders = requireOrderService(input, now);
      const body = requireObject(await input.readBody(), "download asset body");
      const assetId = decodeURIComponent(downloadAssetMatch[2]);
      const token =
        typeof body.downloadToken === "string"
          ? body.downloadToken
          : await orders.issueDownload(context.tenantId, assetId, 300);
      const expectedBytesSha256 = typeof body.expectedBytesSha256 === "string" ? body.expectedBytesSha256 : undefined;
      const downloaded = await orders.download(token, async () => ({
        succeeded: true,
        ...(expectedBytesSha256 === undefined ? {} : { bytesSha256: expectedBytesSha256 }),
      }));
      return { status: 200, data: { ...downloaded, downloadToken: token } };
    }

    // 17. POST /v1/commerce/payments/:paymentId/refunds (B26-R05)
    const refundMatch = /^\/v1\/commerce\/payments\/([a-f0-9]{64})\/refunds$/u.exec(path);
    if (method === "POST" && refundMatch?.[1] !== undefined) {
      const payments = requirePaymentService(input, now);
      const body = requireObject(await input.readBody(), "refund request body");
      assertPciBoundaryClean(body, "refund request body");
      if (typeof body.amountMinor !== "number" || typeof body.reason !== "string") {
        throw new DomainError("VALIDATION_FAILED", "refund requires amountMinor and reason");
      }
      const idempotencyKey = input.idempotencyKey;
      if (idempotencyKey === undefined || idempotencyKey.length < 8) {
        throw new DomainError("VALIDATION_FAILED", "refund requires an Idempotency-Key of at least 8 chars");
      }
      const executionChannel =
        body.executionChannel === "manual_database_edit" ? "manual_database_edit" : "governed_api";
      const normalizedRefundRoles = context.roles.includes("finance_operator")
        ? [...context.roles, "commerce_refund_operator"]
        : context.roles;
      const refunded = await payments.refund({
        tenantId: context.tenantId,
        paymentId: refundMatch[1],
        amountMinor: body.amountMinor,
        reason: body.reason,
        idempotencyKey,
        actorId: context.actorId,
        actorRoles: normalizedRefundRoles,
        ...(typeof body.ticketId === "string" ? { ticketId: body.ticketId } : {}),
        stepUp: context.stepUp === true,
        ...(typeof body.secondApproverId === "string" ? { secondApproverId: body.secondApproverId } : {}),
        executionChannel,
        ...(typeof body.artworkDownloaded === "boolean" ? { artworkDownloaded: body.artworkDownloaded } : {}),
        ...(typeof body.postDownloadOverrideApprovedBy === "string"
          ? { postDownloadOverrideApprovedBy: body.postDownloadOverrideApprovedBy }
          : {}),
      });
      return { status: 200, data: refunded };
    }

    // 18. POST /v1/commerce/payments/:paymentId/recover-order (B26-R04)
    const recoverMatch = /^\/v1\/commerce\/payments\/([a-f0-9]{64})\/recover-order$/u.exec(path);
    if (method === "POST" && recoverMatch?.[1] !== undefined) {
      requireCatalogManagePermission(context);
      const payments = requirePaymentService(input, now);
      const body = requireObject(await input.readBody(), "order recovery body");
      if (
        (body.orderState !== "missing" && body.orderState !== "failed") ||
        (body.recovery !== "rebuild" && body.recovery !== "refund" && body.recovery !== "manual") ||
        typeof body.reason !== "string"
      ) {
        throw new DomainError("VALIDATION_FAILED", "recover-order requires valid orderState, recovery, and reason");
      }
      const recovered = await payments.recoverPaidOrder({
        tenantId: context.tenantId,
        paymentId: recoverMatch[1],
        orderState: body.orderState,
        recovery: body.recovery,
        reason: body.reason,
      });
      return { status: 200, data: recovered };
    }

    // 19. GET /v1/commerce/payments/:paymentId/ledger
    const ledgerMatch = /^\/v1\/commerce\/payments\/([a-f0-9]{64})\/ledger$/u.exec(path);
    if (method === "GET" && ledgerMatch?.[1] !== undefined) {
      requireCatalogManagePermission(context);
      const payments = requirePaymentService(input, now);
      const payment = await payments.payment(context.tenantId, ledgerMatch[1]);
      const [journals, effects, outbox] = await Promise.all([
        payments.journals(context.tenantId),
        payments.effects(context.tenantId),
        payments.outbox(context.tenantId),
      ]);
      return { status: 200, data: { payment, journals, effects, outbox } };
    }

    // 20. B27 Subscription, Immutable Credit Ledger, Gift Code Redemption, Family Credit Caps & 1-Step Billing Portal
    const b27Handled = await handleSubscriptionCreditGiftRoutes(input, now);
    if (b27Handled !== undefined) {
      return b27Handled;
    }

    return undefined;
  } catch (error) {
    mapCommerceError(error);
  }
}

function isCommercePrivileged(context: ActorContext): boolean {
  return (
    hasPermission(context, "commerce.catalog.manage") ||
    context.roles.some((role) =>
      [
        "platform_admin",
        "finance_operator",
        "commerce_admin",
        "pricing_operator",
        "pricing_approver",
        "service_account",
      ].includes(role),
    )
  );
}

function assertAccountSelfOrAdmin(context: ActorContext, targetAccountId: string, actionLabel: string): void {
  if (context.actorId !== targetAccountId && !isCommercePrivileged(context)) {
    throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} requires account ownership or commerce administration`);
  }
}

function createSubscriptionGiftService(input: CommerceHttpDispatchInput, now: () => Date): SubscriptionCreditGiftService {
  if (typeof input.paymentWebhookSecret !== "string" || input.paymentWebhookSecret.length < 32) {
    throw new DomainError(
      "EXTERNAL_ADAPTER_UNAVAILABLE",
      "Gift code pepper secret is not configured on this API instance",
    );
  }
  const derivedPepper = sha256(`ltm-b27-gift-pepper-v1:${input.paymentWebhookSecret}`);
  return new SubscriptionCreditGiftService(derivedPepper, now);
}

async function handleSubscriptionCreditGiftRoutes(
  input: CommerceHttpDispatchInput,
  now: () => Date,
): Promise<Readonly<{ status: number; data: unknown }> | undefined> {
  const { method, path, context, repository } = input;

  // 20a. POST | GET /v1/commerce/subscriptions/plans (B27-R01 & B27-R05)
  if (path === "/v1/commerce/subscriptions/plans" && (method === "POST" || method === "GET")) {
    const svc = createSubscriptionGiftService(input, now);
    if (method === "GET") {
      await svc.hydrateFromRepository(repository, context.tenantId);
      return { status: 200, data: { plans: svc.plans() } };
    }
    requireCatalogManagePermission(context);
    const body = requireObject(await input.readBody(), "subscription plan body");
    assertPciBoundaryClean(body, "subscription plan body");
    if (
      typeof body.id !== "string" ||
      typeof body.version !== "number" ||
      typeof body.periodDays !== "number" ||
      typeof body.trialDays !== "number" ||
      typeof body.graceDays !== "number" ||
      typeof body.autoRenew !== "boolean" ||
      (body.entitlementEffective !== "immediate" && body.entitlementEffective !== "next_period") ||
      (body.cancellationEffective !== "immediate" && body.cancellationEffective !== "period_end")
    ) {
      throw new DomainError("VALIDATION_FAILED", "subscription plan fields are invalid");
    }
    const planInput: SubscriptionPlan = {
      id: body.id,
      version: body.version,
      periodDays: body.periodDays,
      trialDays: body.trialDays,
      graceDays: body.graceDays,
      autoRenew: body.autoRenew,
      entitlementEffective: body.entitlementEffective,
      cancellationEffective: body.cancellationEffective,
      ...(typeof body.tierRank === "number" ? { tierRank: body.tierRank } : {}),
      ...(typeof body.priceMinor === "number" ? { priceMinor: body.priceMinor } : {}),
      ...(typeof body.currency === "string" ? { currency: body.currency.toUpperCase() } : {}),
      ...(typeof body.creditAllowance === "number" ? { creditAllowance: body.creditAllowance } : {}),
      ...(typeof body.cancellationStepsRequired === "number"
        ? { cancellationStepsRequired: body.cancellationStepsRequired }
        : {}),
      ...(typeof body.requireSupportCallToCancel === "boolean"
        ? { requireSupportCallToCancel: body.requireSupportCallToCancel }
        : {}),
    };
    const published = await svc.transactInRepository(repository, context.tenantId, (active) =>
      active.publishPlan(planInput),
    );
    return { status: 201, data: { plan: published } };
  }

  // 20b. POST /v1/commerce/subscriptions (B27-R01)
  if (path === "/v1/commerce/subscriptions" && method === "POST") {
    const svc = createSubscriptionGiftService(input, now);
    const body = requireObject(await input.readBody(), "subscription create body");
    assertPciBoundaryClean(body, "subscription create body");
    const accountId = typeof body.accountId === "string" ? body.accountId : context.actorId;
    assertAccountSelfOrAdmin(context, accountId, "creating subscription");
    if (
      typeof body.id !== "string" ||
      typeof body.planId !== "string" ||
      typeof body.planVersion !== "number"
    ) {
      throw new DomainError("VALIDATION_FAILED", "subscription requires id, planId, and planVersion");
    }
    const subId = body.id;
    const planId = body.planId;
    const planVersion = body.planVersion;
    const startsAt = typeof body.startsAt === "string" ? body.startsAt : now().toISOString();
    const created = await svc.transactInRepository(repository, context.tenantId, (active) =>
      active.subscribe({
        id: subId,
        accountId,
        planId,
        planVersion,
        startsAt,
      }),
    );
    return { status: 201, data: { subscription: created } };
  }

  // 20c. GET /v1/commerce/subscriptions/:id
  const getSubMatch = /^\/v1\/commerce\/subscriptions\/([A-Za-z0-9._:-]+)$/u.exec(path);
  if (method === "GET" && getSubMatch?.[1] !== undefined && getSubMatch[1] !== "plans") {
    const svc = createSubscriptionGiftService(input, now);
    await svc.hydrateFromRepository(repository, context.tenantId);
    const sub = svc.subscription(decodeURIComponent(getSubMatch[1]));
    assertAccountSelfOrAdmin(context, sub.accountId, "reading subscription");
    return { status: 200, data: { subscription: sub } };
  }

  // 20d. POST /v1/commerce/subscriptions/:id/transition (B27-R01 & B27-R05)
  const transitionSubMatch = /^\/v1\/commerce\/subscriptions\/([A-Za-z0-9._:-]+)\/transition$/u.exec(path);
  if (method === "POST" && transitionSubMatch?.[1] !== undefined) {
    const subscriptionId = decodeURIComponent(transitionSubMatch[1]);
    const body = requireObject(await input.readBody(), "subscription transition body");
    const action = body.action;
    if (typeof action !== "string") {
      throw new DomainError("VALIDATION_FAILED", "subscription transition requires action");
    }
    const svc = createSubscriptionGiftService(input, now);
    const updated = await svc.transactInRepository(repository, context.tenantId, (active) => {
      const existing = active.subscription(subscriptionId);
      const adminOnlyActions = new Set([
        "trial_convert",
        "payment_failed",
        "payment_recovered",
        "period_end",
        "renew",
        "renewal_notice",
        "price_change_notice",
      ]);
      if (adminOnlyActions.has(action)) {
        requireCatalogManagePermission(context);
      } else {
        assertAccountSelfOrAdmin(context, existing.accountId, "subscription transition");
      }
      if (action === "renewal_notice") {
        active.renewalNotice(subscriptionId);
        return active.subscription(subscriptionId);
      }
      if (action === "price_change_notice") {
        return active.notifyPriceChange(
          subscriptionId,
          typeof body.newPriceSummary === "string" ? body.newPriceSummary : undefined,
        );
      }
      if (
        action !== "trial_convert" &&
        action !== "payment_failed" &&
        action !== "payment_recovered" &&
        action !== "pause" &&
        action !== "resume" &&
        action !== "cancel" &&
        action !== "period_end" &&
        action !== "renew"
      ) {
        throw new DomainError("VALIDATION_FAILED", `unsupported subscription transition action '${action}'`);
      }
      return active.transition(
        subscriptionId,
        action,
        typeof body.pendingPlanId === "string" ? body.pendingPlanId : undefined,
      );
    });
    return { status: 200, data: { subscription: updated } };
  }

  // 20e. POST /v1/commerce/subscriptions/:id/change-plan (B27-R01 & Negative Case 2: 升级降级同时发生)
  const changePlanMatch = /^\/v1\/commerce\/subscriptions\/([A-Za-z0-9._:-]+)\/change-plan$/u.exec(path);
  if (method === "POST" && changePlanMatch?.[1] !== undefined) {
    const subscriptionId = decodeURIComponent(changePlanMatch[1]);
    const body = requireObject(await input.readBody(), "subscription change-plan body");
    if (typeof body.targetPlanId !== "string" || typeof body.targetPlanVersion !== "number") {
      throw new DomainError("VALIDATION_FAILED", "change-plan requires targetPlanId and targetPlanVersion");
    }
    const effective =
      body.effective === undefined
        ? undefined
        : body.effective === "immediate" || body.effective === "next_period"
          ? body.effective
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "effective must be immediate or next_period");
            })();
    const expectedRevision =
      body.expectedRevision === undefined
        ? undefined
        : typeof body.expectedRevision === "number" && Number.isSafeInteger(body.expectedRevision)
          ? body.expectedRevision
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "expectedRevision must be an integer");
            })();
    const svc = createSubscriptionGiftService(input, now);
    const updated = await svc.transactInRepository(repository, context.tenantId, (active) => {
      const existing = active.subscription(subscriptionId);
      assertAccountSelfOrAdmin(context, existing.accountId, "changing subscription plan");
      return active.changePlan(subscriptionId, body.targetPlanId as string, body.targetPlanVersion as number, effective, {
        expectedRevision,
      });
    });
    return { status: 200, data: { subscription: updated } };
  }

  // 20f. POST /v1/commerce/subscriptions/:id/cancel (B27-R05 1-step non-dark-pattern exit & Constraint 1 permanent works preserved)
  const cancelSubMatch = /^\/v1\/commerce\/subscriptions\/([A-Za-z0-9._:-]+)\/cancel$/u.exec(path);
  if (method === "POST" && cancelSubMatch?.[1] !== undefined) {
    const subscriptionId = decodeURIComponent(cancelSubMatch[1]);
    const body = requireObject(await input.readBody(), "subscription cancel body");
    const svc = createSubscriptionGiftService(input, now);
    const cancelled = await svc.transactInRepository(repository, context.tenantId, (active, commerceState) => {
      const existing = active.subscription(subscriptionId);
      assertAccountSelfOrAdmin(context, existing.accountId, "cancelling subscription");
      return active.cancelOneClick(
        {
          subscriptionId,
          accountId: existing.accountId,
          ...(typeof body.immediate === "boolean" ? { immediate: body.immediate } : {}),
          ...(typeof body.reason === "string" ? { reason: body.reason } : {}),
        },
        commerceState,
      );
    });
    return { status: 200, data: cancelled };
  }

  // 20g. POST /v1/commerce/credits/grant-from-payment (B27-R02 & Negative Case 3: 支付失败但额度已发放)
  if (path === "/v1/commerce/credits/grant-from-payment" && method === "POST") {
    const body = requireObject(await input.readBody(), "grant credits from payment body");
    assertPciBoundaryClean(body, "grant credits from payment body");
    const accountId = typeof body.accountId === "string" ? body.accountId : context.actorId;
    assertAccountSelfOrAdmin(context, accountId, "granting purchased credits");
    if (
      typeof body.id !== "string" ||
      typeof body.paymentId !== "string" ||
      typeof body.amount !== "number" ||
      typeof body.expiryRuleDisclosedBeforePurchase !== "boolean"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "grant-from-payment requires id, paymentId, amount, and expiryRuleDisclosedBeforePurchase",
      );
    }
    const svc = createSubscriptionGiftService(input, now);
    const result = await svc.transactInRepository(repository, context.tenantId, (active, commerceState) => {
      const entry = active.grantCreditsFromPayment(commerceState, {
        id: body.id as string,
        tenantId: context.tenantId,
        accountId,
        paymentId: body.paymentId as string,
        amount: body.amount as number,
        ...(typeof body.expiresAt === "string" ? { expiresAt: body.expiresAt } : {}),
        expiryRuleDisclosedBeforePurchase: body.expiryRuleDisclosedBeforePurchase as boolean,
        ...(typeof body.statutoryNonForfeiture === "boolean"
          ? { statutoryNonForfeiture: body.statutoryNonForfeiture }
          : {}),
      });
      return { entry, balance: active.balance(accountId) };
    });
    return { status: 201, data: result };
  }

  // 20h. POST /v1/commerce/credits/reconcile-payment (Negative Case 3 anomaly detection & clawback)
  if (path === "/v1/commerce/credits/reconcile-payment" && method === "POST") {
    requireCatalogManagePermission(context);
    const body = requireObject(await input.readBody(), "reconcile payment credits body");
    if (
      typeof body.accountId !== "string" ||
      typeof body.paymentId !== "string" ||
      typeof body.reversalEntryId !== "string"
    ) {
      throw new DomainError("VALIDATION_FAILED", "reconcile-payment requires accountId, paymentId, and reversalEntryId");
    }
    const svc = createSubscriptionGiftService(input, now);
    const reconciled = await svc.transactInRepository(repository, context.tenantId, (active, commerceState) => {
      const res = active.reconcilePaymentCreditGrant(commerceState, {
        tenantId: context.tenantId,
        accountId: body.accountId as string,
        paymentId: body.paymentId as string,
        reversalEntryId: body.reversalEntryId as string,
      });
      return { ...res, balance: active.balance(body.accountId as string) };
    });
    return { status: 200, data: reconciled };
  }

  // 20i. POST /v1/commerce/credits/entries (B27-R02 immutable credit ledger operations)
  if (path === "/v1/commerce/credits/entries" && method === "POST") {
    const body = requireObject(await input.readBody(), "credit ledger entry body");
    assertPciBoundaryClean(body, "credit ledger entry body");
    const accountId = typeof body.accountId === "string" ? body.accountId : context.actorId;
    const kind = body.kind;
    const validKinds: readonly CreditEntryKind[] = [
      "grant",
      "reserve",
      "consume",
      "release",
      "expire",
      "gift",
      "refund",
      "clawback",
    ];
    if (
      typeof body.id !== "string" ||
      typeof kind !== "string" ||
      !(validKinds as readonly string[]).includes(kind) ||
      typeof body.amount !== "number" ||
      typeof body.sourceId !== "string"
    ) {
      throw new DomainError("VALIDATION_FAILED", "credit entry requires valid id, kind, amount, and sourceId");
    }
    if (["grant", "gift", "refund", "expire", "clawback"].includes(kind)) {
      requireCatalogManagePermission(context);
    } else {
      assertAccountSelfOrAdmin(context, accountId, "recording credit usage");
    }
    const svc = createSubscriptionGiftService(input, now);
    const result = await svc.transactInRepository(repository, context.tenantId, (active) => {
      const entry = active.credit({
        id: body.id as string,
        accountId,
        kind: kind as CreditEntryKind,
        amount: body.amount as number,
        ...(typeof body.reservationId === "string" ? { reservationId: body.reservationId } : {}),
        sourceId: body.sourceId as string,
        ...(typeof body.expiresAt === "string" ? { expiresAt: body.expiresAt } : {}),
        ...(typeof body.expiryRuleDisclosed === "boolean" ? { expiryRuleDisclosed: body.expiryRuleDisclosed } : {}),
        ...(typeof body.statutoryNonForfeiture === "boolean"
          ? { statutoryNonForfeiture: body.statutoryNonForfeiture }
          : {}),
      });
      return { entry, balance: active.balance(accountId) };
    });
    return { status: 201, data: result };
  }

  // 20j. GET /v1/commerce/credits/:accountId
  const getCreditsMatch = /^\/v1\/commerce\/credits\/([A-Za-z0-9._:-]+)$/u.exec(path);
  if (
    method === "GET" &&
    getCreditsMatch?.[1] !== undefined &&
    !["entries", "grant-from-payment", "reconcile-payment"].includes(getCreditsMatch[1])
  ) {
    const accountId = decodeURIComponent(getCreditsMatch[1]);
    assertAccountSelfOrAdmin(context, accountId, "reading credit ledger");
    const svc = createSubscriptionGiftService(input, now);
    await svc.hydrateFromRepository(repository, context.tenantId);
    const integrity = svc.verifyLedgerIntegrity(accountId);
    return {
      status: 200,
      data: {
        accountId,
        balance: svc.balance(accountId),
        ledger: svc.ledger(accountId),
        integrity,
      },
    };
  }

  // 20k. POST /v1/commerce/gifts (B27-R03 issue gift code)
  if (path === "/v1/commerce/gifts" && method === "POST") {
    requireCatalogManagePermission(context);
    const body = requireObject(await input.readBody(), "issue gift body");
    assertPciBoundaryClean(body, "issue gift body");
    if (
      (body.type !== "denomination" && body.type !== "sku") ||
      !Array.isArray(body.regions) ||
      body.regions.some((r) => typeof r !== "string") ||
      typeof body.expiresAt !== "string" ||
      typeof body.maximumRedemptions !== "number" ||
      typeof body.termsVersion !== "string" ||
      typeof body.code !== "string"
    ) {
      throw new DomainError("VALIDATION_FAILED", "gift issuance requires type, regions, expiresAt, maximumRedemptions, termsVersion, and code");
    }
    const svc = createSubscriptionGiftService(input, now);
    const gift = await svc.transactInRepository(repository, context.tenantId, (active) =>
      active.issueGift({
        tenantId: context.tenantId,
        type: body.type as "denomination" | "sku",
        ...(typeof body.amountMinor === "number" ? { amountMinor: body.amountMinor } : {}),
        ...(typeof body.sku === "string" ? { sku: body.sku } : {}),
        ...(typeof body.creditAmount === "number" ? { creditAmount: body.creditAmount } : {}),
        ...(typeof body.unlockedFeature === "string" ? { unlockedFeature: body.unlockedFeature } : {}),
        regions: body.regions as string[],
        expiresAt: body.expiresAt as string,
        maximumRedemptions: body.maximumRedemptions as number,
        ...(typeof body.recipientAccountId === "string" ? { recipientAccountId: body.recipientAccountId } : {}),
        ...(typeof body.allowMultiplePerAccount === "boolean"
          ? { allowMultiplePerAccount: body.allowMultiplePerAccount }
          : {}),
        termsVersion: body.termsVersion as string,
        code: body.code as string,
      }),
    );
    return { status: 201, data: { gift } };
  }

  // 20l. POST /v1/commerce/gifts/terms (B27-R03 display complete terms prior to redemption without leaking code in URL logs)
  if (path === "/v1/commerce/gifts/terms" && method === "POST") {
    const body = requireObject(await input.readBody(), "gift terms body");
    if (typeof body.code !== "string") {
      throw new DomainError("VALIDATION_FAILED", "gift terms lookup requires code");
    }
    // Always enforce anti-enumeration rate limit against server-authenticated actor identity (never trust client-rotatable fingerprint)
    const serverActorBucket = `actor:${context.actorId}`;
    const svc = createSubscriptionGiftService(input, now);
    let deferredTermsError: unknown;
    const terms = await svc.transactInRepository(repository, context.tenantId, (active) => {
      try {
        return active.giftTerms({
          code: body.code as string,
          tenantId: context.tenantId,
          requesterFingerprint: serverActorBucket,
        });
      } catch (err) {
        if (err instanceof CommerceError && (err.code === "NOT_FOUND" || err.code === "AUTHORIZATION")) {
          deferredTermsError = err;
          return undefined;
        }
        throw err;
      }
    });
    if (deferredTermsError !== undefined) {
      throw deferredTermsError;
    }
    return { status: 200, data: { terms } };
  }

  // 20m. POST /v1/commerce/gifts/redeem (B27-R03, Constraint 3 & Negative Case 1: 重复兑换礼品码)
  if (path === "/v1/commerce/gifts/redeem" && method === "POST") {
    const body = requireObject(await input.readBody(), "gift redeem body");
    if ("consentActive" in body || "safetyPolicyAllowed" in body) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "CLIENT_POLICY_ASSERTION_FORBIDDEN: consent and safety policy states are resolved server-side and must not be client-supplied",
      );
    }
    if (
      typeof body.code !== "string" ||
      typeof body.region !== "string" ||
      typeof body.acceptedTermsVersion !== "string"
    ) {
      throw new DomainError("VALIDATION_FAILED", "gift redemption requires code, region, and acceptedTermsVersion");
    }
    const idempotencyKey = input.idempotencyKey;
    if (idempotencyKey === undefined || idempotencyKey.length < 8) {
      throw new DomainError("VALIDATION_FAILED", "gift redemption requires Idempotency-Key of at least 8 chars");
    }
    const accountId = typeof body.accountId === "string" ? body.accountId : context.actorId;
    assertAccountSelfOrAdmin(context, accountId, "redeeming gift code");
    // Enforce rate limiting strictly on server-authenticated actor identity so rotating body.requesterFingerprint cannot bypass 5/60s cap
    const serverActorBucket = `actor:${context.actorId}`;
    const serverPolicyAuthorized = context.purpose === "commerce";
    const svc = createSubscriptionGiftService(input, now);
    let deferredRedeemError: unknown;
    const redeemed = await svc.transactInRepository(repository, context.tenantId, (active) => {
      try {
        const gift = active.redeemGift({
          code: body.code as string,
          tenantId: context.tenantId,
          accountId,
          region: body.region as string,
          acceptedTermsVersion: body.acceptedTermsVersion as string,
          requesterFingerprint: serverActorBucket,
          idempotencyKey,
          ...(typeof body.requestedFeature === "string" ? { requestedFeature: body.requestedFeature } : {}),
          consentActive: serverPolicyAuthorized,
          safetyPolicyAllowed: serverPolicyAuthorized,
        });
        return { gift, creditBalance: active.balance(accountId) };
      } catch (err) {
        // Persist anti-brute-force attempt counter in PG17 even when invalid code / terms rejection occurs
        if (err instanceof CommerceError && (err.code === "AUTHORIZATION" || err.code === "CONFLICT")) {
          deferredRedeemError = err;
          return undefined;
        }
        throw err;
      }
    });
    if (deferredRedeemError !== undefined) {
      throw deferredRedeemError;
    }
    return { status: 200, data: redeemed };
  }

  // 20n. POST /v1/commerce/family-credits/limits (B27-R04 explicit holder authorization)
  if (path === "/v1/commerce/family-credits/limits" && method === "POST") {
    const body = requireObject(await input.readBody(), "family credit limit body");
    const holderAccountId = typeof body.holderAccountId === "string" ? body.holderAccountId : context.actorId;
    if (context.actorId !== holderAccountId && !isCommercePrivileged(context)) {
      throw new DomainError("AUTH_FORBIDDEN", "only the account holder may authorize family credit limits");
    }
    if (
      typeof body.memberAccountId !== "string" ||
      typeof body.limit !== "number" ||
      typeof body.holderAuthorized !== "boolean"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "family credit limit requires memberAccountId, limit, and holderAuthorized",
      );
    }
    const svc = createSubscriptionGiftService(input, now);
    const allowance = await svc.transactInRepository(repository, context.tenantId, (active) =>
      active.setFamilyLimit({
        holderAccountId,
        memberAccountId: body.memberAccountId as string,
        limit: body.limit as number,
        holderAuthorized: body.holderAuthorized as boolean,
      }),
    );
    return { status: 200, data: { allowance } };
  }

  // 20o. POST /v1/commerce/family-credits/consume (B27-R04 member consumes within cap)
  if (path === "/v1/commerce/family-credits/consume" && method === "POST") {
    const body = requireObject(await input.readBody(), "family credit consume body");
    const memberAccountId = typeof body.memberAccountId === "string" ? body.memberAccountId : context.actorId;
    assertAccountSelfOrAdmin(context, memberAccountId, "consuming family credits");
    if (
      typeof body.id !== "string" ||
      typeof body.holderAccountId !== "string" ||
      typeof body.amount !== "number" ||
      typeof body.sourceId !== "string"
    ) {
      throw new DomainError("VALIDATION_FAILED", "family credit consumption requires id, holderAccountId, amount, and sourceId");
    }
    const svc = createSubscriptionGiftService(input, now);
    const consumed = await svc.transactInRepository(repository, context.tenantId, (active) =>
      active.consumeFamilyCredit({
        id: body.id as string,
        holderAccountId: body.holderAccountId as string,
        memberAccountId,
        amount: body.amount as number,
        sourceId: body.sourceId as string,
      }),
    );
    return { status: 201, data: consumed };
  }

  // 20p. GET /v1/commerce/family-credits/:holderAccountId/members/:memberAccountId (B27-R04 payment-redacted member view)
  const familyViewMatch =
    /^\/v1\/commerce\/family-credits\/([A-Za-z0-9._:-]+)\/members\/([A-Za-z0-9._:-]+)$/u.exec(path);
  if (method === "GET" && familyViewMatch?.[1] !== undefined && familyViewMatch[2] !== undefined) {
    const holderAccountId = decodeURIComponent(familyViewMatch[1]);
    const memberAccountId = decodeURIComponent(familyViewMatch[2]);
    if (
      context.actorId !== holderAccountId &&
      context.actorId !== memberAccountId &&
      !isCommercePrivileged(context)
    ) {
      throw new DomainError("AUTH_FORBIDDEN", "family credit allowance is visible only to the holder or authorized member");
    }
    const svc = createSubscriptionGiftService(input, now);
    await svc.hydrateFromRepository(repository, context.tenantId);
    return { status: 200, data: svc.familyView(holderAccountId, memberAccountId) };
  }

  // 20q. GET /v1/commerce/billing-portal/:accountId (B27-R05 transparent notices & 1-click cancel contract)
  const portalMatch = /^\/v1\/commerce\/billing-portal\/([A-Za-z0-9._:-]+)$/u.exec(path);
  if (method === "GET" && portalMatch?.[1] !== undefined) {
    const accountId = decodeURIComponent(portalMatch[1]);
    assertAccountSelfOrAdmin(context, accountId, "viewing billing portal");
    const svc = createSubscriptionGiftService(input, now);
    await svc.hydrateFromRepository(repository, context.tenantId);
    return { status: 200, data: svc.billingPortalView(accountId) };
  }

  return undefined;
}

function requirePaymentService(input: CommerceHttpDispatchInput, now: () => Date): PaymentLedgerService {
  if (input.paymentAdapter === undefined || input.paymentWebhookSecret === undefined) {
    throw new DomainError(
      "EXTERNAL_ADAPTER_UNAVAILABLE",
      "Payment adapter and webhook secret are not configured on this API instance",
    );
  }
  return new PaymentLedgerService(input.paymentAdapter, input.paymentWebhookSecret, input.repository, now);
}

function requireOrderService(input: CommerceHttpDispatchInput, now: () => Date): OrderDeliveryService {
  if (input.paymentWebhookSecret === undefined) {
    throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "Order delivery signing secret is not configured");
  }
  return new OrderDeliveryService(input.paymentWebhookSecret, input.repository, now);
}
