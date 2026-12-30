import { randomUUID } from "node:crypto";
import { CommerceError, assertMoney, digest, sha256, stableJson, strictUtc } from "./common.js";
import type { CommerceFinanceRepository } from "./repository.js";

export const PRODUCT_KINDS = [
  "one_time_artwork",
  "hd_upgrade",
  "video",
  "family_pack",
  "subscription",
  "credits",
  "gift_code",
  "print",
  "partner_bulk",
] as const;

export type ProductKind = (typeof PRODUCT_KINDS)[number];

/**
 * Authoritative ISO-4217 currency minor-unit decimal exponents.
 * Rejects currency decimal-place errors (币种小数位错误) such as treating 0-decimal JPY/KRW
 * or 3-decimal KWD/BHD/JOD as 2-decimal cents.
 */
export const ISO_4217_CURRENCY_EXPONENTS: Readonly<Record<string, 0 | 2 | 3>> = Object.freeze({
  AUD: 2,
  BHD: 3,
  CAD: 2,
  CHF: 2,
  CNY: 2,
  EUR: 2,
  GBP: 2,
  HKD: 2,
  JOD: 3,
  JPY: 0,
  KRW: 0,
  KWD: 3,
  MYR: 2,
  NZD: 2,
  OMR: 3,
  SGD: 2,
  THB: 2,
  TWD: 2,
  USD: 2,
  VND: 0,
});

/**
 * Attributes strictly prohibited from influencing SKU eligibility, pricing, or promotions.
 * B25 Deterministic Constraint: 不得按面部、健康、种族、性别或脆弱状态差异定价.
 */
export const PROHIBITED_DISCRIMINATORY_PRICING_ATTRIBUTES = [
  "apparentAge",
  "bereavementSignal",
  "biometricScore",
  "creditScore",
  "elderlyVulnerability",
  "ethnicity",
  "faceScore",
  "facialEmbedding",
  "gender",
  "healthSignal",
  "longevityScore",
  "medicalRisk",
  "race",
  "sex",
  "skinTone",
  "vulnerabilityFlag",
  "wealthEstimate",
] as const;

export function currencyExponent(currency: string): 0 | 2 | 3 {
  const exp = ISO_4217_CURRENCY_EXPONENTS[currency];
  if (exp === undefined) {
    throw new CommerceError("VALIDATION", `CURRENCY_UNSUPPORTED: unknown ISO-4217 currency '${currency}'`);
  }
  return exp;
}

export function formatMinorToMajorDisplay(amountMinor: number, currency: string): string {
  assertMoney(amountMinor, "display amount");
  const exp = currencyExponent(currency);
  if (exp === 0) return String(amountMinor);
  const raw = String(amountMinor).padStart(exp + 1, "0");
  return `${raw.slice(0, -exp)}.${raw.slice(-exp)}`;
}

export function parseMajorDisplayToMinor(majorDisplay: string, currency: string): number {
  const exp = currencyExponent(currency);
  const trimmed = majorDisplay.trim();
  if (exp === 0) {
    if (!/^\d+$/u.test(trimmed)) {
      throw new CommerceError(
        "VALIDATION",
        `CURRENCY_EXPONENT_MISMATCH: ${currency} requires 0 decimal places, received '${majorDisplay}'`,
      );
    }
    const parsed = Number(trimmed);
    assertMoney(parsed, "parsed major amount");
    return parsed;
  }
  const pattern = new RegExp(`^\\d+\\.\\d{${exp}}$`, "u");
  if (!pattern.test(trimmed)) {
    throw new CommerceError(
      "VALIDATION",
      `CURRENCY_EXPONENT_MISMATCH: ${currency} requires exactly ${exp} decimal places, received '${majorDisplay}'`,
    );
  }
  const [whole, fraction] = trimmed.split(".");
  const minor = Number(whole) * 10 ** exp + Number(fraction);
  assertMoney(minor, "parsed major amount");
  return minor;
}

function assertNoDiscriminatorySignals(candidate: unknown, contextLabel: string): void {
  if (candidate === null || typeof candidate !== "object") return;
  const prohibitedLower = new Set(PROHIBITED_DISCRIMINATORY_PRICING_ATTRIBUTES.map((item) => item.toLowerCase()));
  const stack: unknown[] = [candidate];
  while (stack.length > 0) {
    const current = stack.pop();
    if (current === null || typeof current !== "object") continue;
    if (Array.isArray(current)) {
      for (const entry of current) stack.push(entry);
      continue;
    }
    for (const [key, val] of Object.entries(current as Record<string, unknown>)) {
      const normalized = key.replace(/[_-]/gu, "").toLowerCase();
      for (const banned of prohibitedLower) {
        if (normalized === banned || normalized.includes(banned)) {
          throw new CommerceError(
            "VALIDATION",
            `DISCRIMINATORY_PRICING_FORBIDDEN: prohibited attribute '${key}' in ${contextLabel}`,
          );
        }
      }
      if (typeof val === "string") {
        const valNorm = val.replace(/[_-]/gu, "").toLowerCase();
        if (prohibitedLower.has(valNorm)) {
          throw new CommerceError(
            "VALIDATION",
            `DISCRIMINATORY_PRICING_FORBIDDEN: prohibited pricing dimension '${val}' in ${contextLabel}`,
          );
        }
      } else if (val !== null && typeof val === "object") {
        stack.push(val);
      }
    }
  }
}

export interface EntitlementSnapshot {
  readonly ageNodes: number;
  readonly participants: number;
  readonly resolution: string;
  readonly redoCount: number;
  readonly retentionDays: number;
  readonly exportAllowed: boolean;
  readonly printAllowed: boolean;
  readonly supportTier: "standard" | "priority" | "managed";
}

export interface FreeTierPolicy {
  readonly dailyBudgetCostMinor: number;
  readonly maxClaimsPerActorPerDay: number;
  readonly maxClaimsPerDevicePerDay: number;
}

export interface SkuVersion {
  readonly sku: string;
  readonly version: number;
  readonly tenantId: string;
  readonly kind: ProductKind;
  readonly title: string;
  readonly activeFrom: string;
  readonly activeUntil?: string;
  readonly delistedAt?: string;
  readonly delistReason?: string;
  readonly delistTicketId?: string;
  readonly entitlement: EntitlementSnapshot;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

export interface PriceVersion {
  readonly id: string;
  readonly tenantId: string;
  readonly sku: string;
  readonly skuVersion: number;
  readonly version: number;
  readonly region: string;
  readonly currency: string;
  readonly currencyDecimals?: 0 | 2 | 3;
  readonly displayMajorAmount?: string;
  readonly channel: string;
  readonly partnerAgreementId?: string;
  readonly unitAmountMinor: number;
  readonly estimatedCostMinor: number;
  readonly taxBasisPoints: number;
  readonly activeFrom: string;
  readonly activeUntil?: string;
  readonly freeTierPolicy?: FreeTierPolicy;
  readonly pricingDimensions?: Readonly<Record<string, unknown>>;
}

export interface Promotion {
  readonly id: string;
  readonly tenantId: string;
  readonly kind: "coupon" | "referral" | "partner_contract" | "bundle";
  readonly codeHash?: string;
  readonly discountMinor: number;
  readonly discountBasisPoints?: number;
  readonly stackingGroup: string;
  readonly combinableWith: readonly string[];
  readonly startsAt: string;
  readonly endsAt: string;
  readonly maximumUses: number;
  readonly uses: number;
  readonly freeTierPolicy?: FreeTierPolicy;
  readonly eligibilityRules?: Readonly<Record<string, unknown>>;
}

export interface Quote {
  readonly id: string;
  readonly tenantId: string;
  readonly sku: string;
  readonly skuVersion: number;
  readonly priceVersion: number;
  readonly region: string;
  readonly currency: string;
  readonly currencyDecimals: 0 | 2 | 3;
  readonly displayTotalMajor: string;
  readonly channel: string;
  readonly partnerAgreementId?: string;
  readonly promotionIds: readonly string[];
  readonly subtotalMinor: number;
  readonly discountMinor: number;
  readonly taxMinor: number;
  readonly totalMinor: number;
  readonly estimatedCostMinor: number;
  readonly entitlement: EntitlementSnapshot;
  readonly issuedAt: string;
  readonly expiresAt: string;
  readonly snapshotSha256: string;
}

export interface PriceChange {
  readonly id: string;
  readonly proposal: PriceVersion;
  readonly reason: string;
  readonly ticketId: string;
  readonly proposedBy: string;
  readonly approvals: readonly string[];
  readonly affectedOpenQuotes: number;
  readonly protectedPaidOrders: number;
  readonly previousUnitAmountMinor?: number;
  readonly deltaUnitAmountMinor?: number;
  readonly createdAt: string;
  readonly state: "draft" | "approved" | "applied";
}

export interface PaidOrderPricingSnapshot {
  readonly orderId: string;
  readonly tenantId: string;
  readonly paymentId: string;
  readonly quoteId: string;
  readonly sku: string;
  readonly skuVersion: number;
  readonly priceVersion: number;
  readonly region: string;
  readonly currency: string;
  readonly currencyDecimals: 0 | 2 | 3;
  readonly channel: string;
  readonly partnerAgreementId?: string;
  readonly subtotalMinor: number;
  readonly discountMinor: number;
  readonly taxMinor: number;
  readonly totalMinor: number;
  readonly estimatedCostMinor: number;
  readonly entitlement: EntitlementSnapshot;
  readonly quoteSnapshotSha256: string;
  readonly lockedAt: string;
  readonly snapshotSha256: string;
}

export interface CatalogAuditEntry {
  readonly action: string;
  readonly actorId: string;
  readonly reason: string;
  readonly ticketId: string;
  readonly beforeSha256?: string;
  readonly afterSha256: string;
  readonly occurredAt: string;
}

export interface CartCheckoutLineInput {
  readonly cartLineId: string;
  readonly quoteId: string;
  readonly displayedTotalMinor: number;
  readonly displayedCurrency: string;
  readonly displayedMajorAmount?: string;
  readonly reconfirmedQuoteSnapshotSha256?: string;
}

export interface ValidatedCheckoutCart {
  readonly tenantId: string;
  readonly lines: readonly Readonly<{
    cartLineId: string;
    quote: Quote;
    reconfirmed: boolean;
  }>[];
  readonly grandTotalMinorByCurrency: Readonly<Record<string, number>>;
  readonly validatedAt: string;
}

interface FreeTierDailyUsage {
  costSpentMinor: number;
  actorClaims: Record<string, number>;
  deviceClaims: Record<string, number>;
}

function ownsFreeTierBucket(tenantId: string, bucket: string): boolean {
  return /^(.+):[A-Z0-9][A-Z0-9_-]+:\d{4}-\d{2}-\d{2}$/u.exec(bucket)?.[1] === tenantId;
}

function removeEntries<T>(entries: Map<string, T>, belongsToTenant: (value: T, key: string) => boolean): void {
  for (const [key, value] of entries) {
    if (belongsToTenant(value, key)) entries.delete(key);
  }
}

export interface CatalogPricingDurableState {
  readonly skus: readonly SkuVersion[];
  readonly prices: readonly PriceVersion[];
  readonly promotions: readonly Promotion[];
  readonly quotes: readonly Quote[];
  readonly changes: readonly PriceChange[];
  readonly paidOrderSnapshots: readonly PaidOrderPricingSnapshot[];
  readonly freeTierUsageByBucket: Readonly<Record<string, FreeTierDailyUsage>>;
  readonly audit: readonly CatalogAuditEntry[];
}

export class CatalogPricingService {
  readonly #skus = new Map<string, SkuVersion>();
  readonly #prices = new Map<string, PriceVersion>();
  readonly #promotions = new Map<string, Promotion>();
  readonly #quotes = new Map<string, Quote>();
  readonly #changes = new Map<string, PriceChange>();
  readonly #paidOrderSnapshots = new Map<string, PaidOrderPricingSnapshot>();
  readonly #freeTierUsage = new Map<string, FreeTierDailyUsage>();
  readonly #audit: { readonly tenantId: string; readonly entry: CatalogAuditEntry }[] = [];
  readonly #persistedCatalogs = new WeakMap<CommerceFinanceRepository, Map<string, string>>();

  constructor(readonly now: () => Date = () => new Date()) {}

  publishSku(value: SkuVersion): void {
    assertNoDiscriminatorySignals(value.metadata, "SKU metadata");
    if (
      !/^[A-Z0-9][A-Z0-9_-]+$/u.test(value.sku) ||
      value.tenantId.trim() === "" ||
      !PRODUCT_KINDS.includes(value.kind) ||
      !Number.isSafeInteger(value.version) ||
      value.version < 1 ||
      value.title.trim() === "" ||
      !strictUtc(value.activeFrom) ||
      (value.activeUntil !== undefined && (!strictUtc(value.activeUntil) || value.activeUntil <= value.activeFrom))
    ) {
      throw new CommerceError("VALIDATION", "SKU version is invalid");
    }
    for (const amount of [
      value.entitlement.ageNodes,
      value.entitlement.participants,
      value.entitlement.redoCount,
      value.entitlement.retentionDays,
    ]) {
      if (!Number.isSafeInteger(amount) || amount < 0) {
        throw new CommerceError("VALIDATION", "entitlement amount is invalid");
      }
    }
    if (value.entitlement.resolution.trim() === "") {
      throw new CommerceError("VALIDATION", "entitlement resolution is required");
    }
    const key = `${value.tenantId}:${value.sku}:${value.version}`;
    if (this.#skus.has(key)) throw new CommerceError("CONFLICT", "SKU version already exists");
    this.#skus.set(key, Object.freeze(structuredClone(value)));
  }

  delistSku(input: {
    readonly tenantId: string;
    readonly sku: string;
    readonly skuVersion?: number;
    readonly actorId: string;
    readonly reason: string;
    readonly ticketId: string;
  }): readonly SkuVersion[] {
    if (
      input.tenantId.trim() === "" ||
      input.sku.trim() === "" ||
      input.actorId.trim() === "" ||
      input.reason.trim() === "" ||
      input.ticketId.trim() === ""
    ) {
      throw new CommerceError("VALIDATION", "SKU delisting requires tenant, SKU, actor, reason, and ticket");
    }
    const delistedAt = this.now().toISOString();
    const updated: SkuVersion[] = [];
    for (const [key, current] of this.#skus.entries()) {
      if (
        current.tenantId === input.tenantId &&
        current.sku === input.sku &&
        (input.skuVersion === undefined || current.version === input.skuVersion)
      ) {
        const beforeSha256 = sha256(stableJson(current));
        const next: SkuVersion = Object.freeze({
          ...current,
          delistedAt,
          delistReason: input.reason,
          delistTicketId: input.ticketId,
        });
        this.#skus.set(key, next);
        updated.push(next);
        this.#audit.push({
          tenantId: input.tenantId,
          entry: Object.freeze({
            action: "sku.delist",
            actorId: input.actorId,
            reason: input.reason,
            ticketId: input.ticketId,
            beforeSha256,
            afterSha256: sha256(stableJson(next)),
            occurredAt: delistedAt,
          }),
        });
      }
    }
    if (updated.length === 0) {
      throw new CommerceError("NOT_FOUND", "matching SKU version to delist does not exist");
    }
    return Object.freeze(updated);
  }

  publishPrice(value: PriceVersion): void {
    this.#validatePriceCandidate(value);
    this.#requiredSku(value.tenantId, value.sku, value.skuVersion);
    const key = this.#priceKey(value);
    if (this.#prices.has(key)) throw new CommerceError("CONFLICT", "price version already exists");
    for (const existing of this.#prices.values()) {
      if (
        existing.tenantId === value.tenantId &&
        existing.sku === value.sku &&
        existing.skuVersion === value.skuVersion &&
        existing.version === value.version &&
        existing.region === value.region &&
        existing.currency === value.currency &&
        existing.channel === value.channel &&
        existing.partnerAgreementId === value.partnerAgreementId
      ) {
        throw new CommerceError("CONFLICT", "duplicate dimensional price version already exists");
      }
    }
    this.#prices.set(key, Object.freeze(structuredClone({ ...value, currencyDecimals: currencyExponent(value.currency) })));
  }

  publishPromotion(value: Promotion): void {
    assertNoDiscriminatorySignals(value.eligibilityRules, "promotion eligibilityRules");
    assertMoney(value.discountMinor, "discount");
    if (
      value.discountBasisPoints !== undefined &&
      (!Number.isSafeInteger(value.discountBasisPoints) ||
        value.discountBasisPoints < 0 ||
        value.discountBasisPoints > 10_000)
    ) {
      throw new CommerceError("VALIDATION", "promotion discountBasisPoints must be an integer in 0..10000");
    }
    if (value.discountMinor === 0 && (value.discountBasisPoints === undefined || value.discountBasisPoints === 0)) {
      throw new CommerceError("VALIDATION", "promotion must specify a positive discountMinor or discountBasisPoints");
    }
    if (value.discountBasisPoints === 10_000) {
      this.#validateFreeTierPolicy(value.freeTierPolicy, 0, "100% free promotion");
    }
    if (
      value.id.trim() === "" ||
      value.tenantId.trim() === "" ||
      value.stackingGroup.trim() === "" ||
      value.maximumUses < 1 ||
      value.uses < 0 ||
      value.uses > value.maximumUses ||
      !strictUtc(value.startsAt) ||
      !strictUtc(value.endsAt) ||
      value.endsAt <= value.startsAt
    ) {
      throw new CommerceError("VALIDATION", "promotion is invalid");
    }
    if (this.#promotions.has(value.id)) throw new CommerceError("CONFLICT", "promotion already exists");
    this.#promotions.set(value.id, Object.freeze(structuredClone(value)));
  }

  quote(input: {
    readonly tenantId: string;
    readonly sku: string;
    readonly skuVersion: number;
    readonly priceVersion: number;
    readonly region: string;
    readonly currency: string;
    readonly expectedCurrencyDecimals?: 0 | 2 | 3;
    readonly channel: string;
    readonly partnerAgreementId?: string;
    readonly promotionIds: readonly string[];
    readonly ttlSeconds: number;
    readonly actorId?: string;
    readonly deviceId?: string;
    readonly customerContext?: Readonly<Record<string, unknown>>;
  }): Quote {
    assertNoDiscriminatorySignals(input.customerContext, "quote customerContext");
    const expectedExp = currencyExponent(input.currency);
    if (input.expectedCurrencyDecimals !== undefined && input.expectedCurrencyDecimals !== expectedExp) {
      throw new CommerceError(
        "VALIDATION",
        `CURRENCY_EXPONENT_MISMATCH: ${input.currency} uses ${expectedExp} decimals, caller requested ${input.expectedCurrencyDecimals}`,
      );
    }
    const sku = this.#requiredSku(input.tenantId, input.sku, input.skuVersion);
    const price = [...this.#prices.values()].find(
      (item) =>
        item.tenantId === input.tenantId &&
        item.sku === input.sku &&
        item.skuVersion === input.skuVersion &&
        item.version === input.priceVersion &&
        item.region === input.region &&
        item.currency === input.currency &&
        item.channel === input.channel &&
        item.partnerAgreementId === input.partnerAgreementId,
    );
    if (price === undefined || !active(price, this.now())) {
      throw new CommerceError("NOT_FOUND", "an active price matching the quote dimensions does not exist");
    }
    if (!Number.isSafeInteger(input.ttlSeconds) || input.ttlSeconds < 30 || input.ttlSeconds > 86_400) {
      throw new CommerceError("VALIDATION", "quote TTL is invalid");
    }
    if (new Set(input.promotionIds).size !== input.promotionIds.length) {
      throw new CommerceError("VALIDATION", "duplicate promotion IDs cannot be applied to the same quote");
    }

    const promotions = input.promotionIds.map((id) => {
      const value = this.#promotions.get(id);
      if (
        value === undefined ||
        value.tenantId !== input.tenantId ||
        !active(value, this.now()) ||
        value.uses >= value.maximumUses
      ) {
        throw new CommerceError("AUTHORIZATION", "promotion is unavailable for this tenant or time");
      }
      return value;
    });
    if (new Set(promotions.map((value) => value.stackingGroup)).size !== promotions.length) {
      throw new CommerceError("VALIDATION", "promotions in the same stacking group cannot be combined");
    }
    for (const left of promotions) {
      for (const right of promotions) {
        if (
          left.id !== right.id &&
          (!left.combinableWith.includes(right.kind) || !right.combinableWith.includes(left.kind))
        ) {
          throw new CommerceError("VALIDATION", "promotion combination is not mutually allowed");
        }
      }
    }

    const subtotalMinor = price.unitAmountMinor;
    const discountMinor = promotions.reduce((sum, item) => {
      const percentagePart =
        item.discountBasisPoints === undefined ? 0 : Math.round((subtotalMinor * item.discountBasisPoints) / 10_000);
      return sum + item.discountMinor + percentagePart;
    }, 0);
    if (discountMinor > subtotalMinor) {
      throw new CommerceError(
        "VALIDATION",
        "NEGATIVE_PRICE_FORBIDDEN: promotion combination would produce a negative price",
      );
    }

    const taxableMinor = subtotalMinor - discountMinor;
    const taxMinor = Math.round((taxableMinor * price.taxBasisPoints) / 10_000);
    const totalMinor = taxableMinor + taxMinor;

    // Enforce free-tier budget and abuse limits whenever effective total is 0
    if (totalMinor === 0) {
      const effectivePolicy =
        price.freeTierPolicy ?? promotions.find((item) => item.freeTierPolicy !== undefined)?.freeTierPolicy;
      this.#consumeFreeTierBudget({
        tenantId: input.tenantId,
        sku: input.sku,
        estimatedCostMinor: price.estimatedCostMinor,
        policy: effectivePolicy,
        actorId: input.actorId,
        deviceId: input.deviceId,
      });
    }

    const issuedAt = this.now().toISOString();
    const displayTotalMajor = formatMinorToMajorDisplay(totalMinor, input.currency);
    const unsigned = {
      tenantId: input.tenantId,
      sku: input.sku,
      skuVersion: input.skuVersion,
      priceVersion: input.priceVersion,
      region: input.region,
      currency: input.currency,
      currencyDecimals: expectedExp,
      displayTotalMajor,
      channel: input.channel,
      ...(input.partnerAgreementId === undefined ? {} : { partnerAgreementId: input.partnerAgreementId }),
      promotionIds: Object.freeze([...input.promotionIds].sort()),
      subtotalMinor,
      discountMinor,
      taxMinor,
      totalMinor,
      estimatedCostMinor: price.estimatedCostMinor,
      entitlement: Object.freeze(structuredClone(sku.entitlement)),
      issuedAt,
      expiresAt: new Date(this.now().getTime() + input.ttlSeconds * 1_000).toISOString(),
    };
    const snapshotSha256 = sha256(stableJson(unsigned));
    const quote: Quote = Object.freeze({
      id: sha256(`${input.tenantId}:${snapshotSha256}:${randomUUID()}`),
      ...unsigned,
      snapshotSha256,
    });
    this.#quotes.set(quote.id, quote);
    for (const promotion of promotions) {
      this.#promotions.set(promotion.id, Object.freeze({ ...promotion, uses: promotion.uses + 1 }));
    }
    return quote;
  }

  quoteSnapshot(id: string): Quote {
    const value = this.#quotes.get(id);
    if (value === undefined) throw new CommerceError("NOT_FOUND", "quote does not exist");
    return structuredClone(value);
  }

  /**
   * Validates every shopping-cart line right before payment checkout.
   * Fails closed on:
   * - Delisted/expired SKUs still lingering in cart (商品下架但购物车仍存在)
   * - Currency decimal formatting errors (币种小数位错误)
   * - Displayed price vs authoritative checkout price mismatch (显示价格与结账价格不一致时 fail closed 并重新确认)
   */
  validateCartForCheckout(input: {
    readonly tenantId: string;
    readonly lines: readonly CartCheckoutLineInput[];
  }): ValidatedCheckoutCart {
    if (input.tenantId.trim() === "" || input.lines.length === 0) {
      throw new CommerceError("VALIDATION", "checkout cart requires tenant and at least one line");
    }
    const nowIso = this.now().toISOString();
    const grandTotalMinorByCurrency: Record<string, number> = {};
    const validatedLines: Array<Readonly<{ cartLineId: string; quote: Quote; reconfirmed: boolean }>> = [];

    for (const line of input.lines) {
      const quote = this.#quotes.get(line.quoteId);
      if (quote === undefined || quote.tenantId !== input.tenantId) {
        throw new CommerceError("NOT_FOUND", `cart line '${line.cartLineId}' references an unknown quote`);
      }
      if (quote.expiresAt <= nowIso) {
        throw new CommerceError(
          "CONFLICT",
          `QUOTE_EXPIRED_RECONFIRMATION_REQUIRED: cart line '${line.cartLineId}' quote has expired`,
        );
      }

      // Fail closed if SKU was delisted or deactivated while still in shopping cart (商品下架但购物车仍存在)
      this.#requiredSku(input.tenantId, quote.sku, quote.skuVersion);

      if (line.displayedCurrency !== quote.currency) {
        throw new CommerceError(
          "CONFLICT",
          `PRICE_MISMATCH_RECONFIRMATION_REQUIRED: cart line '${line.cartLineId}' currency '${line.displayedCurrency}' differs from quote '${quote.currency}'`,
        );
      }
      assertMoney(line.displayedTotalMinor, "displayedTotalMinor");
      if (line.displayedMajorAmount !== undefined) {
        const parsedFromDisplay = parseMajorDisplayToMinor(line.displayedMajorAmount, line.displayedCurrency);
        if (parsedFromDisplay !== line.displayedTotalMinor) {
          throw new CommerceError(
            "VALIDATION",
            `CURRENCY_EXPONENT_MISMATCH: displayed major amount '${line.displayedMajorAmount}' does not match minor total ${line.displayedTotalMinor} for ${line.displayedCurrency}`,
          );
        }
      }

      // Check latest active price version for these exact dimensions
      const latestPrice = this.#latestActivePrice(quote);
      if (latestPrice === undefined) {
        throw new CommerceError("NOT_FOUND", `active price for SKU '${quote.sku}' is no longer available`);
      }

      const priceVersionChanged = latestPrice.version !== quote.priceVersion;
      const displayedDiffersFromQuote = line.displayedTotalMinor !== quote.totalMinor;

      if (displayedDiffersFromQuote || priceVersionChanged) {
        // Fail closed! Even if reconfirmedQuoteSnapshotSha256 was sent for an old priceVersion,
        // checkout cannot proceed unless the quote reflects the current active priceVersion AND displayedTotalMinor matches quote.totalMinor
        throw new CommerceError(
          "CONFLICT",
          `PRICE_MISMATCH_RECONFIRMATION_REQUIRED: cart line '${line.cartLineId}' displayed price (${line.displayedTotalMinor} @ v${quote.priceVersion}) differs from current checkout price (v${latestPrice.version}); issue and confirm a fresh quote`,
        );
      }

      const reconfirmed =
        line.reconfirmedQuoteSnapshotSha256 !== undefined &&
        line.reconfirmedQuoteSnapshotSha256 === quote.snapshotSha256;
      if (
        line.reconfirmedQuoteSnapshotSha256 !== undefined &&
        line.reconfirmedQuoteSnapshotSha256 !== quote.snapshotSha256
      ) {
        throw new CommerceError(
          "CONFLICT",
          `PRICE_MISMATCH_RECONFIRMATION_REQUIRED: reconfirmation digest does not match quote '${quote.id}'`,
        );
      }

      grandTotalMinorByCurrency[quote.currency] =
        (grandTotalMinorByCurrency[quote.currency] ?? 0) + quote.totalMinor;
      validatedLines.push(Object.freeze({ cartLineId: line.cartLineId, quote: structuredClone(quote), reconfirmed }));
    }

    return Object.freeze({
      tenantId: input.tenantId,
      lines: Object.freeze(validatedLines),
      grandTotalMinorByCurrency: Object.freeze(grandTotalMinorByCurrency),
      validatedAt: nowIso,
    });
  }

  /**
   * Locks an immutable paid-order pricing & entitlement snapshot upon payment capture (B25-R03, B25-R05).
   * Subsequent admin price edits or SKU delistings never mutate paid orders or their generation entitlements.
   */
  lockPaidOrderSnapshot(input: {
    readonly tenantId: string;
    readonly orderId: string;
    readonly paymentId: string;
    readonly quoteId: string;
  }): PaidOrderPricingSnapshot {
    if (input.tenantId.trim() === "" || input.orderId.trim() === "" || input.paymentId.trim() === "") {
      throw new CommerceError("VALIDATION", "paid order snapshot requires tenantId, orderId, and paymentId");
    }
    const key = `${input.tenantId}:${input.orderId}`;
    const existing = this.#paidOrderSnapshots.get(key);
    if (existing !== undefined) {
      if (existing.paymentId !== input.paymentId || existing.quoteId !== input.quoteId) {
        throw new CommerceError("CONFLICT", "paid order pricing snapshot is already locked to a different payment or quote");
      }
      return structuredClone(existing);
    }
    const quote = this.#quotes.get(input.quoteId);
    if (quote === undefined || quote.tenantId !== input.tenantId) {
      throw new CommerceError("NOT_FOUND", "quote for paid order snapshot does not exist");
    }
    const lockedAt = this.now().toISOString();
    const unsigned = {
      orderId: input.orderId,
      tenantId: input.tenantId,
      paymentId: input.paymentId,
      quoteId: quote.id,
      sku: quote.sku,
      skuVersion: quote.skuVersion,
      priceVersion: quote.priceVersion,
      region: quote.region,
      currency: quote.currency,
      currencyDecimals: quote.currencyDecimals,
      channel: quote.channel,
      ...(quote.partnerAgreementId === undefined ? {} : { partnerAgreementId: quote.partnerAgreementId }),
      subtotalMinor: quote.subtotalMinor,
      discountMinor: quote.discountMinor,
      taxMinor: quote.taxMinor,
      totalMinor: quote.totalMinor,
      estimatedCostMinor: quote.estimatedCostMinor,
      entitlement: structuredClone(quote.entitlement),
      quoteSnapshotSha256: quote.snapshotSha256,
      lockedAt,
    };
    const snapshotSha256 = sha256(stableJson(unsigned));
    const snapshot: PaidOrderPricingSnapshot = Object.freeze({ ...unsigned, snapshotSha256 });
    this.#paidOrderSnapshots.set(key, snapshot);
    return structuredClone(snapshot);
  }

  paidOrderSnapshot(tenantId: string, orderId: string): PaidOrderPricingSnapshot {
    const snapshot = this.#paidOrderSnapshots.get(`${tenantId}:${orderId}`);
    if (snapshot === undefined) {
      throw new CommerceError("NOT_FOUND", "paid order pricing snapshot does not exist");
    }
    return structuredClone(snapshot);
  }

  /**
   * Resolves generation execution entitlements strictly from the frozen paid-order snapshot (B25-R03),
   * never from mutable live catalog/price definitions.
   */
  resolveGenerationEntitlement(tenantId: string, orderId: string): EntitlementSnapshot {
    const snapshot = this.paidOrderSnapshot(tenantId, orderId);
    if (!digest(snapshot.snapshotSha256)) {
      throw new CommerceError("CONFLICT", "paid order entitlement snapshot integrity digest is invalid");
    }
    return structuredClone(snapshot.entitlement);
  }

  proposePrice(input: {
    readonly proposal: PriceVersion;
    readonly proposedBy: string;
    readonly reason: string;
    readonly ticketId: string;
  }): PriceChange {
    if (input.proposedBy.trim() === "" || input.reason.trim() === "" || input.ticketId.trim() === "") {
      throw new CommerceError("VALIDATION", "price change requires actor, reason, and ticket");
    }
    const id = sha256(stableJson(input));
    const existing = this.#changes.get(id);
    if (existing !== undefined) return Object.freeze(structuredClone(existing));
    this.#validatePriceCandidate(input.proposal);
    this.#requiredSku(input.proposal.tenantId, input.proposal.sku, input.proposal.skuVersion);

    const priorActive = this.#latestActivePrice(input.proposal);
    const nowIso = this.now().toISOString();
    const affectedOpenQuotes = [...this.#quotes.values()].filter(
      (quote) =>
        quote.tenantId === input.proposal.tenantId &&
        quote.sku === input.proposal.sku &&
        quote.expiresAt > nowIso,
    ).length;
    const protectedPaidOrders = [...this.#paidOrderSnapshots.values()].filter(
      (paid) => paid.tenantId === input.proposal.tenantId && paid.sku === input.proposal.sku,
    ).length;

    const change: PriceChange = Object.freeze({
      id,
      proposal: structuredClone({
        ...input.proposal,
        currencyDecimals: currencyExponent(input.proposal.currency),
      }),
      reason: input.reason,
      ticketId: input.ticketId,
      proposedBy: input.proposedBy,
      approvals: [],
      affectedOpenQuotes,
      protectedPaidOrders,
      ...(priorActive === undefined
        ? {}
        : {
            previousUnitAmountMinor: priorActive.unitAmountMinor,
            deltaUnitAmountMinor: input.proposal.unitAmountMinor - priorActive.unitAmountMinor,
          }),
      createdAt: nowIso,
      state: "draft",
    });
    this.#changes.set(id, change);
    return Object.freeze(structuredClone(change));
  }

  approvePrice(changeId: string, actorId: string): PriceChange {
    const current = this.#changes.get(changeId);
    if (current === undefined) throw new CommerceError("NOT_FOUND", "price change does not exist");
    if (current.state === "applied") throw new CommerceError("CONFLICT", "an applied price change cannot be approved again");
    if (actorId.trim() === "" || actorId === current.proposedBy || current.approvals.includes(actorId)) {
      throw new CommerceError("AUTHORIZATION", "price change approval must be independent and unique");
    }
    const approvals = [...current.approvals, actorId];
    const next: PriceChange = Object.freeze({
      ...current,
      approvals,
      state: approvals.length >= 2 ? ("approved" as const) : ("draft" as const),
    });
    this.#changes.set(changeId, next);
    return Object.freeze(structuredClone(next));
  }

  applyPrice(changeId: string, actorId: string): PriceChange {
    const current = this.#changes.get(changeId);
    if (current === undefined || current.state !== "approved") {
      throw new CommerceError("AUTHORIZATION", "price change lacks two-person approval");
    }
    if (actorId.trim() === "") {
      throw new CommerceError("VALIDATION", "price change release actor is required");
    }
    const priorActive = this.#latestActivePrice(current.proposal);
    const beforeSha256 = priorActive === undefined ? undefined : sha256(stableJson(priorActive));
    this.publishPrice(current.proposal);
    const next: PriceChange = Object.freeze({ ...current, state: "applied" as const });
    this.#changes.set(changeId, next);
    this.#audit.push({
      tenantId: current.proposal.tenantId,
      entry: Object.freeze({
        action: "price.apply",
        actorId,
        reason: current.reason,
        ticketId: current.ticketId,
        ...(beforeSha256 === undefined ? {} : { beforeSha256 }),
        afterSha256: sha256(stableJson(current.proposal)),
        occurredAt: this.now().toISOString(),
      }),
    });
    return Object.freeze(structuredClone(next));
  }

  audit(): readonly CatalogAuditEntry[] {
    return Object.freeze(structuredClone(this.#audit.map(({ entry }) => entry)));
  }

  exportTenantState(tenantId: string): CatalogPricingDurableState {
    if (tenantId.trim() === "") throw new CommerceError("VALIDATION", "tenantId is required");
    const freeTierUsageByBucket: Record<string, FreeTierDailyUsage> = {};
    for (const [bucket, usage] of this.#freeTierUsage.entries()) {
      if (ownsFreeTierBucket(tenantId, bucket)) {
        freeTierUsageByBucket[bucket] = structuredClone(usage);
      }
    }
    return structuredClone({
      skus: [...this.#skus.values()].filter((item) => item.tenantId === tenantId),
      prices: [...this.#prices.values()].filter((item) => item.tenantId === tenantId),
      promotions: [...this.#promotions.values()].filter((item) => item.tenantId === tenantId),
      quotes: [...this.#quotes.values()].filter((item) => item.tenantId === tenantId),
      changes: [...this.#changes.values()].filter((item) => item.proposal.tenantId === tenantId),
      paidOrderSnapshots: [...this.#paidOrderSnapshots.values()].filter((item) => item.tenantId === tenantId),
      freeTierUsageByBucket,
      audit: this.#audit.filter((event) => event.tenantId === tenantId).map(({ entry }) => entry),
    });
  }

  importTenantState(tenantId: string, snapshot: CatalogPricingDurableState | undefined): void {
    if (tenantId.trim() === "") throw new CommerceError("VALIDATION", "tenantId is required");
    const next = structuredClone(snapshot);
    const belongsToTenant = (item: { readonly tenantId: string }): boolean => item.tenantId === tenantId;
    if (next !== undefined && (
      !next.skus.every(belongsToTenant) ||
      !next.prices.every(belongsToTenant) ||
      !next.promotions.every(belongsToTenant) ||
      !next.quotes.every(belongsToTenant) ||
      !next.changes.every((item) => belongsToTenant(item.proposal)) ||
      !next.paidOrderSnapshots.every(belongsToTenant) ||
      !Object.keys(next.freeTierUsageByBucket).every((bucket) => ownsFreeTierBucket(tenantId, bucket))
    )) {
      throw new CommerceError("AUTHORIZATION", "cross-tenant catalog import forbidden");
    }
    removeEntries(this.#skus, belongsToTenant);
    removeEntries(this.#prices, belongsToTenant);
    removeEntries(this.#promotions, belongsToTenant);
    removeEntries(this.#quotes, belongsToTenant);
    removeEntries(this.#changes, (item) => belongsToTenant(item.proposal));
    removeEntries(this.#paidOrderSnapshots, belongsToTenant);
    removeEntries(this.#freeTierUsage, (_usage, bucket) => ownsFreeTierBucket(tenantId, bucket));
    for (let index = this.#audit.length - 1; index >= 0; index--) {
      if (this.#audit[index]?.tenantId === tenantId) this.#audit.splice(index, 1);
    }
    if (next === undefined) return;

    for (const item of next.skus) {
      this.#skus.set(`${item.tenantId}:${item.sku}:${item.version}`, Object.freeze(item));
    }
    for (const item of next.prices) {
      this.#prices.set(this.#priceKey(item), Object.freeze(item));
    }
    for (const item of next.promotions) {
      this.#promotions.set(item.id, Object.freeze(item));
    }
    for (const item of next.quotes) {
      this.#quotes.set(item.id, Object.freeze(item));
    }
    for (const item of next.changes) {
      this.#changes.set(item.id, Object.freeze(item));
    }
    for (const item of next.paidOrderSnapshots) {
      this.#paidOrderSnapshots.set(`${item.tenantId}:${item.orderId}`, Object.freeze(item));
    }
    for (const [bucket, usage] of Object.entries(next.freeTierUsageByBucket)) {
      this.#freeTierUsage.set(bucket, usage);
    }
    for (const entry of next.audit) {
      this.#audit.push({ tenantId, entry: Object.freeze(entry) });
    }
  }

  async persistToRepository(repository: CommerceFinanceRepository, tenantId: string): Promise<void> {
    const exported = this.exportTenantState(tenantId);
    const persistedCatalogs = this.#repositoryVersions(repository);
    const expectedDigest = persistedCatalogs.get(tenantId);
    const nextDigest = sha256(stableJson(exported));
    await repository.transaction(tenantId, (state) => {
      const persistedDigest = state.catalogState === undefined ? undefined : sha256(stableJson(state.catalogState));
      if (persistedDigest !== expectedDigest && persistedDigest !== nextDigest) {
        throw new CommerceError("CONFLICT", "catalog changed since it was loaded");
      }
      state.catalogState = exported;
    });
    persistedCatalogs.set(tenantId, nextDigest);
  }

  async hydrateFromRepository(repository: CommerceFinanceRepository, tenantId: string): Promise<void> {
    const loaded = await repository.read(tenantId, (state) => state.catalogState);
    this.importTenantState(tenantId, loaded);
    const persistedCatalogs = this.#repositoryVersions(repository);
    if (loaded === undefined) {
      persistedCatalogs.delete(tenantId);
    } else {
      persistedCatalogs.set(tenantId, sha256(stableJson(loaded)));
    }
  }

  #repositoryVersions(repository: CommerceFinanceRepository): Map<string, string> {
    let versions = this.#persistedCatalogs.get(repository);
    if (versions === undefined) {
      versions = new Map();
      this.#persistedCatalogs.set(repository, versions);
    }
    return versions;
  }

  #validatePriceCandidate(value: PriceVersion): void {
    assertNoDiscriminatorySignals(value.pricingDimensions, "price pricingDimensions");
    assertMoney(value.unitAmountMinor, "unit price");
    assertMoney(value.estimatedCostMinor, "estimated cost");
    if (
      value.id.trim() === "" ||
      value.tenantId.trim() === "" ||
      value.region.trim() === "" ||
      value.channel.trim() === "" ||
      !/^[A-Z]{3}$/u.test(value.currency) ||
      value.version < 1 ||
      !Number.isSafeInteger(value.version) ||
      value.taxBasisPoints < 0 ||
      value.taxBasisPoints > 10_000 ||
      !Number.isSafeInteger(value.taxBasisPoints) ||
      !strictUtc(value.activeFrom) ||
      (value.activeUntil !== undefined && (!strictUtc(value.activeUntil) || value.activeUntil <= value.activeFrom))
    ) {
      throw new CommerceError("VALIDATION", "price version is invalid");
    }
    const exp = currencyExponent(value.currency);
    if (value.currencyDecimals !== undefined && value.currencyDecimals !== exp) {
      throw new CommerceError(
        "VALIDATION",
        `CURRENCY_EXPONENT_MISMATCH: ${value.currency} requires ${exp} minor-unit decimals, received ${value.currencyDecimals}`,
      );
    }
    if (value.displayMajorAmount !== undefined) {
      const parsedMinor = parseMajorDisplayToMinor(value.displayMajorAmount, value.currency);
      if (parsedMinor !== value.unitAmountMinor) {
        throw new CommerceError(
          "VALIDATION",
          `CURRENCY_EXPONENT_MISMATCH: displayMajorAmount '${value.displayMajorAmount}' (${parsedMinor}) does not match unitAmountMinor (${value.unitAmountMinor}) for ${value.currency}`,
        );
      }
    }
    if (value.unitAmountMinor === 0) {
      this.#validateFreeTierPolicy(value.freeTierPolicy, value.estimatedCostMinor, `free SKU price '${value.id}'`);
    }
  }

  #validateFreeTierPolicy(
    policy: FreeTierPolicy | undefined,
    estimatedCostMinor: number,
    label: string,
  ): asserts policy is FreeTierPolicy {
    if (policy === undefined) {
      throw new CommerceError(
        "VALIDATION",
        `FREE_TIER_BUDGET_REQUIRED: ${label} must configure dailyBudgetCostMinor and actor/device abuse caps`,
      );
    }
    assertMoney(policy.dailyBudgetCostMinor, "dailyBudgetCostMinor");
    if (
      policy.dailyBudgetCostMinor < estimatedCostMinor ||
      !Number.isSafeInteger(policy.maxClaimsPerActorPerDay) ||
      policy.maxClaimsPerActorPerDay < 1 ||
      !Number.isSafeInteger(policy.maxClaimsPerDevicePerDay) ||
      policy.maxClaimsPerDevicePerDay < 1
    ) {
      throw new CommerceError(
        "VALIDATION",
        `FREE_TIER_BUDGET_INVALID: ${label} budget must cover at least one claim cost and enforce positive actor/device limits`,
      );
    }
  }

  #consumeFreeTierBudget(input: {
    readonly tenantId: string;
    readonly sku: string;
    readonly estimatedCostMinor: number;
    readonly policy: FreeTierPolicy | undefined;
    readonly actorId: string | undefined;
    readonly deviceId: string | undefined;
  }): void {
    this.#validateFreeTierPolicy(input.policy, input.estimatedCostMinor, `free quote for SKU '${input.sku}'`);
    if (
      input.actorId === undefined ||
      input.actorId.trim() === "" ||
      input.deviceId === undefined ||
      input.deviceId.trim() === ""
    ) {
      throw new CommerceError(
        "VALIDATION",
        "FREE_TIER_IDENTITY_REQUIRED: free entitlement quotes require authenticated actorId and deviceId for abuse limiting",
      );
    }
    const utcDay = this.now().toISOString().slice(0, 10);
    const bucketKey = `${input.tenantId}:${input.sku}:${utcDay}`;
    const current = this.#freeTierUsage.get(bucketKey) ?? {
      costSpentMinor: 0,
      actorClaims: {},
      deviceClaims: {},
    };
    const nextCost = current.costSpentMinor + input.estimatedCostMinor;
    if (nextCost > input.policy.dailyBudgetCostMinor) {
      throw new CommerceError(
        "RATE_LIMIT",
        `FREE_TIER_BUDGET_EXHAUSTED: daily cost budget (${input.policy.dailyBudgetCostMinor}) exceeded for SKU '${input.sku}'`,
      );
    }
    const actorCount = (current.actorClaims[input.actorId] ?? 0) + 1;
    if (actorCount > input.policy.maxClaimsPerActorPerDay) {
      throw new CommerceError(
        "RATE_LIMIT",
        `FREE_TIER_ACTOR_LIMIT_EXCEEDED: actor '${input.actorId}' exceeded ${input.policy.maxClaimsPerActorPerDay} daily free claims`,
      );
    }
    const deviceCount = (current.deviceClaims[input.deviceId] ?? 0) + 1;
    if (deviceCount > input.policy.maxClaimsPerDevicePerDay) {
      throw new CommerceError(
        "RATE_LIMIT",
        `FREE_TIER_DEVICE_LIMIT_EXCEEDED: device '${input.deviceId}' exceeded ${input.policy.maxClaimsPerDevicePerDay} daily free claims`,
      );
    }
    this.#freeTierUsage.set(bucketKey, {
      costSpentMinor: nextCost,
      actorClaims: { ...current.actorClaims, [input.actorId]: actorCount },
      deviceClaims: { ...current.deviceClaims, [input.deviceId]: deviceCount },
    });
  }

  #latestActivePrice(input: {
    readonly tenantId: string;
    readonly sku: string;
    readonly skuVersion: number;
    readonly region: string;
    readonly currency: string;
    readonly channel: string;
    readonly partnerAgreementId?: string;
  }): PriceVersion | undefined {
    const candidates = [...this.#prices.values()].filter(
      (item) =>
        item.tenantId === input.tenantId &&
        item.sku === input.sku &&
        item.skuVersion === input.skuVersion &&
        item.region === input.region &&
        item.currency === input.currency &&
        item.channel === input.channel &&
        item.partnerAgreementId === input.partnerAgreementId &&
        active(item, this.now()),
    );
    candidates.sort((a, b) => b.version - a.version);
    return candidates[0];
  }

  #requiredSku(tenantId: string, sku: string, version: number): SkuVersion {
    const value = this.#skus.get(`${tenantId}:${sku}:${version}`);
    if (value === undefined) {
      throw new CommerceError("NOT_FOUND", "active SKU version does not exist");
    }
    if (value.delistedAt !== undefined) {
      throw new CommerceError("NOT_FOUND", `SKU_DELISTED: SKU '${sku}' v${version} has been delisted`);
    }
    if (!active(value, this.now())) {
      throw new CommerceError("NOT_FOUND", "active SKU version does not exist");
    }
    return value;
  }

  #priceKey(value: PriceVersion): string {
    return [
      value.tenantId,
      value.id,
      value.sku,
      value.skuVersion,
      value.version,
      value.region,
      value.currency,
      value.channel,
      value.partnerAgreementId ?? "direct",
    ].join(":");
  }
}

function active(
  value: { startsAt?: string; endsAt?: string; activeFrom?: string; activeUntil?: string },
  now: Date,
): boolean {
  const start = value.startsAt ?? (value.activeFrom as string);
  const end = value.endsAt ?? value.activeUntil;
  return start <= now.toISOString() && (end === undefined || end > now.toISOString());
}
