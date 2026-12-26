import assert from "node:assert/strict";
import test from "node:test";
import {
  CatalogPricingService,
  CommerceError,
  InMemoryCommerceFinanceRepository,
  PRODUCT_KINDS,
  formatMinorToMajorDisplay,
  parseMajorDisplayToMinor,
  type EntitlementSnapshot,
} from "./index.js";

const BASE_TIME = "2026-08-29T09:00:00.000Z";
const LATER_TIME = "2026-08-29T09:05:00.000Z";

const BASE_ENTITLEMENT: EntitlementSnapshot = {
  ageNodes: 10,
  participants: 2,
  resolution: "4k",
  redoCount: 3,
  retentionDays: 90,
  exportAllowed: true,
  printAllowed: true,
  supportTier: "priority",
};

test("B25-R01/R02 Negative Case: 币种小数位错误 — enforces ISO-4217 0/2/3 currency decimal exponents across publish, quote, and checkout", () => {
  const catalog = new CatalogPricingService(() => new Date(BASE_TIME));
  for (const [idx, kind] of PRODUCT_KINDS.entries()) {
    catalog.publishSku({
      sku: `PACK_${idx}`,
      version: 1,
      tenantId: "tenant-b25",
      kind,
      title: `Package ${kind}`,
      activeFrom: BASE_TIME,
      entitlement: BASE_ENTITLEMENT,
    });
  }

  // JPY has 0 decimals; passing currencyDecimals=2 or fractional major string fails closed!
  assert.throws(
    () =>
      catalog.publishPrice({
        id: "jpy-bad-decimals",
        tenantId: "tenant-b25",
        sku: "PACK_0",
        skuVersion: 1,
        version: 1,
        region: "JP",
        currency: "JPY",
        currencyDecimals: 2,
        channel: "web",
        unitAmountMinor: 1500,
        estimatedCostMinor: 300,
        taxBasisPoints: 1000,
        activeFrom: BASE_TIME,
      }),
    (err) => err instanceof CommerceError && err.code === "VALIDATION" && /CURRENCY_EXPONENT_MISMATCH/.test(err.message),
  );

  assert.throws(
    () =>
      catalog.publishPrice({
        id: "jpy-bad-display",
        tenantId: "tenant-b25",
        sku: "PACK_0",
        skuVersion: 1,
        version: 1,
        region: "JP",
        currency: "JPY",
        displayMajorAmount: "15.00",
        channel: "web",
        unitAmountMinor: 1500,
        estimatedCostMinor: 300,
        taxBasisPoints: 1000,
        activeFrom: BASE_TIME,
      }),
    (err) => err instanceof CommerceError && /CURRENCY_EXPONENT_MISMATCH/.test(err.message),
  );

  // KWD has 3 decimals; passing 2-decimal display fails closed!
  assert.throws(
    () => parseMajorDisplayToMinor("12.50", "KWD"),
    (err) => err instanceof CommerceError && /CURRENCY_EXPONENT_MISMATCH/.test(err.message),
  );

  // Valid 0-decimal JPY, 2-decimal CNY, and 3-decimal KWD prices succeed with exact minor/major binding
  catalog.publishPrice({
    id: "jpy-valid",
    tenantId: "tenant-b25",
    sku: "PACK_0",
    skuVersion: 1,
    version: 1,
    region: "JP",
    currency: "JPY",
    currencyDecimals: 0,
    displayMajorAmount: "1500",
    channel: "web",
    unitAmountMinor: 1500,
    estimatedCostMinor: 300,
    taxBasisPoints: 1000,
    activeFrom: BASE_TIME,
  });
  catalog.publishPrice({
    id: "kwd-valid",
    tenantId: "tenant-b25",
    sku: "PACK_1",
    skuVersion: 1,
    version: 1,
    region: "KW",
    currency: "KWD",
    currencyDecimals: 3,
    displayMajorAmount: "12.500",
    channel: "partner_api",
    partnerAgreementId: "kw-partner-1",
    unitAmountMinor: 12_500,
    estimatedCostMinor: 2_000,
    taxBasisPoints: 0,
    activeFrom: BASE_TIME,
  });

  const jpyQuote = catalog.quote({
    tenantId: "tenant-b25",
    sku: "PACK_0",
    skuVersion: 1,
    priceVersion: 1,
    region: "JP",
    currency: "JPY",
    expectedCurrencyDecimals: 0,
    channel: "web",
    promotionIds: [],
    ttlSeconds: 600,
  });
  assert.equal(jpyQuote.currencyDecimals, 0);
  assert.equal(jpyQuote.totalMinor, 1650);
  assert.equal(jpyQuote.displayTotalMajor, "1650");

  const kwdQuote = catalog.quote({
    tenantId: "tenant-b25",
    sku: "PACK_1",
    skuVersion: 1,
    priceVersion: 1,
    region: "KW",
    currency: "KWD",
    expectedCurrencyDecimals: 3,
    channel: "partner_api",
    partnerAgreementId: "kw-partner-1",
    promotionIds: [],
    ttlSeconds: 600,
  });
  assert.equal(kwdQuote.currencyDecimals, 3);
  assert.equal(kwdQuote.displayTotalMajor, "12.500");
  assert.equal(formatMinorToMajorDisplay(9900, "CNY"), "99.00");
});

test("B25-R04 Negative Case: 优惠叠加变负价 — prevents negative prices, duplicate promo stacking, and cross-tenant promo leaks", () => {
  const catalog = new CatalogPricingService(() => new Date(BASE_TIME));
  catalog.publishSku({
    sku: "FAMILY_TIMELINE",
    version: 1,
    tenantId: "tenant-a",
    kind: "family_pack",
    title: "Family 0-100 Timeline",
    activeFrom: BASE_TIME,
    entitlement: BASE_ENTITLEMENT,
  });
  catalog.publishPrice({
    id: "price-fam-1",
    tenantId: "tenant-a",
    sku: "FAMILY_TIMELINE",
    skuVersion: 1,
    version: 1,
    region: "CN",
    currency: "CNY",
    channel: "miniapp",
    unitAmountMinor: 5_000,
    estimatedCostMinor: 900,
    taxBasisPoints: 600,
    activeFrom: BASE_TIME,
  });

  catalog.publishPromotion({
    id: "promo-coupon-3000",
    tenantId: "tenant-a",
    kind: "coupon",
    discountMinor: 3_000,
    stackingGroup: "cash-coupon",
    combinableWith: ["bundle"],
    startsAt: BASE_TIME,
    endsAt: "2026-09-29T09:00:00.000Z",
    maximumUses: 10,
    uses: 0,
  });
  catalog.publishPromotion({
    id: "promo-bundle-2500",
    tenantId: "tenant-a",
    kind: "bundle",
    discountMinor: 2_500,
    stackingGroup: "pack-bundle",
    combinableWith: ["coupon"],
    startsAt: BASE_TIME,
    endsAt: "2026-09-29T09:00:00.000Z",
    maximumUses: 10,
    uses: 0,
  });
  catalog.publishPromotion({
    id: "promo-tenant-b-secret",
    tenantId: "tenant-b",
    kind: "partner_contract",
    discountMinor: 1_000,
    stackingGroup: "partner",
    combinableWith: [],
    startsAt: BASE_TIME,
    endsAt: "2026-09-29T09:00:00.000Z",
    maximumUses: 10,
    uses: 0,
  });

  // 1. Mutually combinable promotions whose combined discount (5500) exceeds subtotal (5000) -> 优惠叠加变负价 rejected!
  assert.throws(
    () =>
      catalog.quote({
        tenantId: "tenant-a",
        sku: "FAMILY_TIMELINE",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "miniapp",
        promotionIds: ["promo-coupon-3000", "promo-bundle-2500"],
        ttlSeconds: 600,
      }),
    (err) => err instanceof CommerceError && err.code === "VALIDATION" && /NEGATIVE_PRICE_FORBIDDEN/.test(err.message),
  );

  // 2. Duplicate promotion ID in same quote fails closed
  assert.throws(
    () =>
      catalog.quote({
        tenantId: "tenant-a",
        sku: "FAMILY_TIMELINE",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "miniapp",
        promotionIds: ["promo-coupon-3000", "promo-coupon-3000"],
        ttlSeconds: 600,
      }),
    /duplicate promotion IDs/,
  );

  // 3. Cross-tenant promotion probe returns uniform unavailability message identical to non-existent promotion
  let crossTenantMessage = "";
  let unknownMessage = "";
  assert.throws(
    () =>
      catalog.quote({
        tenantId: "tenant-a",
        sku: "FAMILY_TIMELINE",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "miniapp",
        promotionIds: ["promo-tenant-b-secret"],
        ttlSeconds: 600,
      }),
    (err) => {
      crossTenantMessage = (err as Error).message;
      return err instanceof CommerceError && err.code === "AUTHORIZATION";
    },
  );
  assert.throws(
    () =>
      catalog.quote({
        tenantId: "tenant-a",
        sku: "FAMILY_TIMELINE",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "miniapp",
        promotionIds: ["non-existent-promo-id"],
        ttlSeconds: 600,
      }),
    (err) => {
      unknownMessage = (err as Error).message;
      return err instanceof CommerceError && err.code === "AUTHORIZATION";
    },
  );
  assert.equal(crossTenantMessage, unknownMessage);
});

test("B25-R03/R05 Negative Case: 商品下架但购物车仍存在 & display-vs-checkout price mismatch reconfirmation & paid-order snapshot immunity", async () => {
  let currentNow = BASE_TIME;
  const catalog = new CatalogPricingService(() => new Date(currentNow));
  const repository = new InMemoryCommerceFinanceRepository();

  catalog.publishSku({
    sku: "PRINT_BOOK_DELUXE",
    version: 1,
    tenantId: "tenant-c",
    kind: "print",
    title: "Deluxe Hardcover Life Time Book",
    activeFrom: BASE_TIME,
    entitlement: BASE_ENTITLEMENT,
  });
  catalog.publishSku({
    sku: "SEASONAL_GIFT_CODE",
    version: 1,
    tenantId: "tenant-c",
    kind: "gift_code",
    title: "Seasonal Gift Code",
    activeFrom: BASE_TIME,
    entitlement: BASE_ENTITLEMENT,
  });

  catalog.publishPrice({
    id: "print-v1",
    tenantId: "tenant-c",
    sku: "PRINT_BOOK_DELUXE",
    skuVersion: 1,
    version: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    unitAmountMinor: 20_000,
    estimatedCostMinor: 6_500,
    taxBasisPoints: 600,
    activeFrom: BASE_TIME,
  });
  catalog.publishPrice({
    id: "gift-v1",
    tenantId: "tenant-c",
    sku: "SEASONAL_GIFT_CODE",
    skuVersion: 1,
    version: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    unitAmountMinor: 8_000,
    estimatedCostMinor: 1_200,
    taxBasisPoints: 0,
    activeFrom: BASE_TIME,
  });

  const paidCustomerQuote = catalog.quote({
    tenantId: "tenant-c",
    sku: "PRINT_BOOK_DELUXE",
    skuVersion: 1,
    priceVersion: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 3600,
  });
  assert.equal(paidCustomerQuote.totalMinor, 21_200);

  // Lock paid Order-100 snapshot BEFORE any price changes or SKU delistings
  const lockedPaidOrder = catalog.lockPaidOrderSnapshot({
    tenantId: "tenant-c",
    orderId: "order-100",
    paymentId: "pay-100",
    quoteId: paidCustomerQuote.id,
  });
  assert.equal(lockedPaidOrder.totalMinor, 21_200);

  // Another user puts both PRINT_BOOK_DELUXE and SEASONAL_GIFT_CODE into their shopping cart
  const cartPrintQuoteV1 = catalog.quote({
    tenantId: "tenant-c",
    sku: "PRINT_BOOK_DELUXE",
    skuVersion: 1,
    priceVersion: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 3600,
  });
  const cartGiftQuote = catalog.quote({
    tenantId: "tenant-c",
    sku: "SEASONAL_GIFT_CODE",
    skuVersion: 1,
    priceVersion: 1,
    region: "CN",
    currency: "CNY",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 3600,
  });

  // 1. Delist SEASONAL_GIFT_CODE while it still sits in the user's cart -> 商品下架但购物车仍存在 fails closed!
  catalog.delistSku({
    tenantId: "tenant-c",
    sku: "SEASONAL_GIFT_CODE",
    skuVersion: 1,
    actorId: "catalog-admin-1",
    reason: "seasonal campaign ended",
    ticketId: "CAT-404",
  });
  assert.throws(
    () =>
      catalog.validateCartForCheckout({
        tenantId: "tenant-c",
        lines: [
          {
            cartLineId: "line-delisted",
            quoteId: cartGiftQuote.id,
            displayedTotalMinor: cartGiftQuote.totalMinor,
            displayedCurrency: "CNY",
          },
        ],
      }),
    (err) => err instanceof CommerceError && err.code === "NOT_FOUND" && /SKU_DELISTED/.test(err.message),
  );

  // 2. Propose, preview, two-person approve, and apply a price increase on PRINT_BOOK_DELUXE (20,000 -> 25,000)
  currentNow = LATER_TIME;
  const change = catalog.proposePrice({
    proposal: {
      id: "print-v2",
      tenantId: "tenant-c",
      sku: "PRINT_BOOK_DELUXE",
      skuVersion: 1,
      version: 2,
      region: "CN",
      currency: "CNY",
      channel: "web",
      unitAmountMinor: 25_000,
      estimatedCostMinor: 7_000,
      taxBasisPoints: 600,
      activeFrom: LATER_TIME,
    },
    proposedBy: "pricing-pm",
    reason: "paper supplier cost increase",
    ticketId: "PRICE-202",
  });
  assert.equal(change.previousUnitAmountMinor, 20_000);
  assert.equal(change.deltaUnitAmountMinor, 5_000);
  assert.equal(change.protectedPaidOrders, 1);
  assert.ok(change.affectedOpenQuotes >= 2);

  catalog.approvePrice(change.id, "finance-reviewer");
  catalog.approvePrice(change.id, "gm-reviewer");
  catalog.applyPrice(change.id, "release-manager");

  // 3. Stale cart displaying old v1 price (21,200) fails closed at checkout requiring fresh quote & explicit reconfirmation!
  assert.throws(
    () =>
      catalog.validateCartForCheckout({
        tenantId: "tenant-c",
        lines: [
          {
            cartLineId: "line-print",
            quoteId: cartPrintQuoteV1.id,
            displayedTotalMinor: 21_200,
            displayedCurrency: "CNY",
          },
        ],
      }),
    (err) =>
      err instanceof CommerceError &&
      err.code === "CONFLICT" &&
      /PRICE_MISMATCH_RECONFIRMATION_REQUIRED/.test(err.message),
  );

  // Customer receives fresh v2 quote (26,500) and explicitly reconfirms the new displayed price -> checkout succeeds!
  const freshPrintQuoteV2 = catalog.quote({
    tenantId: "tenant-c",
    sku: "PRINT_BOOK_DELUXE",
    skuVersion: 1,
    priceVersion: 2,
    region: "CN",
    currency: "CNY",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 1800,
  });
  assert.equal(freshPrintQuoteV2.totalMinor, 26_500);

  // Mismatched UI display vs fresh quote still fails closed
  assert.throws(
    () =>
      catalog.validateCartForCheckout({
        tenantId: "tenant-c",
        lines: [
          {
            cartLineId: "line-print",
            quoteId: freshPrintQuoteV2.id,
            displayedTotalMinor: 21_200,
            displayedCurrency: "CNY",
          },
        ],
      }),
    /PRICE_MISMATCH_RECONFIRMATION_REQUIRED/,
  );

  const validatedCart = catalog.validateCartForCheckout({
    tenantId: "tenant-c",
    lines: [
      {
        cartLineId: "line-print",
        quoteId: freshPrintQuoteV2.id,
        displayedTotalMinor: 26_500,
        displayedCurrency: "CNY",
        displayedMajorAmount: "265.00",
        reconfirmedQuoteSnapshotSha256: freshPrintQuoteV2.snapshotSha256,
      },
    ],
  });
  assert.equal(validatedCart.lines[0]?.reconfirmed, true);
  assert.equal(validatedCart.grandTotalMinorByCurrency.CNY, 26_500);

  // 4. Paid Order-100 remains 100% immune to the v2 price hike AND even subsequent SKU delisting!
  catalog.delistSku({
    tenantId: "tenant-c",
    sku: "PRINT_BOOK_DELUXE",
    skuVersion: 1,
    actorId: "catalog-admin-1",
    reason: "edition sunset",
    ticketId: "CAT-405",
  });
  await catalog.persistToRepository(repository, "tenant-c");

  const restartedCatalog = new CatalogPricingService(() => new Date(currentNow));
  await restartedCatalog.hydrateFromRepository(repository, "tenant-c");

  const persistedPaidSnapshot = restartedCatalog.paidOrderSnapshot("tenant-c", "order-100");
  assert.equal(persistedPaidSnapshot.totalMinor, 21_200);
  assert.equal(persistedPaidSnapshot.priceVersion, 1);
  assert.deepEqual(restartedCatalog.resolveGenerationEntitlement("tenant-c", "order-100"), BASE_ENTITLEMENT);
  assert.equal(restartedCatalog.audit().length, 3);
});

test("B25 deterministic constraints: forbids discriminatory biometric/health/demographic pricing and enforces free-tier daily budgets and abuse limits", () => {
  const catalog = new CatalogPricingService(() => new Date(BASE_TIME));
  catalog.publishSku({
    sku: "FREE_TRIAL_PREVIEW",
    version: 1,
    tenantId: "tenant-free",
    kind: "one_time_artwork",
    title: "Free Illustrative Trial",
    activeFrom: BASE_TIME,
    entitlement: { ...BASE_ENTITLEMENT, ageNodes: 3, resolution: "1080p", printAllowed: false },
  });

  // 1. Discriminatory pricing on face/health/race/gender/vulnerability is strictly forbidden
  assert.throws(
    () =>
      catalog.publishPrice({
        id: "discriminatory-price",
        tenantId: "tenant-free",
        sku: "FREE_TRIAL_PREVIEW",
        skuVersion: 1,
        version: 1,
        region: "US",
        currency: "USD",
        channel: "web",
        unitAmountMinor: 999,
        estimatedCostMinor: 100,
        taxBasisPoints: 0,
        activeFrom: BASE_TIME,
        pricingDimensions: { apparentAge: 62, healthSignal: "elevated" },
      }),
    (err) => err instanceof CommerceError && /DISCRIMINATORY_PRICING_FORBIDDEN/.test(err.message),
  );

  assert.throws(
    () =>
      catalog.publishPromotion({
        id: "discriminatory-promo",
        tenantId: "tenant-free",
        kind: "coupon",
        discountMinor: 200,
        stackingGroup: "seg",
        combinableWith: [],
        startsAt: BASE_TIME,
        endsAt: "2026-09-29T09:00:00.000Z",
        maximumUses: 5,
        uses: 0,
        eligibilityRules: { gender: "female", vulnerabilityFlag: true },
      }),
    (err) => err instanceof CommerceError && /DISCRIMINATORY_PRICING_FORBIDDEN/.test(err.message),
  );

  // 2. Free SKU price without budget/abuse policy is rejected
  assert.throws(
    () =>
      catalog.publishPrice({
        id: "unbounded-free-price",
        tenantId: "tenant-free",
        sku: "FREE_TRIAL_PREVIEW",
        skuVersion: 1,
        version: 1,
        region: "US",
        currency: "USD",
        channel: "web",
        unitAmountMinor: 0,
        estimatedCostMinor: 100,
        taxBasisPoints: 0,
        activeFrom: BASE_TIME,
      }),
    /FREE_TIER_BUDGET_REQUIRED/,
  );

  // 3. Bounded free SKU price enforces per-actor, per-device, and daily cost budget limits
  catalog.publishPrice({
    id: "bounded-free-price",
    tenantId: "tenant-free",
    sku: "FREE_TRIAL_PREVIEW",
    skuVersion: 1,
    version: 1,
    region: "US",
    currency: "USD",
    channel: "web",
    unitAmountMinor: 0,
    estimatedCostMinor: 100,
    taxBasisPoints: 0,
    activeFrom: BASE_TIME,
    freeTierPolicy: {
      dailyBudgetCostMinor: 200,
      maxClaimsPerActorPerDay: 1,
      maxClaimsPerDevicePerDay: 1,
    },
  });

  // Claim 1 succeeds (spent 100 / 200)
  const free1 = catalog.quote({
    tenantId: "tenant-free",
    sku: "FREE_TRIAL_PREVIEW",
    skuVersion: 1,
    priceVersion: 1,
    region: "US",
    currency: "USD",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 300,
    actorId: "user-1",
    deviceId: "dev-1",
  });
  assert.equal(free1.totalMinor, 0);

  // Same actor attempting second claim -> RATE_LIMIT
  assert.throws(
    () =>
      catalog.quote({
        tenantId: "tenant-free",
        sku: "FREE_TRIAL_PREVIEW",
        skuVersion: 1,
        priceVersion: 1,
        region: "US",
        currency: "USD",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 300,
        actorId: "user-1",
        deviceId: "dev-2",
      }),
    (err) => err instanceof CommerceError && err.code === "RATE_LIMIT" && /FREE_TIER_ACTOR_LIMIT_EXCEEDED/.test(err.message),
  );

  // New actor sharing same device -> RATE_LIMIT
  assert.throws(
    () =>
      catalog.quote({
        tenantId: "tenant-free",
        sku: "FREE_TRIAL_PREVIEW",
        skuVersion: 1,
        priceVersion: 1,
        region: "US",
        currency: "USD",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 300,
        actorId: "user-2",
        deviceId: "dev-1",
      }),
    (err) => err instanceof CommerceError && err.code === "RATE_LIMIT" && /FREE_TIER_DEVICE_LIMIT_EXCEEDED/.test(err.message),
  );

  // Claim 2 by distinct actor + device succeeds (spent 200 / 200)
  catalog.quote({
    tenantId: "tenant-free",
    sku: "FREE_TRIAL_PREVIEW",
    skuVersion: 1,
    priceVersion: 1,
    region: "US",
    currency: "USD",
    channel: "web",
    promotionIds: [],
    ttlSeconds: 300,
    actorId: "user-2",
    deviceId: "dev-2",
  });

  // Claim 3 exceeds dailyBudgetCostMinor (300 > 200) -> RATE_LIMIT
  assert.throws(
    () =>
      catalog.quote({
        tenantId: "tenant-free",
        sku: "FREE_TRIAL_PREVIEW",
        skuVersion: 1,
        priceVersion: 1,
        region: "US",
        currency: "USD",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 300,
        actorId: "user-3",
        deviceId: "dev-3",
      }),
    (err) => err instanceof CommerceError && err.code === "RATE_LIMIT" && /FREE_TIER_BUDGET_EXHAUSTED/.test(err.message),
  );
});
