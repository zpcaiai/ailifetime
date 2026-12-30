import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  CatalogPricingService,
  SubscriptionCreditGiftService,
  hmac as commerceHmac,
  sha256 as commerceSha256,
  stableJson,
} from "@ltm/commerce-platform";
import {
  PostgresLifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  B10_EXPORTS_COLLECTION,
  B10_SHARES_COLLECTION,
} from "../dist/b10-export-share-service.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";
import {
  ProductionDomainRuntime,
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const WEBHOOK_SECRET = "b28-pg17-http-webhook-and-gift-pepper-secret-0123456789!";

const TOKENS = {
  adminA: "b28-pg-admin-a-0000000001",
  buyerAlice: "b28-pg-buyer-alice-000002",
  buyerBob: "b28-pg-buyer-bob-00000003",
  buyerCarol: "b28-pg-buyer-carol-000004",
  partnerStudio1: "b28-pg-partner-s1-0000005",
  partnerStudio2: "b28-pg-partner-s2-0000006",
  anonGuest: "b28-pg-anon-guest-0000007",
  tenantBAdmin: "b28-pg-tenant-b-admin-008",
  tenantBBuyer: "b28-pg-tenant-b-buyer-009",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B28 PostgreSQL 17 FORCE RLS + Live HTTP E2E: B28-R01..R05, Constraints 1..3, Negative Cases 1..3 (Duplicate Completion Dedup, Forwarded Download Link Block, Partial Node Failure With Video Truthfulness & Pro-Rata B27 Credits), Post-Refund B10 Share Cascade Revocation, Partner & Cross-Tenant RLS Isolation, Collection/Outbox Fencing, Legacy /v1/capabilities/B28, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B28 PostgreSQL 17 HTTP verification",
    );

    let currentMs = Date.parse("2027-01-08T09:00:00.000Z");
    const clock = () => new Date(currentMs);

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const trustedEvidenceKey = {
      keyId: `b28-pg17-key-${randomUUID().slice(0, 8)}`,
      issuer: "identity-verifier",
      provider: "identity-registry",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
      allowedScopes: ["identity.*"],
      allowedEnvironments: ["sandbox"],
    };

    const connectCoreRuntime = (appName) =>
      PostgresLifeTimeMachineRuntime.connect({
        connectionString,
        poolMax: 16,
        connectionTimeoutMs: 30_000,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        trustedEvidenceKeys: [trustedEvidenceKey],
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
        clock: { now: clock },
      });

    let commercePool = new Pool({
      connectionString,
      max: 8,
      application_name: "ltm-b28-pg17-commerce-primary",
    });
    let domainRuntime = ProductionDomainRuntime.fromPool(commercePool, { ownsPool: false });
    let runtime = await connectCoreRuntime("ltm-b28-pg17-core-primary");
    const registry = createCapabilityRegistry();
    const b28LegacyPerm = registry.get("B28").permission;

    const tenantA = `tenant-b28-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b28-b-${randomUUID().slice(0, 12)}`;

    let providerIntentSeq = 0;
    let providerRefundSeq = 0;
    const paymentAdapter = {
      async createTokenizedIntent() {
        providerIntentSeq += 1;
        return { providerIntentId: `pi_b28_pg_${providerIntentSeq}_${randomUUID().slice(0, 8)}` };
      },
      async refund(input) {
        providerRefundSeq += 1;
        return {
          providerRefundId: `re_b28_pg_${providerRefundSeq}_${randomUUID().slice(0, 8)}`,
          receiptSha256: commerceSha256(stableJson(input)),
        };
      },
    };

    const buildAuthenticator = () => {
      const stepUpExpIso = new Date(clock().getTime() + 10 * 60_000).toISOString();
      return new StaticTokenAuthenticator([
        {
          token: TOKENS.adminA,
          actorId: "b28-ops-admin-a",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["platform_admin", "finance_operator", "support_agent"],
          permissions: [
            "*",
            "commerce.catalog.manage",
            "record:create",
            "record:read",
            "record:write",
            "outbox:read",
            b28LegacyPerm,
          ],
          allowedPurposes: [
            "commerce",
            "customer_support",
            "finance_operations",
            "product_operation",
            "age_transformation",
            "sharing",
          ],
          stepUp: true,
          stepUpExpiresAt: stepUpExpIso,
        },
        {
          token: TOKENS.buyerAlice,
          actorId: "buyer-alice-a",
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer"],
          permissions: [
            "record:create",
            "record:read",
            "consent:grant",
            "consent:grant:self",
            "consent:withdraw",
            "outbox:read",
          ],
          allowedPurposes: ["commerce", "product_operation", "marketing"],
        },
        {
          token: TOKENS.buyerBob,
          actorId: "buyer-bob-a",
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer"],
          permissions: ["record:read", "consent:grant", "consent:grant:self"],
          allowedPurposes: ["commerce"],
        },
        {
          token: TOKENS.buyerCarol,
          actorId: "buyer-carol-a",
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer"],
          permissions: ["record:read", "consent:grant", "consent:grant:self"],
          allowedPurposes: ["commerce"],
        },
        {
          token: TOKENS.partnerStudio1,
          actorId: "partner-alpha-op-1",
          tenantId: tenantA,
          identityKind: "partner_employee",
          roles: ["partner_admin"],
          partnerId: "studio_alpha",
          permissions: ["record:read"],
          allowedPurposes: ["commerce", "partner_control"],
        },
        {
          token: TOKENS.partnerStudio2,
          actorId: "partner-beta-op-2",
          tenantId: tenantA,
          identityKind: "partner_employee",
          roles: ["partner_admin"],
          partnerId: "studio_beta",
          permissions: ["record:read"],
          allowedPurposes: ["commerce", "partner_control"],
        },
        {
          token: TOKENS.anonGuest,
          actorId: "guest-b28-1",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          permissions: [],
          allowedPurposes: ["commerce"],
        },
        {
          token: TOKENS.tenantBAdmin,
          actorId: "b28-ops-admin-b",
          tenantId: tenantB,
          identityKind: "platform_operations",
          roles: ["platform_admin", "finance_operator"],
          permissions: ["*"],
          allowedPurposes: ["commerce", "finance_operations"],
          stepUp: true,
          stepUpExpiresAt: stepUpExpIso,
        },
        {
          token: TOKENS.tenantBBuyer,
          actorId: "buyer-dave-b",
          tenantId: tenantB,
          identityKind: "consumer",
          roles: ["consumer"],
          permissions: ["record:read"],
          allowedPurposes: ["commerce"],
        },
      ]);
    };

    const startServer = async (rt, domRt, appEnvironment = "test") => {
      const srv = createApiServer({
        runtime: rt,
        authenticator: buildAuthenticator(),
        capabilityRegistry: registry,
        domainRuntime: domRt,
        paymentAdapter,
        paymentWebhookSecret: WEBHOOK_SECRET,
        staticDirectory: null,
        allowSandboxStepUpHeader: appEnvironment !== "production",
        ...(appEnvironment === "production" ? { metricsTokenSha256: "a".repeat(64) } : {}),
        appEnvironment,
        clock,
      });
      srv.listen(0, "127.0.0.1");
      await once(srv, "listening");
      return {
        server: srv,
        baseUrl: `http://127.0.0.1:${srv.address().port}`,
      };
    };

    let active = await startServer(runtime, domainRuntime, "test");

    t.after(async () => {
      await new Promise((resolve) => active.server.close(() => resolve()));
      await runtime.close();
      await commercePool.end();
    });

    async function callApi(
      method,
      path,
      {
        token,
        body,
        rawBody,
        purpose = "commerce",
        idempotencyKey,
        baseUrl = active.baseUrl,
        extraHeaders = {},
      } = {},
    ) {
      const headers = { ...extraHeaders };
      if (token !== undefined) {
        headers.authorization = `Bearer ${token}`;
        if (purpose !== null) {
          headers["x-purpose"] = purpose;
        }
      }
      if (method === "POST") {
        headers["content-type"] = "application/json";
        if (idempotencyKey !== null) {
          headers["idempotency-key"] = idempotencyKey ?? `idem-b28-${randomUUID()}`;
        }
      }
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        body: rawBody ?? (body === undefined ? undefined : JSON.stringify(body)),
      });
      const text = await res.text();
      return {
        status: res.status,
        headers: res.headers,
        text,
        json: text ? JSON.parse(text) : null,
      };
    }

    async function registerAndConsentParticipant(rt, tenantId, actorId) {
      const evExpiresAt = new Date(clock().getTime() + 14 * 24 * 3600_000).toISOString();
      const mutation = {
        operation: "participant.register",
        tenantId,
        participantId: actorId,
        ownerActorId: actorId,
        minorStatus: "adult",
        expiresAt: evExpiresAt,
        expectedVersion: null,
      };
      const evidenceId = `ev-b28-pg-${actorId}-${randomUUID().slice(0, 8)}`;
      const ev = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId,
          tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(mutation),
          artifactSha256: sha256Of(mutation),
          issuedAt: clock().toISOString(),
          expiresAt: evExpiresAt,
          nonce: `nonce-${evidenceId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privatePem,
      );
      const sysIdentity = {
        actorId: "b28-pg-identity-seeder",
        tenantId,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        guardianVerified: true,
        permissions: ["*"],
        purpose: "age_transformation",
        requestId: `req-${evidenceId}`,
        operationId: `op-ev-${evidenceId}`,
        stepUp: true,
      };
      await rt.registerExternalEvidence(sysIdentity, {
        evidence: ev,
        idempotencyKey: `idem-ev-${evidenceId}`,
      });
      await rt.registerParticipant(
        { ...sysIdentity, operationId: `op-part-${evidenceId}` },
        {
          participantId: actorId,
          ownerActorId: actorId,
          minorStatus: "adult",
          expiresAt: evExpiresAt,
          expectedVersion: null,
          evidenceId,
          idempotencyKey: `idem-part-${evidenceId}`,
        },
      );
      return rt.grantConsent(
        {
          actorId,
          tenantId,
          identityKind: "consumer",
          roles: ["consumer"],
          permissions: ["consent:grant", "consent:grant:self"],
          purpose: "age_transformation",
          requestId: `req-consent-${actorId}`,
        },
        {
          participantId: actorId,
          grantorCapacity: "self",
          purpose: "age_transformation",
          scope: {
            resource: `media.asset:b28-${actorId}`,
            actions: ["ingest", "transform", "share"],
          },
          policyVersion: "privacy-v1",
          evidenceHash: sha256Of(`consent:${tenantId}:${actorId}`),
          idempotencyKey: `idem-consent-${actorId}-${randomUUID().slice(0, 8)}`,
        },
      );
    }

    // =========================================================================
    // 1. Pre-Route Auth, Anonymous Guest, Wrong Purpose, Query & Production Fault Guard
    // =========================================================================
    const unauthRes = await callApi("GET", "/v1/commerce/b28/policy");
    assert.equal(unauthRes.status, 401);

    const anonRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.anonGuest,
      body: { invalidFieldShouldNeverBeParsed: true },
    });
    assert.equal(anonRes.status, 403);

    const wrongPurposeRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.buyerAlice,
      purpose: "marketing",
      body: { invalidFieldShouldNeverBeParsed: true },
    });
    assert.equal(wrongPurposeRes.status, 400);
    assert.equal(wrongPurposeRes.json.error.code, "PURPOSE_REQUIRED");

    // Consumer attempting privileged workflow route fails with 403 BEFORE body parsing
    const unprivWorkflowRes = await callApi("POST", "/v1/commerce/b28/orders/ord_any/workflow", {
      token: TOKENS.buyerAlice,
      body: { unknownKeyShouldNotTrigger422: 123 },
    });
    assert.equal(unprivWorkflowRes.status, 403);

    // P2-1: Consumer probing /lifecycle 'refund' on nonexistent order receives 403 AUTH_FORBIDDEN (never 404 existence oracle!)
    const unprivLifecycleProbeRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_nonexistent_probe_999/lifecycle",
      {
        token: TOKENS.buyerAlice,
        body: { action: "refund", reason: "Probe order existence" },
      },
    );
    assert.equal(unprivLifecycleProbeRes.status, 403);
    assert.equal(unprivLifecycleProbeRes.json.error.code, "AUTH_FORBIDDEN");

    const badQueryRes = await callApi("GET", "/v1/commerce/b28/policy?debug=1", {
      token: TOKENS.buyerAlice,
    });
    assert.equal(badQueryRes.status, 422);

    const policyRes = await callApi("GET", "/v1/commerce/b28/policy", {
      token: TOKENS.buyerAlice,
    });
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.headers.get("cache-control"), "private, no-store, must-revalidate");
    assert.equal(policyRes.json.data.batchId, "B28");
    assert.equal(policyRes.json.data.forwardedLinkAccountTransferForbidden, true);

    // Production appEnvironment blocks simulate-storage-fault
    const prodSrv = await startServer(runtime, domainRuntime, "production");
    try {
      const prodFaultRes = await callApi(
        "POST",
        "/v1/commerce/b28/orders/ord_x/deliverables/ast_x/simulate-storage-fault",
        {
          token: TOKENS.adminA,
          baseUrl: prodSrv.baseUrl,
          body: { faultMode: "corrupt_checksum_once" },
        },
      );
      assert.equal(prodFaultRes.status, 403);
      assert.equal(
        prodFaultRes.json.error.details.reasonCode,
        "TEST_FAULT_INJECTION_FORBIDDEN_IN_PRODUCTION",
      );
    } finally {
      await new Promise((resolve) => prodSrv.server.close(() => resolve()));
    }

    // =========================================================================
    // 2. Live B25 SKU/Price/Quote + B26 Tokenized Payment & Signed Webhook in PostgreSQL 17
    // =========================================================================
    const commerceRepoA = domainRuntime.forTenant(tenantA).commerce;
    const seedCatalog = new CatalogPricingService(clock);
    await seedCatalog.hydrateFromRepository(commerceRepoA, tenantA);
    seedCatalog.publishSku({
      sku: "SKU_B28_PG_4K_CINEMA",
      version: 1,
      tenantId: tenantA,
      kind: "video",
      title: "4K 10-Node Family Timeline + Companion Video",
      activeFrom: "2027-01-01T00:00:00.000Z",
      entitlement: {
        ageNodes: 10,
        participants: 2,
        resolution: "4k",
        redoCount: 1,
        retentionDays: 90,
        exportAllowed: true,
        printAllowed: true,
        supportTier: "priority",
      },
    });
    seedCatalog.publishPrice({
      id: "price:SKU_B28_PG_4K_CINEMA:v1",
      tenantId: tenantA,
      sku: "SKU_B28_PG_4K_CINEMA",
      skuVersion: 1,
      version: 1,
      region: "CN",
      currency: "CNY",
      channel: "web",
      unitAmountMinor: 12_000,
      estimatedCostMinor: 900,
      taxBasisPoints: 0,
      activeFrom: "2027-01-01T00:00:00.000Z",
    });
    await seedCatalog.persistToRepository(commerceRepoA, tenantA);

    const quoteAliceRes = await callApi("POST", "/v1/commerce/quotes", {
      token: TOKENS.buyerAlice,
      body: {
        sku: "SKU_B28_PG_4K_CINEMA",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 3600,
      },
    });
    assert.equal(quoteAliceRes.status, 201);
    const quoteAlice = quoteAliceRes.json.data;

    // Create B26 payment intent + deliver signed provider webhook -> authoritative 'paid' in PG17
    const payCreateRes = await callApi("POST", "/v1/commerce/payments/intents", {
      token: TOKENS.buyerAlice,
      idempotencyKey: "idem-b28-pg-pay-intent-alice-1",
      body: {
        quoteId: quoteAlice.id,
        providerPaymentToken: "tok_stripe_sandbox_alice_001",
      },
    });
    assert.equal(payCreateRes.status, 201);
    const alicePaymentIntent = payCreateRes.json.data.intent;

    // Create a second UNPAID payment intent to test Constraint 2 rejection
    const unpaidCreateRes = await callApi("POST", "/v1/commerce/payments/intents", {
      token: TOKENS.buyerAlice,
      idempotencyKey: "idem-b28-pg-pay-intent-unpaid-1",
      body: {
        quoteId: quoteAlice.id,
        providerPaymentToken: "tok_stripe_sandbox_unpaid_001",
      },
    });
    assert.equal(unpaidCreateRes.status, 201);
    const unpaidPaymentIntent = unpaidCreateRes.json.data.intent;

    const paidEvent = {
      tenantId: tenantA,
      eventId: `evt_wh_b28_pg_${randomUUID()}`,
      providerIntentId: alicePaymentIntent.providerIntentId,
      sequence: 1,
      type: "paid",
      occurredAt: clock().toISOString(),
      amountMinor: 12_000,
    };
    const webhookPayload = stableJson(paidEvent);
    const whSig = commerceHmac(WEBHOOK_SECRET, webhookPayload);
    const whRes = await callApi("POST", "/v1/commerce/payments/webhooks", {
      rawBody: webhookPayload,
      idempotencyKey: null,
      extraHeaders: { "x-ltm-webhook-signature": whSig },
    });
    assert.equal(whRes.status, 200);
    assert.equal(whRes.json.data.state, "paid");

    // =========================================================================
    // 3. B28-R01 & B28-R03: Create Order Before Consent -> 'awaiting-consent', Idempotent Replay,
    //    Constraint 2 Unpaid Payment Reject, Live B26 Settlement + B04 Consent -> 'paid'
    // =========================================================================
    const createIdem = "idem-b28-pg-alice-create-1";
    const ordCreateRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.buyerAlice,
      idempotencyKey: createIdem,
      body: {
        orderId: "ord_b28_pg_alice_1",
        jurisdictionRegion: "CN",
        items: [
          {
            itemId: "item_cinema_1",
            quoteId: quoteAlice.id,
            templateId: "tpl_4k_milestone_10",
            templateVersion: "v3",
            participantIds: ["buyer-alice-a"],
            companionVideoRequired: true,
          },
        ],
      },
    });
    assert.equal(ordCreateRes.status, 201);
    assert.equal(ordCreateRes.json.data.order.state, "awaiting-consent");
    assert.equal(ordCreateRes.json.data.order.totalMinor, 12_000);
    assert.equal(
      ordCreateRes.json.data.order.items[0].quoteSnapshotSha256,
      quoteAlice.snapshotSha256,
    );

    // Idempotent replay returns 200 + replayed: true; conflicting payload with same key returns 409
    const ordReplayRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.buyerAlice,
      idempotencyKey: createIdem,
      body: {
        orderId: "ord_b28_pg_alice_1",
        jurisdictionRegion: "CN",
        items: [
          {
            itemId: "item_cinema_1",
            quoteId: quoteAlice.id,
            templateId: "tpl_4k_milestone_10",
            templateVersion: "v3",
            participantIds: ["buyer-alice-a"],
            companionVideoRequired: true,
          },
        ],
      },
    });
    assert.equal(ordReplayRes.status, 200);
    assert.equal(ordReplayRes.json.data.replayed, true);

    const ordConflictRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.buyerAlice,
      idempotencyKey: createIdem,
      body: {
        orderId: "ord_b28_pg_alice_different",
        jurisdictionRegion: "CN",
        items: [
          {
            itemId: "item_cinema_1",
            quoteId: quoteAlice.id,
            participantIds: ["buyer-alice-a"],
          },
        ],
      },
    });
    assert.equal(ordConflictRes.status, 409);

    // Missing consent fails closed on verify-consent
    const missingConsentRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/verify-consent",
      {
        token: TOKENS.buyerAlice,
        body: {},
      },
    );
    assert.equal(missingConsentRes.status, 409);
    assert.equal(missingConsentRes.json.error.code, "CONSENT_REQUIRED");

    // Constraint 2: Unpaid B26 payment cannot advance order!
    const unpaidSettleRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/settle",
      {
        token: TOKENS.buyerAlice,
        body: {
          settlementKind: "b26_payment",
          paymentId: unpaidPaymentIntent.id,
          paymentIdempotencyKey: "idem-b28-pg-pay-intent-unpaid-1",
        },
      },
    );
    assert.equal(unpaidSettleRes.status, 409);
    assert.equal(
      unpaidSettleRes.json.error.details.reasonCode,
      "AUTHORITATIVE_PAYMENT_NOT_CAPTURED",
    );

    // Settle with authoritative 'paid' B26 payment while still awaiting consent
    const settlePaidRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/settle",
      {
        token: TOKENS.buyerAlice,
        body: {
          settlementKind: "b26_payment",
          paymentId: alicePaymentIntent.id,
          paymentIdempotencyKey: "idem-b28-pg-pay-intent-alice-1",
        },
      },
    );
    assert.equal(settlePaidRes.status, 200);
    assert.equal(settlePaidRes.json.data.order.state, "awaiting-consent");
    assert.equal(settlePaidRes.json.data.order.settlementVerified, true);

    // P0-2: Attempting to double-spend the same B26 paymentId on another order fails closed with 409!
    const aliceDupOrderRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.buyerAlice,
      body: {
        orderId: "ord_b28_pg_alice_double_spend",
        jurisdictionRegion: "CN",
        items: [
          {
            itemId: "item_ds_1",
            quoteId: quoteAlice.id,
            participantIds: ["buyer-alice-a"],
            companionVideoRequired: true,
          },
        ],
      },
    });
    assert.equal(aliceDupOrderRes.status, 201);
    const doubleSpendSettleRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_double_spend/settle",
      {
        token: TOKENS.buyerAlice,
        body: {
          settlementKind: "b26_payment",
          paymentId: alicePaymentIntent.id,
          paymentIdempotencyKey: "idem-b28-pg-pay-intent-alice-1",
        },
      },
    );
    assert.equal(doubleSpendSettleRes.status, 409);
    assert.equal(
      doubleSpendSettleRes.json.error.details.reasonCode,
      "PAYMENT_ALREADY_BOUND_TO_ANOTHER_ORDER",
    );

    // N2: Bob (same tenant) creates an order and tries to claim Alice's paid payment without the secret intent key
    const bobOrdRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.buyerBob,
      body: {
        orderId: "ord_b28_pg_bob_steal",
        items: [
          { itemId: "item_bs_1", quoteId: quoteAlice.id, participantIds: ["buyer-bob-a"] },
        ],
      },
    });
    assert.equal(bobOrdRes.status, 201);
    for (const proof of [{}, { paymentIdempotencyKey: "totally-guessed-key-1" }]) {
      const stealRes = await callApi(
        "POST",
        "/v1/commerce/b28/orders/ord_b28_pg_bob_steal/settle",
        {
          token: TOKENS.buyerBob,
          body: { settlementKind: "b26_payment", paymentId: alicePaymentIntent.id, ...proof },
        },
      );
      assert.equal(stealRes.status, 403);
      assert.equal(stealRes.json.error.details.reasonCode, "PAYMENT_OWNERSHIP_PROOF_REQUIRED");
    }

    // N6: settle on a nonexistent order is 403 (never a 404 existence oracle) for a buyer
    const settleProbeRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_nonexistent_settle_probe/settle",
      { token: TOKENS.buyerBob, body: { settlementKind: "b27_credits" } },
    );
    assert.equal(settleProbeRes.status, 403);

    // N1: a partner-scoped caller cannot create an order on behalf of another buyer
    const partnerOnBehalfRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.partnerStudio1,
      body: {
        orderId: "ord_partner_on_behalf",
        buyerActorId: "buyer-alice-a",
        items: [{ itemId: "it1", quoteId: quoteAlice.id, participantIds: ["buyer-alice-a"] }],
      },
    });
    assert.equal(partnerOnBehalfRes.status, 403);
    assert.equal(partnerOnBehalfRes.json.error.details.reasonCode, "ON_BEHALF_BUYER_FORBIDDEN");

    // Grant live B04 consent in PG17 -> verify-consent advances awaiting-consent -> paid!
    await registerAndConsentParticipant(runtime, tenantA, "buyer-alice-a");
    const consentOkRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/verify-consent",
      {
        token: TOKENS.buyerAlice,
        body: {},
      },
    );
    assert.equal(consentOkRes.status, 200);
    assert.equal(consentOkRes.json.data.order.state, "paid");
    assert.equal(consentOkRes.json.data.order.consentVerified, true);

    // =========================================================================
    // 4. Live B09 Workflow + B10 Export/Share Linkage, Negative Case 1 (Duplicate Completion Dedup),
    //    B28-R02 Signed Download, Constraint 1 Storage Redaction, Negative Case 2 Forwarded Link Block,
    //    B28-R05 Receipt/License Dossier, and Constraint 3 Two-Person Post-Refund Cascade Revocation
    // =========================================================================
    const sysAge = {
      actorId: "b28-pg-job-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      permissions: ["*"],
      purpose: "age_transformation",
      requestId: "req-b28-seed-job-1",
      stepUp: true,
    };
    const sysShare = { ...sysAge, purpose: "sharing" };
    const nodes10 = Array.from({ length: 10 }, (_, idx) => ({
      nodeId: `node_${idx + 1}`,
      targetAge: (idx + 1) * 8,
      status: "completed",
      attempts: 1,
      delivered: true,
    }));
    await runtime.createRecord(sysAge, {
      collection: GENERATION_JOBS_COLLECTION,
      id: "job_b09_pg_alice_1",
      processingPurpose: "age_transformation",
      ownerActorId: "buyer-alice-a",
      participantIds: [],
      data: {
        job: {
          id: "job_b09_pg_alice_1",
          ownerActorId: "buyer-alice-a",
          videoJobId: "vid_b16_pg_1",
          state: "ready",
          nodes: nodes10,
        },
      },
      idempotencyKey: "idem-seed-b09-pg-alice-1",
    });
    await runtime.createRecord(sysShare, {
      collection: B10_EXPORTS_COLLECTION,
      id: "exp_b10_pg_alice_1",
      processingPurpose: "sharing",
      ownerActorId: "buyer-alice-a",
      participantIds: [],
      data: { exportId: "exp_b10_pg_alice_1", status: "active" },
      idempotencyKey: "idem-seed-b10-exp-alice-1",
    });
    await runtime.createRecord(sysShare, {
      collection: B10_SHARES_COLLECTION,
      id: "shr_b10_pg_alice_1",
      processingPurpose: "sharing",
      ownerActorId: "buyer-alice-a",
      participantIds: [],
      data: { shareId: "shr_b10_pg_alice_1", status: "active", revokedAt: null },
      idempotencyKey: "idem-seed-b10-shr-alice-1",
    });

    const foreignVideoRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/workflow",
      {
        token: TOKENS.adminA,
        body: {
          eventId: "ev_pg_wf_foreign_video",
          phase: "started",
          itemId: "item_cinema_1",
          generationJobId: "job_b09_pg_alice_1",
          videoJobId: "vid_someone_elses",
        },
      },
    );
    assert.equal(foreignVideoRes.status, 403);
    assert.equal(
      foreignVideoRes.json.error.details.reasonCode,
      "CROSS_OWNER_VIDEO_JOB_LINK_FORBIDDEN",
    );

    const wfStartRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/workflow",
      {
        token: TOKENS.adminA,
        body: {
          eventId: "ev_pg_wf_start_1",
          phase: "started",
          itemId: "item_cinema_1",
          generationJobId: "job_b09_pg_alice_1",
          videoJobId: "vid_b16_pg_1",
        },
      },
    );
    assert.equal(wfStartRes.status, 200);
    assert.equal(wfStartRes.json.data.order.state, "processing");

    // P1-1: Linking another user's B10 exportId or shareId onto Alice's order fails closed with 403!
    await runtime.createRecord(sysShare, {
      collection: B10_EXPORTS_COLLECTION,
      id: "exp_b10_pg_bob_1",
      processingPurpose: "sharing",
      ownerActorId: "buyer-bob-a",
      participantIds: [],
      data: { exportId: "exp_b10_pg_bob_1", status: "active" },
      idempotencyKey: "idem-seed-b10-exp-bob-1",
    });
    await runtime.createRecord(sysShare, {
      collection: B10_SHARES_COLLECTION,
      id: "shr_b10_pg_bob_1",
      processingPurpose: "sharing",
      ownerActorId: "buyer-bob-a",
      participantIds: [],
      data: { shareId: "shr_b10_pg_bob_1", status: "active", revokedAt: null },
      idempotencyKey: "idem-seed-b10-shr-bob-1",
    });
    const crossOwnerExpRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/workflow",
      {
        token: TOKENS.adminA,
        body: {
          eventId: "ev_pg_wf_cross_exp",
          phase: "outcome",
          itemId: "item_cinema_1",
          generationJobId: "job_b09_pg_alice_1",
          companionVideoDelivered: true,
          exportId: "exp_b10_pg_bob_1",
        },
      },
    );
    assert.equal(crossOwnerExpRes.status, 403);
    assert.equal(
      crossOwnerExpRes.json.error.details.reasonCode,
      "CROSS_OWNER_B10_EXPORT_LINK_FORBIDDEN",
    );
    const crossOwnerShrRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/workflow",
      {
        token: TOKENS.adminA,
        body: {
          eventId: "ev_pg_wf_cross_shr",
          phase: "outcome",
          itemId: "item_cinema_1",
          generationJobId: "job_b09_pg_alice_1",
          companionVideoDelivered: true,
          shareId: "shr_b10_pg_bob_1",
        },
      },
    );
    assert.equal(crossOwnerShrRes.status, 403);
    assert.equal(
      crossOwnerShrRes.json.error.details.reasonCode,
      "CROSS_OWNER_B10_SHARE_LINK_FORBIDDEN",
    );

    const bundleSha = sha256Of("pg17-alice-4k-timeline-bundle");
    const c2paSha = sha256Of("pg17-alice-c2pa-manifest");
    const wfOutcomeBody = {
      eventId: "ev_pg_wf_complete_1",
      phase: "outcome",
      itemId: "item_cinema_1",
      generationJobId: "job_b09_pg_alice_1",
      videoJobId: "vid_b16_pg_1",
      companionVideoDelivered: true,
      exportId: "exp_b10_pg_alice_1",
      shareId: "shr_b10_pg_alice_1",
      deliverables: [
        {
          assetId: "dlv_pg_alice_1",
          deliverableKind: "export_bundle",
          artifactSha256: bundleSha,
          internalStorageUri: "s3://ltm-prod-private-vault/tenant-a/alice/bundle.zip",
          contentType: "application/zip",
          byteLength: 4_194_304,
          visibleAiLabelApplied: true,
          c2paManifestDigestSha256: c2paSha,
          maximumDownloads: 2,
          expiresAt: "2027-01-11T09:00:00.000Z",
        },
      ],
    };

    const wfComplete1 = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/workflow",
      {
        token: TOKENS.adminA,
        body: wfOutcomeBody,
      },
    );
    assert.equal(wfComplete1.status, 200);
    assert.equal(wfComplete1.json.data.order.state, "fulfilled");
    assert.equal(wfComplete1.json.data.deduplicated, false);

    // Negative Case 1 (`订单完成事件重复`): duplicate workflow completion event with a brand-new Idempotency-Key!
    const wfCompleteDup = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/workflow",
      {
        token: TOKENS.adminA,
        body: wfOutcomeBody,
      },
    );
    assert.equal(wfCompleteDup.status, 200);
    assert.equal(wfCompleteDup.json.data.deduplicated, true);
    assert.equal(wfCompleteDup.json.data.order.state, "fulfilled");

    // Constraint 1: No internal storage paths exposed anywhere on deliverables, tokens, or receipt!
    const listDelivRes = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/deliverables",
      { token: TOKENS.buyerAlice },
    );
    assert.equal(listDelivRes.status, 200);
    assert.equal(listDelivRes.json.data.deliverables.length, 1);
    assert.ok(!listDelivRes.text.includes("s3://"));
    assert.ok(!listDelivRes.text.includes("ltm-prod-private-vault"));
    assert.ok(!listDelivRes.text.includes("internalStorageUri"));

    // Issue short-lived actor-bound signed download token
    const mintTokenRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/deliverables/dlv_pg_alice_1/download-tokens",
      {
        token: TOKENS.buyerAlice,
        body: { ttlSeconds: 300 },
      },
    );
    assert.equal(mintTokenRes.status, 201);
    assert.ok(!mintTokenRes.text.includes("s3://"));
    const aliceDownloadToken = mintTokenRes.json.data.downloadToken;

    // Negative Case 2 (`下载链接被转发`): Bob (same tenant!) tries to redeem Alice's forwarded token -> 403!
    const forwardedRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/deliverables/dlv_pg_alice_1/download",
      {
        token: TOKENS.buyerBob,
        body: { downloadToken: aliceDownloadToken },
      },
    );
    assert.equal(forwardedRes.status, 403);
    assert.equal(
      forwardedRes.json.error.details.reasonCode,
      "FORWARDED_DELIVERY_TOKEN_FORBIDDEN",
    );

    // B28-R02: Failed download (checksum mismatch) fails closed and NEVER decrements quota!
    const faultRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/deliverables/dlv_pg_alice_1/simulate-storage-fault",
      {
        token: TOKENS.adminA,
        body: { faultMode: "corrupt_checksum_once" },
      },
    );
    assert.equal(faultRes.status, 200);

    const failedDlRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/deliverables/dlv_pg_alice_1/download",
      {
        token: TOKENS.buyerAlice,
        body: { downloadToken: aliceDownloadToken },
      },
    );
    assert.equal(failedDlRes.status, 503);
    assert.equal(failedDlRes.json.error.details.downloadQuotaCharged, false);

    // Retry download -> succeeds with verified SHA-256 and decrements remainingDownloads 2 -> 1!
    const okDlRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/deliverables/dlv_pg_alice_1/download",
      {
        token: TOKENS.buyerAlice,
        body: { downloadToken: aliceDownloadToken },
      },
    );
    assert.equal(okDlRes.status, 200);
    assert.equal(okDlRes.json.data.integrityChecksumSha256, bundleSha);
    assert.equal(okDlRes.json.data.remainingDownloads, 1);

    // B28-R05: Full receipt, tax breakdown, license certificate, dual AI labels, retention/deletion, & support path
    const receiptBeforeRefund = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/receipt",
      { token: TOKENS.buyerAlice },
    );
    assert.equal(receiptBeforeRefund.status, 200);
    assert.ok(!receiptBeforeRefund.text.includes("s3://"));
    const dossier1 = receiptBeforeRefund.json.data.receipt;
    assert.equal(dossier1.invoiceAndPaymentSummary.grossTotalMinor, 12_000);
    assert.equal(dossier1.licenseCertificate.cloudRedownloadAllowed, true);
    assert.equal(dossier1.aiLabelAndProvenanceNotice.visibleSyntheticLabelRequired, true);
    assert.equal(dossier1.aiLabelAndProvenanceNotice.c2paCryptographicProvenanceRequired, true);
    assert.equal(dossier1.retentionAndPrivacyControls.revocationCascadesSharesAndDownloads, true);
    assert.ok(dossier1.customerSupportEntrypoint.supportOrderPath.includes("ord_b28_pg_alice_1"));

    // Constraint 3 + Two-Person Approval (>= 10,000 minor): missing secondApproverActorId fails closed
    const singlePersonRefund = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/lifecycle",
      {
        token: TOKENS.adminA,
        body: {
          action: "refund",
          refundAmountMinor: 12_000,
          refundCause: "customer_requested",
          reason: "Customer requested goodwill full refund",
          caseTicketId: "SUP-PG-B28-01",
        },
      },
    );
    assert.equal(singlePersonRefund.status, 403);
    assert.equal(
      singlePersonRefund.json.error.details.reasonCode,
      "TWO_PERSON_APPROVAL_REQUIRED",
    );

    const fullRefundRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/lifecycle",
      {
        token: TOKENS.adminA,
        body: {
          action: "refund",
          refundAmountMinor: 12_000,
          refundCause: "customer_requested",
          secondApproverActorId: "b28-finance-director-2",
          reason: "Approved full refund under customer request policy",
          caseTicketId: "SUP-PG-B28-01",
        },
      },
    );
    assert.equal(fullRefundRes.status, 200);
    assert.equal(fullRefundRes.json.data.order.state, "refunded");
    assert.equal(fullRefundRes.json.data.revokedAssetsCount, 1);
    assert.equal(fullRefundRes.json.data.revokedB10SharesCount, 1);

    // P1-1: Refund executed through PaymentLedgerService recorded double-entry refund journal in PostgreSQL 17!
    const hasPgRefundJournal = await commerceRepoA.read(tenantA, (s) =>
      s.journals.some(
        (j) =>
          j.sourceType === "refund" &&
          j.lines.some((l) => l.account === "refund_expense" && l.debitMinor === 12_000) &&
          j.lines.some((l) => l.account === "cash" && l.creditMinor === 12_000),
      ),
    );
    assert.equal(hasPgRefundJournal, true);

    // Linked B10 share & export are revoked in PostgreSQL 17, and Alice's prior download token is blocked!
    const shrAfter = await runtime.getRecord(sysShare, B10_SHARES_COLLECTION, "shr_b10_pg_alice_1");
    assert.equal(shrAfter.data.status, "revoked");
    const dlPostRefund = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/deliverables/dlv_pg_alice_1/download",
      {
        token: TOKENS.buyerAlice,
        body: { downloadToken: aliceDownloadToken },
      },
    );
    assert.equal(dlPostRefund.status, 403);
    assert.equal(dlPostRefund.json.error.details.reasonCode, "DOWNLOAD_LICENSE_REVOKED");

    const receiptAfterRefund = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/receipt",
      { token: TOKENS.buyerAlice },
    );
    assert.equal(
      receiptAfterRefund.json.data.receipt.licenseCertificate.postRefundDownloadedCopyObligation,
      "cease_use_and_delete_downloaded_copies_immediately",
    );

    // =========================================================================
    // 5. B28-R04, Negative Case 3 (`部分节点失败但视频已生成`) & B27 Credit Ledger Bridge in PG17
    // =========================================================================
    const subCreditSvc = new SubscriptionCreditGiftService(
      commerceSha256(`ltm-b27-gift-pepper-v1:${WEBHOOK_SECRET}`),
      clock,
    );
    await subCreditSvc.transactInRepository(commerceRepoA, tenantA, (svc) =>
      svc.credit({
        id: "crd_seed_carol_30",
        accountId: "buyer-carol-a",
        kind: "grant",
        amount: 30,
        sourceId: "promo_pg17_seed",
      }),
    );
    await registerAndConsentParticipant(runtime, tenantA, "buyer-carol-a");

    const quoteCarolRes = await callApi("POST", "/v1/commerce/quotes", {
      token: TOKENS.buyerCarol,
      body: {
        sku: "SKU_B28_PG_4K_CINEMA",
        skuVersion: 1,
        priceVersion: 1,
        region: "CN",
        currency: "CNY",
        channel: "web",
        promotionIds: [],
        ttlSeconds: 3600,
      },
    });
    assert.equal(quoteCarolRes.status, 201);
    const quoteCarol = quoteCarolRes.json.data;

    const carolOrdRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.buyerCarol,
      body: {
        orderId: "ord_b28_pg_carol_partial",
        items: [
          {
            itemId: "item_carol_1",
            quoteId: quoteCarol.id,
            participantIds: ["buyer-carol-a"],
            companionVideoRequired: true,
          },
        ],
      },
    });
    assert.equal(carolOrdRes.status, 201);
    assert.equal(carolOrdRes.json.data.order.consentVerified, true);

    // P0-3: Client attempting to underpay B27 credit cost with creditUnits=1 fails closed with 422!
    const carolUnderpayRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/settle",
      {
        token: TOKENS.buyerCarol,
        body: { settlementKind: "b27_credits", creditUnits: 1 },
      },
    );
    assert.equal(carolUnderpayRes.status, 422);
    assert.equal(
      carolUnderpayRes.json.error.details.reasonCode,
      "CLIENT_CREDIT_PRICE_OVERRIDE_FORBIDDEN",
    );

    const carolSettleRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/settle",
      {
        token: TOKENS.buyerCarol,
        body: { settlementKind: "b27_credits", creditUnits: 12 },
      },
    );
    assert.equal(carolSettleRes.status, 200);
    assert.equal(carolSettleRes.json.data.order.state, "paid");
    assert.equal(carolSettleRes.json.data.order.settledCreditUnits, 12);

    // Seed B09 job with 7 delivered nodes + 3 failed nodes ('partial')
    const carolNodes = Array.from({ length: 10 }, (_, idx) =>
      idx < 7
        ? { nodeId: `cn_${idx + 1}`, targetAge: idx * 10, status: "completed", attempts: 1, delivered: true }
        : { nodeId: `cn_${idx + 1}`, targetAge: idx * 10, status: "failed", attempts: 3, userErrorCode: "MODEL_TIMEOUT" },
    );
    await runtime.createRecord(sysAge, {
      collection: GENERATION_JOBS_COLLECTION,
      id: "job_b09_pg_carol_partial",
      processingPurpose: "age_transformation",
      ownerActorId: "buyer-carol-a",
      participantIds: [],
      data: {
        job: {
          id: "job_b09_pg_carol_partial",
          ownerActorId: "buyer-carol-a",
          state: "partial",
          nodes: carolNodes,
        },
      },
      idempotencyKey: "idem-seed-b09-pg-carol",
    });

    // P0-1: Start workflow ('processing', 0 failed nodes recorded yet) -> premature remedy claim fails closed with 409!
    const carolWfStartRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/workflow",
      {
        token: TOKENS.adminA,
        body: {
          phase: "started",
          itemId: "item_carol_1",
          generationJobId: "job_b09_pg_carol_partial",
        },
      },
    );
    assert.equal(carolWfStartRes.status, 200);
    const carolPrematureRemRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/remedies",
      {
        token: TOKENS.buyerCarol,
        body: {
          itemId: "item_carol_1",
          remedyKind: "grant_pro_rata_credits",
          failureCause: "platform_technical_fault",
          reason: "Attempt premature credit remedy while still processing",
        },
      },
    );
    assert.equal(carolPrematureRemRes.status, 409);
    assert.equal(
      carolPrematureRemRes.json.error.details.reasonCode,
      "NO_PARTIAL_FAILURE_ON_ITEM",
    );

    // Negative Case 3: Video generated, 3 nodes failed -> claiming explicitTargetState='fulfilled' is rejected!
    const fakeFulfillRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/workflow",
      {
        token: TOKENS.adminA,
        body: {
          phase: "outcome",
          itemId: "item_carol_1",
          generationJobId: "job_b09_pg_carol_partial",
          companionVideoDelivered: true,
          explicitTargetState: "fulfilled",
        },
      },
    );
    assert.equal(fakeFulfillRes.status, 422);
    assert.equal(
      fakeFulfillRes.json.error.details.reasonCode,
      "PARTIAL_FAILURE_CANNOT_MASQUERADE_AS_FULFILLED",
    );

    const truthPartialRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/workflow",
      {
        token: TOKENS.adminA,
        body: {
          phase: "outcome",
          itemId: "item_carol_1",
          generationJobId: "job_b09_pg_carol_partial",
          companionVideoDelivered: true,
          deliverables: [
            {
              assetId: "dlv_pg_carol_vid",
              deliverableKind: "companion_video",
              artifactSha256: sha256Of("carol-video-bytes"),
              internalStorageUri: "s3://ltm-prod-private-vault/tenant-a/carol/video.mp4",
              contentType: "video/mp4",
              byteLength: 6_291_456,
              visibleAiLabelApplied: true,
              c2paManifestDigestSha256: sha256Of("carol-video-c2pa"),
              maximumDownloads: 3,
            },
          ],
        },
      },
    );
    assert.equal(truthPartialRes.status, 200);
    assert.equal(truthPartialRes.json.data.order.state, "partial");

    // P0-3: Fiat partial_refund on a B27 credit-settled order fails closed with 422!
    const carolFiatRefOnCreditsRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/remedies",
      {
        token: TOKENS.adminA,
        body: {
          itemId: "item_carol_1",
          remedyKind: "partial_refund",
          failureCause: "platform_technical_fault",
          reason: "Attempt fiat refund on B27 credit-settled order",
        },
      },
    );
    assert.equal(carolFiatRefOnCreditsRes.status, 422);
    assert.equal(
      carolFiatRefOnCreditsRes.json.error.details.reasonCode,
      "FIAT_REFUND_FORBIDDEN_ON_CREDIT_SETTLED_ORDER",
    );

    // Carol claims pro-rata B27 credits for the 3 failed nodes -> PG17 B27 balance 18 -> 21!
    const remRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/remedies",
      {
        token: TOKENS.buyerCarol,
        body: {
          itemId: "item_carol_1",
          remedyKind: "grant_pro_rata_credits",
          failureCause: "platform_technical_fault",
          reason: "Keep delivered video + 7 nodes and receive 3 pro-rata credits",
        },
      },
    );
    assert.equal(remRes.status, 201);
    assert.equal(remRes.json.data.remedy.creditUnitsGranted, 3);

    // P0-1: Repeat remedy claim under a fresh Idempotency-Key on 'remedied_settled' item returns 409!
    const remRepeatRes = await callApi(
      "POST",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/remedies",
      {
        token: TOKENS.buyerCarol,
        body: {
          itemId: "item_carol_1",
          remedyKind: "grant_pro_rata_credits",
          failureCause: "platform_technical_fault",
          reason: "Repeat credit minting attempt on already-settled item",
        },
      },
    );
    assert.equal(remRepeatRes.status, 409);
    assert.equal(remRepeatRes.json.error.details.reasonCode, "ITEM_REMEDY_ALREADY_SETTLED");

    const checkCreditSvc = new SubscriptionCreditGiftService(
      commerceSha256(`ltm-b27-gift-pepper-v1:${WEBHOOK_SECRET}`),
      clock,
    );
    await checkCreditSvc.hydrateFromRepository(commerceRepoA, tenantA);
    assert.equal(checkCreditSvc.balance("buyer-carol-a"), 21);

    // P0-3: Credit-settled order receipt reports netPaidMinor=0, settledCreditUnits=12, invoiceEligible=false!
    const carolReceiptRes = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial/receipt",
      { token: TOKENS.buyerCarol },
    );
    assert.equal(carolReceiptRes.status, 200);
    assert.equal(carolReceiptRes.json.data.receipt.invoiceAndPaymentSummary.netPaidMinor, 0);
    assert.equal(carolReceiptRes.json.data.receipt.invoiceAndPaymentSummary.settledCreditUnits, 12);
    assert.equal(carolReceiptRes.json.data.receipt.invoiceAndPaymentSummary.creditedRemediesUnits, 3);
    assert.equal(carolReceiptRes.json.data.receipt.invoiceAndPaymentSummary.invoiceEligible, false);

    // =========================================================================
    // 6. Partner-Scoped Order Isolation, Cross-Tenant PG17 FORCE RLS, Collection/Outbox Fencing,
    //    Legacy POST /v1/capabilities/B28, and Full Pool Restart Durability
    // =========================================================================
    const partnerSpoofRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.partnerStudio1,
      body: {
        orderId: "ord_partner_spoof",
        partnerId: "studio_beta",
        items: [{ itemId: "it1", quoteId: quoteCarol.id, participantIds: ["buyer-carol-a"] }],
      },
    });
    assert.equal(partnerSpoofRes.status, 403);
    assert.equal(partnerSpoofRes.json.error.details.reasonCode, "PARTNER_SCOPE_SPOOF_FORBIDDEN");

    const partnerOrdRes = await callApi("POST", "/v1/commerce/b28/orders", {
      token: TOKENS.partnerStudio1,
      body: {
        orderId: "ord_partner_alpha_1",
        items: [{ itemId: "it1", quoteId: quoteCarol.id, participantIds: ["buyer-carol-a"] }],
      },
    });
    assert.equal(partnerOrdRes.status, 201);
    assert.equal(partnerOrdRes.json.data.order.partnerId, "studio_alpha");

    const crossPartnerRead = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_partner_alpha_1",
      { token: TOKENS.partnerStudio2 },
    );
    assert.equal(crossPartnerRead.status, 403);

    // Cross-Tenant PG17 FORCE RLS: Tenant B admin cannot read Tenant A orders or receipts
    const crossTenantRead = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1",
      { token: TOKENS.tenantBAdmin },
    );
    assert.equal(crossTenantRead.status, 404);

    // Generic /v1/commands & /v1/queries fencing on commerce.b28-* and commerce.orders
    for (const fencedCol of [
      "commerce.b28-orders",
      "commerce.b28-tenant-secrets",
      "commerce.b28-delivery-assets",
      "commerce.orders",
    ]) {
      const cmdFence = await callApi("POST", "/v1/commands", {
        token: TOKENS.adminA,
        body: {
          command: "record.create",
          input: {
            collection: fencedCol,
            id: "forged_1",
            processingPurpose: "commerce",
            data: { forged: true },
          },
        },
      });
      assert.equal(cmdFence.status, 403);
    }

    const qryFence = await callApi("POST", "/v1/queries", {
      token: TOKENS.adminA,
      body: {
        query: "record.list",
        input: { collection: "commerce.b28-tenant-secrets" },
      },
    });
    assert.equal(qryFence.status, 403);

    // P2-1: Symmetric read & outbox fencing on commerce.orders and commerce.b28-payment-claims
    for (const fencedReadCol of ["commerce.orders", "commerce.b28-payment-claims"]) {
      const readFence = await callApi("POST", "/v1/queries", {
        token: TOKENS.adminA,
        body: {
          query: "record.list",
          input: { collection: fencedReadCol },
        },
      });
      assert.equal(readFence.status, 403);
    }

    const outboxRes = await callApi("POST", "/v1/queries", {
      token: TOKENS.adminA,
      body: {
        query: "outbox.list",
        input: { limit: 200 },
      },
    });
    assert.equal(outboxRes.status, 200);
    assert.equal(
      outboxRes.json.data.some(
        (ev) => ev.aggregateType.startsWith("commerce.b28-") || ev.aggregateType === "commerce.orders",
      ),
      false,
    );

    // Legacy POST /v1/capabilities/B28 remains operational
    const legacyB28Res = await callApi("POST", "/v1/capabilities/B28", {
      token: TOKENS.adminA,
      body: {
        orderId: "ord_legacy_cap_b28_1",
        fromState: "created",
        toState: "paid",
        paymentState: "captured",
        deliverableIds: ["dlv_legacy_1"],
      },
    });
    assert.equal(legacyB28Res.status, 200);

    // Pool Restart Durability: close HTTP server + both PG17 pools, reconnect fresh pools, verify state survives!
    await new Promise((resolve) => active.server.close(() => resolve()));
    await runtime.close();
    await commercePool.end();

    commercePool = new Pool({
      connectionString,
      max: 8,
      application_name: "ltm-b28-pg17-commerce-restarted",
    });
    domainRuntime = ProductionDomainRuntime.fromPool(commercePool, { ownsPool: false });
    runtime = await connectCoreRuntime("ltm-b28-pg17-core-restarted");
    active = await startServer(runtime, domainRuntime, "test");

    const postRestartOrder = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_b28_pg_carol_partial",
      { token: TOKENS.buyerCarol },
    );
    assert.equal(postRestartOrder.status, 200);
    assert.equal(postRestartOrder.json.data.order.state, "partial");

    const postRestartReceipt = await callApi(
      "GET",
      "/v1/commerce/b28/orders/ord_b28_pg_alice_1/receipt",
      { token: TOKENS.buyerAlice },
    );
    assert.equal(postRestartReceipt.status, 200);
    assert.equal(postRestartReceipt.json.data.receipt.state, "refunded");
  },
);
