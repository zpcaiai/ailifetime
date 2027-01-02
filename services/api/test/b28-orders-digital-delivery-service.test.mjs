import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  CatalogPricingService,
  InMemoryCommerceFinanceRepository,
  SubscriptionCreditGiftService,
  sha256 as commerceSha256,
} from "@ltm/commerce-platform";
import {
  LifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  B10_EXPORTS_COLLECTION,
  B10_SHARES_COLLECTION,
} from "../dist/b10-export-share-service.js";
import { b28Sha256 } from "../dist/b28-orders-digital-delivery-engine.js";
import { B28OrdersDigitalDeliveryService } from "../dist/b28-orders-digital-delivery-service.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";

const TEST_PEPPER_SECRET = "ltm-b28-unit-webhook-and-gift-pepper-secret-0123456789";

async function withB28Harness(fn) {
  let currentMs = Date.parse("2027-01-07T08:00:00.000Z");
  const clock = () => new Date(currentMs);
  const advanceMs = (ms) => {
    currentMs += ms;
  };
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b28-unit-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };
  const runtime = new LifeTimeMachineRuntime({
    databasePath: ":memory:",
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    clock: { now: clock },
  });
  const registerAndConsentAdult = async (actor, idempotencyKey) => {
    const evExpiresAt = new Date(clock().getTime() + 14 * 24 * 3600_000).toISOString();
    const mutation = {
      operation: "participant.register",
      tenantId: actor.tenantId,
      participantId: actor.actorId,
      ownerActorId: actor.actorId,
      minorStatus: "adult",
      expiresAt: evExpiresAt,
      expectedVersion: null,
    };
    const evidenceId = `ev-b28-${actor.actorId}-${randomUUID().slice(0, 8)}`;
    const ev = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId,
        tenantId: actor.tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(mutation),
        artifactSha256: b28Sha256(mutation),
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
      actorId: "b28-identity-registrar",
      tenantId: actor.tenantId,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*"],
      purpose: "age_transformation",
      requestId: `req-ev-${evidenceId}`,
      operationId: `op-ev-${evidenceId}`,
      stepUp: true,
    };
    await runtime.registerExternalEvidence(sysIdentity, {
      evidence: ev,
      idempotencyKey: `idem-ev-${evidenceId}`,
    });
    await runtime.registerParticipant(
      { ...sysIdentity, operationId: `op-part-${evidenceId}` },
      {
        participantId: actor.actorId,
        ownerActorId: actor.actorId,
        minorStatus: "adult",
        expiresAt: evExpiresAt,
        expectedVersion: null,
        evidenceId,
        idempotencyKey: `idem-part-${evidenceId}`,
      },
    );
    return runtime.grantConsent(
      { ...actor, purpose: "age_transformation" },
      {
        participantId: actor.actorId,
        grantorCapacity: "self",
        purpose: "age_transformation",
        scope: {
          resource: `media.asset:b28-${actor.actorId}`,
          actions: ["ingest", "transform", "share"],
        },
        policyVersion: "privacy-v1",
        evidenceHash: b28Sha256(`consent:${actor.actorId}`),
        idempotencyKey,
      },
    );
  };
  const commerceRepo = new InMemoryCommerceFinanceRepository();
  const b28 = new B28OrdersDigitalDeliveryService(runtime, {
    commerceRepository: commerceRepo,
    giftPepperSecret: TEST_PEPPER_SECRET,
    now: clock,
  });
  try {
    await fn({ runtime, commerceRepo, b28, clock, advanceMs, registerAndConsentAdult });
  } finally {
    await runtime.close();
  }
}

function makeBuyerActor(actorId = "buyer_alice", overrides = {}) {
  return {
    actorId,
    tenantId: "tenant_b28_svc",
    identityKind: "consumer",
    roles: ["consumer"],
    permissions: ["record:read", "record:create", "consent:grant:self", "consent:withdraw:self"],
    purpose: "commerce",
    requestId: `req-${actorId}`,
    ...overrides,
  };
}

function makeAdminActor(clock, actorId = "ops_admin_1", overrides = {}) {
  const nowIso = clock().toISOString();
  const expIso = new Date(clock().getTime() + 10 * 60_000).toISOString();
  return {
    actorId,
    tenantId: "tenant_b28_svc",
    identityKind: "platform_operations",
    roles: ["platform_admin", "finance_operator", "support_agent"],
    permissions: ["*"],
    purpose: "commerce",
    requestId: `req-${actorId}`,
    stepUp: true,
    stepUpIssuedAt: nowIso,
    stepUpExpiresAt: expIso,
    ...overrides,
  };
}

async function seedCatalogQuoteAndPaidPayment(commerceRepo, clock, opts = {}) {
  const tenantId = opts.tenantId ?? "tenant_b28_svc";
  const sku = opts.sku ?? "SKU_4K_TIMELINE_VIDEO";
  const totalMinor = opts.totalMinor ?? 12_000;
  const currency = opts.currency ?? "CNY";
  const paymentIdempotencyKey = opts.paymentIdempotencyKey ?? "idem-b28-svc-pay-intent-001";
  const paymentId = opts.paymentId ?? commerceSha256(`${tenantId}:${paymentIdempotencyKey}`);
  const paymentState = opts.paymentState ?? "paid";

  const catalog = new CatalogPricingService(clock);
  await catalog.hydrateFromRepository(commerceRepo, tenantId);
  catalog.publishSku({
    sku,
    version: 1,
    tenantId,
    kind: "video",
    title: "4K 10-Node Timeline + Companion Video",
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
  catalog.publishPrice({
    id: `price:${sku}:v1`,
    tenantId,
    sku,
    skuVersion: 1,
    version: 1,
    region: "CN",
    currency,
    channel: "web",
    unitAmountMinor: totalMinor,
    estimatedCostMinor: 800,
    taxBasisPoints: 0,
    activeFrom: "2027-01-01T00:00:00.000Z",
  });
  const quote = catalog.quote({
    tenantId,
    sku,
    skuVersion: 1,
    priceVersion: 1,
    region: "CN",
    currency,
    channel: "web",
    promotionIds: [],
    ttlSeconds: 3600,
  });
  await catalog.persistToRepository(commerceRepo, tenantId);

  await commerceRepo.transaction(tenantId, (state) => {
    state.payments[paymentId] = {
      id: paymentId,
      tenantId,
      quoteId: quote.id,
      providerIntentId: `pi_${paymentId}`,
      amountMinor: totalMinor,
      currency,
      state: paymentState,
      lastProviderSequence: 2,
      refundedMinor: 0,
      requestSha256: b28Sha256(`payment-intent:${paymentId}`),
    };
  });

  return { quote, paymentId, paymentIdempotencyKey };
}

test("B28-R01, B28-R02, B28-R03, B28-R05, Constraints 1..3 & Negative Cases 1..2: live B25 quote + B04 consent + B26 payment -> B09 workflow + B10 share -> duplicate completion dedup -> signed download (forwarded link blocked & failed fetch uncharged) -> post-refund cascade revocation", async () => {
  await withB28Harness(async ({ runtime, commerceRepo, b28, clock, registerAndConsentAdult }) => {
    const alice = makeBuyerActor("buyer_alice");
    const mallory = makeBuyerActor("buyer_mallory");
    const admin = () => makeAdminActor(clock);

    const { quote, paymentId, paymentIdempotencyKey } = await seedCatalogQuoteAndPaidPayment(commerceRepo, clock, {
      totalMinor: 9_600,
    });

    // 1. Create order BEFORE Alice grants participant consent -> starts in 'awaiting-consent'
    const created = await b28.createOrder(
      alice,
      {
        orderId: "ord_svc_001",
        jurisdictionRegion: "CN",
        items: [
          {
            itemId: "item_1",
            quoteId: quote.id,
            templateId: "tpl_family_cinema",
            templateVersion: "v2",
            participantIds: ["buyer_alice"],
            companionVideoRequired: true,
          },
        ],
      },
      "idem_b28_create_1",
    );
    assert.equal(created.value.state, "awaiting-consent");
    assert.equal(created.value.consentVerified, false);
    assert.equal(created.value.totalMinor, 9_600);

    // Verify Consent check fails closed while consent is still missing!
    await assert.rejects(
      () =>
        b28.recordParticipantConsentVerification(
          alice,
          "ord_svc_001",
          {},
          "idem_b28_consent_missing",
        ),
      (err) => err.code === "CONSENT_REQUIRED",
    );

    // P2-1: Unprivileged caller probing /lifecycle 'refund' on nonexistent orderId receives AUTH_FORBIDDEN (never NOT_FOUND existence oracle!)
    await assert.rejects(
      () =>
        b28.applyLifecycleGovernanceTransition(
          mallory,
          "ord_nonexistent_probe_001",
          { action: "refund", reason: "Probe whether order exists" },
          "idem_b28_probe_oracle",
        ),
      (err) => err.code === "AUTH_FORBIDDEN",
    );

    // 2. Settle B26 payment while still unconsented -> marks settlementVerified, remains 'awaiting-consent'
    const settledPreConsent = await b28.settleOrderFromVerifiedPaymentOrCredits(
      alice,
      "ord_svc_001",
      { settlementKind: "b26_payment", paymentId, paymentIdempotencyKey },
      "idem_b28_settle_1",
    );
    assert.equal(settledPreConsent.value.order.state, "awaiting-consent");
    assert.equal(settledPreConsent.value.order.settlementVerified, true);

    // P0-2: Attempting to double-spend the same B26 paymentId on a second order fails closed!
    await b28.createOrder(
      alice,
      {
        orderId: "ord_svc_001_double_spend",
        jurisdictionRegion: "CN",
        items: [
          {
            itemId: "item_ds_1",
            quoteId: quote.id,
            participantIds: ["buyer_alice"],
            companionVideoRequired: true,
          },
        ],
      },
      "idem_b28_create_ds",
    );
    await assert.rejects(
      () =>
        b28.settleOrderFromVerifiedPaymentOrCredits(
          alice,
          "ord_svc_001_double_spend",
          { settlementKind: "b26_payment", paymentId, paymentIdempotencyKey },
          "idem_b28_settle_ds",
        ),
      (err) =>
        err.code === "VERSION_CONFLICT" &&
        err.details?.reasonCode === "PAYMENT_ALREADY_BOUND_TO_ANOTHER_ORDER",
    );

    // N2: Mallory (same tenant) cannot claim Alice's paid payment without the secret intent Idempotency-Key!
    await b28.createOrder(
      mallory,
      {
        orderId: "ord_mallory_steal",
        jurisdictionRegion: "CN",
        items: [
          {
            itemId: "item_ms_1",
            quoteId: quote.id,
            participantIds: ["buyer_mallory"],
            companionVideoRequired: true,
          },
        ],
      },
      "idem_b28_create_ms",
    );
    await assert.rejects(
      () =>
        b28.settleOrderFromVerifiedPaymentOrCredits(
          mallory,
          "ord_mallory_steal",
          { settlementKind: "b26_payment", paymentId, paymentIdempotencyKey: "guessed-wrong-key-000" },
          "idem_b28_settle_ms",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "PAYMENT_OWNERSHIP_PROOF_REQUIRED",
    );
    await assert.rejects(
      () =>
        b28.settleOrderFromVerifiedPaymentOrCredits(
          mallory,
          "ord_mallory_steal",
          { settlementKind: "b26_payment", paymentId },
          "idem_b28_settle_ms_noproof",
        ),
      (err) => err.details?.reasonCode === "PAYMENT_OWNERSHIP_PROOF_REQUIRED",
    );

    // N6: settle on a nonexistent order is indistinguishable from forbidden for non-privileged buyers
    await assert.rejects(
      () =>
        b28.settleOrderFromVerifiedPaymentOrCredits(
          mallory,
          "ord_does_not_exist_probe",
          { settlementKind: "b27_credits" },
          "idem_b28_settle_probe",
        ),
      (err) => err.code === "AUTH_FORBIDDEN",
    );

    // N1: a non-privileged caller cannot create an order on behalf of another buyer
    await assert.rejects(
      () =>
        b28.createOrder(
          mallory,
          {
            orderId: "ord_on_behalf",
            buyerActorId: "buyer_alice",
            items: [
              { itemId: "i1", quoteId: quote.id, participantIds: ["buyer_alice"] },
            ],
          },
          "idem_b28_on_behalf",
        ),
      (err) => err.details?.reasonCode === "ON_BEHALF_BUYER_FORBIDDEN",
    );

    // 3. Alice grants live B04 consent -> verifying consent transitions awaiting-consent -> paid!
    const consentRec = await registerAndConsentAdult(alice, "idem_alice_consent_1");

    const afterConsent = await b28.recordParticipantConsentVerification(
      alice,
      "ord_svc_001",
      {},
      "idem_b28_consent_ok",
    );
    assert.equal(afterConsent.value.state, "paid");
    assert.equal(afterConsent.value.consentVerified, true);

    // 4. Seed real B09 generation job ('ready', 10 delivered nodes) + B10 export & share
    const sysSeeder = {
      ...admin(),
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
    };
    const nodes10 = Array.from({ length: 10 }, (_, idx) => ({
      nodeId: `node_${idx + 1}`,
      targetAge: (idx + 1) * 8,
      status: "completed",
      attempts: 1,
      delivered: true,
    }));
    await runtime.createRecord(
      { ...sysSeeder, purpose: "age_transformation" },
      {
        collection: GENERATION_JOBS_COLLECTION,
        id: "job_b09_full_1",
        processingPurpose: "age_transformation",
        ownerActorId: "buyer_alice",
        participantIds: [],
        data: {
          job: {
            id: "job_b09_full_1",
            ownerActorId: "buyer_alice",
            videoJobId: "vid_b16_1",
            state: "ready",
            nodes: nodes10,
          },
        },
        idempotencyKey: "seed_b09_full_1",
      },
    );
    await runtime.createRecord(
      { ...sysSeeder, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "exp_b10_1",
        processingPurpose: "sharing",
        ownerActorId: "buyer_alice",
        participantIds: [],
        data: { exportId: "exp_b10_1", status: "active" },
        idempotencyKey: "seed_b10_exp_1",
      },
    );
    await runtime.createRecord(
      { ...sysSeeder, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "shr_b10_1",
        processingPurpose: "sharing",
        ownerActorId: "buyer_alice",
        participantIds: [],
        data: { shareId: "shr_b10_1", status: "active", revokedAt: null },
        idempotencyKey: "seed_b10_shr_1",
      },
    );

    // N3: a client-supplied videoJobId not bound to the verified B09 job is rejected
    await assert.rejects(
      () =>
        b28.applyVerifiedWorkflowProgressAndDeliverables(
          admin(),
          "ord_svc_001",
          {
            eventId: "ev_wf_foreign_video",
            phase: "started",
            itemId: "item_1",
            generationJobId: "job_b09_full_1",
            videoJobId: "vid_someone_elses",
          },
          "idem_b28_wf_foreign_video",
        ),
      (err) => err.details?.reasonCode === "CROSS_OWNER_VIDEO_JOB_LINK_FORBIDDEN",
    );

    const wfStart = await b28.applyVerifiedWorkflowProgressAndDeliverables(
      admin(),
      "ord_svc_001",
      {
        eventId: "ev_wf_start_1",
        phase: "started",
        itemId: "item_1",
        generationJobId: "job_b09_full_1",
        videoJobId: "vid_b16_1",
      },
      "idem_b28_wf_start_1",
    );
    assert.equal(wfStart.value.order.state, "processing");

    // P1-1: Attempting to link another user's B10 exportId or shareId onto Alice's order fails closed!
    await runtime.createRecord(
      { ...sysSeeder, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "exp_b10_mallory_1",
        processingPurpose: "sharing",
        ownerActorId: "buyer_mallory",
        participantIds: [],
        data: { exportId: "exp_b10_mallory_1", status: "active" },
        idempotencyKey: "seed_b10_exp_mallory_1",
      },
    );
    await runtime.createRecord(
      { ...sysSeeder, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "shr_b10_mallory_1",
        processingPurpose: "sharing",
        ownerActorId: "buyer_mallory",
        participantIds: [],
        data: { shareId: "shr_b10_mallory_1", status: "active", revokedAt: null },
        idempotencyKey: "seed_b10_shr_mallory_1",
      },
    );
    await assert.rejects(
      () =>
        b28.applyVerifiedWorkflowProgressAndDeliverables(
          admin(),
          "ord_svc_001",
          {
            eventId: "ev_wf_cross_exp",
            phase: "outcome",
            itemId: "item_1",
            generationJobId: "job_b09_full_1",
            companionVideoDelivered: true,
            exportId: "exp_b10_mallory_1",
          },
          "idem_b28_wf_cross_exp",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "CROSS_OWNER_B10_EXPORT_LINK_FORBIDDEN",
    );
    await assert.rejects(
      () =>
        b28.applyVerifiedWorkflowProgressAndDeliverables(
          admin(),
          "ord_svc_001",
          {
            eventId: "ev_wf_cross_shr",
            phase: "outcome",
            itemId: "item_1",
            generationJobId: "job_b09_full_1",
            companionVideoDelivered: true,
            shareId: "shr_b10_mallory_1",
          },
          "idem_b28_wf_cross_shr",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "CROSS_OWNER_B10_SHARE_LINK_FORBIDDEN",
    );

    const artSha = b28Sha256("4k-timeline-bundle-bytes");
    const wfOut1 = await b28.applyVerifiedWorkflowProgressAndDeliverables(
      admin(),
      "ord_svc_001",
      {
        eventId: "ev_wf_out_1",
        phase: "outcome",
        itemId: "item_1",
        generationJobId: "job_b09_full_1",
        videoJobId: "vid_b16_1",
        companionVideoDelivered: true,
        exportId: "exp_b10_1",
        shareId: "shr_b10_1",
        deliverables: [
          {
            assetId: "dlv_asset_1",
            deliverableKind: "export_bundle",
            artifactSha256: artSha,
            internalStorageUri: "s3://ltm-internal-derived-bucket/tenant_b28_svc/ord_svc_001/bundle.zip",
            contentType: "application/zip",
            byteLength: 12_582_912,
            visibleAiLabelApplied: true,
            c2paManifestDigestSha256: b28Sha256("c2pa-bundle-1"),
            maximumDownloads: 2,
          },
        ],
      },
      "idem_b28_wf_out_1",
    );
    assert.equal(wfOut1.value.order.state, "fulfilled");
    assert.equal(wfOut1.value.registeredAssets.length, 1);
    assert.equal(JSON.stringify(wfOut1.value.registeredAssets).includes("s3://"), false);

    // Negative Case 1: Duplicate workflow completion event (under new idempotency key & retry eventId) deduplicates cleanly!
    const wfOutDup = await b28.applyVerifiedWorkflowProgressAndDeliverables(
      admin(),
      "ord_svc_001",
      {
        eventId: "ev_wf_out_1_duplicate_retry",
        phase: "outcome",
        itemId: "item_1",
        generationJobId: "job_b09_full_1",
        videoJobId: "vid_b16_1",
        companionVideoDelivered: true,
        exportId: "exp_b10_1",
        shareId: "shr_b10_1",
      },
      "idem_b28_wf_out_dup",
    );
    assert.equal(wfOutDup.value.deduplicated, true);
    assert.equal(wfOutDup.value.order.state, "fulfilled");

    // 5. Issue short-lived actor-bound download token to Alice
    const tokenEnv = await b28.issueShortLivedDownloadToken(
      alice,
      "ord_svc_001",
      "dlv_asset_1",
      { ttlSeconds: 180 },
      "idem_b28_tok_1",
    );
    assert.equal(tokenEnv.value.boundActorId, "buyer_alice");

    // Negative Case 2: Alice forwards download token to Mallory -> Mallory gets 403 FORWARDED_DELIVERY_TOKEN_FORBIDDEN!
    await assert.rejects(
      () =>
        b28.executeVerifiedDownload(
          mallory,
          "ord_svc_001",
          "dlv_asset_1",
          { downloadToken: tokenEnv.value.downloadToken },
          "idem_b28_mallory_steal",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "FORWARDED_DELIVERY_TOKEN_FORBIDDEN",
    );

    // Inject transient checksum corruption -> failed download does NOT deduct Alice's 2-download quota!
    await b28.injectTransientDeliveryStorageFaultForTesting(
      admin(),
      "dlv_asset_1",
      "corrupt_checksum_once",
      "idem_b28_fault_1",
    );
    await assert.rejects(
      () =>
        b28.executeVerifiedDownload(
          alice,
          "ord_svc_001",
          "dlv_asset_1",
          { downloadToken: tokenEnv.value.downloadToken },
          "idem_b28_dl_corrupt",
        ),
      (err) =>
        err.code === "DEPENDENCY_UNAVAILABLE" &&
        err.details?.downloadQuotaCharged === false,
    );

    const listBeforeOk = await b28.listOrderDeliverables(alice, "ord_svc_001");
    assert.equal(listBeforeOk[0].downloadCount, 0);
    assert.equal(listBeforeOk[0].remainingDownloads, 2);

    // Retry download -> succeeds with verified SHA-256 and decrements remainingDownloads to 1
    const dlOk = await b28.executeVerifiedDownload(
      alice,
      "ord_svc_001",
      "dlv_asset_1",
      { downloadToken: tokenEnv.value.downloadToken },
      "idem_b28_dl_ok_1",
    );
    assert.equal(dlOk.value.integrityChecksumSha256, artSha);
    assert.equal(dlOk.value.remainingDownloads, 1);

    // 6. Full refund (Constraint 3) -> revokes cloud redownloads AND cascades revocation to B10 share & export!
    const refGov = await b28.applyLifecycleGovernanceTransition(
      admin(),
      "ord_svc_001",
      {
        action: "refund",
        refundAmountMinor: 9_600,
        refundCause: "platform_technical_fault",
        reason: "Full refund after post-delivery technical defect review",
        caseTicketId: "SUP-B28-201",
      },
      "idem_b28_full_refund",
    );
    assert.equal(refGov.value.order.state, "refunded");
    assert.equal(refGov.value.revokedAssetsCount, 1);
    assert.equal(refGov.value.revokedB10SharesCount, 1);

    // P1-1: Refund executed through PaymentLedgerService appends balanced double-entry refund journal!
    const hasRefundJournal = await commerceRepo.read("tenant_b28_svc", (s) =>
      s.journals.some(
        (j) =>
          j.sourceType === "refund" &&
          j.lines.some((l) => l.account === "refund_expense" && l.debitMinor === 9_600) &&
          j.lines.some((l) => l.account === "cash" && l.creditMinor === 9_600),
      ),
    );
    assert.equal(hasRefundJournal, true);

    // Linked B10 share is now 'revoked' in durable runtime
    const b10ShareAfter = await runtime.getRecord(
      { ...sysSeeder, purpose: "sharing" },
      B10_SHARES_COLLECTION,
      "shr_b10_1",
    );
    assert.equal(b10ShareAfter.data.status, "revoked");

    // Previously minted token is immediately rejected post-refund (DOWNLOAD_LICENSE_REVOKED)
    await assert.rejects(
      () =>
        b28.executeVerifiedDownload(
          alice,
          "ord_svc_001",
          "dlv_asset_1",
          { downloadToken: tokenEnv.value.downloadToken },
          "idem_b28_dl_post_refund",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "DOWNLOAD_LICENSE_REVOKED",
    );

    // B28-R05 + Constraint 3: Receipt & license dossier reflects statutory fault retention rule & cloudRedownloadAllowed=false
    const receipt = await b28.getOrderReceiptAndLicenseDossier(alice, "ord_svc_001");
    assert.equal(receipt.state, "refunded");
    assert.equal(receipt.licenseCertificate.cloudRedownloadAllowed, false);
    assert.equal(
      receipt.licenseCertificate.postRefundDownloadedCopyObligation,
      "cloud_and_shares_revoked_prior_personal_copy_retained_under_statutory_fault_remedy",
    );
    void consentRec;
  });
});

test("B28-R04, Negative Case 3 & B27 Credit Bridge: partial B09 node failure with generated video stays 'partial', rejects fake 'fulfilled', and grants pro-rata B27 credits into durable credit ledger", async () => {
  await withB28Harness(async ({ runtime, commerceRepo, b28, clock, registerAndConsentAdult }) => {
    const bob = makeBuyerActor("buyer_bob");
    const admin = () => makeAdminActor(clock);
    const sysSeeder = {
      ...admin(),
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
    };

    // Grant Bob initial B27 credits (30 units) and consent so Bob settles via B27 credits!
    const subCreditSvc = new SubscriptionCreditGiftService(
      commerceSha256(`ltm-b27-gift-pepper-v1:${TEST_PEPPER_SECRET}`),
      clock,
    );
    await subCreditSvc.transactInRepository(commerceRepo, "tenant_b28_svc", (active) =>
      active.credit({
        id: "seed_bob_grant_30",
        accountId: "buyer_bob",
        kind: "grant",
        amount: 30,
        sourceId: "promo_welcome",
      }),
    );

    await registerAndConsentAdult(bob, "idem_bob_consent");

    const { quote } = await seedCatalogQuoteAndPaidPayment(commerceRepo, clock, {
      sku: "SKU_BOB_COMBO",
      totalMinor: 12_000,
      paymentId: "pay_unused_bob",
    });

    const created = await b28.createOrder(
      bob,
      {
        orderId: "ord_bob_partial",
        items: [
          {
            itemId: "item_combo",
            quoteId: quote.id,
            participantIds: ["buyer_bob"],
            companionVideoRequired: true,
          },
        ],
      },
      "idem_bob_ord_1",
    );
    assert.equal(created.value.consentVerified, true);

    // P0-3: Client attempting to override B27 credit price with creditUnits=1 fails closed!
    await assert.rejects(
      () =>
        b28.settleOrderFromVerifiedPaymentOrCredits(
          bob,
          "ord_bob_partial",
          { settlementKind: "b27_credits", creditUnits: 1 },
          "idem_bob_settle_underpay",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "CLIENT_CREDIT_PRICE_OVERRIDE_FORBIDDEN" &&
        err.details?.requiredCreditUnits === 12,
    );

    // Settle using authoritative B27 credit cost (10 nodes + 2 video weight = 12 units) -> transitions directly to 'paid'
    const settled = await b28.settleOrderFromVerifiedPaymentOrCredits(
      bob,
      "ord_bob_partial",
      { settlementKind: "b27_credits", creditUnits: 12 },
      "idem_bob_settle_crd",
    );
    assert.equal(settled.value.order.state, "paid");
    assert.equal(settled.value.order.settledCreditUnits, 12);

    await subCreditSvc.hydrateFromRepository(commerceRepo, "tenant_b28_svc");
    assert.equal(subCreditSvc.balance("buyer_bob"), 18);

    // Seed B09 job with 6 delivered nodes + 4 failed nodes ('partial')
    const mixedNodes = Array.from({ length: 10 }, (_, idx) =>
      idx < 6
        ? { nodeId: `n_${idx + 1}`, targetAge: idx * 10, status: "completed", attempts: 1, delivered: true }
        : { nodeId: `n_${idx + 1}`, targetAge: idx * 10, status: "failed", attempts: 3, userErrorCode: "PROVIDER_TIMEOUT" },
    );
    await runtime.createRecord(
      { ...sysSeeder, purpose: "age_transformation" },
      {
        collection: GENERATION_JOBS_COLLECTION,
        id: "job_b09_partial_bob",
        processingPurpose: "age_transformation",
        ownerActorId: "buyer_bob",
        participantIds: [],
        data: {
          job: {
            id: "job_b09_partial_bob",
            ownerActorId: "buyer_bob",
            state: "partial",
            nodes: mixedNodes,
          },
        },
        idempotencyKey: "seed_b09_bob_partial",
      },
    );

    // P0-1: Start workflow ('processing', 0 failed nodes recorded yet) -> premature grant_pro_rata_credits fails closed!
    await b28.applyVerifiedWorkflowProgressAndDeliverables(
      admin(),
      "ord_bob_partial",
      {
        phase: "started",
        itemId: "item_combo",
        generationJobId: "job_b09_partial_bob",
      },
      "idem_bob_wf_started",
    );
    await assert.rejects(
      () =>
        b28.executePartialFailureItemRemedy(
          bob,
          "ord_bob_partial",
          {
            itemId: "item_combo",
            remedyKind: "grant_pro_rata_credits",
            failureCause: "platform_technical_fault",
            reason: "Attempt premature credit claim before any node fails",
          },
          "idem_bob_premature_remedy",
        ),
      (err) =>
        err.code === "VERSION_CONFLICT" &&
        err.details?.reasonCode === "NO_PARTIAL_FAILURE_ON_ITEM",
    );

    // Negative Case 3: Video succeeded, 4 nodes failed -> attempting explicitTargetState='fulfilled' fails closed!
    await assert.rejects(
      () =>
        b28.applyVerifiedWorkflowProgressAndDeliverables(
          admin(),
          "ord_bob_partial",
          {
            phase: "outcome",
            itemId: "item_combo",
            generationJobId: "job_b09_partial_bob",
            companionVideoDelivered: true,
            explicitTargetState: "fulfilled",
          },
          "idem_bob_fake_fulfill",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "PARTIAL_FAILURE_CANNOT_MASQUERADE_AS_FULFILLED",
    );

    // Record truthful partial outcome + register generated companion video asset
    const truthPartial = await b28.applyVerifiedWorkflowProgressAndDeliverables(
      admin(),
      "ord_bob_partial",
      {
        phase: "outcome",
        itemId: "item_combo",
        generationJobId: "job_b09_partial_bob",
        companionVideoDelivered: true,
        deliverables: [
          {
            assetId: "dlv_bob_video_1",
            deliverableKind: "companion_video",
            artifactSha256: b28Sha256("bob-video-mp4"),
            internalStorageUri: "s3://ltm-internal-derived-bucket/bob/video.mp4",
            contentType: "video/mp4",
            byteLength: 8_388_608,
            visibleAiLabelApplied: true,
            c2paManifestDigestSha256: b28Sha256("bob-video-c2pa"),
            maximumDownloads: 3,
          },
        ],
      },
      "idem_bob_truth_partial",
    );
    assert.equal(truthPartial.value.order.state, "partial");

    // P0-3: Fiat partial_refund on a B27 credit-settled order fails closed!
    await assert.rejects(
      () =>
        b28.executePartialFailureItemRemedy(
          admin(),
          "ord_bob_partial",
          {
            itemId: "item_combo",
            remedyKind: "partial_refund",
            failureCause: "platform_technical_fault",
            reason: "Attempt fiat partial refund on credit-settled order",
          },
          "idem_bob_fiat_refund_on_credits",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "FIAT_REFUND_FORBIDDEN_ON_CREDIT_SETTLED_ORDER",
    );

    // Grant pro-rata credits for the 4 failed nodes -> credits Bob's B27 balance 18 -> 22, while keeping order 'partial' and video downloadable!
    const remCredits = await b28.executePartialFailureItemRemedy(
      bob,
      "ord_bob_partial",
      {
        itemId: "item_combo",
        remedyKind: "grant_pro_rata_credits",
        failureCause: "platform_technical_fault",
        reason: "Accept delivered video + 6 nodes and receive 4 pro-rata B27 credits for failed nodes",
      },
      "idem_bob_rem_credits",
    );
    assert.equal(remCredits.value.remedy.creditUnitsGranted, 4);
    assert.equal(remCredits.value.order.state, "partial");

    // P0-1: Repeat remedy with a new idempotency key on 'remedied_settled' item fails closed (no infinite credit minting)!
    await assert.rejects(
      () =>
        b28.executePartialFailureItemRemedy(
          bob,
          "ord_bob_partial",
          {
            itemId: "item_combo",
            remedyKind: "grant_pro_rata_credits",
            failureCause: "platform_technical_fault",
            reason: "Second attempt to mint credits on already remedied item",
          },
          "idem_bob_rem_credits_repeat_attack",
        ),
      (err) =>
        err.code === "VERSION_CONFLICT" &&
        err.details?.reasonCode === "ITEM_REMEDY_ALREADY_SETTLED",
    );

    const freshCreditSvc = new SubscriptionCreditGiftService(
      commerceSha256(`ltm-b27-gift-pepper-v1:${TEST_PEPPER_SECRET}`),
      clock,
    );
    await freshCreditSvc.hydrateFromRepository(commerceRepo, "tenant_b28_svc");
    assert.equal(freshCreditSvc.balance("buyer_bob"), 22);

    // P0-3: Credit-settled order receipt reports zero fiat netPaidMinor, settledCreditUnits=12, and invoiceEligible=false!
    const bobReceipt = await b28.getOrderReceiptAndLicenseDossier(bob, "ord_bob_partial");
    assert.equal(bobReceipt.invoiceAndPaymentSummary.netPaidMinor, 0);
    assert.equal(bobReceipt.invoiceAndPaymentSummary.grossTotalMinor, 0);
    assert.equal(bobReceipt.invoiceAndPaymentSummary.catalogReferenceTotalMinor, 12_000);
    assert.equal(bobReceipt.invoiceAndPaymentSummary.settledCreditUnits, 12);
    assert.equal(bobReceipt.invoiceAndPaymentSummary.creditedRemediesUnits, 4);
    assert.equal(bobReceipt.invoiceAndPaymentSummary.invoiceEligible, false);
  });
});
