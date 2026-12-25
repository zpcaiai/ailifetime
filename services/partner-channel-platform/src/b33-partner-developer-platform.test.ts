import assert from "node:assert/strict";
import test from "node:test";
import {
  CURRENT_PARTNER_API_VERSION,
  InMemoryPartnerSettlementRepository,
  PARTNER_API_SURFACES,
  PartnerDeveloperPlatformService,
  PartnerTenantService,
  sha256,
  signCanonicalPartnerRequestHmac,
  stableJson,
  verifyCanonicalPartnerWebhookHmac,
  type PartnerApiSurface,
} from "./index.js";

const BASE_TIME = "2026-12-20T10:00:00.000Z";
const PEPPER = "b33-unit-test-credential-pepper-secret-0001";

function buildSignedPartnerRequest(params: {
  clientId: string;
  clientSecret: string;
  tenantId: string;
  surface: PartnerApiSurface;
  payload: Record<string, unknown>;
  idempotencyKey: string;
  nonce: string;
  occurredAt?: string;
  sandbox?: boolean;
  subjectType?: "human" | "service_account";
}) {
  const path = `/v1/partners/platform/v${CURRENT_PARTNER_API_VERSION}/${params.surface}`;
  const occurredAt = params.occurredAt ?? BASE_TIME;
  const sandbox = params.sandbox ?? true;
  const subjectType = params.subjectType ?? "service_account";
  const bodySha256 = sha256(stableJson(params.payload));
  const signature = signCanonicalPartnerRequestHmac(params.clientSecret, {
    apiVersion: CURRENT_PARTNER_API_VERSION,
    clientId: params.clientId,
    tenantId: params.tenantId,
    subjectType,
    sandbox,
    method: "POST",
    path,
    occurredAt,
    nonce: params.nonce,
    idempotencyKey: params.idempotencyKey,
    bodySha256,
  });
  return {
    clientId: params.clientId,
    tenantId: params.tenantId,
    subjectType,
    method: "POST" as const,
    path,
    occurredAt,
    nonce: params.nonce,
    idempotencyKey: params.idempotencyKey,
    bodySha256,
    signature,
    sandbox,
  };
}

test("B33-R01 & B33-R02: pepper-derived show-once secrets, 7 signed partner surfaces, verified consent references, clock-skew guard, and duplicate-order prevention", async () => {
  let clock = new Date(BASE_TIME);
  const repo = new InMemoryPartnerSettlementRepository();

  assert.throws(
    () => new PartnerDeveloperPlatformService({ repository: repo, credentialPepper: "short" }),
    /CREDENTIAL_PEPPER_UNCONFIGURED/,
  );

  const service = new PartnerDeveloperPlatformService({
    repository: repo,
    credentialPepper: PEPPER,
    now: () => new Date(clock),
  });

  const reg = await service.registerApiClient({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    clientId: "client-svc-1",
    subjectType: "service_account",
    scopes: PARTNER_API_SURFACES.map((s) => `${s}:write`),
    sandboxOnly: true,
    contractSupportUntil: "2027-09-01T00:00:00.000Z",
    idempotencyKey: "idem-reg-client-001",
  });
  assert.equal(reg.replayed, false);
  assert.ok(reg.clientSecret?.startsWith("ltm_psec_"));
  const clientSecret = reg.clientSecret!;

  // Replay omits show-once secret; durable state contains ZERO plaintext secrets
  const replayReg = await service.registerApiClient({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    clientId: "client-svc-1",
    subjectType: "service_account",
    scopes: PARTNER_API_SURFACES.map((s) => `${s}:write`),
    sandboxOnly: true,
    contractSupportUntil: "2027-09-01T00:00:00.000Z",
    idempotencyKey: "idem-reg-client-001",
  });
  assert.equal(replayReg.replayed, true);
  assert.equal(replayReg.clientSecret, undefined);
  await repo.read("partner-studio-1", (state) => {
    const dumped = JSON.stringify(state);
    assert.equal(dumped.includes(clientSecret), false);
    assert.equal(dumped.includes("ltm_psec_"), false);
  });

  // Negative Case #2: 签名时钟偏差 (> 300s clock skew rejected)
  const skewedPayload = { customerExternalId: "cust-ext-1", channel: "kiosk" };
  await assert.rejects(
    () =>
      service.executeSignedSurfaceOperation({
        partnerId: "partner-studio-1",
        apiVersion: CURRENT_PARTNER_API_VERSION,
        surface: "customer_session",
        payload: skewedPayload,
        request: buildSignedPartnerRequest({
          clientId: "client-svc-1",
          clientSecret,
          tenantId: "tenant-studio-1",
          surface: "customer_session",
          payload: skewedPayload,
          idempotencyKey: "idem-skewed-001",
          nonce: "nonce-skewed-001",
          occurredAt: "2026-12-20T09:40:00.000Z", // 20 min old
        }),
      }),
    /SIGNATURE_CLOCK_SKEW_EXCEEDED/,
  );

  // Deterministic constraint #1: Reject client-claimed consent booleans without verifiable consentReferenceId
  const spoofConsentUpload = {
    consentGranted: true,
    contentSha256: sha256("jpeg-bytes"),
    byteLength: 4096,
  };
  await assert.rejects(
    () =>
      service.executeSignedSurfaceOperation({
        partnerId: "partner-studio-1",
        apiVersion: CURRENT_PARTNER_API_VERSION,
        surface: "upload",
        payload: spoofConsentUpload,
        request: buildSignedPartnerRequest({
          clientId: "client-svc-1",
          clientSecret,
          tenantId: "tenant-studio-1",
          surface: "upload",
          payload: spoofConsentUpload,
          idempotencyKey: "idem-spoof-consent-001",
          nonce: "nonce-spoof-consent-001",
        }),
      }),
    /UNVERIFIED_CLIENT_CONSENT_ASSERTION_FORBIDDEN/,
  );

  // Execute all 7 partner surfaces end-to-end (every surface requires verified B04 consent reference)
  // 1) consent (verified against external B04 callback)
  const badConsentPayload = { participantId: "part-1", coreConsentId: "forged-consent", purpose: "age_transformation" };
  await assert.rejects(
    () =>
      service.executeSignedSurfaceOperation({
        partnerId: "partner-studio-1",
        apiVersion: CURRENT_PARTNER_API_VERSION,
        surface: "consent",
        payload: badConsentPayload,
        verifyExternalConsentReference: async (ref) => ref.coreConsentId === "b04-consent-real-001",
        request: buildSignedPartnerRequest({
          clientId: "client-svc-1",
          clientSecret,
          tenantId: "tenant-studio-1",
          surface: "consent",
          payload: badConsentPayload,
          idempotencyKey: "idem-surf-consent-bad",
          nonce: "nonce-surf-consent-bad",
        }),
      }),
    /UNVERIFIED_CONSENT_REFERENCE/,
  );

  // customer_session without consentReferenceId is rejected at the domain engine too
  const unconsentedSessionPayload = { sessionId: "psess-bad", customerExternalId: "cust-ext-1", channel: "studio_kiosk" };
  await assert.rejects(
    () =>
      service.executeSignedSurfaceOperation({
        partnerId: "partner-studio-1",
        apiVersion: CURRENT_PARTNER_API_VERSION,
        surface: "customer_session",
        payload: unconsentedSessionPayload,
        request: buildSignedPartnerRequest({
          clientId: "client-svc-1",
          clientSecret,
          tenantId: "tenant-studio-1",
          surface: "customer_session",
          payload: unconsentedSessionPayload,
          idempotencyKey: "idem-surf-session-nocref",
          nonce: "nonce-surf-session-nocref",
        }),
      }),
    /CONSENT_REFERENCE_REQUIRED/,
  );

  const s2Payload = {
    consentReferenceId: "pcref-001",
    participantId: "part-1",
    coreConsentId: "b04-consent-real-001",
    purpose: "age_transformation",
  };
  const s2 = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "consent",
    payload: s2Payload,
    verifyExternalConsentReference: async (ref) => ref.coreConsentId === "b04-consent-real-001",
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "consent",
      payload: s2Payload,
      idempotencyKey: "idem-surf-consent-001",
      nonce: "nonce-surf-consent-001",
    }),
  });
  assert.equal(s2.status, 201);

  // 2) customer_session (with verified consentReferenceId)
  const s1Payload = {
    sessionId: "psess-001",
    consentReferenceId: "pcref-001",
    customerExternalId: "cust-ext-1",
    channel: "studio_kiosk",
  };
  const s1 = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "customer_session",
    payload: s1Payload,
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "customer_session",
      payload: s1Payload,
      idempotencyKey: "idem-surf-session-001",
      nonce: "nonce-surf-session-001",
    }),
  });
  assert.equal(s1.status, 201);

  // 3) upload
  const s3Payload = {
    uploadId: "pupl-001",
    consentReferenceId: "pcref-001",
    contentSha256: sha256("synthetic-jpeg"),
    byteLength: 8192,
  };
  const s3 = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "upload",
    payload: s3Payload,
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "upload",
      payload: s3Payload,
      idempotencyKey: "idem-surf-upload-001",
      nonce: "nonce-surf-upload-001",
    }),
  });
  assert.equal(s3.status, 201);

  // 4) generation
  const s4Payload = {
    generationId: "pgen-001",
    consentReferenceId: "pcref-001",
    uploadId: "pupl-001",
    targetAges: [18, 35, 65],
  };
  const s4 = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "generation",
    payload: s4Payload,
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "generation",
      payload: s4Payload,
      idempotencyKey: "idem-surf-gen-001",
      nonce: "nonce-surf-gen-001",
    }),
  });
  assert.equal(s4.status, 201);

  // 5) order + Negative Case #3 (伙伴重复创建订单)
  const s5Payload = {
    orderId: "pord-001",
    consentReferenceId: "pcref-001",
    externalOrderReference: "PARTNER-POS-9001",
    generationId: "pgen-001",
    sku: "studio-lifespan-album",
    amountMinor: 19_900,
    currency: "CNY",
  };
  const s5 = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "order",
    payload: s5Payload,
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "order",
      payload: s5Payload,
      idempotencyKey: "idem-surf-order-001",
      nonce: "nonce-surf-order-001",
    }),
  });
  assert.equal(s5.status, 201);

  // Retry with SAME idempotencyKey + fresh nonce replays exact order without creating a second order
  const s5Replay = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "order",
    payload: s5Payload,
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "order",
      payload: s5Payload,
      idempotencyKey: "idem-surf-order-001",
      nonce: "nonce-surf-order-001-retry",
    }),
  });
  assert.equal(s5Replay.replayed, true);

  // Duplicate externalOrderReference with a DIFFERENT idempotencyKey is rejected with DUPLICATE_PARTNER_ORDER
  const dupOrderPayload = { ...s5Payload, orderId: "pord-002-dup" };
  await assert.rejects(
    () =>
      service.executeSignedSurfaceOperation({
        partnerId: "partner-studio-1",
        apiVersion: CURRENT_PARTNER_API_VERSION,
        surface: "order",
        payload: dupOrderPayload,
        request: buildSignedPartnerRequest({
          clientId: "client-svc-1",
          clientSecret,
          tenantId: "tenant-studio-1",
          surface: "order",
          payload: dupOrderPayload,
          idempotencyKey: "idem-surf-order-002-dup",
          nonce: "nonce-surf-order-002-dup",
        }),
      }),
    /DUPLICATE_PARTNER_ORDER/,
  );

  // 6) delivery
  const s6Payload = {
    deliveryId: "pdlv-001",
    consentReferenceId: "pcref-001",
    orderId: "pord-001",
    channel: "studio_screen",
  };
  const s6 = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "delivery",
    payload: s6Payload,
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "delivery",
      payload: s6Payload,
      idempotencyKey: "idem-surf-delivery-001",
      nonce: "nonce-surf-delivery-001",
    }),
  });
  assert.equal(s6.status, 201);

  // 7) deletion (requires verified consentReferenceId)
  const s7Payload = {
    deletionId: "pdel-001",
    consentReferenceId: "pcref-001",
    targetResourceId: "pupl-001",
    reason: "Customer requested post-pickup media purge",
  };
  const s7 = await service.executeSignedSurfaceOperation({
    partnerId: "partner-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    surface: "deletion",
    payload: s7Payload,
    request: buildSignedPartnerRequest({
      clientId: "client-svc-1",
      clientSecret,
      tenantId: "tenant-studio-1",
      surface: "deletion",
      payload: s7Payload,
      idempotencyKey: "idem-surf-deletion-001",
      nonce: "nonce-surf-deletion-001",
    }),
  });
  assert.equal(s7.status, 201);
});

test("B33-R03, B33-R04 & B33-R05: photo-free signed webhooks + 5x 500 dead-letter + self-service replay, org-bound SSO separation, active-contract deprecation guard, and developer portal bundle", async () => {
  let clock = new Date(BASE_TIME);
  const repo = new InMemoryPartnerSettlementRepository();
  const service = new PartnerDeveloperPlatformService({
    repository: repo,
    credentialPepper: PEPPER,
    now: () => new Date(clock),
  });

  // Seed B31 tenancy nodes into shared PartnerSettlementState
  const tenantService = new PartnerTenantService(() => new Date(clock));
  tenantService.addNode({
    id: "partner-root-1",
    tenantId: "tenant-studio-1",
    kind: "partner",
    roles: ["partner_admin"],
    dataDomains: ["orders"],
    active: true,
  });
  tenantService.addNode({
    id: "store-shanghai-1",
    tenantId: "tenant-studio-1",
    kind: "store",
    parentId: "partner-root-1",
    roles: ["studio_operator"],
    dataDomains: ["orders"],
    active: true,
  });
  tenantService.addNode({
    id: "svc-bot-node",
    tenantId: "tenant-studio-1",
    kind: "service_account",
    parentId: "partner-root-1",
    roles: ["service_account"],
    dataDomains: ["orders"],
    active: true,
  });
  await repo.transaction("partner-studio-1", (state) => {
    state.tenancyControlPlane = tenantService.exportDurableState("tenant-studio-1");
  });

  // B33-R03: Register webhook endpoint (show-once secret, secret-free state)
  const whReg = await service.registerWebhookEndpoint({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    endpointId: "wh-ep-1",
    targetUrl: "https://hooks.partner.example/ltm",
    subscribedEvents: ["generation.completed", "order.confirmed"],
    idempotencyKey: "idem-wh-reg-001",
  });
  const whSecret = whReg.signingSecret!;
  assert.ok(whSecret.startsWith("ltm_whsec_"));

  // Deterministic constraint #2: Reject webhook payloads containing raw images / base64 media
  await assert.rejects(
    () =>
      service.enqueueWebhookEvent({
        partnerId: "partner-studio-1",
        tenantId: "tenant-studio-1",
        endpointId: "wh-ep-1",
        eventId: "evt-bad-photo",
        eventType: "generation.completed",
        payload: { generationId: "pgen-001", originalImage: "raw-bytes" },
        idempotencyKey: "idem-evt-bad-photo",
      }),
    /WEBHOOK_RAW_MEDIA_FORBIDDEN/,
  );

  await service.enqueueWebhookEvent({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    endpointId: "wh-ep-1",
    eventId: "evt-gen-001",
    eventType: "generation.completed",
    payload: { generationId: "pgen-001", orderId: "pord-001", status: "ready" },
    idempotencyKey: "idem-evt-gen-001",
  });

  // Negative Case #1: Webhook endpoint 长期 500 -> 5 attempts exponential backoff -> dead_letter
  let latestEvt;
  for (let i = 0; i < 5; i += 1) {
    latestEvt = await service.deliverWebhookAttempt({
      partnerId: "partner-studio-1",
      eventId: "evt-gen-001",
      now: new Date(clock),
      dispatcher: async () => ({ statusCode: 500 }),
    });
    if (latestEvt.state === "pending") {
      clock = new Date(latestEvt.nextAttemptAt);
    }
  }
  assert.equal(latestEvt?.state, "dead_letter");
  assert.equal(latestEvt?.attempt, 5);

  // Self-service partner replay preserves original eventId and succeeds when endpoint recovers (verifying HMAC signature & anti-replay)
  const replayedEvt = await service.replayDeadLetterWebhook({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    eventId: "evt-gen-001",
    actorRoles: ["partner_webhook_replay"],
    idempotencyKey: "idem-wh-replay-001",
  });
  assert.equal(replayedEvt.eventId, "evt-gen-001");
  assert.equal(replayedEvt.state, "pending");
  assert.equal(replayedEvt.replayCount, 1);

  const seenWebhookReplays = new Set<string>();
  const deliveredEvt = await service.deliverWebhookAttempt({
    partnerId: "partner-studio-1",
    eventId: "evt-gen-001",
    now: new Date(clock),
    dispatcher: async (delivery) => {
      const verified = verifyCanonicalPartnerWebhookHmac({
        webhookSecret: whSecret,
        eventId: delivery.headers["x-ltm-webhook-id"]!,
        timestamp: delivery.headers["x-ltm-webhook-timestamp"]!,
        deliveryNonce: delivery.headers["x-ltm-webhook-nonce"]!,
        rawBody: delivery.rawBody,
        signatureHeader: delivery.headers["x-ltm-webhook-signature"]!,
        now: new Date(clock),
        seenReplayKeys: seenWebhookReplays,
      });
      assert.equal(verified, true);
      // Replaying exact same deliveryNonce is rejected by receiver replay set
      assert.equal(
        verifyCanonicalPartnerWebhookHmac({
          webhookSecret: whSecret,
          eventId: delivery.headers["x-ltm-webhook-id"]!,
          timestamp: delivery.headers["x-ltm-webhook-timestamp"]!,
          deliveryNonce: delivery.headers["x-ltm-webhook-nonce"]!,
          rawBody: delivery.rawBody,
          signatureHeader: delivery.headers["x-ltm-webhook-signature"]!,
          now: new Date(clock),
          seenReplayKeys: seenWebhookReplays,
        }),
        false,
      );
      return { statusCode: 200, receiptSha256: sha256("partner-ack-200") };
    },
  });
  assert.equal(deliveredEvt.state, "delivered");

  // B33-R04: SSO mapping rejects service_account nodes, overprivileged roles, unmapped groups, and service_account principals
  await assert.rejects(
    () =>
      service.configureSso({
        partnerId: "partner-studio-1",
        tenantId: "tenant-studio-1",
        protocol: "OIDC",
        issuer: "https://idp.partner.example",
        groupBindings: {
          "idp-bots": { roles: ["studio_operator"], orgNodeId: "svc-bot-node" },
        },
        idempotencyKey: "idem-sso-bad-svc-node",
      }),
    /SSO_ORG_NODE_INVALID/,
  );

  await service.configureSso({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    protocol: "OIDC",
    issuer: "https://idp.partner.example",
    groupBindings: {
      "idp-shanghai-staff": {
        roles: ["studio_operator", "partner_webhook_replay"],
        orgNodeId: "store-shanghai-1",
      },
    },
    idempotencyKey: "idem-sso-ok",
  });

  await assert.rejects(
    () =>
      service.establishSsoSession({
        partnerId: "partner-studio-1",
        tenantId: "tenant-studio-1",
        subjectId: "svc-1",
        principalType: "service_account",
        groups: ["idp-shanghai-staff"],
      }),
    /SERVICE_ACCOUNT_SSO_FORBIDDEN/,
  );

  await assert.rejects(
    () =>
      service.establishSsoSession({
        partnerId: "partner-studio-1",
        tenantId: "tenant-studio-1",
        subjectId: "emp-1",
        principalType: "human",
        groups: ["idp-shanghai-staff", "unmapped-rogue-group"],
      }),
    /UNMAPPED_SSO_GROUP_REJECTED/,
  );

  const humanSso = await service.establishSsoSession({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    subjectId: "emp-1",
    principalType: "human",
    groups: ["idp-shanghai-staff"],
  });
  assert.equal(humanSso.principalType, "human");
  assert.deepEqual(humanSso.orgNodeIds, ["store-shanghai-1"]);

  // B33-R05 & Deterministic constraint #3: Deprecation window >= 180d AND cannot break active partner contract support term
  await service.registerApiClient({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    clientId: "client-under-contract",
    subjectType: "service_account",
    scopes: ["order:write"],
    sandboxOnly: false,
    contractSupportUntil: "2027-10-01T00:00:00.000Z",
    idempotencyKey: "idem-client-contract-bound",
  });

  // 200 days out (2027-07-15) is >= 180d, BUT earlier than contractSupportUntil (2027-10-01) -> blocked!
  await assert.rejects(
    () =>
      service.scheduleApiVersionDeprecation({
        partnerId: "partner-studio-1",
        apiVersion: CURRENT_PARTNER_API_VERSION,
        sunsetAt: "2027-07-15T00:00:00.000Z",
        replacementVersion: "2027-03-01",
        changelogEntry: "Migrate to v2027-03-01",
        announcedBy: "platform-api-board",
      }),
    /CONTRACT_SUPPORT_PERIOD_PROTECTED/,
  );

  const validDep = await service.scheduleApiVersionDeprecation({
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    apiVersion: CURRENT_PARTNER_API_VERSION,
    sunsetAt: "2027-11-01T00:00:00.000Z",
    replacementVersion: "2027-03-01",
    changelogEntry: "Migrate to v2027-03-01 after contract renewal window",
    announcedBy: "platform-api-board",
    idempotencyKey: "idem-dep-valid-001",
  });
  assert.equal(validDep.replacementVersion, "2027-03-01");

  // Mutating deprecation payload with same idempotencyKey fails closed with IDEMPOTENCY_KEY_PAYLOAD_MISMATCH
  await assert.rejects(
    () =>
      service.scheduleApiVersionDeprecation({
        partnerId: "partner-studio-1",
        tenantId: "tenant-studio-1",
        apiVersion: CURRENT_PARTNER_API_VERSION,
        sunsetAt: "2027-12-01T00:00:00.000Z",
        replacementVersion: "2027-04-01",
        changelogEntry: "Mutated deprecation payload",
        announcedBy: "platform-api-board",
        idempotencyKey: "idem-dep-valid-001",
      }),
    /IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/,
  );

  // HTTPS private/loopback/link-local SSRF guard when allowLoopbackHttp is false
  for (const ssrfUrl of [
    "https://127.0.0.1:8443/hook",
    "https://localhost/hook",
    "https://169.254.169.254/latest/meta-data",
    "https://10.0.0.5/internal-hook",
    "https://192.168.1.20/hook",
  ]) {
    await assert.rejects(
      () =>
        service.registerWebhookEndpoint({
          partnerId: "partner-studio-1",
          tenantId: "tenant-studio-1",
          endpointId: `wh-ssrf-${ssrfUrl.length}`,
          targetUrl: ssrfUrl,
          subscribedEvents: ["partner.order.confirmed"],
          allowLoopbackHttp: false,
          idempotencyKey: `idem-ssrf-${ssrfUrl.replace(/[^a-z0-9]/gi, "")}`,
        }),
      /WEBHOOK_PRIVATE_TARGET_FORBIDDEN/,
    );
  }

  // Cross-tenant access to partner-studio-1 fails closed with CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN
  await assert.rejects(
    () => service.getDeveloperPortalBundle("partner-studio-1", "tenant-attacker-2"),
    /CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN/,
  );

  const portal = await service.getDeveloperPortalBundle("partner-studio-1", "tenant-studio-1");
  assert.equal(portal.apiVersion, CURRENT_PARTNER_API_VERSION);
  assert.deepEqual(portal.sdkLanguages, ["TypeScript", "Java", "Python"]);
  assert.ok(typeof portal.httpExamples === "string" && portal.httpExamples.includes("POST "));
});
