import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer as createHttpServer } from "node:http";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  LifeTimeMachineApiError,
  PARTNER_API_SURFACES,
  PARTNER_API_VERSION,
  PartnerPlatformClient,
  partnerSurfacePath,
  signPartnerApiRequest,
  verifyPartnerWebhookSignature,
} from "../../../packages/sdk-ts/dist/index.js";
import {
  ProductionDomainRuntime,
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;

function sha256Hex(value) {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

test(
  "B33 production HTTP + PostgreSQL 17 FORCE RLS + live @ltm/sdk: pepper-derived show-once credentials, all 7 signed partner surfaces with live B04 consent & withdrawal enforcement, clock-skew & duplicate-order prevention, photo-free signed webhooks + 5x 500 dead-letter + self-service replay, org-bound OIDC/SAML2 SSO with service-account separation, active contract deprecation protection, and developer portal artifacts across restarts",
  async () => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B33 PostgreSQL 17 HTTP verification");

    const pool = new Pool({ connectionString, max: 6, application_name: "ltm-b33-pg17-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const trustedEvidenceKey = {
      keyId: `b33-id-key-${randomUUID().slice(0, 8)}`,
      issuer: "identity-verifier",
      provider: "identity-registry",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
      allowedScopes: ["identity.*"],
      allowedEnvironments: ["sandbox"],
    };

    const connectRuntime = (appName) =>
      PostgresLifeTimeMachineRuntime.connect({
        connectionString,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        trustedEvidenceKeys: [trustedEvidenceKey],
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
      });

    let runtime = await connectRuntime("ltm-b33-core-pg17-primary");

    const tenantA = `tenant-b33-partner-a-${randomUUID()}`;
    const tenantB = `tenant-b33-partner-b-${randomUUID()}`;
    const partnerA = `partner-studio-a-${randomUUID().slice(0, 8)}`;
    const partnerB = `partner-studio-b-${randomUUID().slice(0, 8)}`;
    const pepper = `b33-live-pg17-credential-pepper-${randomUUID()}`;

    let currentClock = new Date();
    const clock = () => new Date(currentClock.getTime());
    const future = new Date(currentClock.getTime() + 12 * 3600_000).toISOString();

    const TOKENS = {
      partnerAdminA: "b33-partner-admin-a-token-0001",
      partnerEmployeeA: "b33-partner-employee-a-tok-002",
      platformAdminA: "b33-platform-admin-a-token-003",
      partnerAdminB: "b33-partner-admin-b-token-0004",
      consumerA: "b33-consumer-actor-a-token-005",
    };

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.partnerAdminA,
        actorId: "partner-admin-a",
        tenantId: tenantA,
        roles: ["partner_admin"],
        permissions: ["partner.tenant.manage"],
        allowedPurposes: ["partner_control", "product_operation"],
      },
      {
        token: TOKENS.partnerEmployeeA,
        actorId: "partner-emp-a",
        tenantId: tenantA,
        roles: ["partner_employee"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.platformAdminA,
        actorId: "platform-gov-admin-a",
        tenantId: tenantA,
        roles: ["platform_admin"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.partnerAdminB,
        actorId: "partner-admin-b",
        tenantId: tenantB,
        roles: ["partner_admin"],
        permissions: ["partner.tenant.manage"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.consumerA,
        actorId: "consumer-customer-a",
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["partner_control", "age_transformation"],
      },
    ]);

    // Webhook receiver HTTP server (fails 5 times with 500 -> dead_letter, then succeeds 200 after self-service replay!)
    let webhookShouldSucceed = false;
    const receivedWebhookDeliveries = [];
    const seenWebhookReplayKeys = new Set();
    let capturedWebhookSigningSecret = "";

    const webhookReceiver = createHttpServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const eventId = String(req.headers["x-ltm-webhook-id"] ?? "");
      const timestamp = String(req.headers["x-ltm-webhook-timestamp"] ?? "");
      const deliveryNonce = String(req.headers["x-ltm-webhook-nonce"] ?? "");
      const signatureHeader = String(req.headers["x-ltm-webhook-signature"] ?? "");

      const verified = verifyPartnerWebhookSignature({
        webhookSecret: capturedWebhookSigningSecret,
        eventId,
        timestamp,
        deliveryNonce,
        rawBody,
        signatureHeader,
        now: clock(),
        seenReplayKeys: webhookShouldSucceed ? seenWebhookReplayKeys : undefined,
      });

      receivedWebhookDeliveries.push({
        eventId,
        timestamp,
        deliveryNonce,
        rawBody,
        signatureHeader,
        verified,
        mode: webhookShouldSucceed ? "healthy" : "failing_500",
      });

      if (!verified) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: false, reason: "invalid_webhook_signature" }));
        return;
      }
      if (!webhookShouldSucceed) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: false, reason: "simulated_partner_receiver_500" }));
        return;
      }
      const receipt = sha256Hex(`partner-ack:${eventId}:${deliveryNonce}`);
      res.writeHead(200, {
        "content-type": "application/json",
        "x-partner-webhook-receipt": receipt,
      });
      res.end(JSON.stringify({ ok: true, receipt }));
    });
    webhookReceiver.listen(0, "127.0.0.1");
    await once(webhookReceiver, "listening");
    const webhookTargetUrl = `http://127.0.0.1:${webhookReceiver.address().port}/partner-webhooks`;

    const startApiServer = (rt, withPepper = true) =>
      createApiServer({
        runtime: rt,
        authenticator,
        capabilityRegistry: createCapabilityRegistry(),
        domainRuntime,
        staticDirectory: null,
        appEnvironment: "test",
        clock,
        ...(withPepper ? { partnerCredentialPepper: pepper } : {}),
      });

    let server = startApiServer(runtime, false);
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    let baseUrl = `http://127.0.0.1:${server.address().port}`;

    async function callControlApi(
      method,
      path,
      { token = TOKENS.partnerAdminA, purpose = "partner_control", idem, body } = {},
    ) {
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "x-purpose": purpose,
          ...(idem ? { "idempotency-key": idem } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const json = await res.json();
      return { status: res.status, json };
    }

    try {
      // 0) Fail closed (503 CONFIGURATION_INVALID) when partnerCredentialPepper is unconfigured
      const noPepperRes = await callControlApi("POST", "/v1/partners/platform/clients", {
        idem: "idem-nopepper-001",
        body: {
          partnerId: partnerA,
          clientId: "client-should-fail",
          subjectType: "service_account",
          scopes: ["partner:all"],
          sandboxOnly: true,
        },
      });
      assert.equal(noPepperRes.status, 503);
      assert.equal(noPepperRes.json.error.code, "CONFIGURATION_INVALID");

      // Restart with configured pepper
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
      server = startApiServer(runtime, true);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      baseUrl = `http://127.0.0.1:${server.address().port}`;

      // Consumer principal barred from partner control plane & developer portal
      const consumerDenied = await callControlApi(
        "GET",
        `/v1/partners/platform/developer-portal?partnerId=${partnerA}`,
        { token: TOKENS.consumerA },
      );
      assert.equal(consumerDenied.status, 403);

      // 1) Seed real B04 participant & granted consent in PostgreSQL 17
      const participantId = `part-b33-${randomUUID().slice(0, 8)}`;
      const sysActor = {
        actorId: "b33-identity-seeder",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        purpose: "age_transformation",
        requestId: `req-seed-${participantId}`,
        operationId: `op-seed-${participantId}`,
      };
      const partMutation = {
        operation: "participant.register",
        tenantId: tenantA,
        participantId,
        ownerActorId: "consumer-customer-a",
        minorStatus: "adult",
        expiresAt: future,
        expectedVersion: null,
      };
      const partEvidence = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: `ev-${participantId}`,
          tenantId: tenantA,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(partMutation),
          artifactSha256: "e".repeat(64),
          issuedAt: new Date(currentClock.getTime() - 30_000).toISOString(),
          expiresAt: future,
          nonce: `nonce-${randomUUID()}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privateKey.export({ format: "pem", type: "pkcs8" }).toString(),
      );
      await runtime.registerExternalEvidence(sysActor, {
        evidence: partEvidence,
        idempotencyKey: `idem-ev-${partEvidence.evidenceId}`,
      });
      await runtime.registerParticipant(sysActor, {
        participantId,
        ownerActorId: "consumer-customer-a",
        minorStatus: "adult",
        expiresAt: future,
        expectedVersion: null,
        evidenceId: partEvidence.evidenceId,
        idempotencyKey: `idem-reg-${participantId}`,
      });
      const grantedConsent = await runtime.grantConsent(
        {
          actorId: "consumer-customer-a",
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: `req-grant-${participantId}`,
        },
        {
          participantId,
          grantorCapacity: "self",
          purpose: "age_transformation",
          scope: { resource: "media.asset:pupl-live-001", actions: ["ingest", "transform"] },
          policyVersion: "privacy-v2",
          evidenceHash: "d".repeat(64),
          idempotencyKey: `idem-consent-${participantId}`,
        },
      );
      const realB04ConsentId = grantedConsent.value.id;

      // 2) Seed B31 organization hierarchy nodes (store + service_account) so B33 SSO org-node binding validates against real B31 tenancy state
      const rootNodeRes = await callControlApi("POST", "/v1/partners/tenants/nodes", {
        idem: "idem-b31-node-root-01",
        body: {
          id: partnerA,
          kind: "partner",
          roles: ["partner_admin"],
          dataDomains: ["orders", "media"],
          active: true,
        },
      });
      assert.equal(rootNodeRes.status, 201);

      const storeNodeRes = await callControlApi("POST", "/v1/partners/tenants/nodes", {
        idem: "idem-b31-node-store-01",
        body: {
          id: "store-shanghai-01",
          parentId: partnerA,
          kind: "store",
          roles: ["studio_operator"],
          dataDomains: ["orders"],
          active: true,
        },
      });
      assert.equal(storeNodeRes.status, 201);

      const svcNodeRes = await callControlApi("POST", "/v1/partners/tenants/nodes", {
        idem: "idem-b31-node-svc-01",
        body: {
          id: "svc-node-pos-01",
          parentId: partnerA,
          kind: "service_account",
          roles: ["partner_api"],
          dataDomains: ["orders"],
          active: true,
        },
      });
      assert.equal(svcNodeRes.status, 201);

      // 3) Register B33 Partner API Client (with active contractSupportUntil 365 days out) + verify show-once secret & secret-free PG17 persistence
      const contractSupportUntil = new Date(currentClock.getTime() + 365 * 86_400_000).toISOString();
      const clientRegRes = await callControlApi("POST", "/v1/partners/platform/clients", {
        idem: "idem-b33-reg-client-001",
        body: {
          partnerId: partnerA,
          clientId: "client-studio-pos-1",
          subjectType: "service_account",
          scopes: PARTNER_API_SURFACES.map((s) => `${s}:write`),
          sandboxOnly: true,
          contractSupportUntil,
        },
      });
      assert.equal(clientRegRes.status, 201);
      const clientSecret = clientRegRes.json.data.clientSecret;
      assert.ok(typeof clientSecret === "string" && clientSecret.startsWith("ltm_psec_"));

      // Replay with same Idempotency-Key omits show-once clientSecret; mutated payload returns 409 IDEMPOTENCY_CONFLICT
      const clientReplayRes = await callControlApi("POST", "/v1/partners/platform/clients", {
        idem: "idem-b33-reg-client-001",
        body: {
          partnerId: partnerA,
          clientId: "client-studio-pos-1",
          subjectType: "service_account",
          scopes: PARTNER_API_SURFACES.map((s) => `${s}:write`),
          sandboxOnly: true,
          contractSupportUntil,
        },
      });
      assert.equal(clientReplayRes.status, 200);
      assert.equal(clientReplayRes.json.data.replayed, true);
      assert.equal(clientReplayRes.json.data.clientSecret, undefined);

      const clientMismatchRes = await callControlApi("POST", "/v1/partners/platform/clients", {
        idem: "idem-b33-reg-client-001",
        body: {
          partnerId: partnerA,
          clientId: "client-studio-pos-2",
          subjectType: "service_account",
          scopes: ["partner:all"],
          sandboxOnly: true,
        },
      });
      assert.equal(clientMismatchRes.status, 409);
      assert.equal(clientMismatchRes.json.error.code, "IDEMPOTENCY_CONFLICT");

      // 4) Execute all 7 partner API surfaces end-to-end via live @ltm/sdk PartnerPlatformClient!
      const makeSdkClient = (urlOverride = baseUrl, clockOverride = clock) =>
        new PartnerPlatformClient({
          baseUrl: urlOverride,
          partnerId: partnerA,
          tenantId: tenantA,
          clientId: "client-studio-pos-1",
          clientSecret,
          subjectType: "service_account",
          sandbox: true,
          maxRetries: 0,
          now: clockOverride,
        });

      const sdkClient = makeSdkClient();

      // Negative Case #1 (未验证客户同意通过伙伴 API 传入 -> 拒绝): forged B04 consentId fails closed 403
      await assert.rejects(
        () =>
          sdkClient.bindConsent(
            {
              participantId,
              coreConsentId: "forged-b04-consent-999",
              purpose: "age_transformation",
            },
            "idem-sdk-forged-consent-01",
          ),
        (err) => err instanceof LifeTimeMachineApiError && err.status === 403,
      );

      // Server-side direct wire test: raw signed request with self-claimed consentGranted:true or missing consentReferenceId fails closed 403
      const spoofedWire = signPartnerApiRequest({
        clientId: "client-studio-pos-1",
        clientSecret,
        partnerId: partnerA,
        tenantId: tenantA,
        method: "POST",
        path: partnerSurfacePath("upload"),
        // Sign raw payload manually without SDK's client-side guard to verify server independently rejects unverified consentReferenceId
        payload: { consentReferenceId: "unverified-cref-999", contentSha256: "a".repeat(64), byteLength: 2048 },
        idempotencyKey: "idem-wire-unverified-cref",
        occurredAt: clock().toISOString(),
      });
      const spoofedRes = await fetch(`${baseUrl}${spoofedWire.path}`, {
        method: "POST",
        headers: spoofedWire.headers,
        body: spoofedWire.serializedBody,
      });
      assert.equal(spoofedRes.status, 403);

      // Negative Case #2 (签名时钟偏差 > 300s -> 拒绝 403)
      const skewedClient = makeSdkClient(baseUrl, () => new Date(currentClock.getTime() - 10 * 60_000));
      await assert.rejects(
        () =>
          skewedClient.bindConsent(
            { participantId, coreConsentId: realB04ConsentId, purpose: "age_transformation" },
            "idem-sdk-clock-skew-01",
          ),
        (err) =>
          err instanceof LifeTimeMachineApiError &&
          err.status === 403 &&
          /SIGNATURE_CLOCK_SKEW_EXCEEDED/.test(err.message),
      );

      // Sandbox-only credential targeting production fails closed 403
      const prodAttemptClient = new PartnerPlatformClient({
        baseUrl,
        partnerId: partnerA,
        tenantId: tenantA,
        clientId: "client-studio-pos-1",
        clientSecret,
        sandbox: false,
        maxRetries: 0,
        now: clock,
      });
      await assert.rejects(
        () =>
          prodAttemptClient.bindConsent(
            { participantId, coreConsentId: realB04ConsentId, purpose: "age_transformation" },
            "idem-sdk-sandbox-escape-01",
          ),
        (err) => err instanceof LifeTimeMachineApiError && err.status === 403,
      );

      // Surface 1/7: bindConsent (verified against live PG17 B04 consent!)
      const boundConsent = await sdkClient.bindConsent(
        {
          participantId,
          coreConsentId: realB04ConsentId,
          purpose: "age_transformation",
          consentReferenceId: "pcref-live-001",
        },
        "idem-sdk-consent-001",
      );
      assert.equal(boundConsent.replayed, false);
      const crefId = String(boundConsent.record.consentReferenceId);
      assert.equal(crefId, "pcref-live-001");

      // Surface 2/7: createCustomerSession
      const custSession = await sdkClient.createCustomerSession(
        {
          consentReferenceId: crefId,
          customerExternalId: "studio-cust-8801",
          channel: "photo_studio_kiosk",
          sessionId: "psess-live-001",
        },
        "idem-sdk-session-001",
      );
      assert.equal(custSession.record.id, "psess-live-001");

      // Direct non-canonical pretty-printed JSON wire request (B33-F03: non-alphabetical keys + whitespace signed via sha256(rawBody))
      const prettyRawBody = `{\n  "sessionId": "psess-pretty-wire-002",\n  "channel": "photo_studio_kiosk",\n  "customerExternalId": "studio-cust-8802",\n  "consentReferenceId": "${crefId}"\n}`;
      const prettyPath = partnerSurfacePath("customer_session");
      const prettyTimestamp = clock().toISOString();
      const prettyNonce = `nonce-pretty-${randomUUID()}`;
      const prettyIdem = "idem-pretty-wire-session-002";
      const prettyBodySha = sha256Hex(prettyRawBody);
      const prettyCanonical = [
        "ltm-partner-hmac-v1",
        PARTNER_API_VERSION,
        "client-studio-pos-1",
        tenantA,
        "service_account",
        "sandbox",
        "POST",
        prettyPath,
        prettyTimestamp,
        prettyNonce,
        prettyIdem,
        prettyBodySha,
      ].join("\n");
      const prettySig = createHmac("sha256", clientSecret).update(prettyCanonical, "utf8").digest("hex");
      const prettyWireRes = await fetch(`${baseUrl}${prettyPath}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "idempotency-key": prettyIdem,
          "x-partner-id": partnerA,
          "x-partner-client-id": "client-studio-pos-1",
          "x-partner-tenant-id": tenantA,
          "x-partner-api-version": PARTNER_API_VERSION,
          "x-partner-subject-type": "service_account",
          "x-partner-sandbox": "true",
          "x-partner-timestamp": prettyTimestamp,
          "x-partner-nonce": prettyNonce,
          "x-partner-body-sha256": prettyBodySha,
          "x-partner-signature": prettySig,
        },
        body: prettyRawBody,
      });
      assert.equal(prettyWireRes.status, 201);
      const prettyWireJson = await prettyWireRes.json();
      assert.equal(prettyWireJson.data.record.id, "psess-pretty-wire-002");

      // Surface 3/7: registerUpload
      const uploadRes = await sdkClient.registerUpload(
        {
          consentReferenceId: crefId,
          contentSha256: sha256Hex("studio-customer-portrait-jpeg"),
          byteLength: 32_768,
          uploadId: "pupl-live-001",
        },
        "idem-sdk-upload-001",
      );
      assert.equal(uploadRes.record.id, "pupl-live-001");

      // Surface 4/7: createGeneration
      const genRes = await sdkClient.createGeneration(
        {
          consentReferenceId: crefId,
          uploadId: "pupl-live-001",
          targetAges: [5, 18, 35, 65, 85],
          generationId: "pgen-live-001",
        },
        "idem-sdk-gen-001",
      );
      assert.equal(genRes.record.id, "pgen-live-001");

      // Surface 5/7: createOrder + Negative Case #3 (伙伴重复创建订单防护)
      const orderRes = await sdkClient.createOrder(
        {
          consentReferenceId: crefId,
          externalOrderReference: "STUDIO-POS-2026-0001",
          sku: "studio-lifespan-frame-bundle",
          amountMinor: 29_900,
          currency: "CNY",
          generationId: "pgen-live-001",
          orderId: "pord-live-001",
        },
        "idem-sdk-order-001",
      );
      assert.equal(orderRes.replayed, false);
      assert.equal(orderRes.record.id, "pord-live-001");

      // Exact retry with SAME Idempotency-Key replays the single order without creating a duplicate
      const orderIdemReplay = await sdkClient.createOrder(
        {
          consentReferenceId: crefId,
          externalOrderReference: "STUDIO-POS-2026-0001",
          sku: "studio-lifespan-frame-bundle",
          amountMinor: 29_900,
          currency: "CNY",
          generationId: "pgen-live-001",
          orderId: "pord-live-001",
        },
        "idem-sdk-order-001",
      );
      assert.equal(orderIdemReplay.replayed, true);
      assert.equal(orderIdemReplay.record.id, "pord-live-001");

      // Distinct Idempotency-Key attempting to create a second order for the SAME externalOrderReference fails closed 409!
      await assert.rejects(
        () =>
          sdkClient.createOrder(
            {
              consentReferenceId: crefId,
              externalOrderReference: "STUDIO-POS-2026-0001",
              sku: "studio-lifespan-frame-bundle",
              amountMinor: 29_900,
              currency: "CNY",
            },
            "idem-sdk-order-duplicate-pos-002",
          ),
        (err) =>
          err instanceof LifeTimeMachineApiError &&
          err.status === 409 &&
          /DUPLICATE_PARTNER_ORDER/.test(err.message),
      );

      // Surface 6/7: createDelivery
      const deliveryRes = await sdkClient.createDelivery(
        {
          consentReferenceId: crefId,
          orderId: "pord-live-001",
          channel: "studio_print_counter",
          deliveryId: "pdlv-live-001",
        },
        "idem-sdk-delivery-001",
      );
      assert.equal(deliveryRes.record.id, "pdlv-live-001");

      // Withdraw underlying B04 consent in PostgreSQL 17: active processing surfaces immediately block, while erasure propagation (Surface 7/7 deletion) remains executable!
      await runtime.withdrawConsent(
        {
          actorId: "consumer-customer-a",
          tenantId: tenantA,
          roles: ["consumer"],
          purpose: "age_transformation",
          requestId: `req-withdraw-${participantId}`,
        },
        {
          consentId: realB04ConsentId,
          reason: "customer_revoked_studio_authorization",
          expectedVersion: grantedConsent.value.version,
          idempotencyKey: `idem-withdraw-${participantId}`,
        },
      );

      await assert.rejects(
        () =>
          sdkClient.createOrder(
            {
              consentReferenceId: crefId,
              externalOrderReference: "STUDIO-POS-AFTER-WITHDRAW",
              sku: "studio-lifespan-frame-bundle",
              amountMinor: 9_900,
            },
            "idem-sdk-order-after-withdraw",
          ),
        (err) =>
          err instanceof LifeTimeMachineApiError &&
          err.status === 403 &&
          /CONSENT_WITHDRAWN_OR_EXPIRED/.test(err.message),
      );

      // Surface 7/7: requestDeletion succeeds for verified consentReferenceId even after withdrawal
      const deletionRes = await sdkClient.requestDeletion(
        {
          consentReferenceId: crefId,
          targetResourceId: "pupl-live-001",
          reason: "customer_requested_erasure_after_withdrawal",
          deletionId: "pdel-live-001",
        },
        "idem-sdk-deletion-001",
      );
      assert.equal(deletionRes.record.id, "pdel-live-001");

      // 5) B33-R03: Photo-free signed webhooks + Negative Case #1 (Webhook 接收端持续 500 -> 5 attempts backoff -> dead_letter -> self-service replay -> delivered)
      const whEndpointRes = await callControlApi("POST", "/v1/partners/platform/webhooks/endpoints", {
        idem: "idem-b33-wh-ep-001",
        body: {
          partnerId: partnerA,
          endpointId: "wh-ep-studio-1",
          targetUrl: webhookTargetUrl,
          subscribedEvents: ["partner.order.confirmed", "partner.deletion.scheduled"],
        },
      });
      assert.equal(whEndpointRes.status, 201);
      capturedWebhookSigningSecret = whEndpointRes.json.data.signingSecret;
      assert.ok(capturedWebhookSigningSecret.startsWith("ltm_whsec_"));

      // Deterministic constraint #2: Reject webhook payloads carrying raw photos / base64 media
      const photoWebhookRejected = await callControlApi("POST", "/v1/partners/platform/webhooks/events", {
        idem: "idem-b33-wh-rawphoto-bad",
        body: {
          partnerId: partnerA,
          endpointId: "wh-ep-studio-1",
          eventId: "whevt-bad-photo-1",
          eventType: "partner.order.confirmed",
          payload: {
            orderId: "pord-live-001",
            rawPhotoBase64: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD",
          },
        },
      });
      assert.equal(photoWebhookRejected.status, 422);
      assert.match(photoWebhookRejected.json.error.message, /WEBHOOK_RAW_MEDIA_FORBIDDEN/);

      const enqueuedWh = await callControlApi("POST", "/v1/partners/platform/webhooks/events", {
        idem: "idem-b33-wh-evt-001",
        body: {
          partnerId: partnerA,
          endpointId: "wh-ep-studio-1",
          eventId: "whevt-order-001",
          eventType: "partner.order.confirmed",
          payload: {
            orderId: "pord-live-001",
            externalOrderReference: "STUDIO-POS-2026-0001",
            status: "confirmed",
          },
        },
      });
      assert.equal(enqueuedWh.status, 201);
      assert.equal(enqueuedWh.json.data.event.state, "pending");

      // Idempotency conflict on enqueueWebhookEvent when same Idempotency-Key is reused with mutated payload (B33-F02)
      const enqueuedWhMismatch = await callControlApi("POST", "/v1/partners/platform/webhooks/events", {
        idem: "idem-b33-wh-evt-001",
        body: {
          partnerId: partnerA,
          endpointId: "wh-ep-studio-1",
          eventId: "whevt-order-001",
          eventType: "partner.deletion.scheduled",
          payload: {
            orderId: "pord-live-001",
            status: "mutated",
          },
        },
      });
      assert.equal(enqueuedWhMismatch.status, 409);
      assert.equal(enqueuedWhMismatch.json.error.code, "IDEMPOTENCY_CONFLICT");

      // Drive 5 consecutive 500 responses across exponential backoff (1s, 2s, 4s, 8s) -> dead_letter
      for (let attempt = 1; attempt <= 5; attempt += 1) {
        const deliv = await callControlApi(
          "POST",
          "/v1/partners/platform/webhooks/events/whevt-order-001/deliver",
          {
            idem: `idem-b33-wh-deliver-fail-${attempt}`,
            body: { partnerId: partnerA },
          },
        );
        assert.equal(deliv.status, 200);
        assert.equal(deliv.json.data.event.attempt, attempt);
        if (attempt < 5) {
          assert.equal(deliv.json.data.event.state, "pending");
          const backoffMs = 1_000 * 2 ** (attempt - 1);
          currentClock = new Date(currentClock.getTime() + backoffMs + 50);
        } else {
          assert.equal(deliv.json.data.event.state, "dead_letter");
        }
      }
      assert.equal(receivedWebhookDeliveries.length, 5);
      assert.ok(receivedWebhookDeliveries.every((d) => d.verified === true));

      // Unauthorized partner_employee cannot trigger self-service replay (403)
      const unauthorizedReplay = await callControlApi(
        "POST",
        "/v1/partners/platform/webhooks/events/whevt-order-001/replay",
        {
          token: TOKENS.partnerEmployeeA,
          idem: "idem-b33-wh-replay-denied",
          body: { partnerId: partnerA },
        },
      );
      assert.equal(unauthorizedReplay.status, 403);

      // Authorized partner_admin triggers self-service replay, preserving original eventId
      const replayedWh = await callControlApi(
        "POST",
        "/v1/partners/platform/webhooks/events/whevt-order-001/replay",
        {
          token: TOKENS.partnerAdminA,
          idem: "idem-b33-wh-replay-ok",
          body: { partnerId: partnerA },
        },
      );
      assert.equal(replayedWh.status, 200);
      assert.equal(replayedWh.json.data.event.eventId, "whevt-order-001");
      assert.equal(replayedWh.json.data.event.state, "pending");
      assert.equal(replayedWh.json.data.event.replayCount, 1);

      // Same-Idempotency-Key retry of /replay returns cached 200 response instead of 409 state conflict (B33-F02)
      const replayedWhRetry = await callControlApi(
        "POST",
        "/v1/partners/platform/webhooks/events/whevt-order-001/replay",
        {
          token: TOKENS.partnerAdminA,
          idem: "idem-b33-wh-replay-ok",
          body: { partnerId: partnerA },
        },
      );
      assert.equal(replayedWhRetry.status, 200);
      assert.equal(replayedWhRetry.json.data.event.replayCount, 1);

      // Receiver recovers -> delivery succeeds 200 and records cryptographic receiptSha256
      webhookShouldSucceed = true;
      const deliveredWh = await callControlApi(
        "POST",
        "/v1/partners/platform/webhooks/events/whevt-order-001/deliver",
        {
          idem: "idem-b33-wh-deliver-recovered",
          body: { partnerId: partnerA },
        },
      );
      assert.equal(deliveredWh.status, 200);
      assert.equal(deliveredWh.json.data.event.state, "delivered");
      assert.equal(deliveredWh.json.data.event.lastHttpStatus, 200);
      assert.match(deliveredWh.json.data.event.receiptSha256, /^[a-f0-9]{64}$/);
      assert.equal(receivedWebhookDeliveries.length, 6);

      // 6) B33-R04: Partner employee OIDC/SAML2 SSO group-to-role & B31 org-node mapping + service-account separation
      // Overprivileged role (platform_admin) or binding to a service_account org node fails closed 403!
      const badSsoRoleRes = await callControlApi("POST", "/v1/partners/platform/sso/config", {
        idem: "idem-b33-sso-badrole",
        body: {
          partnerId: partnerA,
          protocol: "OIDC",
          issuer: "https://idp.partner-studio-a.example",
          groupBindings: {
            "idp-admins": { roles: ["platform_admin"], orgNodeId: partnerA },
          },
        },
      });
      assert.equal(badSsoRoleRes.status, 403);

      const badSsoSvcNodeRes = await callControlApi("POST", "/v1/partners/platform/sso/config", {
        idem: "idem-b33-sso-badnode",
        body: {
          partnerId: partnerA,
          protocol: "OIDC",
          issuer: "https://idp.partner-studio-a.example",
          groupBindings: {
            "idp-pos": { roles: ["studio_operator"], orgNodeId: "svc-node-pos-01" },
          },
        },
      });
      assert.equal(badSsoSvcNodeRes.status, 403);

      const validSsoRes = await callControlApi("POST", "/v1/partners/platform/sso/config", {
        idem: "idem-b33-sso-valid",
        body: {
          partnerId: partnerA,
          protocol: "OIDC",
          issuer: "https://idp.partner-studio-a.example",
          groupBindings: {
            "shanghai-store-staff": {
              roles: ["studio_operator", "partner_employee"],
              orgNodeId: "store-shanghai-01",
            },
            "hq-ops-admins": {
              roles: ["partner_admin", "partner_webhook_replay"],
              orgNodeId: partnerA,
            },
          },
        },
      });
      assert.equal(validSsoRes.status, 200);

      // Service account attempting to enter human SSO fails closed 403!
      const svcSsoRejected = await callControlApi("POST", "/v1/partners/platform/sso/sessions", {
        idem: "idem-b33-sso-svc-attempt",
        body: {
          partnerId: partnerA,
          subjectId: "svc-bot-1",
          principalType: "service_account",
          groups: ["shanghai-store-staff"],
        },
      });
      assert.equal(svcSsoRejected.status, 403);
      assert.match(svcSsoRejected.json.error.message, /SERVICE_ACCOUNT_SSO_FORBIDDEN/);

      // Unmapped IdP group fails closed 403!
      const unmappedGroupRejected = await callControlApi("POST", "/v1/partners/platform/sso/sessions", {
        idem: "idem-b33-sso-unmapped",
        body: {
          partnerId: partnerA,
          subjectId: "emp-001",
          principalType: "human",
          groups: ["shanghai-store-staff", "unrecognized-contractors"],
        },
      });
      assert.equal(unmappedGroupRejected.status, 403);
      assert.match(unmappedGroupRejected.json.error.message, /UNMAPPED_SSO_GROUP_REJECTED/);

      // Valid human employee SSO session maps exact roles and B31 orgNodeIds
      const humanSsoSession = await callControlApi("POST", "/v1/partners/platform/sso/sessions", {
        idem: "idem-b33-sso-human-ok",
        body: {
          partnerId: partnerA,
          subjectId: "emp-zhang-001",
          principalType: "human",
          groups: ["shanghai-store-staff"],
        },
      });
      assert.equal(humanSsoSession.status, 201);
      assert.equal(humanSsoSession.json.data.session.principalType, "human");
      assert.deepEqual(humanSsoSession.json.data.session.orgNodeIds, ["store-shanghai-01"]);
      assert.deepEqual(humanSsoSession.json.data.session.roles, ["studio_operator", "partner_employee"]);

      // Mutated payload with same Idempotency-Key on /sso/config and /sso/sessions returns 409 IDEMPOTENCY_CONFLICT (B33-F02)
      const ssoConfigMismatch = await callControlApi("POST", "/v1/partners/platform/sso/config", {
        idem: "idem-b33-sso-valid",
        body: {
          partnerId: partnerA,
          protocol: "SAML2",
          issuer: "https://idp.partner-studio-a.example",
          groupBindings: {
            "shanghai-store-staff": {
              roles: ["studio_operator"],
              orgNodeId: "store-shanghai-01",
            },
          },
        },
      });
      assert.equal(ssoConfigMismatch.status, 409);
      assert.equal(ssoConfigMismatch.json.error.code, "IDEMPOTENCY_CONFLICT");

      const ssoSessionMismatch = await callControlApi("POST", "/v1/partners/platform/sso/sessions", {
        idem: "idem-b33-sso-human-ok",
        body: {
          partnerId: partnerA,
          subjectId: "emp-different-999",
          principalType: "human",
          groups: ["shanghai-store-staff"],
        },
      });
      assert.equal(ssoSessionMismatch.status, 409);
      assert.equal(ssoSessionMismatch.json.error.code, "IDEMPOTENCY_CONFLICT");

      // 7) B33-R01 & B33-R05: >=180-day deprecation guard + active contract support protection + Developer Portal bundle
      // Partner admin cannot schedule API deprecations (internal platform_admin only!)
      const partnerDepDenied = await callControlApi("POST", "/v1/partners/platform/deprecations", {
        token: TOKENS.partnerAdminA,
        idem: "idem-b33-dep-partner-denied",
        body: {
          partnerId: partnerA,
          apiVersion: PARTNER_API_VERSION,
          sunsetAt: new Date(currentClock.getTime() + 400 * 86_400_000).toISOString(),
          replacementVersion: "2027-03-01",
          changelogEntry: "Upgrade to v2027-03-01",
        },
      });
      assert.equal(partnerDepDenied.status, 403);

      // < 180 days sunset fails 422
      const shortDepDenied = await callControlApi("POST", "/v1/partners/platform/deprecations", {
        token: TOKENS.platformAdminA,
        idem: "idem-b33-dep-short",
        body: {
          partnerId: partnerA,
          apiVersion: PARTNER_API_VERSION,
          sunsetAt: new Date(currentClock.getTime() + 90 * 86_400_000).toISOString(),
          replacementVersion: "2027-03-01",
          changelogEntry: "Too short notice",
        },
      });
      assert.equal(shortDepDenied.status, 422);

      // >= 180 days (200 days) STILL fails 409 CONTRACT_SUPPORT_PERIOD_PROTECTED because partner client's active contractSupportUntil is 365 days out!
      const contractProtectedDep = await callControlApi("POST", "/v1/partners/platform/deprecations", {
        token: TOKENS.platformAdminA,
        idem: "idem-b33-dep-contract-protected",
        body: {
          partnerId: partnerA,
          apiVersion: PARTNER_API_VERSION,
          sunsetAt: new Date(currentClock.getTime() + 200 * 86_400_000).toISOString(),
          replacementVersion: "2027-03-01",
          changelogEntry: "Violates active 365d partner contract",
        },
      });
      assert.equal(contractProtectedDep.status, 409);
      assert.match(contractProtectedDep.json.error.message, /CONTRACT_SUPPORT_PERIOD_PROTECTED/);

      // Sunset after active contractSupportUntil (380 days) succeeds 201!
      const validDep = await callControlApi("POST", "/v1/partners/platform/deprecations", {
        token: TOKENS.platformAdminA,
        idem: "idem-b33-dep-valid-380d",
        body: {
          partnerId: partnerA,
          apiVersion: PARTNER_API_VERSION,
          sunsetAt: new Date(currentClock.getTime() + 380 * 86_400_000).toISOString(),
          replacementVersion: "2027-03-01",
          changelogEntry: "Scheduled sunset after active contract term with 380-day migration window",
        },
      });
      assert.equal(validDep.status, 201);

      // Mutated deprecation payload with same Idempotency-Key returns 409 IDEMPOTENCY_CONFLICT (B33-F02)
      const depMismatch = await callControlApi("POST", "/v1/partners/platform/deprecations", {
        token: TOKENS.platformAdminA,
        idem: "idem-b33-dep-valid-380d",
        body: {
          partnerId: partnerA,
          apiVersion: PARTNER_API_VERSION,
          sunsetAt: new Date(currentClock.getTime() + 420 * 86_400_000).toISOString(),
          replacementVersion: "2027-06-01",
          changelogEntry: "Mutated replacement version",
        },
      });
      assert.equal(depMismatch.status, 409);
      assert.equal(depMismatch.json.error.code, "IDEMPOTENCY_CONFLICT");

      // 8) Cross-tenant isolation + row-hijack prevention (B33-F01) + server restart persistence + secret-free PostgreSQL 17 SQL verification
      const crossTenantPortal = await callControlApi(
        "GET",
        `/v1/partners/platform/developer-portal?partnerId=${partnerA}`,
        { token: TOKENS.partnerAdminB },
      );
      assert.equal(crossTenantPortal.status, 403);
      assert.match(crossTenantPortal.json.error.message, /CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN/);

      // Tenant B attempting to hijack Tenant A's tenantId row OR an unenrolled partnerId fails closed 403!
      const hijackTenantARow = await callControlApi("POST", "/v1/partners/platform/clients", {
        token: TOKENS.partnerAdminB,
        idem: "idem-b33-hijack-tenanta-row",
        body: {
          partnerId: tenantA,
          clientId: "hijack-client-1",
          subjectType: "service_account",
          scopes: ["partner:all"],
          sandboxOnly: true,
        },
      });
      assert.equal(hijackTenantARow.status, 403);
      assert.match(hijackTenantARow.json.error.message, /CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN/);

      const hijackUnenrolledRow = await callControlApi("POST", "/v1/partners/platform/clients", {
        token: TOKENS.partnerAdminB,
        idem: "idem-b33-hijack-unenrolled-row",
        body: {
          partnerId: partnerB,
          clientId: "hijack-unenrolled-1",
          subjectType: "service_account",
          scopes: ["partner:all"],
          sandboxOnly: true,
        },
      });
      assert.equal(hijackUnenrolledRow.status, 403);
      assert.match(hijackUnenrolledRow.json.error.message, /CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN/);

      // Once Tenant B enrolls partnerB in Tenant B's own B31 hierarchy, Tenant B can access partnerB's developer portal
      const enrollPartnerB = await callControlApi("POST", "/v1/partners/tenants/nodes", {
        token: TOKENS.partnerAdminB,
        idem: "idem-b31-node-partnerb-root",
        body: {
          id: partnerB,
          kind: "partner",
          roles: ["partner_admin"],
          dataDomains: ["orders"],
          active: true,
        },
      });
      assert.equal(enrollPartnerB.status, 201);

      const ownTenantBPortal = await callControlApi(
        "GET",
        `/v1/partners/platform/developer-portal?partnerId=${partnerB}`,
        { token: TOKENS.partnerAdminB },
      );
      assert.equal(ownTenantBPortal.status, 200);
      assert.deepEqual(ownTenantBPortal.json.data.deprecations, []);

      // Restart both server and PG17 runtime connection to prove durable PostgreSQL 17 persistence
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
      await runtime.close();

      runtime = await connectRuntime("ltm-b33-core-pg17-restarted");
      server = startApiServer(runtime, true);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      baseUrl = `http://127.0.0.1:${server.address().port}`;

      const portalRes = await callControlApi(
        "GET",
        `/v1/partners/platform/developer-portal?partnerId=${partnerA}`,
        { token: TOKENS.partnerAdminA },
      );
      assert.equal(portalRes.status, 200);
      assert.equal(portalRes.json.data.apiVersion, PARTNER_API_VERSION);
      assert.equal(portalRes.json.data.minimumDeprecationDays, 180);
      assert.deepEqual(portalRes.json.data.sdkLanguages, ["TypeScript", "Java", "Python"]);
      assert.equal(Object.keys(portalRes.json.data.openapi.paths).length, 7);
      assert.equal(portalRes.json.data.postmanCollection.item.length, 7);
      assert.ok(portalRes.json.data.httpExamples.includes("X-Partner-Signature"));
      assert.equal(portalRes.json.data.deprecations.length, 1);

      // Direct PostgreSQL 17 SQL verification: zero plaintext secrets in ltm.partner_settlement_state!
      const pgClient = await pool.connect();
      try {
        await pgClient.query("BEGIN READ ONLY");
        await pgClient.query("SELECT set_config('app.tenant_id', $1, true)", [tenantA]);
        await pgClient.query("SELECT set_config('app.partner_id', $1, true)", [partnerA]);
        const sqlRes = await pgClient.query(
          "SELECT state::text AS state_text FROM ltm.partner_settlement_state WHERE partner_id = $1",
          [partnerA],
        );
        await pgClient.query("COMMIT");
        assert.equal(sqlRes.rowCount, 1);
        const persistedText = sqlRes.rows[0].state_text;
        assert.equal(persistedText.includes(clientSecret), false, "clientSecret must never be stored in PG17");
        assert.equal(
          persistedText.includes(capturedWebhookSigningSecret),
          false,
          "webhook signingSecret must never be stored in PG17",
        );
        assert.equal(persistedText.includes("ltm_psec_"), false);
        assert.equal(persistedText.includes("ltm_whsec_"), false);
        assert.equal(persistedText.includes("STUDIO-POS-2026-0001"), true);
      } finally {
        pgClient.release();
      }
    } finally {
      server.closeAllConnections?.();
      await new Promise((resolve) => server.close(resolve));
      webhookReceiver.closeAllConnections?.();
      await new Promise((resolve) => webhookReceiver.close(resolve));
      await runtime.close();
      await pool.end();
    }
  },
);
