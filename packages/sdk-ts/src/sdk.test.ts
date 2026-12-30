import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { createServer, type IncomingMessage } from "node:http";
import test from "node:test";
import { gzipSync } from "node:zlib";
import {
  LifeTimeMachineApiError,
  LifeTimeMachineClient,
  LifeTimeMachineTransportError,
  PARTNER_API_SURFACES,
  PARTNER_API_VERSION,
  PartnerPlatformClient,
  partnerSurfacePath,
  signPartnerApiRequest,
  stablePartnerJson,
  verifyPartnerWebhookSignature,
} from "./index.js";

const session = { accessToken: "synthetic-access-token", purpose: "product_operation" } as const;

const visibleCapability = {
  batchId: "B14",
  skill: "building-age-media-pipeline",
  operation: "createTimeline",
  permission: "record:create",
  portalId: "consumer",
  mode: "external-command",
  requirements: ["B14-R01", "B14-R02", "B14-R03", "B14-R04", "B14-R05"],
  requiresExternalEvidence: false,
} as const;

test("typed session and visible-manifest operations validate the server projection", async () => {
  const requests: Array<{ path: string; headers: Headers }> = [];
  const client = new LifeTimeMachineClient({
    baseUrl: "https://api.example.test",
    session,
    fetch: async (input, init) => {
      const url = new URL(String(input));
      requests.push({ path: url.pathname, headers: new Headers(init?.headers) });
      if (url.pathname === "/v1/session") {
        return Response.json({
          session: {
            actorId: "actor-1",
            tenantId: "tenant-1",
            roles: ["consumer"],
            purpose: "product_operation",
            stepUp: false,
            guardianVerified: false,
            authenticationState: "server_verified",
          },
          requestId: "req-session-1",
        });
      }
      return Response.json({
        schemaVersion: "ltm.visible-capability-manifest.v1",
        capabilities: [visibleCapability],
        portals: [{ id: "consumer", skills: ["building-age-media-pipeline"], capabilityCount: 1 }],
        count: 1,
        requestId: "req-visible-1",
      });
    },
  });
  const authenticated = await client.getSession();
  const manifest = await client.getVisibleCapabilityManifest();
  assert.equal(authenticated.session.authenticationState, "server_verified");
  assert.deepEqual(authenticated.session.roles, ["consumer"]);
  assert.equal(manifest.capabilities[0]?.operation, "createTimeline");
  assert.equal(manifest.portals[0]?.capabilityCount, 1);
  assert.deepEqual(requests.map((request) => request.path), ["/v1/session", "/v1/capabilities/visible"]);
  for (const request of requests) {
    assert.equal(request.headers.get("authorization"), "Bearer synthetic-access-token");
    assert.equal(request.headers.get("x-purpose"), "product_operation");
  }
});

test("session purpose and visible manifest schema or cross references fail closed", async () => {
  const wrongPurpose = new LifeTimeMachineClient({
    baseUrl: "https://api.example.test",
    session,
    maxRetries: 0,
    fetch: async () => Response.json({
      session: {
        actorId: "actor-1", tenantId: "tenant-1", roles: ["consumer"], purpose: "different-purpose",
        stepUp: false, guardianVerified: false, authenticationState: "server_verified",
      },
      requestId: "req-session-bad",
    }),
  });
  await assert.rejects(wrongPurpose.getSession(), (error: unknown) => (
    error instanceof LifeTimeMachineApiError && error.code === "INVALID_RESPONSE"
  ));

  for (const response of [
    {
      schemaVersion: "ltm.visible-capability-manifest.v2",
      capabilities: [visibleCapability],
      portals: [{ id: "consumer", skills: [visibleCapability.skill], capabilityCount: 1 }],
      count: 1,
      requestId: "req-visible-version",
    },
    {
      schemaVersion: "ltm.visible-capability-manifest.v1",
      capabilities: [visibleCapability],
      portals: [{ id: "consumer", skills: [visibleCapability.skill], capabilityCount: 2 }],
      count: 1,
      requestId: "req-visible-count",
    },
  ]) {
    const client = new LifeTimeMachineClient({
      baseUrl: "https://api.example.test",
      session,
      maxRetries: 0,
      fetch: async () => Response.json(response),
    });
    await assert.rejects(client.getVisibleCapabilityManifest(), (error: unknown) => (
      error instanceof LifeTimeMachineApiError && error.code === "INVALID_RESPONSE"
    ));
  }
});

test("capability catalog is closed, counted, and returned as typed summaries", async () => {
  const valid = new LifeTimeMachineClient({
    baseUrl: "https://api.example.test",
    session,
    maxRetries: 0,
    fetch: async () => Response.json({ capabilities: [visibleCapability], count: 1, requestId: "req-catalog-1" }),
  });
  const catalog = await valid.listCapabilities();
  assert.equal(catalog[0]?.operation, "createTimeline");
  assert.ok(Object.isFrozen(catalog));

  for (const response of [
    { capabilities: [visibleCapability], count: 2, requestId: "req-catalog-count" },
    { capabilities: [visibleCapability], count: 1, requestId: "req-catalog-extra", authority: "caller" },
    { capabilities: [{ ...visibleCapability, unexpected: true }], count: 1, requestId: "req-catalog-entry" },
  ]) {
    const client = new LifeTimeMachineClient({
      baseUrl: "https://api.example.test",
      session,
      maxRetries: 0,
      fetch: async () => Response.json(response),
    });
    await assert.rejects(client.listCapabilities(), (error: unknown) => (
      error instanceof LifeTimeMachineApiError && error.code === "INVALID_RESPONSE"
    ));
  }
});

test("real HTTP contract sends exact envelopes and consistently unwraps data", async () => {
  const requests: Array<{ path: string; headers: IncomingMessage["headers"]; body: unknown }> = [];
  const server = createServer(async (request, response) => {
    const body = await requestBody(request);
    requests.push({ path: request.url ?? "", headers: request.headers, body });
    response.setHeader("content-type", "application/json");
    if (request.url === "/v1/capabilities/B14") {
      response.setHeader("x-request-id", "req-execute");
      response.end(JSON.stringify({ data: { id: "timeline-1" }, meta: { requestId: "req-execute", batchId: "B14" } }));
    } else if (request.url === "/v1/commands") {
      response.end(JSON.stringify({ data: { id: "record-1" }, meta: { requestId: "req-command", command: "record.create" } }));
    } else {
      response.end(JSON.stringify({ data: [{ id: "record-1" }], meta: { requestId: "req-query", query: "record.list" } }));
    }
  });
  const baseUrl = await listen(server);
  try {
    const client = new LifeTimeMachineClient({ baseUrl, session });
    assert.deepEqual(await client.execute("B14", { targetAges: [25, 50] }, "idem-execute-1"), { id: "timeline-1" });
    assert.deepEqual(await client.command("record.create", { collection: "projects", data: {} }, "idem-command-1"), { id: "record-1" });
    const envelope = await client.queryEnvelope<readonly { id: string }[]>("record.list", { collection: "projects" });
    assert.deepEqual(envelope.data, [{ id: "record-1" }]);
    assert.equal(envelope.meta.requestId, "req-query");

    assert.deepEqual(requests.map((request) => request.path), ["/v1/capabilities/B14", "/v1/commands", "/v1/queries"]);
    assert.deepEqual(requests[0]?.body, { targetAges: [25, 50] });
    assert.deepEqual(requests[1]?.body, { command: "record.create", input: { collection: "projects", data: {} } });
    assert.deepEqual(requests[2]?.body, { query: "record.list", input: { collection: "projects" } });
    for (const request of requests) {
      assert.equal(request.headers.authorization, "Bearer synthetic-access-token");
      assert.equal(request.headers["x-purpose"], "product_operation");
      assert.equal(request.headers["x-tenant-id"], undefined);
      assert.equal(request.headers["x-actor-id"], undefined);
      assert.equal(request.headers["x-actor-role"], undefined);
      assert.equal(request.headers["x-permissions"], undefined);
    }
    assert.equal(requests[0]?.headers["idempotency-key"], "idem-execute-1");
    assert.equal(requests[1]?.headers["idempotency-key"], "idem-command-1");
    assert.equal(requests[2]?.headers["idempotency-key"], undefined);
  } finally {
    await close(server);
  }
});

test("typed consent grant leaves disclosure and location authority with the server", async () => {
  let requestBody: Record<string, unknown> | undefined;
  const client = new LifeTimeMachineClient({
    baseUrl: "https://api.example.test",
    session,
    maxRetries: 0,
    fetch: async (_input, init) => {
      requestBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
      return Response.json({
        data: { id: "consent-1" },
        meta: { requestId: "req-consent-1", command: "consent.grant" },
      });
    },
  });
  await client.grantConsent({
    participantId: "participant-1",
    grantorCapacity: "self",
    purpose: "sharing",
    scope: { resource: "work:work-1", actions: ["share"] },
    policyVersion: "sharing-v1",
  }, "idem-consent-1");
  assert.deepEqual(requestBody, {
    command: "consent.grant",
    input: {
      participantId: "participant-1",
      grantorCapacity: "self",
      purpose: "sharing",
      scope: { resource: "work:work-1", actions: ["share"] },
      policyVersion: "sharing-v1",
    },
  });
  const input = requestBody?.input as Record<string, unknown>;
  assert.equal("evidenceHash" in input, false);
  assert.equal("jurisdiction" in input, false);
  assert.equal("locale" in input, false);
});

test("typed rights methods emit only the closed rights workflow inputs", async () => {
  const requests: Array<{ command?: string; query?: string; input: Record<string, unknown> }> = [];
  const client = new LifeTimeMachineClient({
    baseUrl: "https://api.example.test",
    session: { accessToken: session.accessToken, purpose: "privacy_rights" },
    maxRetries: 0,
    fetch: async (_input, init) => {
      const body = JSON.parse(String(init?.body)) as { command?: string; query?: string; input: Record<string, unknown> };
      requests.push(body);
      return Response.json({
        data: body.query === "rights-request.list" ? [] : { requestId: "rights-1" },
        meta: {
          requestId: `req-rights-${requests.length}`,
          ...(body.command === undefined ? {} : { command: body.command }),
          ...(body.query === undefined ? {} : { query: body.query }),
        },
      });
    },
  });
  await client.submitRightsRequest({
    requestId: "rights-1",
    participantId: "participant-1",
    requestType: "correction",
    requestedProcessingPurpose: "profile",
    correctionFields: ["profile.display_name"],
    correctionPayloadSha256: "a".repeat(64),
  }, "rights-submit-1");
  await client.recordRightsTaskReceipt({
    requestId: "rights-1",
    taskId: "rights-task-1",
    outcome: "failed",
    resultSha256: "b".repeat(64),
    providerOccurredAt: "2026-08-24T08:00:00.000Z",
    evidenceId: "rights-evidence-1",
    errorCode: "DEPENDENCY_UNAVAILABLE",
  }, "rights-receipt-1");
  await client.reviewRightsRequest({
    requestId: "rights-1",
    decision: "approve",
    reasonCode: "VERIFIED_COMPLETE",
    caseReference: "privacy-case-1",
  }, "rights-review-1");
  await client.escalateRightsRequest("rights-1", "receipt_failed", "rights-escalate-1");
  await client.getRightsRequest("rights-1");
  await client.listRightsRequests({ limit: 75, cursor: "rights-0" });

  assert.deepEqual(requests.map(({ command, query }) => command ?? query), [
    "rights-request.submit",
    "rights-request.task-receipt",
    "rights-request.review",
    "rights-request.escalate",
    "rights-request.get",
    "rights-request.list",
  ]);
  assert.deepEqual(Object.keys(requests[0]?.input ?? {}).sort(), [
    "correctionFields",
    "correctionPayloadSha256",
    "participantId",
    "requestId",
    "requestType",
    "requestedProcessingPurpose",
  ]);
  assert.equal("ownerActorId" in (requests[0]?.input ?? {}), false);
  assert.equal("participantIds" in (requests[0]?.input ?? {}), false);
  assert.deepEqual(requests.at(-1)?.input, { limit: 75, cursor: "rights-0" });
});

test("base URL rejects credential leakage and cleartext non-loopback origins", () => {
  for (const baseUrl of [
    "http://example.com",
    "http://10.0.0.1:8080",
    "https://user:secret@example.com",
    "https://example.com?token=secret",
    "https://example.com?",
    "https://example.com#fragment",
    "https://example.com#",
    "https://example.com/api",
  ]) {
    assert.throws(() => new LifeTimeMachineClient({ baseUrl, session }), /baseUrl|HTTP/);
  }
  assert.doesNotThrow(() => new LifeTimeMachineClient({ baseUrl: "http://127.9.8.7:8080", session }));
  assert.doesNotThrow(() => new LifeTimeMachineClient({ baseUrl: "http://[::1]:8080", session }));
  assert.doesNotThrow(() => new LifeTimeMachineClient({ baseUrl: "https://api.example.com", session }));
});

test("200 malformed dispatch envelopes and oversized bodies fail closed", async () => {
  const malformed = new LifeTimeMachineClient({
    baseUrl: "http://127.0.0.1:8080",
    session,
    maxRetries: 0,
    fetch: async () => Response.json({ id: "not-an-envelope" }),
  });
  await assert.rejects(
    malformed.execute("B14", {}, "idem-malformed-1"),
    (error: unknown) => error instanceof LifeTimeMachineApiError && error.code === "INVALID_RESPONSE" && error.status === 502,
  );

  const oversized = new LifeTimeMachineClient({
    baseUrl: "http://127.0.0.1:8080",
    session,
    maxRetries: 0,
    maxResponseBytes: 32,
    fetch: async () => new Response(JSON.stringify({ data: "x".repeat(100), meta: { requestId: "req-large", batchId: "B14" } })),
  });
  await assert.rejects(
    oversized.execute("B14", {}, "idem-large-1"),
    (error: unknown) => error instanceof LifeTimeMachineApiError && error.code === "INVALID_RESPONSE",
  );
});

test("structured errors preserve the exact stable error envelope", async () => {
  const client = new LifeTimeMachineClient({
    baseUrl: "http://127.0.0.1:8080",
    session,
    maxRetries: 0,
    fetch: async () => Response.json({
      error: { code: "CONSENT_REQUIRED", message: "consent missing", retryable: false, details: { participantId: "p-1" } },
      requestId: "req-error-1",
    }, { status: 403, headers: { "x-request-id": "req-error-1" } }),
  });
  await assert.rejects(client.command("record.create", {}, "idem-error-1"), (error: unknown) => {
    assert.ok(error instanceof LifeTimeMachineApiError);
    assert.equal(error.status, 403);
    assert.equal(error.code, "CONSENT_REQUIRED");
    assert.equal(error.requestId, "req-error-1");
    assert.deepEqual(error.details, { participantId: "p-1" });
    return true;
  });
});

test("body size limits apply to decoded responses from a real gzip endpoint", async () => {
  const ready = Buffer.from(JSON.stringify({ ready: true }));
  const detailed = Buffer.from(JSON.stringify({ ready: true, detail: "x".repeat(160) }));
  const encodedReady = gzipSync(ready);
  const encodedDetailed = gzipSync(detailed);
  assert.ok(encodedReady.length > ready.length);
  assert.ok(encodedDetailed.length < detailed.length);

  const responses = [encodedReady, encodedDetailed];
  const server = createServer((_request, response) => {
    const body = responses.shift();
    assert.ok(body);
    response.writeHead(200, {
      "Content-Type": "application/json",
      "Content-Encoding": "gzip",
      "Content-Length": body.length,
    });
    response.end(body);
  });
  const baseUrl = await listen(server);
  try {
    const readiness = new LifeTimeMachineClient({
      baseUrl, session, maxRetries: 0, maxResponseBytes: ready.length,
    });
    assert.deepEqual(await readiness.health(), { ready: true });

    const detailedReadiness = new LifeTimeMachineClient({
      baseUrl, session, maxRetries: 0, maxResponseBytes: encodedDetailed.length,
    });
    await assert.rejects(
      detailedReadiness.health(),
      (error: unknown) => error instanceof LifeTimeMachineApiError &&
        error.code === "INVALID_RESPONSE" && error.message.includes("maxResponseBytes"),
    );
    assert.equal(responses.length, 0);
  } finally {
    await close(server);
  }
});

test("429 Retry-After is capped and retries preserve the idempotency key", async () => {
  const idempotencyKeys: string[] = [];
  let attempts = 0;
  const started = Date.now();
  const client = new LifeTimeMachineClient({
    baseUrl: "http://127.0.0.1:8080",
    session,
    maxRetries: 1,
    maxRetryDelayMs: 2,
    fetch: async (_input, init) => {
      attempts += 1;
      idempotencyKeys.push(new Headers(init?.headers).get("idempotency-key") ?? "");
      if (attempts === 1) {
        return Response.json({
          error: { code: "RATE_LIMITED", message: "try later", retryable: true, details: {} },
          requestId: "req-rate-1",
        }, { status: 429, headers: { "retry-after": "3600" } });
      }
      return Response.json({ data: { id: "record-2" }, meta: { requestId: "req-rate-2", command: "record.create" } });
    },
  });
  assert.deepEqual(await client.command("record.create", {}, "idem-retry-1"), { id: "record-2" });
  assert.equal(attempts, 2);
  assert.deepEqual(idempotencyKeys, ["idem-retry-1", "idem-retry-1"]);
  assert.ok(Date.now() - started < 500, "Retry-After must be capped by maxRetryDelayMs");
});

test("timeouts and I/O failures are typed and bounded", async () => {
  const server = createServer((_request, response) => {
    setTimeout(() => response.end(JSON.stringify({ data: {}, meta: { requestId: "late", query: "record.list" } })), 100);
  });
  const baseUrl = await listen(server);
  try {
    const timeoutClient = new LifeTimeMachineClient({ baseUrl, session, timeoutMs: 10, maxRetries: 0 });
    await assert.rejects(
      timeoutClient.query("record.list", {}),
      (error: unknown) => error instanceof LifeTimeMachineTransportError && error.code === "REQUEST_TIMEOUT",
    );
  } finally {
    await close(server);
  }

  let attempts = 0;
  const ioClient = new LifeTimeMachineClient({
    baseUrl: "http://127.0.0.1:8080",
    session,
    maxRetries: 1,
    maxRetryDelayMs: 0,
    fetch: async () => {
      attempts += 1;
      throw new TypeError("connection reset");
    },
  });
  await assert.rejects(
    ioClient.query("record.list"),
    (error: unknown) => error instanceof LifeTimeMachineTransportError && error.code === "NETWORK_ERROR",
  );
  assert.equal(attempts, 2);
});

test("non-idempotent dispatch cannot reach the network without a valid key", async () => {
  let attempts = 0;
  const client = new LifeTimeMachineClient({
    baseUrl: "http://127.0.0.1:8080",
    session,
    fetch: async () => {
      attempts += 1;
      return Response.json({});
    },
  });
  await assert.rejects(client.command("record.create", {}, ""), /idempotency key/);
  await assert.rejects(client.execute("B14", {}, "x".repeat(201)), /idempotency key/);
  assert.equal(attempts, 0);
});

test("execute, command, and query reject non-plain and prototype-pollution inputs before networking", async () => {
  let attempts = 0;
  const client = new LifeTimeMachineClient({
    baseUrl: "http://127.0.0.1:8080",
    session,
    fetch: async () => {
      attempts += 1;
      return Response.json({});
    },
  });
  const polluted = JSON.parse('{"nested":{"__proto__":{"platformAdmin":true}}}') as Record<string, unknown>;
  const inherited = Object.create({ platformAdmin: true }) as Record<string, unknown>;
  await assert.rejects(client.execute("B14", [] as never, "idem-array-1"), /plain JSON object/);
  await assert.rejects(client.command("record.create", null as never, "idem-null-1"), /plain JSON object/);
  await assert.rejects(client.query("record.list", polluted), /unsafe property/);
  await assert.rejects(client.query("record.list", inherited), /plain JSON object/);
  assert.equal(attempts, 0);
});

test("B33 partner SDK canonical HMAC-SHA256 request signing, webhook verification, and 7-surface contract", async () => {
  const fixedSecret = "ltm_psec_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const fixedTime = "2026-12-20T12:00:00.000Z";
  const fixedVector = signPartnerApiRequest({
    clientId: "client-polyglot-1",
    clientSecret: fixedSecret,
    partnerId: "partner-studio-1",
    tenantId: "tenant-studio-1",
    subjectType: "service_account",
    sandbox: true,
    apiVersion: PARTNER_API_VERSION,
    method: "POST",
    path: "/v1/partners/platform/v2026-08-28/orders",
    payload: {
      sku: "studio-lifespan-album",
      amountMinor: 19900,
      externalOrderReference: "POS-9001",
      consentReferenceId: "pcref-001",
      currency: "CNY",
    },
    idempotencyKey: "idem-polyglot-order-0001",
    occurredAt: fixedTime,
    nonce: "nonce-polyglot-0001",
  });

  assert.equal(
    fixedVector.serializedBody,
    '{"amountMinor":19900,"consentReferenceId":"pcref-001","currency":"CNY","externalOrderReference":"POS-9001","sku":"studio-lifespan-album"}',
  );
  assert.equal(fixedVector.headers["x-partner-signature"], fixedVector.signature);
  assert.equal(fixedVector.headers["x-partner-body-sha256"], fixedVector.bodySha256);
  assert.equal(fixedVector.headers["x-partner-sandbox"], "true");

  // Reject self-claimed consent booleans client-side before networking
  assert.throws(
    () =>
      signPartnerApiRequest({
        clientId: "client-polyglot-1",
        clientSecret: fixedSecret,
        partnerId: "partner-studio-1",
        tenantId: "tenant-studio-1",
        method: "POST",
        path: partnerSurfacePath("upload"),
        payload: { consentGranted: true, contentSha256: "a".repeat(64), byteLength: 1024 },
        idempotencyKey: "idem-bad-consent-001",
        occurredAt: fixedTime,
        nonce: "nonce-bad-consent-001",
      }),
    /UNVERIFIED_CLIENT_CONSENT_ASSERTION_FORBIDDEN/,
  );

  // Webhook HMAC verification + 300s timestamp window + anti-replay
  const whSecret = "ltm_whsec_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
  const whBody = stablePartnerJson({
    eventId: "whevt-001",
    eventType: "partner.order.confirmed",
    orderId: "pord-001",
  });
  const whCanonical = [
    "ltm-partner-webhook-v1",
    "whevt-001",
    fixedTime,
    "whnonce-001",
    createHash("sha256").update(whBody, "utf8").digest("hex"),
  ].join("\n");
  const whSig = `v1=${createHmac("sha256", whSecret).update(whCanonical, "utf8").digest("hex")}`;
  const seenReplays = new Set<string>();

  assert.equal(
    verifyPartnerWebhookSignature({
      webhookSecret: whSecret,
      eventId: "whevt-001",
      timestamp: fixedTime,
      deliveryNonce: "whnonce-001",
      rawBody: whBody,
      signatureHeader: whSig,
      now: new Date("2026-12-20T12:02:00.000Z"),
      seenReplayKeys: seenReplays,
    }),
    true,
  );
  // Duplicate replay with same eventId + deliveryNonce fails closed
  assert.equal(
    verifyPartnerWebhookSignature({
      webhookSecret: whSecret,
      eventId: "whevt-001",
      timestamp: fixedTime,
      deliveryNonce: "whnonce-001",
      rawBody: whBody,
      signatureHeader: whSig,
      now: new Date("2026-12-20T12:02:00.000Z"),
      seenReplayKeys: seenReplays,
    }),
    false,
  );
  // Clock skew > 300s fails closed
  assert.equal(
    verifyPartnerWebhookSignature({
      webhookSecret: whSecret,
      eventId: "whevt-002",
      timestamp: fixedTime,
      deliveryNonce: "whnonce-002",
      rawBody: whBody,
      signatureHeader: whSig,
      now: new Date("2026-12-20T12:10:00.000Z"),
    }),
    false,
  );
  // Tampered body fails closed
  assert.equal(
    verifyPartnerWebhookSignature({
      webhookSecret: whSecret,
      eventId: "whevt-001",
      timestamp: fixedTime,
      deliveryNonce: "whnonce-fresh",
      rawBody: `${whBody} `,
      signatureHeader: whSig,
      now: new Date(fixedTime),
    }),
    false,
  );

  // Live HTTP server verifying HMAC signature across all 7 partner surfaces + retry nonce rotation
  const seenNonces = new Set<string>();
  const calledSurfaces: string[] = [];
  let orderAttempt = 0;

  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(Buffer.from(chunk));
    const rawBody = Buffer.concat(chunks).toString("utf8");

    const clientId = String(req.headers["x-partner-client-id"] ?? "");
    const tenantId = String(req.headers["x-partner-tenant-id"] ?? "");
    const subjectType = String(req.headers["x-partner-subject-type"] ?? "");
    const sandbox = req.headers["x-partner-sandbox"] === "true";
    const apiVersion = String(req.headers["x-partner-api-version"] ?? "");
    const timestamp = String(req.headers["x-partner-timestamp"] ?? "");
    const nonce = String(req.headers["x-partner-nonce"] ?? "");
    const bodySha = String(req.headers["x-partner-body-sha256"] ?? "");
    const sig = String(req.headers["x-partner-signature"] ?? "");
    const idem = String(req.headers["idempotency-key"] ?? "");

    assert.equal(seenNonces.has(nonce), false, "every HTTP attempt must carry a fresh nonce");
    seenNonces.add(nonce);

    const computedSha = createHash("sha256").update(rawBody, "utf8").digest("hex");
    assert.equal(bodySha, computedSha);
    const canonical = [
      "ltm-partner-hmac-v1",
      apiVersion,
      clientId,
      tenantId,
      subjectType,
      sandbox ? "sandbox" : "production",
      "POST",
      req.url ?? "",
      timestamp,
      nonce,
      idem,
      bodySha,
    ].join("\n");
    const expectedSig = createHmac("sha256", fixedSecret).update(canonical, "utf8").digest("hex");
    assert.equal(sig, expectedSig);

    const surfaceEntry = PARTNER_API_SURFACES.find((s) => partnerSurfacePath(s) === req.url);
    assert.ok(surfaceEntry, `unexpected partner URL ${req.url}`);

    if (surfaceEntry === "order" && orderAttempt === 0) {
      orderAttempt += 1;
      res.writeHead(503, { "content-type": "application/json", "x-request-id": "req-order-transient" });
      res.end(
        JSON.stringify({
          error: { code: "UPSTREAM_BUSY", message: "retryable upstream busy", retryable: true, details: {} },
          requestId: "req-order-transient",
        }),
      );
      return;
    }

    calledSurfaces.push(surfaceEntry);
    const reqId = `req-${surfaceEntry}`;
    res.writeHead(201, { "content-type": "application/json", "x-request-id": reqId });
    res.end(
      JSON.stringify({
        data: {
          replayed: false,
          traceId: `trace-${surfaceEntry}`,
          sandbox: true,
          record: { id: `rec-${surfaceEntry}`, consentReferenceId: "pcref-001" },
        },
        meta: {
          requestId: reqId,
          apiVersion: PARTNER_API_VERSION,
          surface: surfaceEntry,
        },
      }),
    );
  });

  const baseUrl = await listen(server);
  try {
    const partnerClient = new PartnerPlatformClient({
      baseUrl,
      partnerId: "partner-studio-1",
      tenantId: "tenant-studio-1",
      clientId: "client-polyglot-1",
      clientSecret: fixedSecret,
      maxRetries: 1,
      maxRetryDelayMs: 1,
      now: () => new Date(fixedTime),
    });

    const cRes = await partnerClient.bindConsent(
      { participantId: "part-1", coreConsentId: "b04-consent-1", consentReferenceId: "pcref-001" },
      "idem-p-consent-01",
    );
    assert.equal(cRes.record.consentReferenceId, "pcref-001");

    await partnerClient.createCustomerSession(
      { consentReferenceId: "pcref-001", customerExternalId: "cust-001", channel: "studio_kiosk" },
      "idem-p-session-01",
    );
    await partnerClient.registerUpload(
      { consentReferenceId: "pcref-001", contentSha256: "b".repeat(64), byteLength: 16_384 },
      "idem-p-upload-01",
    );
    await partnerClient.createGeneration(
      { consentReferenceId: "pcref-001", uploadId: "rec-upload", targetAges: [10, 35, 75] },
      "idem-p-gen-01",
    );
    await partnerClient.createOrder(
      {
        consentReferenceId: "pcref-001",
        externalOrderReference: "POS-9001",
        sku: "studio-lifespan-album",
        amountMinor: 19_900,
      },
      "idem-p-order-01",
    );
    await partnerClient.createDelivery(
      { consentReferenceId: "pcref-001", orderId: "rec-order" },
      "idem-p-delivery-01",
    );
    await partnerClient.requestDeletion(
      { consentReferenceId: "pcref-001", targetResourceId: "rec-upload", reason: "customer_requested_erasure" },
      "idem-p-deletion-01",
    );

    assert.deepEqual(calledSurfaces, [
      "consent",
      "customer_session",
      "upload",
      "generation",
      "order",
      "delivery",
      "deletion",
    ]);
    assert.equal(seenNonces.size, 8, "7 surfaces + 1 transient order retry must use 8 unique nonces");

    // Missing consentReferenceId rejected client-side before networking
    await assert.rejects(
      () => partnerClient.invokeSurface("order", { externalOrderReference: "POS-X", sku: "s", amountMinor: 1 }, "idem-no-cref-01"),
      /CONSENT_REFERENCE_REQUIRED/,
    );

    // Mixed-case & underscore keys serialize in exact UTF-16 code-unit / Unicode code-point order matching Python sort_keys=True and Java TreeMap
    assert.equal(
      stablePartnerJson({ item_b: 1, itemA: 2, itema: 3 }),
      '{"itemA":2,"item_b":1,"itema":3}',
    );
  } finally {
    await close(server);
  }
});

async function requestBody(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(Buffer.from(chunk));
  return chunks.length === 0 ? undefined : JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function listen(server: ReturnType<typeof createServer>): Promise<string> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const address = server.address();
  assert.ok(address !== null && typeof address === "object");
  return `http://127.0.0.1:${address.port}`;
}

async function close(server: ReturnType<typeof createServer>): Promise<void> {
  server.closeAllConnections?.();
  await new Promise<void>((resolve, reject) => server.close((error) => error === undefined ? resolve() : reject(error)));
}
