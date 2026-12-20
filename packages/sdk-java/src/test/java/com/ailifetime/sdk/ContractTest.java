package com.ailifetime.sdk;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public final class ContractTest {
    private static final ClientSession SESSION = new ClientSession("synthetic-access-token", "product_operation");
    private final List<CapturedRequest> requests = new ArrayList<>();
    private final AtomicInteger retryAttempts = new AtomicInteger();
    private volatile boolean invalidVisibleManifest;
    private volatile boolean invalidSessionPurpose;
    private volatile boolean invalidCatalogCount;
    private volatile boolean invalidCatalogExtra;

    public static void main(String[] args) throws Exception {
        ContractTest test = new ContractTest();
        System.out.println("Java SDK contract tests: " + test.run() + " passed");
    }

    private int run() throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", this::handle);
        server.start();
        URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
        try {
            List<ThrowingRunnable> cases = List.of(
                () -> typedSessionAndVisibleManifest(baseUri),
                () -> invalidIdentityProjectionFailsClosed(baseUri),
                () -> typedCatalogFailsClosedOnEnvelopeDrift(baseUri),
                () -> exactRealHttpContract(baseUri),
                () -> typedConsentGrantLeavesDisclosureAndLocationWithServer(baseUri),
                () -> typedRightsSubmissionIsSubjectBound(baseUri),
                this::secureBaseUris,
                () -> malformedAndOversizedResponses(baseUri),
                () -> structuredError(baseUri),
                () -> boundedRetryAfter(baseUri),
                () -> timeoutAndIoAreTyped(baseUri),
                () -> missingIdempotencyNeverReachesNetwork(baseUri),
                this::responseBodyDeadlineAndChunkedLimit,
                this::b33PartnerHmacWebhookAndSevenSurfaces
            );
            for (ThrowingRunnable test : cases) test.run();
            return cases.size();
        } finally {
            server.stop(0);
        }
    }

    private void typedSessionAndVisibleManifest(URI baseUri) throws Exception {
        requests.clear();
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(2), 0);
        AuthenticatedSessionResponse authenticated = client.getSession();
        VisibleCapabilityManifest manifest = client.getVisibleCapabilityManifest();
        List<CapabilitySummary> catalog = client.listCapabilities();
        assertEquals("server_verified", authenticated.session().authenticationState());
        assertEquals(List.of(AuthenticatedRole.CONSUMER), authenticated.session().roles());
        assertEquals("ltm.visible-capability-manifest.v1", manifest.schemaVersion());
        assertEquals("createTimeline", manifest.capabilities().get(0).operation());
        assertEquals(CapabilityPortalId.CONSUMER, manifest.portals().get(0).id());
        assertEquals(1, manifest.portals().get(0).capabilityCount());
        assertEquals("createTimeline", catalog.get(0).operation());
        assertEquals(List.of("/v1/session", "/v1/capabilities/visible", "/v1/capabilities"), requests.stream().map(CapturedRequest::path).toList());
    }

    private void typedCatalogFailsClosedOnEnvelopeDrift(URI baseUri) throws Exception {
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(2), 0);
        invalidCatalogCount = true;
        try {
            ApiException countError = assertThrows(ApiException.class, client::listCapabilities);
            assertEquals("INVALID_RESPONSE", countError.code());
        } finally {
            invalidCatalogCount = false;
        }
        invalidCatalogExtra = true;
        try {
            ApiException extraError = assertThrows(ApiException.class, client::listCapabilities);
            assertEquals("INVALID_RESPONSE", extraError.code());
        } finally {
            invalidCatalogExtra = false;
        }
    }

    private void invalidIdentityProjectionFailsClosed(URI baseUri) throws Exception {
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(2), 0);
        invalidSessionPurpose = true;
        try {
            ApiException sessionError = assertThrows(ApiException.class, client::getSession);
            assertEquals("INVALID_RESPONSE", sessionError.code());
        } finally {
            invalidSessionPurpose = false;
        }
        invalidVisibleManifest = true;
        try {
            ApiException manifestError = assertThrows(ApiException.class, client::getVisibleCapabilityManifest);
            assertEquals("INVALID_RESPONSE", manifestError.code());
        } finally {
            invalidVisibleManifest = false;
        }
    }

    private void exactRealHttpContract(URI baseUri) throws Exception {
        requests.clear();
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(2), 0);
        assertEquals("{\"id\":\"timeline-1\"}", client.execute("B14", "{\"targetAges\":[25,50]}", "idem-execute-1"));
        assertEquals("{\"id\":\"record-1\"}", client.command("record.create", "{\"collection\":\"projects\",\"data\":{}}", "idem-command-1"));
        DispatchEnvelope envelope = client.queryEnvelope("record.list", "{\"collection\":\"projects\"}");
        assertEquals("[{\"id\":\"record-1\"}]", envelope.dataJson());
        assertEquals("req-query", envelope.meta().requestId());
        assertEquals(3, requests.size());
        assertEquals("/v1/capabilities/B14", requests.get(0).path());
        assertEquals("{\"targetAges\":[25,50]}", requests.get(0).body());
        assertEquals("{\"command\":\"record.create\",\"input\":{\"collection\":\"projects\",\"data\":{}}}", requests.get(1).body());
        assertEquals("{\"query\":\"record.list\",\"input\":{\"collection\":\"projects\"}}", requests.get(2).body());
        for (CapturedRequest request : requests) {
            assertEquals("Bearer synthetic-access-token", request.authorization());
            assertEquals("product_operation", request.purpose());
            assertEquals(null, request.tenant());
            assertEquals(null, request.actor());
            assertEquals(null, request.role());
        }
        assertEquals("idem-execute-1", requests.get(0).idempotencyKey());
        assertEquals("idem-command-1", requests.get(1).idempotencyKey());
        assertEquals(null, requests.get(2).idempotencyKey());
    }

    private void typedConsentGrantLeavesDisclosureAndLocationWithServer(URI baseUri) throws Exception {
        requests.clear();
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(2), 0);
        client.grantConsent(new ConsentGrantRequest(
            "participant-1",
            "self",
            "sharing",
            new ConsentScope("work:work-1", List.of("share")),
            "sharing-v1",
            null,
            null,
            null
        ), "idem-consent-1");
        assertEquals(1, requests.size());
        assertEquals("/v1/commands", requests.get(0).path());
        assertEquals(
            "{\"command\":\"consent.grant\",\"input\":{\"participantId\":\"participant-1\",\"grantorCapacity\":\"self\",\"purpose\":\"sharing\",\"scope\":{\"resource\":\"work:work-1\",\"actions\":[\"share\"]},\"policyVersion\":\"sharing-v1\"}}",
            requests.get(0).body()
        );
        assertTrue(!requests.get(0).body().contains("jurisdiction"), "client must not override jurisdiction");
        assertTrue(!requests.get(0).body().contains("locale"), "client must not override locale");
        assertTrue(!requests.get(0).body().contains("evidenceHash"), "client evidence acknowledgement must remain optional");
    }

    private void typedRightsSubmissionIsSubjectBound(URI baseUri) throws Exception {
        requests.clear();
        LifeTimeMachineClient client = new LifeTimeMachineClient(
            baseUri,
            new ClientSession("synthetic-access-token", "privacy_rights"),
            Duration.ofSeconds(2),
            0
        );
        client.submitRightsRequest(new RightsRequestSubmission(
            "participant-1",
            "correction",
            "profile",
            "rights-1",
            List.of("profile.display_name"),
            "a".repeat(64),
            null
        ), "rights-submit-1");
        assertEquals(1, requests.size());
        assertEquals(
            "{\"command\":\"rights-request.submit\",\"input\":{\"participantId\":\"participant-1\",\"requestType\":\"correction\",\"requestedProcessingPurpose\":\"profile\",\"requestId\":\"rights-1\",\"correctionFields\":[\"profile.display_name\"],\"correctionPayloadSha256\":\"" + "a".repeat(64) + "\"}}",
            requests.get(0).body()
        );
        assertTrue(!requests.get(0).body().contains("ownerActorId"), "owner is server-derived");
        assertTrue(!requests.get(0).body().contains("participantIds"), "participant binding is server-derived");
    }

    private void secureBaseUris() {
        for (String value : List.of(
            "http://example.com",
            "http://10.0.0.1:8080",
            "https://user:secret@example.com",
            "https://example.com?token=secret",
            "https://example.com#fragment",
            "https://example.com/api"
        )) {
            assertThrows(IllegalArgumentException.class, () -> new LifeTimeMachineClient(URI.create(value), SESSION, Duration.ofSeconds(1), 0));
        }
        new LifeTimeMachineClient(URI.create("http://127.9.8.7:8080"), SESSION, Duration.ofSeconds(1), 0);
        new LifeTimeMachineClient(URI.create("http://[::1]:8080"), SESSION, Duration.ofSeconds(1), 0);
        new LifeTimeMachineClient(URI.create("https://api.example.com"), SESSION, Duration.ofSeconds(1), 0);
    }

    private void malformedAndOversizedResponses(URI baseUri) throws Exception {
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(2), 0);
        ApiException malformed = assertThrows(ApiException.class, () -> client.command("malformed.operation", "{}", "idem-malformed-1"));
        assertEquals(502, malformed.status());
        assertEquals("INVALID_RESPONSE", malformed.code());

        LifeTimeMachineClient bounded = new LifeTimeMachineClient(
            baseUri, SESSION, Duration.ofSeconds(2), 0, 32, Duration.ZERO
        );
        ApiException oversized = assertThrows(ApiException.class, () -> bounded.command("large.operation", "{}", "idem-large-1"));
        assertEquals("INVALID_RESPONSE", oversized.code());
    }

    private void structuredError(URI baseUri) throws Exception {
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(2), 0);
        ApiException error = assertThrows(ApiException.class, () -> client.command("error.operation", "{}", "idem-error-1"));
        assertEquals(403, error.status());
        assertEquals("CONSENT_REQUIRED", error.code());
        assertEquals("req-error-1", error.requestId());
        assertEquals("{\"participantId\":\"p-1\"}", error.detailsJson());
    }

    private void boundedRetryAfter(URI baseUri) throws Exception {
        retryAttempts.set(0);
        long started = System.nanoTime();
        LifeTimeMachineClient client = new LifeTimeMachineClient(
            baseUri, SESSION, Duration.ofSeconds(2), 1, 2048, Duration.ofMillis(2)
        );
        assertEquals("{\"id\":\"record-2\"}", client.command("retry.operation", "{}", "idem-retry-1"));
        assertEquals(2, retryAttempts.get());
        assertTrue(Duration.ofNanos(System.nanoTime() - started).toMillis() < 500, "Retry-After must be capped");
        List<CapturedRequest> retryRequests = requests.stream().filter(request -> request.body().contains("retry.operation")).toList();
        assertEquals(2, retryRequests.size());
        assertEquals("idem-retry-1", retryRequests.get(0).idempotencyKey());
        assertEquals("idem-retry-1", retryRequests.get(1).idempotencyKey());
    }

    private void timeoutAndIoAreTyped(URI baseUri) throws Exception {
        LifeTimeMachineClient timeoutClient = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofMillis(10), 0);
        TransportException timeout = assertThrows(TransportException.class, () -> timeoutClient.query("delay.operation", "{}"));
        assertEquals("REQUEST_TIMEOUT", timeout.code());

        int unusedPort;
        try (ServerSocket socket = new ServerSocket(0)) {
            unusedPort = socket.getLocalPort();
        }
        LifeTimeMachineClient ioClient = new LifeTimeMachineClient(
            URI.create("http://127.0.0.1:" + unusedPort), SESSION, Duration.ofMillis(100), 1, 2048, Duration.ZERO
        );
        TransportException io = assertThrows(TransportException.class, () -> ioClient.query("record.list", "{}"));
        assertEquals("NETWORK_ERROR", io.code());
    }

    private void missingIdempotencyNeverReachesNetwork(URI baseUri) {
        int before = requests.size();
        LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofSeconds(1), 2);
        assertThrows(IllegalArgumentException.class, () -> client.command("record.create", "{}", ""));
        assertThrows(IllegalArgumentException.class, () -> client.execute("B14", "{}", "x".repeat(201)));
        assertEquals(before, requests.size());
    }

    private void responseBodyDeadlineAndChunkedLimit() throws Exception {
        CountDownLatch bodyStarted = new CountDownLatch(1);
        CountDownLatch releaseBody = new CountDownLatch(1);
        AtomicInteger attempts = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/health/ready", exchange -> {
            try (exchange) {
                if (attempts.incrementAndGet() == 1) {
                    byte[] body = "{\"ready\":true}".getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body, 0, 1);
                    exchange.getResponseBody().flush();
                    bodyStarted.countDown();
                    try {
                        releaseBody.await(2, TimeUnit.SECONDS);
                    } catch (InterruptedException error) {
                        Thread.currentThread().interrupt();
                        throw new IOException("interrupted while sending test response", error);
                    }
                    exchange.getResponseBody().write(body, 1, body.length - 1);
                } else {
                    exchange.sendResponseHeaders(200, 0);
                    exchange.getResponseBody().write(
                        ("{\"ready\":true,\"detail\":\"" + "x".repeat(64) + "\"}").getBytes(StandardCharsets.UTF_8)
                    );
                }
            }
        });
        server.start();
        URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
        try {
            LifeTimeMachineClient client = new LifeTimeMachineClient(baseUri, SESSION, Duration.ofMillis(500), 0);
            TransportException error = assertThrows(TransportException.class, client::health);
            assertEquals("REQUEST_TIMEOUT", error.code());
            assertEquals(0L, bodyStarted.getCount());
            assertEquals(1, attempts.get());
            releaseBody.countDown();

            LifeTimeMachineClient limited = new LifeTimeMachineClient(
                baseUri, SESSION, Duration.ofSeconds(2), 0, 32, Duration.ZERO
            );
            ApiException oversized = assertThrows(ApiException.class, limited::health);
            assertEquals("INVALID_RESPONSE", oversized.code());
            assertEquals(2, attempts.get());
        } finally {
            releaseBody.countDown();
            server.stop(0);
        }
    }

    private void b33PartnerHmacWebhookAndSevenSurfaces() throws Exception {
        String fixedSecret = "ltm_psec_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        String fixedTime = "2026-12-20T12:00:00.000Z";
        Instant fixedInstant = Instant.parse(fixedTime);

        LifeTimeMachineClient.SignedPartnerApiRequest signed = LifeTimeMachineClient.signPartnerApiRequest(
            "client-polyglot-1",
            fixedSecret,
            "partner-studio-1",
            "tenant-studio-1",
            "service_account",
            true,
            LifeTimeMachineClient.PARTNER_API_VERSION,
            "POST",
            "/v1/partners/platform/v2026-08-28/orders",
            "{\"sku\":\"studio-lifespan-album\",\"amountMinor\":19900,\"externalOrderReference\":\"POS-9001\",\"consentReferenceId\":\"pcref-001\",\"currency\":\"CNY\"}",
            "idem-polyglot-order-0001",
            fixedTime,
            "nonce-polyglot-0001"
        );
        // Exact cross-language byte-for-byte parity with TypeScript & Python SDKs
        assertEquals(
            "{\"amountMinor\":19900,\"consentReferenceId\":\"pcref-001\",\"currency\":\"CNY\",\"externalOrderReference\":\"POS-9001\",\"sku\":\"studio-lifespan-album\"}",
            signed.serializedBody()
        );
        assertEquals("df14af830251a985b94d425ae44c53fa39ae2cf3946c95bb6b29ffbe3cb38a88", signed.bodySha256());
        assertEquals("45213726c7e2ae7dee2cdf2e63e3c3b48c6247adb882f845927c22c8ad2b31ef", signed.signature());

        assertThrows(
            IllegalArgumentException.class,
            () -> LifeTimeMachineClient.signPartnerApiRequest(
                "client-polyglot-1",
                fixedSecret,
                "partner-studio-1",
                "tenant-studio-1",
                "service_account",
                true,
                LifeTimeMachineClient.PARTNER_API_VERSION,
                "POST",
                LifeTimeMachineClient.partnerSurfacePath("upload", LifeTimeMachineClient.PARTNER_API_VERSION),
                "{\"consentGranted\":true,\"contentSha256\":\"" + "a".repeat(64) + "\",\"byteLength\":1024}",
                "idem-bad-consent-001",
                fixedTime,
                "nonce-bad-consent-001"
            )
        );

        String whSecret = "ltm_whsec_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        String whBody = LifeTimeMachineClient.stablePartnerJson(
            "{\"orderId\":\"pord-001\",\"eventId\":\"whevt-001\",\"eventType\":\"partner.order.confirmed\"}"
        );
        String whSha = HexFormat.of().formatHex(
            MessageDigest.getInstance("SHA-256").digest(whBody.getBytes(StandardCharsets.UTF_8))
        );
        String whCanonical = String.join("\n", "ltm-partner-webhook-v1", "whevt-001", fixedTime, "whnonce-001", whSha);
        Mac whMac = Mac.getInstance("HmacSHA256");
        whMac.init(new SecretKeySpec(whSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        String whSig = "v1=" + HexFormat.of().formatHex(whMac.doFinal(whCanonical.getBytes(StandardCharsets.UTF_8)));

        Set<String> seenReplays = new HashSet<>();
        assertTrue(
            LifeTimeMachineClient.verifyPartnerWebhookSignature(
                whSecret, "whevt-001", fixedTime, "whnonce-001", whBody, whSig,
                Instant.parse("2026-12-20T12:02:00.000Z"), seenReplays, null
            ),
            "valid webhook signature must verify"
        );
        assertTrue(
            !LifeTimeMachineClient.verifyPartnerWebhookSignature(
                whSecret, "whevt-001", fixedTime, "whnonce-001", whBody, whSig,
                Instant.parse("2026-12-20T12:02:00.000Z"), seenReplays, null
            ),
            "replayed webhook nonce must fail closed"
        );
        assertTrue(
            !LifeTimeMachineClient.verifyPartnerWebhookSignature(
                whSecret, "whevt-002", fixedTime, "whnonce-002", whBody, whSig,
                Instant.parse("2026-12-20T12:10:00.000Z"), null, null
            ),
            "clock-skewed webhook must fail closed"
        );

        Set<String> seenNonces = ConcurrentHashMap.newKeySet();
        List<String> calledSurfaces = new ArrayList<>();
        AtomicInteger orderAttempts = new AtomicInteger();

        HttpServer partnerServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        partnerServer.createContext("/", exchange -> {
            byte[] rawBytes = exchange.getRequestBody().readAllBytes();
            String rawStr = new String(rawBytes, StandardCharsets.UTF_8);
            String path = exchange.getRequestURI().getPath();
            String clientId = exchange.getRequestHeaders().getFirst("X-Partner-Client-Id");
            String tenantId = exchange.getRequestHeaders().getFirst("X-Partner-Tenant-Id");
            String subjectType = exchange.getRequestHeaders().getFirst("X-Partner-Subject-Type");
            boolean sandbox = "true".equals(exchange.getRequestHeaders().getFirst("X-Partner-Sandbox"));
            String apiVer = exchange.getRequestHeaders().getFirst("X-Partner-Api-Version");
            String ts = exchange.getRequestHeaders().getFirst("X-Partner-Timestamp");
            String nonce = exchange.getRequestHeaders().getFirst("X-Partner-Nonce");
            String bodySha = exchange.getRequestHeaders().getFirst("X-Partner-Body-Sha256");
            String sig = exchange.getRequestHeaders().getFirst("X-Partner-Signature");
            String idem = exchange.getRequestHeaders().getFirst("Idempotency-Key");

            if (!seenNonces.add(nonce)) {
                respond(exchange, 409, "{\"error\":{\"code\":\"REPLAY\",\"message\":\"replayed nonce\",\"retryable\":false,\"details\":{}},\"requestId\":\"r-replay\"}", "r-replay", null);
                return;
            }
            try {
                String computedSha = HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(rawStr.getBytes(StandardCharsets.UTF_8))
                );
                String canonical = String.join(
                    "\n",
                    "ltm-partner-hmac-v1",
                    apiVer,
                    clientId,
                    tenantId,
                    subjectType,
                    sandbox ? "sandbox" : "production",
                    "POST",
                    path,
                    ts,
                    nonce,
                    idem,
                    bodySha
                );
                Mac mac = Mac.getInstance("HmacSHA256");
                mac.init(new SecretKeySpec(fixedSecret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
                String expectedSig = HexFormat.of().formatHex(mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8)));
                if (!computedSha.equals(bodySha) || !expectedSig.equals(sig)) {
                    respond(exchange, 403, "{\"error\":{\"code\":\"BAD_SIG\",\"message\":\"bad sig\",\"retryable\":false,\"details\":{}},\"requestId\":\"r-sig\"}", "r-sig", null);
                    return;
                }
            } catch (Exception err) {
                throw new IOException("crypto failure", err);
            }

            String matchedSurface = null;
            for (String candidate : LifeTimeMachineClient.PARTNER_API_SURFACES) {
                if (LifeTimeMachineClient.partnerSurfacePath(candidate, LifeTimeMachineClient.PARTNER_API_VERSION).equals(path)) {
                    matchedSurface = candidate;
                    break;
                }
            }
            if (matchedSurface == null) {
                respond(exchange, 404, "{\"error\":{\"code\":\"NOT_FOUND\",\"message\":\"missing\",\"retryable\":false,\"details\":{}},\"requestId\":\"r-404\"}", "r-404", null);
                return;
            }
            if ("order".equals(matchedSurface) && orderAttempts.getAndIncrement() == 0) {
                respond(exchange, 503, "{\"error\":{\"code\":\"BUSY\",\"message\":\"transient\",\"retryable\":true,\"details\":{}},\"requestId\":\"r-transient\"}", "r-transient", null);
                return;
            }
            synchronized (calledSurfaces) {
                calledSurfaces.add(matchedSurface);
            }
            String reqId = "req-" + matchedSurface;
            respond(
                exchange,
                201,
                "{\"data\":{\"replayed\":false,\"traceId\":\"trace-" + matchedSurface + "\",\"sandbox\":true,\"record\":{\"id\":\"rec-" + matchedSurface + "\",\"consentReferenceId\":\"pcref-001\"}},\"meta\":{\"requestId\":\"" + reqId + "\",\"apiVersion\":\"" + LifeTimeMachineClient.PARTNER_API_VERSION + "\",\"surface\":\"" + matchedSurface + "\"}}",
                reqId,
                null
            );
        });
        partnerServer.start();
        URI partnerBase = URI.create("http://127.0.0.1:" + partnerServer.getAddress().getPort());
        try {
            LifeTimeMachineClient.PartnerPlatformClient partnerClient = new LifeTimeMachineClient.PartnerPlatformClient(
                partnerBase,
                "partner-studio-1",
                "tenant-studio-1",
                "client-polyglot-1",
                fixedSecret,
                "service_account",
                true,
                LifeTimeMachineClient.PARTNER_API_VERSION,
                Duration.ofSeconds(2),
                1,
                65536,
                Duration.ofMillis(1),
                () -> fixedInstant
            );

            LifeTimeMachineClient.PartnerSurfaceResult cRes = partnerClient.bindConsent(
                "part-1", "b04-consent-1", "age_transformation", "pcref-001", "idem-jv-consent-01"
            );
            assertTrue(cRes.recordJson().contains("\"consentReferenceId\":\"pcref-001\""), "consent record returned");

            partnerClient.createCustomerSession("pcref-001", "cust-001", "studio_kiosk", null, "idem-jv-session-01");
            partnerClient.registerUpload("pcref-001", "b".repeat(64), 16384L, null, "idem-jv-upload-01");
            partnerClient.createGeneration("pcref-001", "rec-upload", List.of(10, 35, 75), null, null, "idem-jv-gen-01");
            partnerClient.createOrder("pcref-001", "POS-9001", "studio-lifespan-album", 19900L, "CNY", null, null, "idem-jv-order-01");
            partnerClient.createDelivery("pcref-001", "rec-order", null, null, "idem-jv-delivery-01");
            partnerClient.requestDeletion("pcref-001", "rec-upload", "customer_requested_erasure", null, "idem-jv-deletion-01");

            assertEquals(
                List.of("consent", "customer_session", "upload", "generation", "order", "delivery", "deletion"),
                calledSurfaces
            );
            assertEquals(8, seenNonces.size());

            assertThrows(
                IllegalArgumentException.class,
                () -> partnerClient.invokeSurface("order", "{\"externalOrderReference\":\"X\",\"sku\":\"s\",\"amountMinor\":1}", "idem-jv-nocref-01")
            );
        } finally {
            partnerServer.stop(0);
        }
    }

    private void handle(HttpExchange exchange) throws IOException {
        String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        requests.add(new CapturedRequest(
            exchange.getRequestURI().getPath(),
            body,
            exchange.getRequestHeaders().getFirst("Authorization"),
            exchange.getRequestHeaders().getFirst("X-Purpose"),
            exchange.getRequestHeaders().getFirst("Idempotency-Key"),
            exchange.getRequestHeaders().getFirst("X-Tenant-Id"),
            exchange.getRequestHeaders().getFirst("X-Actor-Id"),
            exchange.getRequestHeaders().getFirst("X-Actor-Role")
        ));
        String path = exchange.getRequestURI().getPath();
        if ("/v1/session".equals(path)) {
            String purpose = invalidSessionPurpose ? "wrong-purpose" : "product_operation";
            respond(exchange, 200, "{\"session\":{\"actorId\":\"actor-1\",\"tenantId\":\"tenant-1\",\"roles\":[\"consumer\"],\"purpose\":\"" + purpose + "\",\"stepUp\":false,\"guardianVerified\":false,\"authenticationState\":\"server_verified\"},\"requestId\":\"req-session-1\"}", null, null);
            return;
        }
        if ("/v1/capabilities/visible".equals(path)) {
            int capabilityCount = invalidVisibleManifest ? 2 : 1;
            respond(exchange, 200, "{\"schemaVersion\":\"ltm.visible-capability-manifest.v1\",\"capabilities\":[{\"batchId\":\"B14\",\"skill\":\"building-age-media-pipeline\",\"operation\":\"createTimeline\",\"permission\":\"record:create\",\"portalId\":\"consumer\",\"mode\":\"external-command\",\"requirements\":[\"B14-R01\",\"B14-R02\",\"B14-R03\",\"B14-R04\",\"B14-R05\"],\"requiresExternalEvidence\":false}],\"portals\":[{\"id\":\"consumer\",\"skills\":[\"building-age-media-pipeline\"],\"capabilityCount\":" + capabilityCount + "}],\"count\":1,\"requestId\":\"req-visible-1\"}", null, null);
            return;
        }
        if ("/v1/capabilities".equals(path)) {
            String extra = invalidCatalogExtra ? ",\"authority\":\"caller\"" : "";
            int count = invalidCatalogCount ? 2 : 1;
            respond(exchange, 200, "{\"capabilities\":[{\"batchId\":\"B14\",\"skill\":\"building-age-media-pipeline\",\"operation\":\"createTimeline\",\"permission\":\"record:create\",\"portalId\":\"consumer\",\"mode\":\"external-command\",\"requirements\":[\"B14-R01\",\"B14-R02\",\"B14-R03\",\"B14-R04\",\"B14-R05\"],\"requiresExternalEvidence\":false}],\"count\":" + count + ",\"requestId\":\"req-catalog-1\"" + extra + "}", null, null);
            return;
        }
        if ("/v1/capabilities/B14".equals(path)) {
            respond(exchange, 200, "{\"data\":{\"id\":\"timeline-1\"},\"meta\":{\"requestId\":\"req-execute\",\"batchId\":\"B14\"}}", "req-execute", null);
            return;
        }
        if ("/v1/queries".equals(path)) {
            if (body.contains("delay.operation")) {
                try {
                    Thread.sleep(100);
                } catch (InterruptedException error) {
                    Thread.currentThread().interrupt();
                }
            }
            respond(exchange, 200, "{\"data\":[{\"id\":\"record-1\"}],\"meta\":{\"requestId\":\"req-query\",\"query\":" + (body.contains("delay.operation") ? "\"delay.operation\"" : "\"record.list\"") + "}}", null, null);
            return;
        }
        if (body.contains("\"command\":\"consent.grant\"")) {
            respond(exchange, 200, "{\"data\":{\"id\":\"consent-1\"},\"meta\":{\"requestId\":\"req-consent-1\",\"command\":\"consent.grant\"}}", null, null);
        } else if (body.contains("\"command\":\"rights-request.submit\"")) {
            respond(exchange, 200, "{\"data\":{\"requestId\":\"rights-1\"},\"meta\":{\"requestId\":\"req-rights-1\",\"command\":\"rights-request.submit\"}}", null, null);
        } else if (body.contains("malformed.operation")) {
            respond(exchange, 200, "{\"id\":\"not-an-envelope\"}", null, null);
        } else if (body.contains("large.operation")) {
            respond(exchange, 200, "{\"data\":\"" + "x".repeat(100) + "\",\"meta\":{\"requestId\":\"req-large\",\"command\":\"large.operation\"}}", null, null);
        } else if (body.contains("error.operation")) {
            respond(exchange, 403, "{\"error\":{\"code\":\"CONSENT_REQUIRED\",\"message\":\"missing\",\"retryable\":false,\"details\":{\"participantId\":\"p-1\"}},\"requestId\":\"req-error-1\"}", "req-error-1", null);
        } else if (body.contains("retry.operation") && retryAttempts.incrementAndGet() == 1) {
            respond(exchange, 429, "{\"error\":{\"code\":\"RATE_LIMITED\",\"message\":\"later\",\"retryable\":true,\"details\":{}},\"requestId\":\"req-rate-1\"}", null, "3600");
        } else if (body.contains("retry.operation")) {
            respond(exchange, 200, "{\"data\":{\"id\":\"record-2\"},\"meta\":{\"requestId\":\"req-rate-2\",\"command\":\"retry.operation\"}}", null, null);
        } else {
            respond(exchange, 200, "{\"data\":{\"id\":\"record-1\"},\"meta\":{\"requestId\":\"req-command\",\"command\":\"record.create\"}}", null, null);
        }
    }

    private static void respond(HttpExchange exchange, int status, String value, String requestId, String retryAfter) throws IOException {
        byte[] body = value.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        if (requestId != null) exchange.getResponseHeaders().set("X-Request-Id", requestId);
        if (retryAfter != null) exchange.getResponseHeaders().set("Retry-After", retryAfter);
        try {
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
        } finally {
            exchange.close();
        }
    }

    private static void assertEquals(Object expected, Object actual) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError("expected " + expected + " but was " + actual);
        }
    }

    private static void assertTrue(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static <T extends Throwable> T assertThrows(Class<T> type, ThrowingRunnable action) {
        try {
            action.run();
        } catch (Throwable error) {
            if (type.isInstance(error)) return type.cast(error);
            throw new AssertionError("expected " + type.getSimpleName() + " but caught " + error, error);
        }
        throw new AssertionError("expected " + type.getSimpleName());
    }

    private record CapturedRequest(
        String path,
        String body,
        String authorization,
        String purpose,
        String idempotencyKey,
        String tenant,
        String actor,
        String role
    ) {}

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
