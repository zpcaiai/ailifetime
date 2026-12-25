from __future__ import annotations

import hashlib
import hmac
import json
import sys
import threading
import time
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ailifetime_sdk import (
    ApiError,
    ClientSession,
    ConsentGrantRequest,
    ConsentScope,
    LifeTimeMachineClient,
    RightsRequestSubmission,
    RightsReviewRequest,
    TransportError,
)
from ailifetime_sdk.client import (
    PARTNER_API_SURFACES,
    PARTNER_API_VERSION,
    PartnerPlatformClient,
    partner_surface_path,
    sign_partner_api_request,
    stable_partner_json,
    verify_partner_webhook_signature,
)


class _ContractHandler(BaseHTTPRequestHandler):
    requests: list[dict[str, Any]] = []
    logs: list[str] = []

    def do_GET(self) -> None:
        self.requests.append({"path": self.path, "headers": dict(self.headers.items()), "body": None})
        if self.path == "/v1/session":
            self._json({
                "session": {
                    "actorId": "actor-1",
                    "tenantId": "tenant-1",
                    "roles": ["consumer"],
                    "purpose": "product_operation",
                    "stepUp": False,
                    "guardianVerified": False,
                    "authenticationState": "server_verified",
                },
                "requestId": "req-session-1",
            })
        elif self.path == "/v1/capabilities/visible":
            self._json({
                "schemaVersion": "ltm.visible-capability-manifest.v1",
                "capabilities": [{
                    "batchId": "B14",
                    "skill": "building-age-media-pipeline",
                    "operation": "createTimeline",
                    "permission": "record:create",
                    "portalId": "consumer",
                    "mode": "external-command",
                    "requirements": ["B14-R01", "B14-R02", "B14-R03", "B14-R04", "B14-R05"],
                    "requiresExternalEvidence": False,
                }],
                "portals": [{
                    "id": "consumer",
                    "skills": ["building-age-media-pipeline"],
                    "capabilityCount": 1,
                }],
                "count": 1,
                "requestId": "req-visible-1",
            })
        elif self.path == "/v1/capabilities":
            self._json({
                "capabilities": [{
                    "batchId": "B14",
                    "skill": "building-age-media-pipeline",
                    "operation": "createTimeline",
                    "permission": "record:create",
                    "portalId": "consumer",
                    "mode": "external-command",
                    "requirements": ["B14-R01", "B14-R02", "B14-R03", "B14-R04", "B14-R05"],
                    "requiresExternalEvidence": False,
                }],
                "count": 1,
                "requestId": "req-catalog-1",
            })
        else:
            self._json({"error": {"code": "NOT_FOUND", "message": "missing", "retryable": False, "details": {}}, "requestId": "req-404"}, status=404)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length))
        self.requests.append({"path": self.path, "headers": dict(self.headers.items()), "body": body})
        if self.path == "/v1/capabilities/B14":
            self._json({"data": {"id": "timeline-1"}, "meta": {"requestId": "req-execute", "batchId": "B14"}}, "req-execute")
        elif self.path == "/v1/commands":
            command = body["command"]
            self._json({"data": {"id": "record-1"}, "meta": {"requestId": "req-command", "command": command}})
        elif self.path == "/v1/queries":
            self._json({"data": [{"id": "record-1"}], "meta": {"requestId": "req-query", "query": "record.list"}})
        else:
            self._json({"error": {"code": "NOT_FOUND", "message": "missing", "retryable": False, "details": {}}, "requestId": "req-404"}, status=404)

    def _json(self, value: object, request_id: str | None = None, status: int = 200) -> None:
        body = json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if request_id:
            self.send_header("X-Request-Id", request_id)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        message = _format % _args if _args else _format
        self.logs.append(message)


class ClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.session = ClientSession("synthetic-access-token", "product_operation")

    def test_typed_session_and_visible_manifest_validate_server_projection(self) -> None:
        _ContractHandler.requests = []
        server, base_url = self._server(_ContractHandler)
        try:
            client = LifeTimeMachineClient(base_url, self.session)
            authenticated = client.get_session()
            manifest = client.get_visible_capability_manifest()
            catalog = client.list_capabilities()
            self.assertEqual(authenticated.session.authentication_state, "server_verified")
            self.assertEqual(authenticated.session.roles, ("consumer",))
            self.assertEqual(manifest.schema_version, "ltm.visible-capability-manifest.v1")
            self.assertEqual(manifest.capabilities[0].operation, "createTimeline")
            self.assertEqual(manifest.portals[0].capability_count, 1)
            self.assertEqual(catalog[0].operation, "createTimeline")
            self.assertNotIsInstance(catalog[0], dict)
            self.assertEqual(
                [request["path"] for request in _ContractHandler.requests],
                ["/v1/session", "/v1/capabilities/visible", "/v1/capabilities"],
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_session_purpose_and_visible_manifest_cross_references_fail_closed(self) -> None:
        wrong_purpose = json.dumps({
            "session": {
                "actorId": "actor-1", "tenantId": "tenant-1", "roles": ["consumer"], "purpose": "wrong",
                "stepUp": False, "guardianVerified": False, "authenticationState": "server_verified",
            },
            "requestId": "req-session-bad",
        }).encode()
        client = LifeTimeMachineClient(
            "http://127.0.0.1:8080", self.session, max_retries=0,
            transport=lambda _request, _timeout, _maximum: (200, {}, wrong_purpose),
        )
        with self.assertRaises(ApiError) as caught:
            client.get_session()
        self.assertEqual(caught.exception.code, "INVALID_RESPONSE")

    def test_catalog_is_typed_counted_and_closed(self) -> None:
        base = {
            "capabilities": [{
                "batchId": "B14", "skill": "building-age-media-pipeline", "operation": "createTimeline",
                "permission": "record:create", "portalId": "consumer", "mode": "external-command",
                "requirements": ["B14-R01", "B14-R02", "B14-R03", "B14-R04", "B14-R05"],
                "requiresExternalEvidence": False,
            }],
            "count": 1,
            "requestId": "req-catalog",
        }
        for mutation in ({"count": 2}, {"authority": "caller"}):
            body = json.dumps({**base, **mutation}).encode()
            client = LifeTimeMachineClient(
                "http://127.0.0.1:8080", self.session, max_retries=0,
                transport=lambda _request, _timeout, _maximum, body=body: (200, {}, body),
            )
            with self.assertRaises(ApiError) as caught:
                client.list_capabilities()
            self.assertEqual(caught.exception.code, "INVALID_RESPONSE")

        invalid_manifest = json.dumps({
            "schemaVersion": "ltm.visible-capability-manifest.v1",
            "capabilities": [{
                "batchId": "B14", "skill": "building-age-media-pipeline", "operation": "createTimeline",
                "permission": "record:create", "portalId": "consumer", "mode": "external-command",
                "requirements": ["B14-R01", "B14-R02", "B14-R03", "B14-R04", "B14-R05"],
                "requiresExternalEvidence": False,
            }],
            "portals": [{"id": "consumer", "skills": ["building-age-media-pipeline"], "capabilityCount": 2}],
            "count": 1,
            "requestId": "req-visible-bad",
        }).encode()
        client = LifeTimeMachineClient(
            "http://127.0.0.1:8080", self.session, max_retries=0,
            transport=lambda _request, _timeout, _maximum: (200, {}, invalid_manifest),
        )
        with self.assertRaises(ApiError) as caught:
            client.get_visible_capability_manifest()
        self.assertEqual(caught.exception.code, "INVALID_RESPONSE")

    def test_real_http_contract_sends_exact_envelopes_and_unwraps_data(self) -> None:
        _ContractHandler.requests = []
        server, base_url = self._server(_ContractHandler)
        try:
            client = LifeTimeMachineClient(base_url, self.session)
            self.assertEqual(client.execute("B14", {"targetAges": [25, 50]}, "idem-execute-1"), {"id": "timeline-1"})
            self.assertEqual(client.command("record.create", {"collection": "projects", "data": {}}, "idem-command-1"), {"id": "record-1"})
            envelope = client.query_envelope("record.list", {"collection": "projects"})
            self.assertEqual(envelope.data, [{"id": "record-1"}])
            self.assertEqual(envelope.meta.request_id, "req-query")

            requests = _ContractHandler.requests
            self.assertEqual([request["path"] for request in requests], ["/v1/capabilities/B14", "/v1/commands", "/v1/queries"])
            self.assertEqual(requests[0]["body"], {"targetAges": [25, 50]})
            self.assertEqual(requests[1]["body"], {"command": "record.create", "input": {"collection": "projects", "data": {}}})
            self.assertEqual(requests[2]["body"], {"query": "record.list", "input": {"collection": "projects"}})
            for request in requests:
                normalized = {key.lower(): value for key, value in request["headers"].items()}
                self.assertEqual(normalized["authorization"], "Bearer synthetic-access-token")
                self.assertEqual(normalized["x-purpose"], "product_operation")
                self.assertNotIn("x-tenant-id", normalized)
                self.assertNotIn("x-actor-id", normalized)
                self.assertNotIn("x-actor-role", normalized)
                self.assertNotIn("x-permissions", normalized)
            self.assertEqual({key.lower(): value for key, value in requests[0]["headers"].items()}["idempotency-key"], "idem-execute-1")
            self.assertNotIn("idempotency-key", {key.lower(): value for key, value in requests[2]["headers"].items()})
        finally:
            server.shutdown()
            server.server_close()

    def test_typed_consent_grant_omits_client_location_and_optional_evidence(self) -> None:
        _ContractHandler.requests = []
        server, base_url = self._server(_ContractHandler)
        try:
            client = LifeTimeMachineClient(base_url, self.session)
            client.grant_consent(
                ConsentGrantRequest(
                    participant_id="participant-1",
                    grantor_capacity="self",
                    purpose="sharing",
                    scope=ConsentScope(resource="work:work-1", actions=("share",)),
                    policy_version="sharing-v1",
                ),
                "idem-consent-1",
            )
            request = _ContractHandler.requests[0]
            self.assertEqual(request["path"], "/v1/commands")
            self.assertEqual(request["body"], {
                "command": "consent.grant",
                "input": {
                    "participantId": "participant-1",
                    "grantorCapacity": "self",
                    "purpose": "sharing",
                    "scope": {"resource": "work:work-1", "actions": ["share"]},
                    "policyVersion": "sharing-v1",
                    "expiresAt": None,
                },
            })
            self.assertNotIn("jurisdiction", request["body"]["input"])
            self.assertNotIn("locale", request["body"]["input"])
            self.assertNotIn("evidenceHash", request["body"]["input"])
        finally:
            server.shutdown()
            server.server_close()

    def test_typed_rights_requests_emit_closed_subject_and_review_inputs(self) -> None:
        _ContractHandler.requests = []
        server, base_url = self._server(_ContractHandler)
        try:
            client = LifeTimeMachineClient(base_url, ClientSession("synthetic-access-token", "privacy_rights"))
            client.submit_rights_request(
                RightsRequestSubmission(
                    participant_id="participant-1",
                    request_type="correction",
                    requested_processing_purpose="profile",
                    request_id="rights-1",
                    correction_fields=("profile.display_name",),
                    correction_payload_sha256="a" * 64,
                ),
                "rights-submit-1",
            )
            client.review_rights_request(
                RightsReviewRequest(
                    request_id="rights-1",
                    decision="approve",
                    reason_code="VERIFIED_COMPLETE",
                    case_reference="privacy-case-1",
                ),
                "rights-review-1",
            )
            inputs = [request["body"] for request in _ContractHandler.requests]
            self.assertEqual([value["command"] for value in inputs], [
                "rights-request.submit", "rights-request.review",
            ])
            self.assertEqual(set(inputs[0]["input"]), {
                "participantId", "requestType", "requestedProcessingPurpose", "requestId",
                "correctionFields", "correctionPayloadSha256",
            })
            self.assertNotIn("ownerActorId", inputs[0]["input"])
            self.assertNotIn("participantIds", inputs[0]["input"])
        finally:
            server.shutdown()
            server.server_close()

    def test_base_url_rejects_credentials_query_fragment_and_cleartext_remote(self) -> None:
        for base_url in (
            "http://example.com",
            "http://10.0.0.1:8080",
            "https://user:secret@example.com",
            "https://example.com?token=secret",
            "https://example.com?",
            "https://example.com#fragment",
            "https://example.com#",
            "https://example.com/api",
        ):
            with self.subTest(base_url=base_url), self.assertRaises(ValueError):
                LifeTimeMachineClient(base_url, self.session)
        LifeTimeMachineClient("http://127.9.8.7:8080", self.session)
        LifeTimeMachineClient("http://[::1]:8080", self.session)
        LifeTimeMachineClient("https://api.example.com", self.session)

    def test_malformed_success_and_oversized_response_fail_closed(self) -> None:
        malformed = LifeTimeMachineClient(
            "http://127.0.0.1:8080",
            self.session,
            max_retries=0,
            transport=lambda _request, _timeout, _maximum: (200, {}, b'{"id":"not-an-envelope"}'),
        )
        with self.assertRaises(ApiError) as caught:
            malformed.execute("B14", {}, "idem-malformed-1")
        self.assertEqual((caught.exception.status, caught.exception.code), (502, "INVALID_RESPONSE"))

        oversized = LifeTimeMachineClient(
            "http://127.0.0.1:8080",
            self.session,
            max_retries=0,
            max_response_bytes=32,
            transport=lambda _request, _timeout, _maximum: (200, {}, b"x" * 33),
        )
        with self.assertRaises(ApiError) as caught:
            oversized.execute("B14", {}, "idem-large-1")
        self.assertEqual(caught.exception.code, "INVALID_RESPONSE")

    def test_permanent_error_is_structured_from_exact_error_envelope(self) -> None:
        error_body = json.dumps({
            "error": {"code": "CONSENT_REQUIRED", "message": "missing", "retryable": False, "details": {"participantId": "p-1"}},
            "requestId": "req-error-1",
        }).encode()
        client = LifeTimeMachineClient(
            "http://127.0.0.1:8080",
            self.session,
            max_retries=0,
            transport=lambda _request, _timeout, _maximum: (403, {"X-Request-Id": "req-error-1"}, error_body),
        )
        with self.assertRaises(ApiError) as caught:
            client.command("record.create", {}, "idem-error-1")
        self.assertEqual(caught.exception.status, 403)
        self.assertEqual(caught.exception.code, "CONSENT_REQUIRED")
        self.assertEqual(caught.exception.request_id, "req-error-1")
        self.assertEqual(caught.exception.details, {"participantId": "p-1"})

    def test_retry_after_is_capped_and_idempotency_is_stable(self) -> None:
        attempts = 0
        keys: list[str] = []
        started = time.monotonic()

        def transport(request, _timeout, _maximum):
            nonlocal attempts
            attempts += 1
            keys.append(request.get_header("Idempotency-key"))
            if attempts == 1:
                return 429, {"Retry-After": "3600"}, json.dumps({
                    "error": {"code": "RATE_LIMITED", "message": "later", "retryable": True, "details": {}},
                    "requestId": "req-rate-1",
                }).encode()
            return 200, {}, b'{"data":{"id":"record-2"},"meta":{"requestId":"req-rate-2","command":"record.create"}}'

        client = LifeTimeMachineClient(
            "http://127.0.0.1:8080", self.session, max_retries=1, max_retry_delay=0.002, transport=transport
        )
        self.assertEqual(client.command("record.create", {}, "idem-retry-1"), {"id": "record-2"})
        self.assertEqual(attempts, 2)
        self.assertEqual(keys, ["idem-retry-1", "idem-retry-1"])
        self.assertLess(time.monotonic() - started, 0.5)

    def test_timeout_and_io_failures_are_typed_and_bounded(self) -> None:
        attempts = 0

        def transport(_request, _timeout, _maximum):
            nonlocal attempts
            attempts += 1
            raise OSError("connection reset")

        client = LifeTimeMachineClient(
            "http://127.0.0.1:8080", self.session, max_retries=1, max_retry_delay=0, transport=transport
        )
        with self.assertRaises(TransportError) as caught:
            client.query("record.list")
        self.assertEqual(caught.exception.code, "NETWORK_ERROR")
        self.assertEqual(attempts, 2)

        timeout_client = LifeTimeMachineClient(
            "http://127.0.0.1:8080",
            self.session,
            max_retries=0,
            transport=lambda _request, _timeout, _maximum: (_ for _ in ()).throw(TimeoutError("timed out")),
        )
        with self.assertRaises(TransportError) as caught:
            timeout_client.query("record.list")
        self.assertEqual(caught.exception.code, "REQUEST_TIMEOUT")

    def test_truncated_http_body_never_counts_as_a_successful_response(self) -> None:
        attempts: list[str] = []

        class InterruptedResponseHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                attempts.append(self.path)
                interrupted = len(attempts) == 1
                payload = b'{"ready":false}' if interrupted else b'{"ready":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload) + (4 if interrupted else 0)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                return

        with ThreadingHTTPServer(("127.0.0.1", 0), InterruptedResponseHandler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}"
                client = LifeTimeMachineClient(url, self.session, max_retries=0)
                with self.assertRaises(TransportError) as caught:
                    client.health()
                self.assertEqual(caught.exception.code, "NETWORK_ERROR")
                self.assertEqual(attempts, ["/health/ready"])

                attempts.clear()
                client = LifeTimeMachineClient(url, self.session, max_retries=1, max_retry_delay=0)
                self.assertEqual(client.health(), {"ready": True})
                self.assertEqual(attempts, ["/health/ready", "/health/ready"])
            finally:
                server.shutdown()
                thread.join(timeout=5)

    def test_non_finite_json_input_is_rejected_before_dispatch(self) -> None:
        class RequestHandler(_ContractHandler):
            requests: list[dict[str, Any]] = []

        server, base_url = self._server(RequestHandler)
        try:
            client = LifeTimeMachineClient(base_url, self.session, max_retries=0)
            for value in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(value=value):
                    with self.assertRaises(ValueError):
                        client.command("record.create", {"rows": [{"value": value}]}, "key-numeric-request")
            self.assertEqual(RequestHandler.requests, [])
            self.assertEqual(
                client.command("record.create", {"rows": [{"value": 0.25}]}, "key-numeric-request"),
                {"id": "record-1"},
            )
            self.assertEqual(RequestHandler.requests[0]["body"]["input"]["rows"], [{"value": 0.25}])
        finally:
            server.shutdown()
            server.server_close()

    def test_non_finite_response_numbers_are_rejected(self) -> None:
        literals = (b"NaN", b"Infinity", b"-Infinity", b"1e1000")
        responses = iter(literals + (b"1.25",))

        class ResponseHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                payload = b'{"values":[' + next(responses) + b"]}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server, base_url = self._server(ResponseHandler)
        try:
            client = LifeTimeMachineClient(base_url, self.session, max_retries=0)
            for literal in literals:
                with self.subTest(literal=literal):
                    with self.assertRaises(ApiError) as rejected:
                        client.health()
                    self.assertEqual(rejected.exception.code, "INVALID_RESPONSE")
            self.assertEqual(client.health(), {"values": [1.25]})
        finally:
            server.shutdown()
            server.server_close()

    def test_non_idempotent_dispatch_never_reaches_transport_without_key(self) -> None:
        attempts = 0

        def transport(_request, _timeout, _maximum):
            nonlocal attempts
            attempts += 1
            return 200, {}, b"{}"

        client = LifeTimeMachineClient("http://127.0.0.1:8080", self.session, transport=transport)
        with self.assertRaises(ValueError):
            client.command("record.create", {}, "")
        with self.assertRaises(ValueError):
            client.execute("B14", {}, "x" * 201)
        self.assertEqual(attempts, 0)

    def test_b33_partner_sdk_hmac_signing_webhook_verification_and_seven_surfaces(self) -> None:
        fixed_secret = "ltm_psec_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        fixed_time = "2026-12-20T12:00:00.000Z"
        fixed_dt = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)

        signed = sign_partner_api_request(
            client_id="client-polyglot-1",
            client_secret=fixed_secret,
            partner_id="partner-studio-1",
            tenant_id="tenant-studio-1",
            subject_type="service_account",
            sandbox=True,
            api_version=PARTNER_API_VERSION,
            method="POST",
            path="/v1/partners/platform/v2026-08-28/orders",
            payload={
                "sku": "studio-lifespan-album",
                "amountMinor": 19900,
                "externalOrderReference": "POS-9001",
                "consentReferenceId": "pcref-001",
                "currency": "CNY",
            },
            idempotency_key="idem-polyglot-order-0001",
            occurred_at=fixed_time,
            nonce="nonce-polyglot-0001",
        )
        # Exact cross-language byte-for-byte parity with TypeScript & Java SDKs
        self.assertEqual(
            signed.serialized_body,
            '{"amountMinor":19900,"consentReferenceId":"pcref-001","currency":"CNY","externalOrderReference":"POS-9001","sku":"studio-lifespan-album"}',
        )
        self.assertEqual(signed.body_sha256, "df14af830251a985b94d425ae44c53fa39ae2cf3946c95bb6b29ffbe3cb38a88")
        self.assertEqual(signed.signature, "45213726c7e2ae7dee2cdf2e63e3c3b48c6247adb882f845927c22c8ad2b31ef")

        # Self-claimed consent booleans fail closed before networking
        with self.assertRaisesRegex(ValueError, "UNVERIFIED_CLIENT_CONSENT_ASSERTION_FORBIDDEN"):
            sign_partner_api_request(
                client_id="client-polyglot-1",
                client_secret=fixed_secret,
                partner_id="partner-studio-1",
                tenant_id="tenant-studio-1",
                method="POST",
                path=partner_surface_path("upload"),
                payload={"consentGranted": True, "contentSha256": "a" * 64, "byteLength": 1024},
                idempotency_key="idem-bad-consent-001",
                occurred_at=fixed_time,
                nonce="nonce-bad-consent-001",
            )

        # Webhook HMAC verification + 300s clock-skew window + anti-replay
        wh_secret = "ltm_whsec_fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
        wh_body = stable_partner_json({
            "eventId": "whevt-001",
            "eventType": "partner.order.confirmed",
            "orderId": "pord-001",
        })
        wh_canonical = "\n".join([
            "ltm-partner-webhook-v1",
            "whevt-001",
            fixed_time,
            "whnonce-001",
            hashlib.sha256(wh_body.encode("utf-8")).hexdigest(),
        ])
        wh_sig = "v1=" + hmac.new(wh_secret.encode("utf-8"), wh_canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        seen_replays: set[str] = set()

        self.assertTrue(
            verify_partner_webhook_signature(
                webhook_secret=wh_secret,
                event_id="whevt-001",
                timestamp=fixed_time,
                delivery_nonce="whnonce-001",
                raw_body=wh_body,
                signature_header=wh_sig,
                now=datetime(2026, 12, 20, 12, 2, 0, tzinfo=timezone.utc),
                seen_replay_keys=seen_replays,
            )
        )
        self.assertFalse(
            verify_partner_webhook_signature(
                webhook_secret=wh_secret,
                event_id="whevt-001",
                timestamp=fixed_time,
                delivery_nonce="whnonce-001",
                raw_body=wh_body,
                signature_header=wh_sig,
                now=datetime(2026, 12, 20, 12, 2, 0, tzinfo=timezone.utc),
                seen_replay_keys=seen_replays,
            )
        )
        self.assertFalse(
            verify_partner_webhook_signature(
                webhook_secret=wh_secret,
                event_id="whevt-002",
                timestamp=fixed_time,
                delivery_nonce="whnonce-002",
                raw_body=wh_body,
                signature_header=wh_sig,
                now=datetime(2026, 12, 20, 12, 10, 0, tzinfo=timezone.utc),
            )
        )

        # Live local HTTP server verifying HMAC signature across all 7 partner surfaces
        seen_nonces: set[str] = set()
        called_surfaces: list[str] = []
        order_attempts = 0

        class PartnerHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                nonlocal order_attempts
                length = int(self.headers.get("Content-Length", "0"))
                raw_bytes = self.rfile.read(length)
                raw_str = raw_bytes.decode("utf-8")

                client_id = self.headers.get("X-Partner-Client-Id", "")
                tenant_id = self.headers.get("X-Partner-Tenant-Id", "")
                subject_type = self.headers.get("X-Partner-Subject-Type", "")
                sandbox_flag = self.headers.get("X-Partner-Sandbox", "") == "true"
                api_ver = self.headers.get("X-Partner-Api-Version", "")
                ts = self.headers.get("X-Partner-Timestamp", "")
                nonce = self.headers.get("X-Partner-Nonce", "")
                body_sha = self.headers.get("X-Partner-Body-Sha256", "")
                sig = self.headers.get("X-Partner-Signature", "")
                idem = self.headers.get("Idempotency-Key", "")

                if nonce in seen_nonces:
                    self._send(409, {"error": {"code": "REPLAY", "message": "replayed nonce", "retryable": False, "details": {}}, "requestId": "r-replay"})
                    return
                seen_nonces.add(nonce)

                computed_sha = hashlib.sha256(raw_bytes).hexdigest()
                canonical = "\n".join([
                    "ltm-partner-hmac-v1",
                    api_ver,
                    client_id,
                    tenant_id,
                    subject_type,
                    "sandbox" if sandbox_flag else "production",
                    "POST",
                    self.path,
                    ts,
                    nonce,
                    idem,
                    body_sha,
                ])
                expected_sig = hmac.new(fixed_secret.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()
                if computed_sha != body_sha or not hmac.compare_digest(expected_sig, sig):
                    self._send(403, {"error": {"code": "BAD_SIG", "message": "bad hmac", "retryable": False, "details": {}}, "requestId": "r-sig"})
                    return

                matched_surface = next((s for s in PARTNER_API_SURFACES if partner_surface_path(s) == self.path), None)
                assert matched_surface is not None
                if matched_surface == "order" and order_attempts == 0:
                    order_attempts += 1
                    self._send(503, {"error": {"code": "BUSY", "message": "transient", "retryable": True, "details": {}}, "requestId": "r-transient"}, "r-transient")
                    return

                called_surfaces.append(matched_surface)
                req_id = f"req-{matched_surface}"
                self._send(
                    201,
                    {
                        "data": {
                            "replayed": False,
                            "traceId": f"trace-{matched_surface}",
                            "sandbox": True,
                            "record": {"id": f"rec-{matched_surface}", "consentReferenceId": "pcref-001"},
                        },
                        "meta": {
                            "requestId": req_id,
                            "apiVersion": PARTNER_API_VERSION,
                            "surface": matched_surface,
                        },
                    },
                    req_id,
                )

            def _send(self, status: int, body_obj: object, req_id: str | None = None) -> None:
                encoded = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(encoded)))
                if req_id is not None:
                    self.send_header("X-Request-Id", req_id)
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, _format: str, *_args: object) -> None:
                return

        server, base_url = self._server(PartnerHandler)
        try:
            partner_client: PartnerPlatformClient = LifeTimeMachineClient.create_partner_client(
                base_url=base_url,
                partner_id="partner-studio-1",
                tenant_id="tenant-studio-1",
                client_id="client-polyglot-1",
                client_secret=fixed_secret,
                max_retries=1,
                max_retry_delay=0.001,
                now=lambda: fixed_dt,
            )

            res_consent = partner_client.bind_consent(
                participant_id="part-1",
                core_consent_id="b04-consent-1",
                consent_reference_id="pcref-001",
                idempotency_key="idem-py-consent-01",
            )
            self.assertEqual(res_consent.record["consentReferenceId"], "pcref-001")

            partner_client.create_customer_session(
                consent_reference_id="pcref-001",
                customer_external_id="cust-001",
                channel="studio_kiosk",
                idempotency_key="idem-py-session-01",
            )
            partner_client.register_upload(
                consent_reference_id="pcref-001",
                content_sha256="b" * 64,
                byte_length=16384,
                idempotency_key="idem-py-upload-01",
            )
            partner_client.create_generation(
                consent_reference_id="pcref-001",
                upload_id="rec-upload",
                target_ages=[10, 35, 75],
                idempotency_key="idem-py-gen-01",
            )
            partner_client.create_order(
                consent_reference_id="pcref-001",
                external_order_reference="POS-9001",
                sku="studio-lifespan-album",
                amount_minor=19900,
                idempotency_key="idem-py-order-01",
            )
            partner_client.create_delivery(
                consent_reference_id="pcref-001",
                order_id="rec-order",
                idempotency_key="idem-py-delivery-01",
            )
            partner_client.request_deletion(
                consent_reference_id="pcref-001",
                target_resource_id="rec-upload",
                reason="customer_requested_erasure",
                idempotency_key="idem-py-deletion-01",
            )

            self.assertEqual(
                called_surfaces,
                ["consent", "customer_session", "upload", "generation", "order", "delivery", "deletion"],
            )
            self.assertEqual(len(seen_nonces), 8)

            with self.assertRaisesRegex(ValueError, "CONSENT_REFERENCE_REQUIRED"):
                partner_client.invoke_surface("order", {"externalOrderReference": "X", "sku": "s", "amountMinor": 1}, "idem-py-nocref-01")
        finally:
            server.shutdown()
            server.server_close()

    @staticmethod
    def _server(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"http://127.0.0.1:{server.server_address[1]}"


if __name__ == "__main__":
    unittest.main()
