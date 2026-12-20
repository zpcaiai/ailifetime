from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http.client import HTTPMessage, HTTPResponse, IncompleteRead
from typing import Any, Callable, Generic, Literal, Mapping, TypeVar
from urllib.parse import SplitResult, urlsplit, urlunsplit

BATCH_ID = re.compile(r"^B(?:0[0-9]|[1-9][0-9]|1[01][0-9]|12[0-7])$")
OPERATION = re.compile(r"^[a-z][A-Za-z0-9.-]*$")
DEFAULT_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_TIMEOUT_SECONDS = 120.0
T = TypeVar("T")
VISIBLE_CAPABILITY_SCHEMA_VERSION = "ltm.visible-capability-manifest.v1"
AuthenticatedRole = Literal[
    "consumer", "household_admin", "guardian", "partner_employee", "partner_admin", "studio_operator",
    "support_agent", "moderator", "privacy_officer", "finance_operator", "platform_admin", "auditor", "service_account",
]
CapabilityPortalId = Literal["consumer", "family", "partner", "studio", "operations", "support", "developer"]
CapabilityMode = Literal[
    "resource", "state-transition", "consent-write", "ledger-post", "partner-settlement-ledger", "inbox-event",
    "external-command", "attestation",
]
AUTHENTICATED_ROLES = frozenset({
    "consumer", "household_admin", "guardian", "partner_employee", "partner_admin", "studio_operator",
    "support_agent", "moderator", "privacy_officer", "finance_operator", "platform_admin", "auditor", "service_account",
})
CAPABILITY_PORTALS = frozenset({"consumer", "family", "partner", "studio", "operations", "support", "developer"})
CAPABILITY_MODES = frozenset({
    "resource", "state-transition", "consent-write", "ledger-post", "partner-settlement-ledger", "inbox-event",
    "external-command", "attestation",
})


@dataclass(frozen=True)
class ClientSession:
    access_token: str
    purpose: str


@dataclass(frozen=True)
class ConsentScope:
    resource: str
    actions: tuple[str, ...]


@dataclass(frozen=True)
class ConsentGrantRequest:
    participant_id: str
    grantor_capacity: Literal["self", "guardian", "authorized_agent"]
    purpose: str
    scope: ConsentScope
    policy_version: str
    evidence_hash: str | None = None
    id: str | None = None
    expires_at: str | None = None


RightsRequestType = Literal[
    "access", "correction", "export", "withdraw", "delete", "restrict_processing", "appeal"
]


@dataclass(frozen=True)
class RightsRequestSubmission:
    participant_id: str
    request_type: RightsRequestType
    requested_processing_purpose: str
    request_id: str | None = None
    correction_fields: tuple[str, ...] | None = None
    correction_payload_sha256: str | None = None
    parent_request_id: str | None = None


@dataclass(frozen=True)
class RightsTaskReceiptRequest:
    request_id: str
    task_id: str
    outcome: Literal["succeeded", "blocked", "failed"]
    result_sha256: str
    provider_occurred_at: str
    evidence_id: str
    error_code: str | None = None


@dataclass(frozen=True)
class RightsReviewRequest:
    request_id: str
    decision: Literal["approve", "deny"]
    reason_code: str
    case_reference: str


@dataclass(frozen=True)
class AuthenticatedSession:
    actor_id: str
    tenant_id: str
    roles: tuple[AuthenticatedRole, ...]
    purpose: str
    step_up: bool
    guardian_verified: bool
    authentication_state: Literal["server_verified"]


@dataclass(frozen=True)
class AuthenticatedSessionResponse:
    session: AuthenticatedSession
    request_id: str


@dataclass(frozen=True)
class CapabilitySummary:
    batch_id: str
    skill: str
    operation: str
    permission: str
    portal_id: CapabilityPortalId
    mode: CapabilityMode
    requirements: tuple[str, ...]
    requires_external_evidence: bool


@dataclass(frozen=True)
class VisibleCapabilityPortal:
    id: CapabilityPortalId
    skills: tuple[str, ...]
    capability_count: int


@dataclass(frozen=True)
class VisibleCapabilityManifest:
    schema_version: Literal["ltm.visible-capability-manifest.v1"]
    capabilities: tuple[CapabilitySummary, ...]
    portals: tuple[VisibleCapabilityPortal, ...]
    count: int
    request_id: str


@dataclass(frozen=True)
class DispatchMeta:
    request_id: str
    batch_id: str | None = None
    command: str | None = None
    query: str | None = None


@dataclass(frozen=True)
class DispatchEnvelope(Generic[T]):
    data: T
    meta: DispatchMeta


class ApiError(RuntimeError):
    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        request_id: str | None = None,
        retryable: bool = False,
        details: Mapping[str, Any] | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.request_id = request_id
        self.retryable = retryable
        self.details = dict(details or {})


class TransportError(RuntimeError):
    def __init__(self, code: str, message: str, cause: BaseException):
        super().__init__(message)
        self.code = code
        self.cause = cause


Transport = Callable[[urllib.request.Request, float, int], tuple[int, Mapping[str, str], bytes]]


class LifeTimeMachineClient:
    def __init__(
        self,
        base_url: str,
        session: ClientSession,
        timeout: float = 10.0,
        max_retries: int = 2,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retry_delay: float = 5.0,
        transport: Transport | None = None,
    ) -> None:
        self._base_url = _validate_base_url(base_url)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or not 0 < timeout <= MAX_TIMEOUT_SECONDS
            or isinstance(max_retries, bool)
            or not isinstance(max_retries, int)
            or not 0 <= max_retries <= 5
        ):
            raise ValueError("invalid timeout or retry bound")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError("max_response_bytes must be from 1 through 16777216")
        if (
            isinstance(max_retry_delay, bool)
            or not isinstance(max_retry_delay, (int, float))
            or not math.isfinite(max_retry_delay)
            or not 0 <= max_retry_delay <= 60
        ):
            raise ValueError("max_retry_delay must be from 0 through 60 seconds")
        _validate_header_value(session.access_token, "bearer access token", 8192, forbid_whitespace=True)
        _validate_header_value(session.purpose, "request purpose", 120, forbid_whitespace=False)
        self._session = session
        self._timeout = timeout
        self._max_retries = max_retries
        self._max_response_bytes = max_response_bytes
        self._max_retry_delay = max_retry_delay
        self._transport = transport or self._urlopen_transport

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health/ready", None, None, retry_safe=True, accepted_statuses={503})

    def get_session(self) -> AuthenticatedSessionResponse:
        response = _parse_authenticated_session_response(
            self._request("GET", "/v1/session", None, None, retry_safe=True)
        )
        if response.session.purpose != self._session.purpose:
            raise _invalid_response("authenticated session purpose does not match the request", response.request_id)
        return response

    def get_visible_capability_manifest(self) -> VisibleCapabilityManifest:
        return _parse_visible_capability_manifest(
            self._request("GET", "/v1/capabilities/visible", None, None, retry_safe=True)
        )

    def list_capabilities(self) -> tuple[CapabilitySummary, ...]:
        return _parse_capability_catalog(
            self._request("GET", "/v1/capabilities", None, None, retry_safe=True)
        )

    def execute(self, batch_id: str, payload: dict[str, Any], idempotency_key: str) -> Any:
        return self.execute_envelope(batch_id, payload, idempotency_key).data

    def execute_envelope(self, batch_id: str, payload: dict[str, Any], idempotency_key: str) -> DispatchEnvelope[Any]:
        if not BATCH_ID.fullmatch(batch_id):
            raise ValueError("batch_id must be B00 through B127")
        _validate_input(payload)
        _validate_idempotency_key(idempotency_key)
        return self._dispatch(
            f"/v1/capabilities/{batch_id}",
            payload,
            idempotency_key,
            expected=("batchId", batch_id),
        )

    def command(self, command: str, payload: dict[str, Any], idempotency_key: str) -> Any:
        return self.command_envelope(command, payload, idempotency_key).data

    def grant_consent(self, request: ConsentGrantRequest, idempotency_key: str) -> Any:
        payload: dict[str, Any] = {
            "participantId": request.participant_id,
            "grantorCapacity": request.grantor_capacity,
            "purpose": request.purpose,
            "scope": {"resource": request.scope.resource, "actions": list(request.scope.actions)},
            "policyVersion": request.policy_version,
            "expiresAt": request.expires_at,
        }
        if request.evidence_hash is not None:
            payload["evidenceHash"] = request.evidence_hash
        if request.id is not None:
            payload["id"] = request.id
        return self.command("consent.grant", payload, idempotency_key)

    def submit_rights_request(self, request: RightsRequestSubmission, idempotency_key: str) -> Any:
        payload: dict[str, Any] = {
            "participantId": request.participant_id,
            "requestType": request.request_type,
            "requestedProcessingPurpose": request.requested_processing_purpose,
        }
        if request.request_id is not None:
            payload["requestId"] = request.request_id
        if request.correction_fields is not None:
            payload["correctionFields"] = list(request.correction_fields)
        if request.correction_payload_sha256 is not None:
            payload["correctionPayloadSha256"] = request.correction_payload_sha256
        if request.parent_request_id is not None:
            payload["parentRequestId"] = request.parent_request_id
        return self.command("rights-request.submit", payload, idempotency_key)

    def record_rights_task_receipt(self, request: RightsTaskReceiptRequest, idempotency_key: str) -> Any:
        payload: dict[str, Any] = {
            "requestId": request.request_id,
            "taskId": request.task_id,
            "outcome": request.outcome,
            "resultSha256": request.result_sha256,
            "providerOccurredAt": request.provider_occurred_at,
            "evidenceId": request.evidence_id,
        }
        if request.error_code is not None:
            payload["errorCode"] = request.error_code
        return self.command("rights-request.task-receipt", payload, idempotency_key)

    def review_rights_request(self, request: RightsReviewRequest, idempotency_key: str) -> Any:
        return self.command("rights-request.review", {
            "requestId": request.request_id,
            "decision": request.decision,
            "reasonCode": request.reason_code,
            "caseReference": request.case_reference,
        }, idempotency_key)

    def escalate_rights_request(self, request_id: str, reason_code: str, idempotency_key: str) -> Any:
        return self.command("rights-request.escalate", {
            "requestId": request_id,
            "reasonCode": reason_code,
        }, idempotency_key)

    def get_rights_request(self, request_id: str) -> Any:
        return self.query("rights-request.get", {"requestId": request_id})

    def list_rights_requests(self, *, limit: int | None = None, cursor: str | None = None) -> Any:
        payload: dict[str, Any] = {}
        if limit is not None:
            payload["limit"] = limit
        if cursor is not None:
            payload["cursor"] = cursor
        return self.query("rights-request.list", payload)

    def command_envelope(self, command: str, payload: dict[str, Any], idempotency_key: str) -> DispatchEnvelope[Any]:
        _validate_operation(command, "command")
        _validate_input(payload)
        _validate_idempotency_key(idempotency_key)
        return self._dispatch(
            "/v1/commands",
            {"command": command, "input": payload},
            idempotency_key,
            expected=("command", command),
        )

    def query(self, query: str, payload: dict[str, Any] | None = None) -> Any:
        return self.query_envelope(query, payload).data

    def query_envelope(self, query: str, payload: dict[str, Any] | None = None) -> DispatchEnvelope[Any]:
        _validate_operation(query, "query")
        input_value = {} if payload is None else payload
        _validate_input(input_value)
        return self._dispatch(
            "/v1/queries",
            {"query": query, "input": input_value},
            None,
            expected=("query", query),
        )

    def _dispatch(
        self,
        path: str,
        payload: dict[str, Any],
        idempotency_key: str | None,
        expected: tuple[str, str],
    ) -> DispatchEnvelope[Any]:
        body = self._request("POST", path, payload, idempotency_key, retry_safe=True)
        if "data" not in body or not isinstance(body.get("meta"), dict):
            raise _invalid_response("dispatch response must contain data and meta")
        meta = body["meta"]
        assert isinstance(meta, dict)
        request_id = _required_string(meta.get("requestId"), "dispatch meta.requestId")
        field, expected_value = expected
        if meta.get(field) != expected_value:
            raise _invalid_response(f"dispatch meta.{field} does not match the request", request_id)
        return DispatchEnvelope(
            data=body["data"],
            meta=DispatchMeta(
                request_id=request_id,
                batch_id=_optional_string(meta.get("batchId")),
                command=_optional_string(meta.get("command")),
                query=_optional_string(meta.get("query")),
            ),
        )

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
        idempotency_key: str | None,
        *,
        retry_safe: bool,
        accepted_statuses: set[int] | None = None,
    ) -> dict[str, Any]:
        data = None if payload is None else json.dumps(
            payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._session.access_token}",
            "X-Purpose": self._session.purpose,
            "X-Sdk-Version": "python/1.0.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        accepted = accepted_statuses or set()
        for attempt in range(self._max_retries + 1):
            request = urllib.request.Request(self._base_url + path, data=data, headers=headers, method=method)
            try:
                status, response_headers_raw, raw = self._transport(request, self._timeout, self._max_response_bytes)
            except (OSError, urllib.error.URLError, IncompleteRead) as error:
                code = "REQUEST_TIMEOUT" if _is_timeout(error) else "NETWORK_ERROR"
                if retry_safe and attempt < self._max_retries:
                    time.sleep(_retry_delay(None, attempt, self._max_retry_delay))
                    continue
                raise TransportError(code, "request timed out" if code == "REQUEST_TIMEOUT" else "network request failed", error) from error
            if len(raw) > self._max_response_bytes:
                raise _invalid_response("response body exceeds max_response_bytes")
            response_headers = {key.lower(): value for key, value in response_headers_raw.items()}
            body = _parse_json_object(raw)
            if 200 <= status < 300 or status in accepted:
                return body
            error = _parse_error_envelope(status, body, response_headers.get("x-request-id"))
            if retry_safe and attempt < self._max_retries and _is_retryable_status(status) and error.retryable:
                time.sleep(_retry_delay(response_headers.get("retry-after"), attempt, self._max_retry_delay))
                continue
            raise error
        raise RuntimeError("bounded retry loop ended unexpectedly")

    @staticmethod
    def create_partner_client(
        *,
        base_url: str,
        partner_id: str,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        subject_type: Literal["human", "service_account"] = "service_account",
        sandbox: bool = True,
        api_version: str = "2026-08-28",
        timeout: float = 10.0,
        max_retries: int = 2,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retry_delay: float = 5.0,
        transport: Transport | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> PartnerPlatformClient:
        return PartnerPlatformClient(
            base_url=base_url,
            partner_id=partner_id,
            tenant_id=tenant_id,
            client_id=client_id,
            client_secret=client_secret,
            subject_type=subject_type,
            sandbox=sandbox,
            api_version=api_version,
            timeout=timeout,
            max_retries=max_retries,
            max_response_bytes=max_response_bytes,
            max_retry_delay=max_retry_delay,
            transport=transport,
            now=now,
        )

    @staticmethod
    def _urlopen_transport(request: urllib.request.Request, timeout: float, max_bytes: int) -> tuple[int, Mapping[str, str], bytes]:
        opener = urllib.request.build_opener(_NoRedirectHandler())
        try:
            with opener.open(request, timeout=timeout) as response:
                return response.status, dict(response.headers.items()), _read_bounded(response, max_bytes)
        except urllib.error.HTTPError as error:
            with error:
                return error.code, dict(error.headers.items()), _read_bounded(error, max_bytes)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: HTTPResponse,
        code: int,
        msg: str,
        headers: HTTPMessage,
        newurl: str,
    ) -> None:
        return None


def _parse_authenticated_session_response(body: dict[str, Any]) -> AuthenticatedSessionResponse:
    _assert_only_keys(body, {"session", "requestId"}, "authenticated session response")
    request_id = _bounded_response_string(body.get("requestId"), "session requestId", 512)
    session = body.get("session")
    if not isinstance(session, dict):
        raise _invalid_response("authenticated session response is missing session", request_id)
    _assert_only_keys(
        session,
        {"actorId", "tenantId", "roles", "purpose", "stepUp", "guardianVerified", "authenticationState"},
        "authenticated session",
        request_id,
    )
    roles = session.get("roles")
    if not isinstance(roles, list) or not roles or len(roles) > len(AUTHENTICATED_ROLES):
        raise _invalid_response("authenticated session roles are invalid", request_id)
    if any(not isinstance(role, str) or role not in AUTHENTICATED_ROLES for role in roles):
        raise _invalid_response("authenticated session contains an unknown role", request_id)
    _assert_unique(roles, "authenticated session roles", request_id)
    if session.get("authenticationState") != "server_verified":
        raise _invalid_response("authenticated session is not server verified", request_id)
    step_up = session.get("stepUp")
    guardian_verified = session.get("guardianVerified")
    if not isinstance(step_up, bool) or not isinstance(guardian_verified, bool):
        raise _invalid_response("authenticated session verification flags are invalid", request_id)
    return AuthenticatedSessionResponse(
        session=AuthenticatedSession(
            actor_id=_bounded_response_string(session.get("actorId"), "session actorId", 512, request_id),
            tenant_id=_bounded_response_string(session.get("tenantId"), "session tenantId", 512, request_id),
            roles=tuple(roles),
            purpose=_bounded_response_string(session.get("purpose"), "session purpose", 120, request_id),
            step_up=step_up,
            guardian_verified=guardian_verified,
            authentication_state="server_verified",
        ),
        request_id=request_id,
    )


def _parse_visible_capability_manifest(body: dict[str, Any]) -> VisibleCapabilityManifest:
    _assert_only_keys(body, {"schemaVersion", "capabilities", "portals", "count", "requestId"}, "visible capability manifest")
    request_id = _bounded_response_string(body.get("requestId"), "visible manifest requestId", 512)
    if body.get("schemaVersion") != VISIBLE_CAPABILITY_SCHEMA_VERSION:
        raise _invalid_response("visible capability manifest schema version is unsupported", request_id)
    capabilities_value = body.get("capabilities")
    portals_value = body.get("portals")
    count = body.get("count")
    if not isinstance(capabilities_value, list) or len(capabilities_value) > 128:
        raise _invalid_response("visible capability manifest capabilities are invalid", request_id)
    if not isinstance(portals_value, list) or len(portals_value) > len(CAPABILITY_PORTALS):
        raise _invalid_response("visible capability manifest portals are invalid", request_id)
    if isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= 128:
        raise _invalid_response("visible capability manifest count is invalid", request_id)
    capabilities = tuple(
        _parse_capability_summary(value, f"capabilities[{index}]", request_id)
        for index, value in enumerate(capabilities_value)
    )
    portals = tuple(
        _parse_visible_portal(value, f"portals[{index}]", request_id)
        for index, value in enumerate(portals_value)
    )
    if count != len(capabilities):
        raise _invalid_response("visible capability manifest count is inconsistent", request_id)
    _assert_unique([capability.batch_id for capability in capabilities], "visible capability batch identifiers", request_id)
    _assert_unique([portal.id for portal in portals], "visible capability portal identifiers", request_id)
    for portal in portals:
        projected = tuple(capability for capability in capabilities if capability.portal_id == portal.id)
        if len(projected) != portal.capability_count:
            raise _invalid_response(f"visible portal {portal.id} capability count is inconsistent", request_id)
        projected_skills = {capability.skill for capability in projected}
        if any(skill not in projected_skills for skill in portal.skills) or any(
            capability.skill not in portal.skills for capability in projected
        ):
            raise _invalid_response(f"visible portal {portal.id} skills are inconsistent", request_id)
    portal_ids = {portal.id for portal in portals}
    if any(capability.portal_id not in portal_ids for capability in capabilities):
        raise _invalid_response("visible capability references a missing portal", request_id)
    return VisibleCapabilityManifest(
        schema_version="ltm.visible-capability-manifest.v1",
        capabilities=capabilities,
        portals=portals,
        count=count,
        request_id=request_id,
    )


def _parse_capability_catalog(body: dict[str, Any]) -> tuple[CapabilitySummary, ...]:
    _assert_only_keys(body, {"capabilities", "count", "requestId"}, "capability catalog response")
    request_id = _bounded_response_string(body.get("requestId"), "capability catalog requestId", 512)
    capabilities_value = body.get("capabilities")
    count = body.get("count")
    if not isinstance(capabilities_value, list) or len(capabilities_value) > 128:
        raise _invalid_response("capability catalog capabilities are invalid", request_id)
    if isinstance(count, bool) or not isinstance(count, int) or count != len(capabilities_value):
        raise _invalid_response("capability catalog count is inconsistent", request_id)
    capabilities = tuple(
        _parse_capability_summary(value, f"capabilities[{index}]", request_id)
        for index, value in enumerate(capabilities_value)
    )
    _assert_unique([capability.batch_id for capability in capabilities], "capability batch identifiers", request_id)
    return capabilities


def _parse_capability_summary(value: object, label: str, request_id: str) -> CapabilitySummary:
    if not isinstance(value, dict):
        raise _invalid_response(f"{label} must be an object", request_id)
    _assert_only_keys(
        value,
        {"batchId", "skill", "operation", "permission", "portalId", "mode", "requirements", "requiresExternalEvidence"},
        label,
        request_id,
    )
    batch_id = _bounded_response_string(value.get("batchId"), f"{label}.batchId", 4, request_id)
    if not BATCH_ID.fullmatch(batch_id):
        raise _invalid_response(f"{label}.batchId is invalid", request_id)
    operation = _bounded_response_string(value.get("operation"), f"{label}.operation", 160, request_id)
    if not OPERATION.fullmatch(operation):
        raise _invalid_response(f"{label}.operation is invalid", request_id)
    portal_id = value.get("portalId")
    mode = value.get("mode")
    if not isinstance(portal_id, str) or portal_id not in CAPABILITY_PORTALS:
        raise _invalid_response(f"{label}.portalId is invalid", request_id)
    if not isinstance(mode, str) or mode not in CAPABILITY_MODES:
        raise _invalid_response(f"{label}.mode is invalid", request_id)
    requirements = value.get("requirements")
    if not isinstance(requirements, list) or len(requirements) != 5:
        raise _invalid_response(f"{label}.requirements must contain exactly five entries", request_id)
    parsed_requirements = tuple(
        _bounded_response_string(requirement, f"{label}.requirements[{index}]", 1024, request_id)
        for index, requirement in enumerate(requirements)
    )
    external = value.get("requiresExternalEvidence")
    if not isinstance(external, bool):
        raise _invalid_response(f"{label}.requiresExternalEvidence must be boolean", request_id)
    return CapabilitySummary(
        batch_id=batch_id,
        skill=_bounded_response_string(value.get("skill"), f"{label}.skill", 256, request_id),
        operation=operation,
        permission=_bounded_response_string(value.get("permission"), f"{label}.permission", 160, request_id),
        portal_id=portal_id,
        mode=mode,
        requirements=parsed_requirements,
        requires_external_evidence=external,
    )


def _parse_visible_portal(value: object, label: str, request_id: str) -> VisibleCapabilityPortal:
    if not isinstance(value, dict):
        raise _invalid_response(f"{label} must be an object", request_id)
    _assert_only_keys(value, {"id", "skills", "capabilityCount"}, label, request_id)
    portal_id = value.get("id")
    if not isinstance(portal_id, str) or portal_id not in CAPABILITY_PORTALS:
        raise _invalid_response(f"{label}.id is invalid", request_id)
    skills = value.get("skills")
    if not isinstance(skills, list) or not skills or len(skills) > 22:
        raise _invalid_response(f"{label}.skills are invalid", request_id)
    parsed_skills = tuple(
        _bounded_response_string(skill, f"{label}.skills[{index}]", 256, request_id)
        for index, skill in enumerate(skills)
    )
    _assert_unique(parsed_skills, f"{label}.skills", request_id)
    capability_count = value.get("capabilityCount")
    if isinstance(capability_count, bool) or not isinstance(capability_count, int) or not 1 <= capability_count <= 128:
        raise _invalid_response(f"{label}.capabilityCount is invalid", request_id)
    return VisibleCapabilityPortal(portal_id, parsed_skills, capability_count)


def _assert_only_keys(value: Mapping[str, Any], allowed: set[str], label: str, request_id: str | None = None) -> None:
    if any(key not in allowed for key in value):
        raise _invalid_response(f"{label} contains an unknown field", request_id)


def _bounded_response_string(value: object, label: str, maximum: int, request_id: str | None = None) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > maximum
        or value != value.strip()
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise _invalid_response(f"{label} must be a bounded non-empty string", request_id)
    return value


def _assert_unique(values: list[str] | tuple[str, ...], label: str, request_id: str | None = None) -> None:
    if len(set(values)) != len(values):
        raise _invalid_response(f"{label} must be unique", request_id)


def _validate_base_url(value: str) -> str:
    if not isinstance(value, str) or value != value.strip() or "?" in value or "#" in value:
        raise ValueError("base_url must not contain whitespace, a query, or a fragment")
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as error:
        raise ValueError("base_url must be an absolute HTTP or HTTPS URL") from error
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("base_url must use HTTP or HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("base_url must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("base_url must not contain a query or fragment")
    if parsed.path not in {"", "/"}:
        raise ValueError("base_url must identify an origin without a path")
    if parsed.scheme == "http" and not _is_loopback(parsed.hostname):
        raise ValueError("unencrypted HTTP is permitted only for loopback development endpoints")
    origin = SplitResult(parsed.scheme, parsed.netloc, "", "", "")
    return urlunsplit(origin)


def _is_loopback(hostname: str) -> bool:
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _validate_header_value(value: str, label: str, maximum: int, *, forbid_whitespace: bool) -> None:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError(f"a valid {label} is required")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(f"a valid {label} is required")
    if forbid_whitespace and any(character.isspace() for character in value):
        raise ValueError(f"a valid {label} is required")
    if not forbid_whitespace and not value.strip():
        raise ValueError(f"a valid {label} is required")


def _validate_idempotency_key(value: str) -> None:
    _validate_header_value(value, "idempotency key", 200, forbid_whitespace=False)
    if value != value.strip():
        raise ValueError("a valid idempotency key is required")


def _validate_operation(value: str, label: str) -> None:
    if not isinstance(value, str) or len(value) > 160 or not OPERATION.fullmatch(value):
        raise ValueError(f"{label} must be a bounded operation name")


def _validate_input(value: object) -> None:
    if not isinstance(value, dict):
        raise ValueError("payload must be a JSON object")


def _read_bounded(response: Any, maximum: int) -> bytes:
    content_length = response.headers.get("Content-Length")
    declared_length = int(content_length) if content_length is not None and content_length.isdecimal() else None
    if declared_length is not None and declared_length > maximum:
        raise _invalid_response("response body exceeds max_response_bytes")
    data = response.read(maximum + 1)
    if len(data) > maximum:
        raise _invalid_response("response body exceeds max_response_bytes")
    if declared_length is not None and len(data) < declared_length:
        raise IncompleteRead(data, declared_length - len(data))
    return data


def _parse_finite_json_float(literal: str) -> float:
    value = float(literal)
    if not math.isfinite(value):
        raise ValueError("response must contain finite JSON numbers")
    return value


def _parse_json_object(raw: bytes) -> dict[str, Any]:
    try:
        body = json.loads(
            raw.decode("utf-8"), parse_float=_parse_finite_json_float, parse_constant=_parse_finite_json_float
        )
    except ValueError as error:
        raise _invalid_response("server returned malformed JSON") from error
    if not isinstance(body, dict):
        raise _invalid_response("server returned a non-object response")
    return body


def _parse_error_envelope(status: int, body: dict[str, Any], header_request_id: str | None) -> ApiError:
    error = body.get("error")
    if not isinstance(error, dict):
        raise _invalid_response("error response is missing error")
    request_id = _required_string(body.get("requestId"), "error requestId")
    if header_request_id is not None and header_request_id != request_id:
        raise _invalid_response("response request identifiers do not match", request_id)
    retryable = error.get("retryable")
    details = error.get("details")
    if not isinstance(retryable, bool) or not isinstance(details, dict):
        raise _invalid_response("error response has invalid retryable or details fields", request_id)
    return ApiError(
        status=status,
        code=_required_string(error.get("code"), "error code"),
        message=_required_string(error.get("message"), "error message"),
        request_id=request_id,
        retryable=retryable,
        details=details,
    )


def _required_string(value: object, label: str) -> str:
    if not isinstance(value, str) or not value:
        raise _invalid_response(f"{label} must be a non-empty string")
    return value


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) else None


def _invalid_response(message: str, request_id: str | None = None) -> ApiError:
    return ApiError(502, "INVALID_RESPONSE", message, request_id)


def _is_timeout(error: BaseException) -> bool:
    value: BaseException | object = error
    if isinstance(value, urllib.error.URLError):
        value = value.reason
    return isinstance(value, (TimeoutError, socket.timeout))


def _is_retryable_status(status: int) -> bool:
    return status == 429 or status >= 500


def _retry_delay(retry_after: str | None, attempt: int, maximum: float) -> float:
    requested = 0.025 * (2**attempt)
    if retry_after is not None:
        try:
            seconds = float(retry_after)
            if seconds >= 0:
                requested = seconds
        except ValueError:
            try:
                target = parsedate_to_datetime(retry_after)
                if target.tzinfo is None:
                    target = target.replace(tzinfo=timezone.utc)
                requested = max(0.0, (target - datetime.now(timezone.utc)).total_seconds())
            except (TypeError, ValueError, OverflowError):
                pass
    return min(maximum, max(0.0, requested))


PARTNER_API_VERSION = "2026-08-28"
PARTNER_HMAC_CLOCK_SKEW_SECONDS = 300.0
PARTNER_API_SURFACES: tuple[str, ...] = (
    "customer_session",
    "consent",
    "upload",
    "generation",
    "order",
    "delivery",
    "deletion",
)
_PARTNER_SURFACE_PATHS: dict[str, str] = {
    "customer_session": "customer-sessions",
    "consent": "consents",
    "upload": "uploads",
    "generation": "generations",
    "order": "orders",
    "delivery": "deliveries",
    "deletion": "deletions",
}
_FORBIDDEN_SELF_CLAIMED_CONSENT_KEYS = frozenset({
    "consentGranted",
    "consentVerified",
    "hasParticipantConsent",
    "bypassConsent",
    "clientDeclaredConsent",
})
_STRICT_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")


@dataclass(frozen=True)
class SignedPartnerApiRequest:
    method: str
    path: str
    api_version: str
    occurred_at: str
    nonce: str
    idempotency_key: str
    serialized_body: str
    body_sha256: str
    canonical_request: str
    signature: str
    headers: Mapping[str, str]


@dataclass(frozen=True)
class PartnerSurfaceResult:
    replayed: bool
    trace_id: str
    sandbox: bool
    record: dict[str, Any]
    request_id: str


def partner_surface_path(surface: str, api_version: str = PARTNER_API_VERSION) -> str:
    slug = _PARTNER_SURFACE_PATHS.get(surface)
    if slug is None:
        raise ValueError(f"unsupported partner API surface '{surface}'")
    _validate_header_value(api_version, "partner API version", 32, forbid_whitespace=True)
    return f"/v1/partners/platform/v{api_version}/{slug}"


def _validate_plain_json_value(entry: object, path: str = "payload", depth: int = 0) -> None:
    if depth > 64:
        raise ValueError("payload exceeds JSON nesting limit")
    if entry is None or isinstance(entry, (str, bool)):
        return
    if isinstance(entry, int):
        return
    if isinstance(entry, float):
        if not math.isfinite(entry):
            raise ValueError(f"{path} must be a finite JSON number")
        return
    if isinstance(entry, list):
        for idx, item in enumerate(entry):
            _validate_plain_json_value(item, f"{path}[{idx}]", depth + 1)
        return
    if isinstance(entry, dict):
        for k, v in entry.items():
            if not isinstance(k, str) or k in {"__proto__", "prototype", "constructor"}:
                raise ValueError(f"{path} contains an invalid key")
            _validate_plain_json_value(v, f"{path}.{k}", depth + 1)
        return
    raise ValueError(f"{path} is not JSON serializable")


def stable_partner_json(value: Mapping[str, Any]) -> str:
    if not isinstance(value, dict):
        raise ValueError("payload must be a JSON object")
    _validate_plain_json_value(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _format_utc_millis(dt: datetime) -> str:
    utc_dt = dt.astimezone(timezone.utc) if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    ms = utc_dt.microsecond // 1000
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms:03d}Z"


def _parse_strict_utc(timestamp: str) -> datetime | None:
    if not isinstance(timestamp, str) or not _STRICT_UTC_RE.fullmatch(timestamp):
        return None
    try:
        dt = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if _format_utc_millis(dt) == timestamp else None


def sign_partner_api_request(
    *,
    client_id: str,
    client_secret: str,
    partner_id: str,
    tenant_id: str,
    method: str,
    path: str,
    payload: dict[str, Any],
    idempotency_key: str,
    subject_type: Literal["human", "service_account"] = "service_account",
    sandbox: bool = True,
    api_version: str = PARTNER_API_VERSION,
    occurred_at: str | None = None,
    nonce: str | None = None,
) -> SignedPartnerApiRequest:
    _validate_header_value(client_id, "partner client_id", 200, forbid_whitespace=True)
    _validate_header_value(partner_id, "partner_id", 200, forbid_whitespace=True)
    _validate_header_value(tenant_id, "partner tenant_id", 200, forbid_whitespace=True)
    if not isinstance(client_secret, str) or len(client_secret.strip()) < 24:
        raise ValueError("partner client_secret must be at least 24 characters")
    if subject_type not in {"human", "service_account"}:
        raise ValueError("subject_type must be 'human' or 'service_account'")
    if not isinstance(sandbox, bool):
        raise ValueError("sandbox must be a boolean")
    _validate_header_value(api_version, "partner API version", 32, forbid_whitespace=True)
    if not isinstance(idempotency_key, str) or len(idempotency_key.strip()) < 8:
        raise ValueError("partner idempotency_key must be at least 8 characters")
    _validate_idempotency_key(idempotency_key)
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("partner request path must start with '/'")
    method_upper = method.upper()
    if method_upper not in {"POST", "PUT", "DELETE"}:
        raise ValueError("method must be POST, PUT, or DELETE")

    ts = _format_utc_millis(datetime.now(timezone.utc)) if occurred_at is None else occurred_at
    if _parse_strict_utc(ts) is None:
        raise ValueError("occurred_at must be canonical UTC (YYYY-MM-DDTHH:mm:ss.sssZ)")

    resolved_nonce = secrets.token_hex(16) if nonce is None else nonce
    _validate_header_value(resolved_nonce, "partner request nonce", 200, forbid_whitespace=True)
    if len(resolved_nonce) < 8:
        raise ValueError("partner request nonce must be at least 8 characters")

    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    for forbidden in _FORBIDDEN_SELF_CLAIMED_CONSENT_KEYS:
        if forbidden in payload:
            raise ValueError(
                f"UNVERIFIED_CLIENT_CONSENT_ASSERTION_FORBIDDEN: '{forbidden}' is prohibited; supply a verifiable consent reference"
            )

    serialized_body = stable_partner_json(payload)
    body_sha256 = hashlib.sha256(serialized_body.encode("utf-8")).hexdigest()
    canonical_request = "\n".join([
        "ltm-partner-hmac-v1",
        api_version,
        client_id,
        tenant_id,
        subject_type,
        "sandbox" if sandbox else "production",
        method_upper,
        path,
        ts,
        resolved_nonce,
        idempotency_key,
        body_sha256,
    ])
    signature = hmac.new(
        client_secret.encode("utf-8"),
        canonical_request.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    headers = {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "Idempotency-Key": idempotency_key,
        "X-Partner-Api-Version": api_version,
        "X-Partner-Body-Sha256": body_sha256,
        "X-Partner-Client-Id": client_id,
        "X-Partner-Id": partner_id,
        "X-Partner-Nonce": resolved_nonce,
        "X-Partner-Sandbox": "true" if sandbox else "false",
        "X-Partner-Signature": signature,
        "X-Partner-Subject-Type": subject_type,
        "X-Partner-Tenant-Id": tenant_id,
        "X-Partner-Timestamp": ts,
        "X-Sdk-Version": "python/1.0.0",
    }

    return SignedPartnerApiRequest(
        method=method_upper,
        path=path,
        api_version=api_version,
        occurred_at=ts,
        nonce=resolved_nonce,
        idempotency_key=idempotency_key,
        serialized_body=serialized_body,
        body_sha256=body_sha256,
        canonical_request=canonical_request,
        signature=signature,
        headers=headers,
    )


def verify_partner_webhook_signature(
    *,
    webhook_secret: str,
    event_id: str,
    timestamp: str,
    delivery_nonce: str,
    raw_body: str,
    signature_header: str,
    now: datetime | None = None,
    seen_replay_keys: set[str] | None = None,
    max_skew_seconds: float = PARTNER_HMAC_CLOCK_SKEW_SECONDS,
) -> bool:
    if not isinstance(webhook_secret, str) or len(webhook_secret.strip()) < 24:
        raise ValueError("webhook_secret must be at least 24 characters")
    if (
        not isinstance(event_id, str)
        or not event_id.strip()
        or not isinstance(delivery_nonce, str)
        or not delivery_nonce.strip()
        or not isinstance(raw_body, str)
        or not isinstance(signature_header, str)
    ):
        return False
    parsed_ts = _parse_strict_utc(timestamp)
    if parsed_ts is None:
        return False
    ref_now = datetime.now(timezone.utc) if now is None else (
        now.astimezone(timezone.utc) if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
    )
    if abs((parsed_ts - ref_now).total_seconds()) > max_skew_seconds:
        return False
    raw_body_sha256 = hashlib.sha256(raw_body.encode("utf-8")).hexdigest()
    canonical = "\n".join([
        "ltm-partner-webhook-v1",
        event_id,
        timestamp,
        delivery_nonce,
        raw_body_sha256,
    ])
    expected = "v1=" + hmac.new(
        webhook_secret.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected.encode("utf-8"), signature_header.encode("utf-8")):
        return False
    if seen_replay_keys is not None:
        replay_key = f"{event_id}:{delivery_nonce}"
        if replay_key in seen_replay_keys:
            return False
        seen_replay_keys.add(replay_key)
    return True


class PartnerPlatformClient:
    def __init__(
        self,
        *,
        base_url: str,
        partner_id: str,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        subject_type: Literal["human", "service_account"] = "service_account",
        sandbox: bool = True,
        api_version: str = PARTNER_API_VERSION,
        timeout: float = 10.0,
        max_retries: int = 2,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retry_delay: float = 5.0,
        transport: Transport | None = None,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._base_url = _validate_base_url(base_url)
        _validate_header_value(partner_id, "partner_id", 200, forbid_whitespace=True)
        _validate_header_value(tenant_id, "tenant_id", 200, forbid_whitespace=True)
        _validate_header_value(client_id, "client_id", 200, forbid_whitespace=True)
        if not isinstance(client_secret, str) or len(client_secret.strip()) < 24:
            raise ValueError("client_secret must be at least 24 characters")
        if subject_type not in {"human", "service_account"}:
            raise ValueError("subject_type must be 'human' or 'service_account'")
        if not isinstance(sandbox, bool):
            raise ValueError("sandbox must be a boolean")
        _validate_header_value(api_version, "api_version", 32, forbid_whitespace=True)
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or not 0 < timeout <= MAX_TIMEOUT_SECONDS
            or isinstance(max_retries, bool)
            or not isinstance(max_retries, int)
            or not 0 <= max_retries <= 5
        ):
            raise ValueError("invalid timeout or retry bound")
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or not 1 <= max_response_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError("max_response_bytes must be from 1 through 16777216")
        if (
            isinstance(max_retry_delay, bool)
            or not isinstance(max_retry_delay, (int, float))
            or not math.isfinite(max_retry_delay)
            or not 0 <= max_retry_delay <= 60
        ):
            raise ValueError("max_retry_delay must be from 0 through 60 seconds")
        self._partner_id = partner_id
        self._tenant_id = tenant_id
        self._client_id = client_id
        self._client_secret = client_secret
        self._subject_type: Literal["human", "service_account"] = subject_type
        self._sandbox = sandbox
        self._api_version = api_version
        self._timeout = timeout
        self._max_retries = max_retries
        self._max_response_bytes = max_response_bytes
        self._max_retry_delay = max_retry_delay
        self._transport = transport or LifeTimeMachineClient._urlopen_transport
        self._now = now or (lambda: datetime.now(timezone.utc))

    def bind_consent(
        self,
        *,
        participant_id: str,
        core_consent_id: str,
        idempotency_key: str,
        purpose: str | None = None,
        consent_reference_id: str | None = None,
    ) -> PartnerSurfaceResult:
        _validate_header_value(participant_id, "participant_id", 200, forbid_whitespace=True)
        _validate_header_value(core_consent_id, "core_consent_id", 200, forbid_whitespace=True)
        payload: dict[str, Any] = {
            "participantId": participant_id,
            "coreConsentId": core_consent_id,
        }
        if purpose is not None:
            payload["purpose"] = purpose
        if consent_reference_id is not None:
            payload["consentReferenceId"] = consent_reference_id
        return self.invoke_surface("consent", payload, idempotency_key)

    def create_customer_session(
        self,
        *,
        consent_reference_id: str,
        customer_external_id: str,
        idempotency_key: str,
        channel: str | None = None,
        session_id: str | None = None,
    ) -> PartnerSurfaceResult:
        _validate_header_value(consent_reference_id, "consent_reference_id", 200, forbid_whitespace=True)
        _validate_header_value(customer_external_id, "customer_external_id", 200, forbid_whitespace=True)
        payload: dict[str, Any] = {
            "consentReferenceId": consent_reference_id,
            "customerExternalId": customer_external_id,
        }
        if channel is not None:
            payload["channel"] = channel
        if session_id is not None:
            payload["sessionId"] = session_id
        return self.invoke_surface("customer_session", payload, idempotency_key)

    def register_upload(
        self,
        *,
        consent_reference_id: str,
        content_sha256: str,
        byte_length: int,
        idempotency_key: str,
        upload_id: str | None = None,
    ) -> PartnerSurfaceResult:
        _validate_header_value(consent_reference_id, "consent_reference_id", 200, forbid_whitespace=True)
        if not isinstance(content_sha256, str) or not _SHA256_HEX_RE.fullmatch(content_sha256):
            raise ValueError("content_sha256 must be a lowercase 64-character hex SHA-256 digest")
        if isinstance(byte_length, bool) or not isinstance(byte_length, int) or not 1 <= byte_length <= 25 * 1024 * 1024:
            raise ValueError("byte_length must be an integer between 1 and 26214400")
        payload: dict[str, Any] = {
            "consentReferenceId": consent_reference_id,
            "contentSha256": content_sha256,
            "byteLength": byte_length,
        }
        if upload_id is not None:
            payload["uploadId"] = upload_id
        return self.invoke_surface("upload", payload, idempotency_key)

    def create_generation(
        self,
        *,
        consent_reference_id: str,
        upload_id: str,
        target_ages: list[int] | tuple[int, ...],
        idempotency_key: str,
        template_id: str | None = None,
        generation_id: str | None = None,
    ) -> PartnerSurfaceResult:
        _validate_header_value(consent_reference_id, "consent_reference_id", 200, forbid_whitespace=True)
        _validate_header_value(upload_id, "upload_id", 200, forbid_whitespace=True)
        ages = list(target_ages)
        if not ages or any(isinstance(a, bool) or not isinstance(a, int) or not 0 <= a <= 100 for a in ages):
            raise ValueError("target_ages must be a non-empty sequence of integers in 0..100")
        payload: dict[str, Any] = {
            "consentReferenceId": consent_reference_id,
            "uploadId": upload_id,
            "targetAges": ages,
        }
        if template_id is not None:
            payload["templateId"] = template_id
        if generation_id is not None:
            payload["generationId"] = generation_id
        return self.invoke_surface("generation", payload, idempotency_key)

    def create_order(
        self,
        *,
        consent_reference_id: str,
        external_order_reference: str,
        sku: str,
        amount_minor: int,
        idempotency_key: str,
        currency: str | None = None,
        generation_id: str | None = None,
        order_id: str | None = None,
    ) -> PartnerSurfaceResult:
        _validate_header_value(consent_reference_id, "consent_reference_id", 200, forbid_whitespace=True)
        _validate_header_value(external_order_reference, "external_order_reference", 200, forbid_whitespace=True)
        _validate_header_value(sku, "sku", 200, forbid_whitespace=True)
        if isinstance(amount_minor, bool) or not isinstance(amount_minor, int) or amount_minor < 0:
            raise ValueError("amount_minor must be a non-negative integer")
        payload: dict[str, Any] = {
            "consentReferenceId": consent_reference_id,
            "externalOrderReference": external_order_reference,
            "sku": sku,
            "amountMinor": amount_minor,
        }
        if currency is not None:
            payload["currency"] = currency
        if generation_id is not None:
            payload["generationId"] = generation_id
        if order_id is not None:
            payload["orderId"] = order_id
        return self.invoke_surface("order", payload, idempotency_key)

    def create_delivery(
        self,
        *,
        consent_reference_id: str,
        order_id: str,
        idempotency_key: str,
        channel: str | None = None,
        delivery_id: str | None = None,
    ) -> PartnerSurfaceResult:
        _validate_header_value(consent_reference_id, "consent_reference_id", 200, forbid_whitespace=True)
        _validate_header_value(order_id, "order_id", 200, forbid_whitespace=True)
        payload: dict[str, Any] = {
            "consentReferenceId": consent_reference_id,
            "orderId": order_id,
        }
        if channel is not None:
            payload["channel"] = channel
        if delivery_id is not None:
            payload["deliveryId"] = delivery_id
        return self.invoke_surface("delivery", payload, idempotency_key)

    def request_deletion(
        self,
        *,
        consent_reference_id: str,
        target_resource_id: str,
        reason: str,
        idempotency_key: str,
        deletion_id: str | None = None,
    ) -> PartnerSurfaceResult:
        _validate_header_value(consent_reference_id, "consent_reference_id", 200, forbid_whitespace=True)
        _validate_header_value(target_resource_id, "target_resource_id", 200, forbid_whitespace=True)
        _validate_header_value(reason, "reason", 200, forbid_whitespace=False)
        payload: dict[str, Any] = {
            "consentReferenceId": consent_reference_id,
            "targetResourceId": target_resource_id,
            "reason": reason.strip(),
        }
        if deletion_id is not None:
            payload["deletionId"] = deletion_id
        return self.invoke_surface("deletion", payload, idempotency_key)

    def invoke_surface(self, surface: str, payload: dict[str, Any], idempotency_key: str) -> PartnerSurfaceResult:
        path = partner_surface_path(surface, self._api_version)
        if surface != "consent":
            cref = payload.get("consentReferenceId")
            if not isinstance(cref, str) or not cref.strip():
                raise ValueError(f"CONSENT_REFERENCE_REQUIRED: partner surface '{surface}' requires consentReferenceId")
        for attempt in range(self._max_retries + 1):
            signed = sign_partner_api_request(
                client_id=self._client_id,
                client_secret=self._client_secret,
                partner_id=self._partner_id,
                tenant_id=self._tenant_id,
                subject_type=self._subject_type,
                sandbox=self._sandbox,
                api_version=self._api_version,
                method="POST",
                path=path,
                payload=payload,
                idempotency_key=idempotency_key,
                occurred_at=_format_utc_millis(self._now()),
            )
            req = urllib.request.Request(
                self._base_url + path,
                data=signed.serialized_body.encode("utf-8"),
                headers=dict(signed.headers),
                method="POST",
            )
            try:
                status, response_headers_raw, raw = self._transport(req, self._timeout, self._max_response_bytes)
            except (OSError, urllib.error.URLError, IncompleteRead) as error:
                code = "REQUEST_TIMEOUT" if _is_timeout(error) else "NETWORK_ERROR"
                if attempt < self._max_retries:
                    time.sleep(_retry_delay(None, attempt, self._max_retry_delay))
                    continue
                raise TransportError(code, "request timed out" if code == "REQUEST_TIMEOUT" else "network request failed", error) from error
            if len(raw) > self._max_response_bytes:
                raise _invalid_response("response body exceeds max_response_bytes")
            response_headers = {k.lower(): v for k, v in response_headers_raw.items()}
            body = _parse_json_object(raw)
            if 200 <= status < 300:
                data = body.get("data")
                meta = body.get("meta")
                if not isinstance(data, dict) or not isinstance(meta, dict):
                    raise _invalid_response("partner response must contain data and meta", response_headers.get("x-request-id"))
                request_id = _required_string(meta.get("requestId"), "partner meta.requestId")
                if meta.get("surface") != surface or meta.get("apiVersion") != self._api_version:
                    raise _invalid_response("partner response meta surface or apiVersion mismatch", request_id)
                replayed = data.get("replayed")
                trace_id = data.get("traceId")
                sandbox_val = data.get("sandbox")
                record = data.get("record")
                if (
                    not isinstance(replayed, bool)
                    or not isinstance(trace_id, str)
                    or not isinstance(sandbox_val, bool)
                    or not isinstance(record, dict)
                ):
                    raise _invalid_response("partner response data fields are invalid", request_id)
                return PartnerSurfaceResult(
                    replayed=replayed,
                    trace_id=trace_id,
                    sandbox=sandbox_val,
                    record=record,
                    request_id=request_id,
                )
            err = _parse_error_envelope(status, body, response_headers.get("x-request-id"))
            if attempt < self._max_retries and _is_retryable_status(status) and err.retryable:
                time.sleep(_retry_delay(response_headers.get("retry-after"), attempt, self._max_retry_delay))
                continue
            raise err
        raise RuntimeError("bounded retry loop ended unexpectedly")
