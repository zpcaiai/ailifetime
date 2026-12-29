import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  ALLOWED_B44_PURPOSES,
  B44PrivacySecurityComplianceService,
} from "./b44-privacy-security-compliance-service.js";

export interface B44PrivacySecurityComplianceHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B44HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9._:-]{1,128}";

const VENDOR_RESET_ROUTE = new RegExp(`^/v1/compliance/b44/vendors/(${ID})/reset-circuit$`, "u");
const VENDOR_ROUTING_CHECK_ROUTE = new RegExp(
  `^/v1/compliance/b44/vendors/(${ID})/routing-check$`,
  "u",
);
const RELEASE_DECISION_ITEM_ROUTE = new RegExp(
  `^/v1/compliance/b44/release-gate/decisions/(${ID})$`,
  "u",
);

const B44_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, must-revalidate",
  "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
});

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of url.searchParams.keys()) {
    if (!allowedSet.has(key) || url.searchParams.getAll(key).length > 1) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Unexpected or duplicate query parameter '${key}' on ${label}`,
      );
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..128 chars) is required for B44 compliance governance mutations",
    );
  }
  return key.trim();
}

function withB44Headers(
  extra?: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  return extra ? { ...B44_SECURITY_HEADERS, ...extra } : B44_SECURITY_HEADERS;
}

export async function handleB44PrivacySecurityComplianceRequest(
  input: B44PrivacySecurityComplianceHttpInput,
): Promise<B44HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/compliance/b44" && !path.startsWith("/v1/compliance/b44/")) {
    return undefined;
  }

  if (context.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B44 privacy, security, and compliance governance endpoints",
    );
  }

  if (!ALLOWED_B44_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${context.purpose}' is not permitted on B44 privacy, security, and compliance endpoints`,
    );
  }

  const service = new B44PrivacySecurityComplianceService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy, Store Separation Contract & Core Data Map (GET /policy)
  if (
    method === "GET" &&
    (path === "/v1/compliance/b44" || path === "/v1/compliance/b44/policy")
  ) {
    assertAllowedQueryParams(url, [], "GET /v1/compliance/b44/policy");
    const data = await service.getPolicyAndDataMap(context);
    return Object.freeze({
      status: 200,
      headers: withB44Headers(),
      data,
    });
  }

  // 2. RoPA & DSR Control Matrix (B44-R01, Constraint 3)
  if (method === "GET" && path === "/v1/compliance/b44/ropa") {
    assertAllowedQueryParams(url, [], "GET /v1/compliance/b44/ropa");
    const data = await service.listRopaActivities(context);
    return Object.freeze({ status: 200, headers: withB44Headers(), data });
  }
  if (method === "POST" && path === "/v1/compliance/b44/ropa") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/ropa");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertRopaActivity(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 3. Regulatory Filings: Facial PIA, 100k Threshold Filing, GenAI Filing (B44-R02)
  if (method === "POST" && path === "/v1/compliance/b44/filings") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/filings");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertRegulatoryFiling(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 4. Facial Subject Storage Volume Snapshot (B44-R02, Negative Case 2: 100k threshold)
  if (method === "POST" && path === "/v1/compliance/b44/facial-volume-snapshots") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/facial-volume-snapshots");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordFacialSubjectVolumeSnapshot(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 5. Export-Chain Dual Explicit + Implicit AI Watermark Probe (B44-R02, Negative Case 3)
  if (method === "POST" && path === "/v1/compliance/b44/export-label-probes") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/export-label-probes");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordExportDualLabelProbe(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 6. Threat Modeling, 7 Security Scanners + SBOM, Key Rotations & Vulnerabilities (B44-R03)
  if (method === "POST" && path === "/v1/compliance/b44/threat-models") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/threat-models");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertThreatModel(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/security-scans") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/security-scans");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordSecurityScanAndSbomBundle(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/key-rotations") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/key-rotations");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertKeyRotation(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/vulnerabilities") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/vulnerabilities");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertVulnerabilityRecord(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 7. Vendor/Subprocessor Zero-Training Circuit Breaker, Cross-Border & Specialized PIAs (B44-R04, Negative Case 1)
  if (method === "POST" && path === "/v1/compliance/b44/vendors") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/vendors");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertVendorSubprocessor(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  const vendorResetMatch = VENDOR_RESET_ROUTE.exec(path);
  if (method === "POST" && vendorResetMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/vendors/:vendorId/reset-circuit");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.resetTrippedVendorCircuit(context, vendorResetMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  const vendorRoutingMatch = VENDOR_ROUTING_CHECK_ROUTE.exec(path);
  if (method === "GET" && vendorRoutingMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/compliance/b44/vendors/:vendorId/routing-check");
    const data = await service.assertVendorRoutingAllowed(context, vendorRoutingMatch[1]);
    return Object.freeze({ status: 200, headers: withB44Headers(), data });
  }
  if (method === "POST" && path === "/v1/compliance/b44/cross-border-transfers") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/cross-border-transfers");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertCrossBorderTransfer(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/specialized-pias") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/specialized-pias");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertSpecializedPia(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 8. PI Compliance Audits, Pentest/Red-Team, Policy Versions, Staff Training & Licensed Counsel (B44-R05)
  if (method === "POST" && path === "/v1/compliance/b44/pi-audits") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/pi-audits");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordPiComplianceAudit(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/assessments") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/assessments");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordPentestOrRedTeamReport(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/policy-documents") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/policy-documents");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertPolicyDocumentVersion(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/staff-training") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/staff-training");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordStaffTrainingSnapshot(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  if (method === "POST" && path === "/v1/compliance/b44/legal-confirmations") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/legal-confirmations");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordLicensedCounselConfirmation(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 9. Unified Master Release Gate Evaluation & Decision Lookup (B44-R01..R05, Constraints 1..3)
  if (method === "POST" && path === "/v1/compliance/b44/release-gate/evaluate") {
    assertAllowedQueryParams(url, [], "POST /v1/compliance/b44/release-gate/evaluate");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.evaluateAndRecordReleaseGate(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB44Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }
  const releaseDecisionMatch = RELEASE_DECISION_ITEM_ROUTE.exec(path);
  if (method === "GET" && releaseDecisionMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "GET /v1/compliance/b44/release-gate/decisions/:decisionId",
    );
    const data = await service.getReleaseDecision(context, releaseDecisionMatch[1]);
    return Object.freeze({ status: 200, headers: withB44Headers(), data });
  }

  throw new DomainError(
    "RESOURCE_NOT_FOUND",
    `No B44 privacy, security, and compliance endpoint matched '${method} ${path}'`,
  );
}
