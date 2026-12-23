import type { IncomingMessage } from "node:http";
import {
  CURRENT_PARTNER_API_VERSION,
  PARTNER_API_SURFACES,
  PARTNER_MIN_DEPRECATION_DAYS,
  PartnerDeveloperPlatformService,
  PartnerError,
  isLoopbackOrPrivateWebhookHost,
  sha256,
  type PartnerApiRequest,
  type PartnerApiSurface,
  type PartnerSettlementRepository,
  type PartnerSsoGroupBinding,
} from "@ltm/partner-channel-platform";
import {
  DomainError,
  hasPermission,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";

const SURFACE_SLUG_TO_SURFACE: Readonly<Record<string, PartnerApiSurface>> = Object.freeze({
  "customer-sessions": "customer_session",
  "consents": "consent",
  "uploads": "upload",
  "generations": "generation",
  "orders": "order",
  "deliveries": "delivery",
  "deletions": "deletion",
});

const ALLOWED_SURFACE_FIELDS: Readonly<Record<PartnerApiSurface, readonly string[]>> = Object.freeze({
  consent: ["participantId", "coreConsentId", "purpose", "consentReferenceId"],
  customer_session: ["consentReferenceId", "customerExternalId", "channel", "sessionId"],
  upload: ["consentReferenceId", "contentSha256", "byteLength", "uploadId"],
  generation: ["consentReferenceId", "uploadId", "targetAges", "templateId", "generationId"],
  order: [
    "consentReferenceId",
    "externalOrderReference",
    "sku",
    "amountMinor",
    "currency",
    "generationId",
    "orderId",
  ],
  delivery: ["consentReferenceId", "orderId", "channel", "deliveryId"],
  deletion: ["consentReferenceId", "targetResourceId", "reason", "deletionId"],
});

const FORBIDDEN_CLIENT_CONSENT_CLAIMS = new Set([
  "consentGranted",
  "consentVerified",
  "hasParticipantConsent",
  "bypassConsent",
  "clientDeclaredConsent",
]);

const PARTNER_OR_CONSUMER_ROLES = new Set([
  "partner_admin",
  "partner_employee",
  "studio_operator",
  "consumer",
  "anonymous_guest",
  "guest",
]);

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!allowedSet.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requiredString(value: unknown, label: string, maxLength = 512): string {
  if (typeof value !== "string" || value.trim() === "" || value.length > maxLength) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a non-empty string`);
  }
  return value.trim();
}

function stringArray(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || value.length === 0 || value.some((item) => typeof item !== "string" || item.trim() === "")) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a non-empty array of strings`);
  }
  return value.map((item) => String(item).trim());
}

function singleHeader(request: IncomingMessage, name: string): string | undefined {
  const raw = request.headers[name.toLowerCase()];
  if (Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `Duplicate HTTP header '${name}' is not allowed`);
  }
  return typeof raw === "string" && raw.trim() !== "" ? raw.trim() : undefined;
}

function requirePlatformIdempotencyKey(value: string | undefined): string {
  if (typeof value !== "string" || value.trim().length < 8 || value.trim().length > 200) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..200 chars) is required for partner developer platform mutations",
    );
  }
  return value.trim();
}

export function mapPartnerPlatformError(error: unknown): never {
  if (error instanceof DomainError) throw error;
  if (error instanceof PartnerError) {
    if (/CREDENTIAL_PEPPER_UNCONFIGURED/.test(error.message)) {
      throw new DomainError("CONFIGURATION_INVALID", error.message, { httpStatus: 503 });
    }
    if (/IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/.test(error.message)) {
      throw new DomainError("IDEMPOTENCY_CONFLICT", error.message);
    }
    switch (error.code) {
      case "VALIDATION":
        throw new DomainError("VALIDATION_FAILED", error.message);
      case "AUTHORIZATION":
        throw new DomainError("AUTH_FORBIDDEN", error.message);
      case "NOT_FOUND":
        throw new DomainError("RESOURCE_NOT_FOUND", error.message);
      case "CONFLICT":
        throw new DomainError("VERSION_CONFLICT", error.message);
      case "RATE_LIMIT":
        throw new DomainError("PROCESSING_RESTRICTED", error.message, { httpStatus: 429, retryable: true });
      case "DEPENDENCY":
        throw new DomainError("DEPENDENCY_UNAVAILABLE", error.message, { retryable: true });
    }
  }
  throw error;
}

function requirePartnerAdminOrPlatformRole(context: ActorContext): void {
  if (context.roles.some((r) => ["consumer", "anonymous_guest", "guest", "studio_operator"].includes(r as string))) {
    throw new DomainError("AUTH_FORBIDDEN", "Partner developer control plane forbids consumer or store operator roles");
  }
  const allowed = context.roles.some((r) => ["partner_admin", "platform_admin"].includes(r));
  if (!allowed && !hasPermission(context, "partner.tenant.manage")) {
    throw new DomainError("AUTH_FORBIDDEN", "Partner developer control plane requires partner_admin or platform_admin");
  }
}

function requirePartnerWriteOrWorkloadRole(context: ActorContext): void {
  if (context.roles.some((r) => ["consumer", "anonymous_guest", "guest"].includes(r as string))) {
    throw new DomainError("AUTH_FORBIDDEN", "Partner webhook/SSO broker forbids consumer principals");
  }
  const allowed = context.roles.some((r) =>
    ["partner_admin", "platform_admin", "service_account"].includes(r),
  );
  if (!allowed) {
    throw new DomainError("AUTH_FORBIDDEN", "Operation requires partner_admin, platform_admin, or service_account");
  }
}

function requirePartnerDeveloperPortalReadRole(context: ActorContext): void {
  if (
    context.roles.some((r) => ["consumer", "anonymous_guest", "guest"].includes(r as string)) &&
    !context.roles.some((r) =>
      ["partner_admin", "partner_employee", "platform_admin", "auditor", "support_agent", "service_account"].includes(r),
    )
  ) {
    throw new DomainError("AUTH_FORBIDDEN", "Consumer principals cannot access the partner developer portal");
  }
  const allowed = context.roles.some((r) =>
    ["partner_admin", "partner_employee", "platform_admin", "auditor", "support_agent", "service_account"].includes(r),
  );
  if (!allowed) {
    throw new DomainError("AUTH_FORBIDDEN", "Principal lacks partner developer portal read authority");
  }
}

function requireInternalPlatformDeprecationAuthority(context: ActorContext): void {
  for (const role of context.roles) {
    if (PARTNER_OR_CONSUMER_ROLES.has(role as string)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "PARTNER_DEPRECATION_AUTHORITY_FORBIDDEN: only internal platform_admin governance principals may schedule API version deprecations",
      );
    }
  }
  if (!context.roles.includes("platform_admin")) {
    throw new DomainError("AUTH_FORBIDDEN", "Scheduling partner API deprecations requires internal platform_admin");
  }
}

export async function assertPartnerOwnedByTenant(
  repository: PartnerSettlementRepository,
  partnerId: string,
  tenantId: string,
): Promise<void> {
  await repository.read(partnerId, (state) => {
    if (state.tenancyControlPlane !== undefined && state.tenancyControlPlane.tenantId !== tenantId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partnerId '${partnerId}' is bound to another tenant`,
      );
    }
    if (state.onboardingControlPlane !== undefined) {
      if (state.onboardingControlPlane.tenantId !== tenantId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partnerId '${partnerId}' is bound to another tenant`,
        );
      }
      for (const rec of state.onboardingControlPlane.records) {
        if (rec.application.tenantId !== tenantId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partnerId '${partnerId}' is bound to another tenant`,
          );
        }
      }
    }
    const cp = state.developerPlatformControlPlane;
    if (cp !== undefined) {
      const ownerTenants = new Set<string>([
        ...(cp.ownerTenantId !== undefined ? [cp.ownerTenantId] : []),
        ...Object.values(cp.clients).map((c) => c.tenantId),
        ...Object.values(cp.webhookEndpoints).map((e) => e.tenantId),
        ...Object.values(cp.webhookEvents).map((ev) => ev.tenantId),
        ...(cp.ssoConfig !== undefined ? [cp.ssoConfig.tenantId] : []),
        ...Object.values(cp.deprecations)
          .map((d) => d.tenantId)
          .filter((t): t is string => typeof t === "string" && t.length > 0),
        ...Object.values(cp.consentReferences).map((c) => c.tenantId),
      ]);
      for (const recordedTenant of ownerTenants) {
        if (recordedTenant !== tenantId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partnerId '${partnerId}' is bound to another tenant`,
          );
        }
      }
    }
    const hasUnownedSettlementData =
      Object.keys(state.contracts).length > 0 ||
      state.usage.length > 0 ||
      Object.keys(state.statements).length > 0;
    if (
      hasUnownedSettlementData &&
      cp?.ownerTenantId !== tenantId &&
      state.tenancyControlPlane?.tenantId !== tenantId &&
      state.onboardingControlPlane?.tenantId !== tenantId
    ) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partnerId '${partnerId}' settlement row is not owned by authenticated tenant`,
      );
    }
  });

  await assertPartnerEnrolledInTenant(repository, partnerId, tenantId);
}

/** A partner id is usable by a tenant only when it is enrolled in that tenant's own hierarchy (or equals the tenant id). */
export async function assertPartnerEnrolledInTenant(
  repository: PartnerSettlementRepository,
  partnerId: string,
  tenantId: string,
): Promise<void> {
  if (partnerId !== tenantId) {
    const enrolledInTenant = await repository.read(tenantId, (state) => {
      const hasPartnerNode =
        state.tenancyControlPlane?.nodes.some(
          (n) => n.id === partnerId && n.tenantId === tenantId && n.kind === "partner" && n.active,
        ) === true;
      const hasOnboardingApp =
        state.onboardingControlPlane?.records.some(
          (r) => r.application.partnerId === partnerId && r.application.tenantId === tenantId,
        ) === true;
      return hasPartnerNode || hasOnboardingApp;
    });
    if (!enrolledInTenant) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partnerId '${partnerId}' is not enrolled under authenticated tenant`,
      );
    }
  }
}

async function verifyLiveB04Consent(input: {
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly tenantId: string;
  readonly participantId: string;
  readonly coreConsentId: string;
  readonly purpose: string;
  readonly requestId: string;
  readonly now: Date;
}): Promise<boolean> {
  const sysActor: ActorContext = {
    actorId: "partner-developer-consent-verifier",
    tenantId: input.tenantId,
    identityKind: "service_account",
    roles: ["service_account"],
    permissions: ["consent:read", "consent:read:any"],
    purpose: input.purpose,
    requestId: input.requestId,
  };
  const consents = await input.runtime.listConsents(sysActor, input.participantId);
  return consents.some(
    (consent) =>
      consent.id === input.coreConsentId &&
      consent.participantId === input.participantId &&
      consent.purpose === input.purpose &&
      consent.status === "active" &&
      consent.withdrawnAt === null &&
      (consent.expiresAt === null || Date.parse(consent.expiresAt) > input.now.getTime()),
  );
}

async function deliverOutboundPartnerWebhook(
  delivery: {
    readonly targetUrl: string;
    readonly rawBody: string;
    readonly headers: Readonly<Record<string, string>>;
  },
  allowLoopbackWebhookHttp: boolean,
): Promise<{ readonly statusCode: number; readonly receiptSha256?: string }> {
  const parsedTarget = new URL(delivery.targetUrl);
  const isPrivateOrLoopback = isLoopbackOrPrivateWebhookHost(parsedTarget.hostname);
  if (!allowLoopbackWebhookHttp && (parsedTarget.protocol !== "https:" || isPrivateOrLoopback)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "WEBHOOK_PRIVATE_TARGET_FORBIDDEN: outbound webhook delivery blocked for private/loopback/non-HTTPS target",
    );
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    const response = await fetch(delivery.targetUrl, {
      method: "POST",
      headers: delivery.headers,
      body: delivery.rawBody,
      redirect: "error",
      signal: controller.signal,
    });
    const text = await response.text();
    const receiptHeader = response.headers.get("x-partner-webhook-receipt");
    const receiptCandidate =
      receiptHeader !== null && /^[a-f0-9]{64}$/u.test(receiptHeader)
        ? receiptHeader
        : sha256(`${response.status}:${text.slice(0, 1024)}`);
    return {
      statusCode: response.status,
      ...(response.ok ? { receiptSha256: receiptCandidate } : {}),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function handleSignedPartnerSurfaceHttpRequest(input: {
  readonly method: string;
  readonly path: string;
  readonly request: IncomingMessage;
  readonly requestId: string;
  readonly readRawBody: () => Promise<string>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly resolveRepository: (tenantId: string) => PartnerSettlementRepository;
  readonly partnerCredentialPepper?: string;
  readonly now?: () => Date;
}): Promise<Readonly<{
  readonly status: number;
  readonly data: Readonly<Record<string, unknown>>;
  readonly meta: Readonly<Record<string, unknown>>;
}> | undefined> {
  const match = /^\/v1\/partners\/platform\/v([0-9]{4}-[0-9]{2}-[0-9]{2})\/([a-z-]+)$/.exec(input.path);
  if (match === null) return undefined;
  if (input.method !== "POST") {
    throw new DomainError("VALIDATION_FAILED", "Partner API surface endpoints require POST");
  }
  const apiVersion = match[1]!;
  const slug = match[2]!;
  const surface = SURFACE_SLUG_TO_SURFACE[slug];
  if (surface === undefined) {
    throw new DomainError("RESOURCE_NOT_FOUND", `Unknown partner API surface '${slug}'`);
  }
  if (typeof input.partnerCredentialPepper !== "string" || input.partnerCredentialPepper.trim().length < 24) {
    throw new DomainError(
      "CONFIGURATION_INVALID",
      "CREDENTIAL_PEPPER_UNCONFIGURED: partnerCredentialPepper (>= 24 chars) is required",
      { httpStatus: 503 },
    );
  }

  const partnerId = requiredString(singleHeader(input.request, "x-partner-id"), "X-Partner-Id", 200);
  const clientId = requiredString(singleHeader(input.request, "x-partner-client-id"), "X-Partner-Client-Id", 200);
  const tenantId = requiredString(singleHeader(input.request, "x-partner-tenant-id"), "X-Partner-Tenant-Id", 200);
  const headerVersion = singleHeader(input.request, "x-partner-api-version") ?? apiVersion;
  if (headerVersion !== apiVersion) {
    throw new DomainError("VALIDATION_FAILED", "X-Partner-Api-Version header does not match URL version");
  }
  const rawSubjectType = requiredString(singleHeader(input.request, "x-partner-subject-type"), "X-Partner-Subject-Type", 32);
  if (rawSubjectType !== "human" && rawSubjectType !== "service_account") {
    throw new DomainError("AUTH_FORBIDDEN", "X-Partner-Subject-Type must be 'human' or 'service_account'");
  }
  const rawSandbox = requiredString(singleHeader(input.request, "x-partner-sandbox"), "X-Partner-Sandbox", 16);
  if (rawSandbox !== "true" && rawSandbox !== "false") {
    throw new DomainError("VALIDATION_FAILED", "X-Partner-Sandbox must be 'true' or 'false'");
  }
  const sandbox = rawSandbox === "true";
  const occurredAt = requiredString(singleHeader(input.request, "x-partner-timestamp"), "X-Partner-Timestamp", 64);
  const nonce = requiredString(singleHeader(input.request, "x-partner-nonce"), "X-Partner-Nonce", 200);
  const bodySha256 = requiredString(singleHeader(input.request, "x-partner-body-sha256"), "X-Partner-Body-Sha256", 64);
  const signature = requiredString(singleHeader(input.request, "x-partner-signature"), "X-Partner-Signature", 128);
  const idempotencyKey = requirePlatformIdempotencyKey(singleHeader(input.request, "idempotency-key"));

  const rawBody = await input.readRawBody();
  if (sha256(rawBody) !== bodySha256) {
    throw new DomainError("AUTH_FORBIDDEN", "BODY_DIGEST_MISMATCH: X-Partner-Body-Sha256 does not match raw wire body");
  }
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawBody) as unknown;
  } catch {
    throw new DomainError("VALIDATION_FAILED", "Partner request body must be valid JSON", { httpStatus: 400 });
  }
  const payload = plainObject(parsedJson, `${surface} request body`);

  // Check self-claimed consent booleans before schema key filter so 403 AUTH_FORBIDDEN is returned deterministically
  for (const key of Object.keys(payload)) {
    if (FORBIDDEN_CLIENT_CONSENT_CLAIMS.has(key)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `UNVERIFIED_CLIENT_CONSENT_ASSERTION_FORBIDDEN: '${key}' is rejected; supply a verifiable consent reference`,
      );
    }
  }
  assertAllowedKeys(payload, ALLOWED_SURFACE_FIELDS[surface], `${surface} request body`);

  const clock = input.now ?? (() => new Date());
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(occurredAt) ||
    new Date(occurredAt).toISOString() !== occurredAt ||
    Math.abs(Date.parse(occurredAt) - clock().getTime()) > 300_000
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "SIGNATURE_CLOCK_SKEW_EXCEEDED: request timestamp outside 300s window",
    );
  }
  const repository = input.resolveRepository(tenantId);
  const service = new PartnerDeveloperPlatformService({
    repository,
    credentialPepper: input.partnerCredentialPepper,
    now: clock,
  });

  // Enforce tenant-owned partnerId row boundary before reading consent references or mutating partner state
  await assertPartnerOwnedByTenant(repository, partnerId, tenantId);

  // Cross-batch B31 tenant offboarding revocation check (stored under tenantId row)
  const tenantKeysRevoked = await repository.read(
    tenantId,
    (state) => state.tenancyControlPlane?.offboarding?.keysRevoked === true,
  );
  if (tenantKeysRevoked) {
    throw new DomainError("AUTH_FORBIDDEN", "PARTNER_TENANT_OFFBOARDING: partner API keys have been revoked");
  }

  // B33-R02: Enforce verified B04 consent reference across all 7 partner surfaces
  if (surface !== "consent") {
    const consentReferenceId =
      typeof payload.consentReferenceId === "string" ? payload.consentReferenceId.trim() : "";
    if (consentReferenceId === "") {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `CONSENT_REFERENCE_REQUIRED: partner surface '${surface}' requires a verified consentReferenceId`,
      );
    }
    const storedRef = await repository.read(partnerId, (state) => {
      const ref = state.developerPlatformControlPlane?.consentReferences[consentReferenceId];
      if (ref === undefined || ref.tenantId !== tenantId || ref.sandbox !== sandbox) {
        return undefined;
      }
      return ref;
    });
    if (storedRef === undefined) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `UNVERIFIED_CONSENT_REFERENCE: consentReferenceId '${consentReferenceId}' is missing or outside tenant/environment scope`,
      );
    }
    // For active processing surfaces, re-verify that the underlying B04 consent in PG17 has not been withdrawn or expired!
    if (surface !== "deletion") {
      const stillActive = await verifyLiveB04Consent({
        runtime: input.runtime,
        tenantId,
        participantId: storedRef.participantId,
        coreConsentId: storedRef.coreConsentId,
        purpose: storedRef.purpose,
        requestId: input.requestId,
        now: clock(),
      });
      if (!stillActive) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `CONSENT_WITHDRAWN_OR_EXPIRED: underlying B04 consent '${storedRef.coreConsentId}' is no longer active`,
        );
      }
    }
  }

  const partnerRequest: PartnerApiRequest = {
    clientId,
    tenantId,
    subjectType: rawSubjectType,
    method: "POST",
    path: input.path,
    occurredAt,
    nonce,
    idempotencyKey,
    bodySha256,
    signature,
    sandbox,
  };

  try {
    const executed = await service.executeSignedSurfaceOperation({
      partnerId,
      apiVersion,
      surface,
      request: partnerRequest,
      payload,
      rawBody,
      verifyExternalConsentReference: async (ref) =>
        verifyLiveB04Consent({
          runtime: input.runtime,
          tenantId,
          participantId: ref.participantId,
          coreConsentId: ref.coreConsentId,
          purpose: ref.purpose,
          requestId: input.requestId,
          now: clock(),
        }),
    });

    return {
      status: executed.status,
      data: {
        replayed: executed.replayed,
        traceId: executed.traceId,
        sandbox: executed.sandbox,
        record: executed.record,
      },
      meta: {
        requestId: input.requestId,
        apiVersion,
        surface,
      },
    };
  } catch (error) {
    mapPartnerPlatformError(error);
  }
}

export async function handlePartnerDeveloperControlRequest(input: {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly repository: PartnerSettlementRepository;
  readonly partnerCredentialPepper?: string;
  readonly allowLoopbackWebhookHttp: boolean;
  readonly now?: () => Date;
}): Promise<Readonly<{ readonly status: number; readonly data: unknown }> | undefined> {
  const { method, path, context, repository } = input;
  if (!path.startsWith("/v1/partners/platform")) return undefined;

  if (typeof input.partnerCredentialPepper !== "string" || input.partnerCredentialPepper.trim().length < 24) {
    throw new DomainError(
      "CONFIGURATION_INVALID",
      "CREDENTIAL_PEPPER_UNCONFIGURED: partnerCredentialPepper (>= 24 chars) is required",
      { httpStatus: 503 },
    );
  }

  const clock = input.now ?? (() => new Date());
  const service = new PartnerDeveloperPlatformService({
    repository,
    credentialPepper: input.partnerCredentialPepper,
    now: clock,
  });

  try {
    // 1. POST /v1/partners/platform/clients
    if (method === "POST" && path === "/v1/partners/platform/clients") {
      requirePartnerAdminOrPlatformRole(context);
      const idem = requirePlatformIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "register client body");
      assertAllowedKeys(
        body,
        ["partnerId", "tenantId", "clientId", "subjectType", "scopes", "sandboxOnly", "contractSupportUntil"],
        "register client body",
      );
      if (body.tenantId !== undefined && body.tenantId !== context.tenantId) {
        throw new DomainError("TENANT_SCOPE_MISMATCH", "client tenantId must match authenticated tenant");
      }
      const subjectType = body.subjectType === "human" ? "human" : body.subjectType === "service_account" ? "service_account" : undefined;
      if (subjectType === undefined) {
        throw new DomainError("VALIDATION_FAILED", "subjectType must be 'human' or 'service_account'");
      }
      if (typeof body.sandboxOnly !== "boolean") {
        throw new DomainError("VALIDATION_FAILED", "sandboxOnly must be boolean");
      }
      const scopes = stringArray(body.scopes, "scopes");
      const allowedScopes = new Set<string>([
        "partner:all",
        ...PARTNER_API_SURFACES.map((s) => `${s}:write`),
      ]);
      if (scopes.some((s) => !allowedScopes.has(s))) {
        throw new DomainError("VALIDATION_FAILED", "scopes contain an unsupported partner API scope");
      }
      const partnerId = requiredString(body.partnerId, "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);
      const registered = await service.registerApiClient({
        partnerId,
        tenantId: context.tenantId,
        clientId: requiredString(body.clientId, "clientId", 200),
        subjectType,
        scopes,
        sandboxOnly: body.sandboxOnly,
        ...(typeof body.contractSupportUntil === "string"
          ? { contractSupportUntil: body.contractSupportUntil }
          : {}),
        idempotencyKey: idem,
      });
      return { status: registered.replayed ? 200 : 201, data: registered };
    }

    // 2. POST /v1/partners/platform/webhooks/endpoints
    if (method === "POST" && path === "/v1/partners/platform/webhooks/endpoints") {
      requirePartnerAdminOrPlatformRole(context);
      const idem = requirePlatformIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "register webhook endpoint body");
      assertAllowedKeys(
        body,
        ["partnerId", "endpointId", "targetUrl", "subscribedEvents"],
        "register webhook endpoint body",
      );
      const partnerId = requiredString(body.partnerId, "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);
      const registered = await service.registerWebhookEndpoint({
        partnerId,
        tenantId: context.tenantId,
        endpointId: requiredString(body.endpointId, "endpointId", 200),
        targetUrl: requiredString(body.targetUrl, "targetUrl", 1024),
        subscribedEvents: stringArray(body.subscribedEvents, "subscribedEvents"),
        allowLoopbackHttp: input.allowLoopbackWebhookHttp,
        idempotencyKey: idem,
      });
      return { status: registered.replayed ? 200 : 201, data: registered };
    }

    // 3. POST /v1/partners/platform/webhooks/events
    if (method === "POST" && path === "/v1/partners/platform/webhooks/events") {
      requirePartnerWriteOrWorkloadRole(context);
      const idem = requirePlatformIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "enqueue webhook event body");
      assertAllowedKeys(
        body,
        ["partnerId", "endpointId", "eventId", "eventType", "payload"],
        "enqueue webhook event body",
      );
      const partnerId = requiredString(body.partnerId, "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);
      const event = await service.enqueueWebhookEvent({
        partnerId,
        tenantId: context.tenantId,
        endpointId: requiredString(body.endpointId, "endpointId", 200),
        eventId: requiredString(body.eventId, "eventId", 200),
        eventType: requiredString(body.eventType, "eventType", 200),
        payload: plainObject(body.payload, "webhook payload"),
        idempotencyKey: idem,
      });
      return { status: 201, data: { event } };
    }

    // 4. POST /v1/partners/platform/webhooks/events/:eventId/(deliver|replay)
    const webhookActionMatch =
      /^\/v1\/partners\/platform\/webhooks\/events\/([A-Za-z0-9][A-Za-z0-9._:-]{0,199})\/(deliver|replay)$/.exec(
        path,
      );
    if (method === "POST" && webhookActionMatch !== null) {
      const eventId = webhookActionMatch[1]!;
      const action = webhookActionMatch[2]!;
      const idem = requirePlatformIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), `webhook ${action} body`);
      assertAllowedKeys(body, ["partnerId"], `webhook ${action} body`);
      const partnerId = requiredString(body.partnerId, "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);

      if (action === "deliver") {
        requirePartnerWriteOrWorkloadRole(context);
        // Ensure event belongs to caller's tenant and endpoint target passes SSRF policy before outbound delivery
        await repository.read(partnerId, (state) => {
          const cp = state.developerPlatformControlPlane;
          const ev = cp?.webhookEvents[eventId];
          if (ev === undefined || ev.tenantId !== context.tenantId) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Webhook event '${eventId}' does not exist in tenant`);
          }
          const ep = cp?.webhookEndpoints[ev.endpointId];
          if (ep !== undefined) {
            const parsedTarget = new URL(ep.targetUrl);
            if (
              !input.allowLoopbackWebhookHttp &&
              (parsedTarget.protocol !== "https:" || isLoopbackOrPrivateWebhookHost(parsedTarget.hostname))
            ) {
              throw new DomainError(
                "VALIDATION_FAILED",
                "WEBHOOK_PRIVATE_TARGET_FORBIDDEN: webhook targetUrl must use public HTTPS",
              );
            }
          }
        });
        const updated = await service.deliverWebhookAttempt({
          partnerId,
          eventId,
          now: clock(),
          dispatcher: (delivery) => deliverOutboundPartnerWebhook(delivery, input.allowLoopbackWebhookHttp),
        });
        return { status: 200, data: { event: updated } };
      }

      const tenantKeysRevoked = await repository.read(
        context.tenantId,
        (state) => state.tenancyControlPlane?.offboarding?.keysRevoked === true,
      );
      if (tenantKeysRevoked) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Cannot replay webhooks after partner offboarding key revocation",
        );
      }
      const replayed = await service.replayDeadLetterWebhook({
        partnerId,
        tenantId: context.tenantId,
        eventId,
        actorRoles: context.roles,
        idempotencyKey: idem,
      });
      return { status: 200, data: { event: replayed } };
    }

    // 5. POST /v1/partners/platform/sso/config
    if (method === "POST" && path === "/v1/partners/platform/sso/config") {
      requirePartnerAdminOrPlatformRole(context);
      const idem = requirePlatformIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "SSO configuration body");
      assertAllowedKeys(body, ["partnerId", "protocol", "issuer", "groupBindings"], "SSO configuration body");
      if (body.protocol !== "OIDC" && body.protocol !== "SAML2") {
        throw new DomainError("VALIDATION_FAILED", "protocol must be 'OIDC' or 'SAML2'");
      }
      const rawBindings = plainObject(body.groupBindings, "groupBindings");
      const groupBindings: Record<string, PartnerSsoGroupBinding> = {};
      for (const [groupName, rawVal] of Object.entries(rawBindings)) {
        const entry = plainObject(rawVal, `groupBindings.${groupName}`);
        assertAllowedKeys(entry, ["roles", "orgNodeId"], `groupBindings.${groupName}`);
        groupBindings[groupName] = {
          roles: stringArray(entry.roles, `groupBindings.${groupName}.roles`),
          orgNodeId: requiredString(entry.orgNodeId, `groupBindings.${groupName}.orgNodeId`, 200),
        };
      }
      // Cross-batch B31 org-node check (B31 PartnerTenantService stores tenancyControlPlane under tenantId row)
      const tenantNodes = await repository.read(
        context.tenantId,
        (state) => state.tenancyControlPlane?.nodes ?? [],
      );
      if (tenantNodes.length > 0) {
        for (const binding of Object.values(groupBindings)) {
          const matchedNode = tenantNodes.find(
            (n) => n.id === binding.orgNodeId && n.tenantId === context.tenantId && n.active,
          );
          if (matchedNode === undefined || matchedNode.kind === "service_account") {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `SSO_ORG_NODE_INVALID: orgNodeId '${binding.orgNodeId}' is missing, inactive, or a service_account node`,
            );
          }
        }
      }
      const partnerId = requiredString(body.partnerId, "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);
      const config = await service.configureSso({
        partnerId,
        tenantId: context.tenantId,
        protocol: body.protocol,
        issuer: requiredString(body.issuer, "issuer", 512),
        groupBindings,
        idempotencyKey: idem,
      });
      return { status: 200, data: { ssoConfig: config } };
    }

    // 6. POST /v1/partners/platform/sso/sessions
    if (method === "POST" && path === "/v1/partners/platform/sso/sessions") {
      requirePartnerWriteOrWorkloadRole(context);
      const idem = requirePlatformIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "SSO session body");
      assertAllowedKeys(body, ["partnerId", "subjectId", "principalType", "groups"], "SSO session body");
      if (body.principalType !== "human" && body.principalType !== "service_account") {
        throw new DomainError("VALIDATION_FAILED", "principalType must be 'human' or 'service_account'");
      }
      const groups = Array.isArray(body.groups) ? body.groups.map((g) => String(g).trim()).filter(Boolean) : [];
      const partnerId = requiredString(body.partnerId, "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);
      const session = await service.establishSsoSession({
        partnerId,
        tenantId: context.tenantId,
        subjectId: requiredString(body.subjectId, "subjectId", 200),
        principalType: body.principalType,
        groups,
        idempotencyKey: idem,
      });
      return { status: 201, data: { session } };
    }

    // 7. POST /v1/partners/platform/deprecations
    if (method === "POST" && path === "/v1/partners/platform/deprecations") {
      requireInternalPlatformDeprecationAuthority(context);
      const idem = requirePlatformIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "API deprecation body");
      assertAllowedKeys(
        body,
        ["partnerId", "apiVersion", "sunsetAt", "replacementVersion", "changelogEntry"],
        "API deprecation body",
      );
      const partnerId = requiredString(body.partnerId, "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);
      const sunsetAt = requiredString(body.sunsetAt, "sunsetAt", 64);

      // Cross-batch B32 contract guard: inspect active B32 onboarding signed contract terminationNoticeDays across both tenantId and partnerId rows
      const nowMs = clock().getTime();
      const checkB32Row = async (rowKey: string): Promise<number> =>
        repository.read(rowKey, (state) => {
          if (
            state.onboardingControlPlane !== undefined &&
            state.onboardingControlPlane.tenantId !== context.tenantId
          ) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partnerId '${rowKey}' is bound to another tenant`,
            );
          }
          const records = state.onboardingControlPlane?.records ?? [];
          let maxProtectedMs = 0;
          for (const rec of records) {
            if (rec.application.tenantId !== context.tenantId) continue;
            if (rec.application.partnerId !== undefined && rec.application.partnerId !== partnerId) continue;
            const noticeDays = Math.max(PARTNER_MIN_DEPRECATION_DAYS, rec.machinePolicy.terminationNoticeDays);
            const candidateMs = nowMs + noticeDays * 86_400_000;
            if (candidateMs > maxProtectedMs) maxProtectedMs = candidateMs;
          }
          return maxProtectedMs;
        });
      const maxB32Ms = Math.max(
        await checkB32Row(context.tenantId),
        partnerId === context.tenantId ? 0 : await checkB32Row(partnerId),
      );
      const b32ProtectedUntil = maxB32Ms > 0 ? new Date(maxB32Ms).toISOString() : undefined;
      if (b32ProtectedUntil !== undefined && sunsetAt < b32ProtectedUntil) {
        throw new DomainError(
          "VERSION_CONFLICT",
          `CONTRACT_SUPPORT_PERIOD_PROTECTED: active B32 signed partner contract requires API support until at least ${b32ProtectedUntil}`,
        );
      }

      const notice = await service.scheduleApiVersionDeprecation({
        partnerId,
        tenantId: context.tenantId,
        apiVersion: requiredString(body.apiVersion ?? CURRENT_PARTNER_API_VERSION, "apiVersion", 32),
        sunsetAt,
        replacementVersion: requiredString(body.replacementVersion, "replacementVersion", 32),
        changelogEntry: requiredString(body.changelogEntry, "changelogEntry", 1024),
        announcedBy: context.actorId,
        idempotencyKey: idem,
      });
      return { status: 201, data: { deprecation: notice } };
    }

    // 8. GET /v1/partners/platform/developer-portal?partnerId=...
    if (method === "GET" && path === "/v1/partners/platform/developer-portal") {
      requirePartnerDeveloperPortalReadRole(context);
      for (const key of input.url.searchParams.keys()) {
        if (key !== "partnerId") {
          throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}'`);
        }
      }
      const partnerId = requiredString(input.url.searchParams.get("partnerId"), "partnerId", 200);
      await assertPartnerOwnedByTenant(repository, partnerId, context.tenantId);
      const bundle = await service.getDeveloperPortalBundle(partnerId, context.tenantId);
      return { status: 200, data: bundle };
    }

    throw new DomainError("RESOURCE_NOT_FOUND", "Partner developer platform route was not found");
  } catch (error) {
    mapPartnerPlatformError(error);
  }
}
