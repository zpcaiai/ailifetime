import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { externalBusinessEventReducerRegistry, type CapabilityRegistry } from "@ltm/capabilities";
import {
  CONSENT_PRODUCT_FEATURES,
  ConsentJourneyAuthority,
  DomainError,
  IdentitySessionAuthority,
  assertConsumerUiAccessAllowed,
  hasPermission,
  isDomainError,
  resolveIdentityPrincipalKind,
  QUALITY_CONTROLS,
  listQualityRecords,
  type ActorContext,
  type ConsentProductFeature,
  type ExternalBusinessEventReducerRegistry,
  type IssuedInteractiveSession,
  type LifeTimeMachineRuntimePort,
  type JsonObject,
} from "@ltm/core";
import {
  assertBearerTokenNotRevoked,
  revokeBearerTokenInRuntime,
  type RequestAuthenticator,
} from "./auth.js";
import {
  InMemoryCommerceFinanceRepository,
  type CommerceFinanceRepository,
  type PaymentAdapter,
} from "@ltm/commerce-platform";
import {
  InMemoryPartnerSettlementRepository,
  PartnerError,
  PartnerTenantService,
  type PartnerNodeKind,
  type PartnerSettlementRepository,
} from "@ltm/partner-channel-platform";
import type { ProductionDomainRuntime } from "./domain-runtime.js";
import {
  handleCommerceApiRequest,
  syncB25CapabilityToDurableCatalog,
  type CommerceHttpDispatchInput,
} from "./commerce-api.js";
import type { BrowserOidcPublicConfiguration } from "./browser-oidc.js";
import type { ClientIntegrationPorts, MediaDeletionProjection } from "./client-integrations.js";
import {
  ConsumerGuestAcquisitionService,
  issueSignedAcquisitionShareToken,
  type AcquisitionExperienceKind,
} from "./guest-acquisition.js";
import { PhotoIntakePreflightService } from "./photo-intake-preflight.js";
import {
  DEFAULT_B08_MILESTONE_AGES,
  EDITOR_PROVIDER_CAPABILITY_MATRIX,
  EditorTemplateComposerService,
  resolveAnchoredAgeScheme,
} from "./editor-template-composer.js";
import { AgeTimelineOrchestratorService } from "./age-timeline-orchestrator.js";
import {
  handlePartnerOnboardingRequest,
  syncB32CapabilityToDurableOnboarding,
} from "./partner-onboarding-api.js";
import {
  handlePartnerDeveloperControlRequest,
  handleSignedPartnerSurfaceHttpRequest,
} from "./partner-developer-api.js";
import { handlePartnerSettlementRequest } from "./partner-settlement-api.js";
import { handleGenerationJobRequest } from "./generation-job-api.js";
import { handleB15QualityGateRequest } from "./b15-quality-gate-api.js";
import { handleB16VideoPipelineRequest } from "./b16-video-pipeline-api.js";
import { handleB17SafetyProvenanceRequest } from "./b17-safety-provenance-api.js";
import { handleB18CostQuotaCacheRequest } from "./b18-cost-quota-cache-api.js";
import {
  handleB10ExportShareAuthenticatedRequest,
  handleB10PublicShareRequest,
} from "./b10-export-share-api.js";
import { handleB11FamilyLibraryRequest } from "./b11-family-library-api.js";
import { handleB19FamilyGraphRequest } from "./b19-family-graph-api.js";
import { handleB20MultiPersonScenesRequest } from "./b20-multi-person-scenes-api.js";
import {
  handleB21ChildSafeguardsRequest,
  handleB21PublicChildShareRequest,
} from "./b21-child-safeguards-api.js";
import { handleB22FutureSelfNarrativeRequest } from "./b22-future-self-narrative-api.js";
import { handleB23FutureSelfDialogueRequest } from "./b23-future-self-dialogue-api.js";
import {
  handleB24AnnualArchiveRitualsRequest,
  handleB24PublicUnsubscribeRequest,
} from "./b24-annual-archive-rituals-api.js";
import { handleB44PrivacySecurityComplianceRequest } from "./b44-privacy-security-compliance-api.js";
import { handleB45ObservabilitySloCostRequest } from "./b45-observability-slo-cost-api.js";
import { handleB46BackupDrIncidentDeletionRequest } from "./b46-backup-dr-incident-deletion-api.js";
import { handleB28OrdersDigitalDeliveryRequest } from "./b28-orders-digital-delivery-api.js";
import { handleB87DoubleEntryLedgerRequest } from "./b87-double-entry-ledger-api.js";
import { TimelineDeliveryService } from "./timeline-delivery.js";
import type { TimelinePhotoQualityService } from "./timeline-photo-quality.js";
import {PhotoQualityGovernance,qualityHuman} from "./photo-quality-governance.js";
import {PhotoQualityReview} from "./photo-quality-review.js";
import type { TimelineSeedreamService } from "./timeline-seedream.js";
import { WardrobeService } from "./wardrobe.js";
import { PHOTO_PRODUCTS, PHOTO_PRICE_VERSION } from "./photo-catalog.js";
import { PhotoPurchaseService, PHOTO_PURCHASE_COLLECTION } from "./photo-purchases.js";
import { FileTimelineArtifactStore, type TimelineArtifactReader } from "./timeline-artifacts.js";
import { handleSpringFilmHttpRoutes } from "./spring-film-http.js";
import type { SpringFilmScopedMediaVault } from "./spring-film-media.js";
import type { SpringFilmService } from "./spring-film.js";
import {
  COMMANDS,
  QUERIES,
  capabilityCatalog,
  dispatchCapability,
  dispatchCommand,
  dispatchQuery,
  normalizeCapabilityBatchId,
  object,
  parseDispatchEnvelope,
  visibleCapabilityCatalog,
  visibleCapabilityPortals,
} from "./dispatch.js";

export interface ApiLogEntry {
  readonly level: "info" | "error";
  readonly event: string;
  readonly requestId: string;
  readonly method?: string;
  readonly path?: string;
  readonly status?: number;
  readonly error?: string;
  readonly durationMs?: number;
}

export interface ApiServerOptions {
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly authenticator: RequestAuthenticator;
  readonly capabilityRegistry: CapabilityRegistry;
  readonly externalBusinessEventReducerRegistry?: ExternalBusinessEventReducerRegistry;
  readonly bodyLimitBytes?: number;
  readonly staticDirectory?: string | null;
  readonly allowSandboxStepUpHeader?: boolean;
  readonly appEnvironment?: string;
  /** SHA-256 of a bearer token protecting /metrics. Required in production. */
  readonly metricsTokenSha256?: string;
  readonly clientIntegrations?: ClientIntegrationPorts;
  readonly timelineArtifacts?: TimelineArtifactReader;
  readonly springFilm?: {
    readonly service: SpringFilmService;
    readonly vault: SpringFilmScopedMediaVault;
  };
  readonly photoQuality?: TimelinePhotoQualityService;
  readonly seedream?: TimelineSeedreamService;
  readonly seedreamReadiness?: () => Promise<boolean>;
  /** Production bounded-context composition; omitted only for local/test fixtures. */
  readonly domainRuntime?: ProductionDomainRuntime;
  /** Optional explicit durable commerce repository override; defaults to domainRuntime.forTenant(...).commerce. */
  readonly commerceRepository?: CommerceFinanceRepository;
  /** Optional explicit durable partner repository override; defaults to domainRuntime.forTenant(...).partner. */
  readonly partnerRepository?: PartnerSettlementRepository;
  /** Tokenized payment adapter for B26 checkout/payment/refund orchestration. */
  readonly paymentAdapter?: PaymentAdapter;
  /** HMAC secret (>= 32 bytes) verifying payment provider webhooks. */
  readonly paymentWebhookSecret?: string;
  /** Deterministic clock override for testing; defaults to system UTC clock. */
  readonly clock?: () => Date;
  readonly browserOidcConfiguration?: BrowserOidcPublicConfiguration;
  /** Server-enrolled tenant for the consumer guest identity authority. */
  readonly consumerGuestTenantId?: string;
  /** HMAC signing secret (>= 24 chars) for B06 acquisition share/deep links. */
  readonly acquisitionShareLinkSecret?: string;
  /** Pepper (>= 24 chars) for peppered SHA-256 hashing of one-time B32 partner environment credentials. */
  readonly partnerCredentialPepper?: string;
  readonly logger?: (entry: ApiLogEntry) => void;
}

const DEFAULT_BODY_LIMIT = 256 * 1024;
const DEFAULT_STATIC_DIRECTORY = fileURLToPath(new URL("../../../apps/web/public/", import.meta.url));
const REQUEST_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$/;
const CONSUMER_GUEST_TENANT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const CONSUMER_IDENTITY_BEARER = /^Bearer ltm_at_[A-Za-z0-9_-]{43}$/i;
const CONSUMER_GUEST_ISSUANCE = "consumer_guest_issuance";
const FORBIDDEN_CONTEXT_HEADERS = [
  "x-actor-id",
  "x-actor-role",
  "x-actor-roles",
  "x-role",
  "x-tenant-id",
  "x-roles",
  "x-permissions",
  "x-guardian-verified",
  "x-operation-id",
  "x-partner-id",
  "x-partner-tenant-id",
  "x-partner-role",
  "x-org-id",
  "x-impersonate-actor-id",
  "x-step-up-verified",
] as const;

interface ApiMetrics {
  readonly startedAtMs: number;
  requestsTotal: number;
  activeRequests: number;
  durationTotalMs: number;
  readonly responsesByStatus: Map<number, number>;
}

const MIME_TYPES: Readonly<Record<string, string>> = {
  ".css": "text/css; charset=utf-8",
  ".gif": "image/gif",
  ".html": "text/html; charset=utf-8",
  ".ico": "image/x-icon",
  ".jpeg": "image/jpeg",
  ".jpg": "image/jpeg",
  ".js": "text/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".map": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".txt": "text/plain; charset=utf-8",
  ".webp": "image/webp",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

export function createApiServer(options: ApiServerOptions): Server {
  if (options.consumerGuestTenantId !== undefined && !CONSUMER_GUEST_TENANT_ID.test(options.consumerGuestTenantId)) {
    throw new DomainError("CONFIGURATION_INVALID", "Consumer guest identity requires a valid server-enrolled tenant");
  }
  if (options.appEnvironment === "production" && options.timelineArtifacts instanceof FileTimelineArtifactStore) {
    throw new DomainError("CONFIGURATION_INVALID", "local timeline file storage cannot run in production");
  }
  const bodyLimit = options.bodyLimitBytes ?? DEFAULT_BODY_LIMIT;
  if (!Number.isSafeInteger(bodyLimit) || bodyLimit < 1_024 || bodyLimit > 10 * 1024 * 1024) {
    throw new DomainError("VALIDATION_FAILED", "bodyLimitBytes must be between 1024 and 10485760");
  }
  if (options.allowSandboxStepUpHeader === true && options.appEnvironment?.toLowerCase() === "production") {
    throw new DomainError("DEPENDENCY_UNAVAILABLE", "Sandbox step-up headers are forbidden in production");
  }
  if (options.metricsTokenSha256 !== undefined && !/^[a-f0-9]{64}$/.test(options.metricsTokenSha256)) {
    throw new DomainError("CONFIGURATION_INVALID", "metricsTokenSha256 must be a lowercase SHA-256 digest");
  }
  if (options.appEnvironment?.toLowerCase() === "production" && options.metricsTokenSha256 === undefined) {
    throw new DomainError("CONFIGURATION_INVALID", "Production API requires a protected metrics bearer token digest");
  }
  const staticDirectory = options.staticDirectory === undefined ? DEFAULT_STATIC_DIRECTORY : options.staticDirectory;
  const logger = options.logger ?? (() => undefined);
  const metrics: ApiMetrics = {
    startedAtMs: Date.now(),
    requestsTotal: 0,
    activeRequests: 0,
    durationTotalMs: 0,
    responsesByStatus: new Map(),
  };

  const fallbackCommerceRepository = new InMemoryCommerceFinanceRepository();
  const fallbackPartnerRepository = new InMemoryPartnerSettlementRepository();

  const server = createServer((request, response) => {
    void handleRequest(
      options,
      request,
      response,
      bodyLimit,
      staticDirectory,
      logger,
      metrics,
      fallbackCommerceRepository,
      fallbackPartnerRepository,
    );
  });
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  server.maxHeadersCount = 100;
  server.maxRequestsPerSocket = 1_000;
  server.on("clientError", (_error, socket) => {
    if (socket.writable) {
      socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    }
  });
  return server;
}

async function handleRequest(
  options: ApiServerOptions,
  request: IncomingMessage,
  response: ServerResponse,
  bodyLimit: number,
  staticDirectory: string | null,
  logger: (entry: ApiLogEntry) => void,
  metrics: ApiMetrics,
  fallbackCommerceRepository: CommerceFinanceRepository,
  fallbackPartnerRepository: PartnerSettlementRepository,
): Promise<void> {
  const requestId = requestIdFor(request);
  response.setHeader("x-request-id", requestId);
  applySecurityHeaders(response, options.browserOidcConfiguration);
  const method = request.method ?? "GET";
  let path = "/";
  const startedAt = performance.now();
  metrics.requestsTotal += 1;
  metrics.activeRequests += 1;
  let finalized = false;
  const finalize = (): void => {
    if (finalized) return;
    finalized = true;
    const durationMs = Math.max(0, performance.now() - startedAt);
    metrics.activeRequests = Math.max(0, metrics.activeRequests - 1);
    metrics.durationTotalMs += durationMs;
    metrics.responsesByStatus.set(response.statusCode, (metrics.responsesByStatus.get(response.statusCode) ?? 0) + 1);
    logger({
      level: response.statusCode >= 500 ? "error" : "info",
      event: "request.completed",
      requestId,
      method,
      path,
      status: response.statusCode,
      durationMs: Math.round(durationMs * 1_000) / 1_000,
    });
  };
  response.once("finish", finalize);
  response.once("close", finalize);
  try {
    if ((request.url?.length ?? 0) > 2_048) {
      throw new DomainError("VALIDATION_FAILED", "Request target is too long", { httpStatus: 414 });
    }
    const url = new URL(request.url ?? "/", "http://local.invalid");
    path = url.pathname;

    if (method === "GET" && path === "/health/live") {
      sendJson(response, 200, { status: "ok", requestId });
      return;
    }
    if (method === "GET" && path === "/health/ready") {
      const readiness = await options.runtime.readiness();
      const integrations = await clientIntegrationReadiness(options.clientIntegrations);
      const domain = options.domainRuntime === undefined ? { ready: true, database: "embedded", schemaVersion: null } : await options.domainRuntime.readiness();
      const generationReady = options.seedreamReadiness === undefined ? true : await options.seedreamReadiness();
      const ready = readiness.ready && integrations.every((item) => item.ready) && domain.ready && generationReady;
      sendJson(response, ready ? 200 : 503, { ...readiness, ready, integrations, domain, generationReady, requestId });
      return;
    }
    if (method === "GET" && path === "/metrics") {
      authorizeMetrics(request, options.metricsTokenSha256);
      sendText(response, 200, renderMetrics(metrics), "text/plain; version=0.0.4; charset=utf-8");
      return;
    }

    if (method === "GET" && path === "/v1/auth/browser/config") {
      if (options.browserOidcConfiguration === undefined) {
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "Browser OIDC is not configured", { httpStatus: 503 });
      }
      sendJson(response, 200, options.browserOidcConfiguration);
      return;
    }

    if (method === "POST" && path === "/v1/auth/guest/session") {
      const tenantId = options.consumerGuestTenantId;
      if (tenantId === undefined) {
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "Consumer guest identity is not configured");
      }
      const issuer = await authenticate(options, request, requestId, CONSUMER_GUEST_ISSUANCE);
      if (issuer.tenantId !== tenantId || issuer.purpose !== CONSUMER_GUEST_ISSUANCE ||
          resolveIdentityPrincipalKind(issuer) !== "service_account" || !issuer.roles.includes("service_account") ||
          issuer.permissions?.includes("identity:guest:issue") !== true) {
        throw new DomainError("AUTH_FORBIDDEN", "Guest issuance requires an authorized workload in the enrolled consumer tenant");
      }
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      assertExactKeys(body, ["deviceId"], "request body");
      const deviceId = requestIdentifier(body.deviceId, "deviceId");
      const key = requireIdempotencyKey(request);
      const scoped = operationContext(issuer, "consumer.guest.issue", key);
      const issued = await new IdentitySessionAuthority(options.runtime).createAnonymousGuestSession({
        tenantId,
        deviceId,
        idempotencyKey: `consumer-guest:${scoped.operationId!}`,
      });
      sendJson(response, 201, { session: projectConsumerSession(issued), requestId });
      return;
    }

    if (method === "POST" && path === "/v1/auth/guest/upgrade") {
      const tenantId = options.consumerGuestTenantId;
      if (tenantId === undefined) {
        throw new DomainError("DEPENDENCY_UNAVAILABLE", "Consumer guest identity is not configured");
      }
      const { authority, context, accessToken } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "account_upgrade");
      if (context.identityKind !== "anonymous_guest") {
        throw new DomainError("AUTH_FORBIDDEN", "Consumer upgrade requires an active anonymous guest");
      }
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      assertExactKeys(body, ["password"], "request body");
      const key = requireIdempotencyKey(request);
      const accountKey = createHash("sha256").update(JSON.stringify([tenantId, context.actorId]), "utf8").digest("hex");
      const requestKey = createHash("sha256").update(JSON.stringify([context.actorId, key]), "utf8").digest("hex");
      const upgraded = await authority.upgradeAnonymousGuestToConsumer({
        tenantId,
        guestAccessToken: accessToken,
        targetConsumerActorId: `consumer-${accountKey.slice(0, 24)}`,
        draftCollections: ["timeline.drafts"],
        draftPurpose: "age_transformation",
        password: requestString(body.password, "password", 256),
        idempotencyKey: `consumer-upgrade:${requestKey}`,
      });
      sendJson(response, 200, {
        session: projectConsumerSession(upgraded),
        migratedRecordIds: upgraded.migratedRecordIds,
        requestId,
      });
      return;
    }

    if (method === "POST" && path === "/v1/auth/wechat/session") {
      const identity = requireWechatIdentity(options.clientIntegrations);
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      assertExactKeys(body, ["code", "consentVersion", "clientRequestId"], "request body");
      const session = await identity.createSession({
        code: requestString(body.code, "code", 512),
        consentVersion: requestString(body.consentVersion, "consentVersion", 128),
        clientRequestId: requestIdentifier(body.clientRequestId, "clientRequestId"),
        idempotencyKey: requireIdempotencyKey(request),
        requestId,
      });
      sendJson(response, 200, session);
      return;
    }

    if (method === "POST" && path === "/v1/auth/session/refresh") {
      const identity = requireWechatIdentity(options.clientIntegrations);
      assertEmptyObject(await readJsonBody(request, bodyLimit), "request body");
      const session = await identity.refreshSession({
        accessToken: requireBearerToken(request),
        idempotencyKey: requireIdempotencyKey(request),
        requestId,
      });
      sendJson(response, 200, session);
      return;
    }

    if (method === "POST" && path === "/v1/auth/session/logout") {
      assertEmptyObject(await readJsonBody(request, bodyLimit), "request body");
      const idempotencyKey = requireIdempotencyKey(request);
      if (options.clientIntegrations?.wechatIdentity !== undefined) {
        const rawBearer = requireBearerToken(request);
        await options.clientIntegrations.wechatIdentity.revokeSession({
          accessToken: rawBearer,
          idempotencyKey,
          requestId,
        });
        try {
          const maybeAuthenticated = await options.authenticator.authenticate({
            authorization: headerValue(request, "authorization"),
            purpose: headerValue(request, "x-purpose") ?? "product_operation",
            requestId,
          });
          await revokeBearerTokenInRuntime(options.runtime, maybeAuthenticated, rawBearer, idempotencyKey);
        } catch {
          // Broker-managed opaque WeChat tokens not present in the local authenticator are already revoked at the broker.
        }
        sendJson(response, 200, { revoked: true, requestId });
        return;
      }
      const context = await authenticate(options, request, requestId, headerValue(request, "x-purpose") ?? "product_operation");
      const rawBearer = /^Bearer ([^\s]+)$/i.exec(headerValue(request, "authorization") ?? "")?.[1];
      if (rawBearer === undefined) {
        throw new DomainError("AUTH_UNAUTHENTICATED", "A bearer token is required");
      }
      await revokeBearerTokenInRuntime(options.runtime, context, rawBearer, idempotencyKey);
      sendJson(response, 200, { revoked: true, requestId });
      return;
    }

    if (method === "GET" && path === "/v1/session") {
      const tenantId = options.consumerGuestTenantId;
      const context = tenantId !== undefined && CONSUMER_IDENTITY_BEARER.test(headerValue(request, "authorization") ?? "")
        ? (await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation")).context
        : await authenticate(options, request, requestId);
      if (headerValue(request, "x-ltm-surface")?.trim().toLowerCase() === "consumer-ui") {
        assertConsumerUiAccessAllowed(context);
      }
      sendJson(response, 200, {
        session: {
          actorId: context.actorId,
          tenantId: context.tenantId,
          roles: context.roles,
          purpose: context.purpose,
          stepUp: context.stepUp ?? false,
          guardianVerified: context.guardianVerified ?? false,
          authenticationState: "server_verified",
        },
        requestId,
      });
      return;
    }

    if (method === "GET" && path === "/v1/consent-policy/authority") {
      const context = await authenticate(options, request, requestId);
      const metadata = await options.runtime.getConsentPolicyCatalogMetadata(context);
      sendJson(response, 200, { ...metadata, requestId });
      return;
    }

    if (method === "GET" && path === "/v1/consents/support-explanation") {
      const context = await authenticate(options, request, requestId);
      const allowedParams = new Set(["participantId", "assetId", "purpose", "action", "feature"]);
      for (const key of url.searchParams.keys()) {
        if (!allowedParams.has(key) || url.searchParams.getAll(key).length > 1) {
          throw new DomainError("VALIDATION_FAILED", "Invalid support consent explanation query parameters");
        }
      }
      const participantId = requestIdentifier(url.searchParams.get("participantId"), "participantId");
      const assetId = requestIdentifier(url.searchParams.get("assetId"), "assetId");
      const purpose = requestString(url.searchParams.get("purpose"), "purpose", 120);
      const requiredAction = requestString(url.searchParams.get("action") ?? "transform", "action", 80);
      const rawFeature = url.searchParams.get("feature");
      let productFeature: ConsentProductFeature | undefined;
      if (rawFeature !== null) {
        if (!(CONSENT_PRODUCT_FEATURES as readonly string[]).includes(rawFeature)) {
          throw new DomainError("VALIDATION_FAILED", "feature is not a canonical consent product feature");
        }
        productFeature = rawFeature as ConsentProductFeature;
      }
      const explanation = await new ConsentJourneyAuthority(options.runtime).explainConsentForSupport(context, {
        participantId,
        assetId,
        purpose,
        requiredAction,
        ...(productFeature === undefined ? {} : { productFeature }),
      });
      response.setHeader("cache-control", "private, no-store");
      sendJson(response, 200, { data: explanation, requestId });
      return;
    }

    if (method === "GET" && path === "/v1/capabilities/visible") {
      const context = await authenticate(options, request, requestId);
      if (headerValue(request, "x-ltm-surface")?.trim().toLowerCase() === "consumer-ui") {
        assertConsumerUiAccessAllowed(context);
      }
      const capabilities = visibleCapabilityCatalog(options.capabilityRegistry, context);
      const portals = visibleCapabilityPortals(context, capabilities);
      sendJson(response, 200, {
        schemaVersion: "ltm.visible-capability-manifest.v1",
        capabilities,
        portals,
        count: capabilities.length,
        requestId,
      });
      return;
    }

    if (
      await handleSpringFilmHttpRoutes({
        method,
        url,
        request,
        response,
        requestId,
        authenticateRequest: () => authenticate(options, request, requestId),
        service: options.springFilm?.service,
        vault: options.springFilm?.vault,
      })
    ) {
      return;
    }

    const catalog = capabilityCatalog(options.capabilityRegistry);
    if (method === "GET" && path === "/v1/photo-products") {
      sendJson(response, 200, { data: { priceVersion: PHOTO_PRICE_VERSION, products: PHOTO_PRODUCTS }, requestId }); return;
    }
    if (path === "/v1/photo-purchases" && (method === "GET" || method === "POST")) {
      const actor = await authenticate(options, request, requestId);
      if (actor.purpose !== "age_transformation") throw new DomainError("PURPOSE_REQUIRED", "photo purchase requires age_transformation purpose");
      const cursor = url.searchParams.get("cursor");
      if ((method === "POST" && url.search !== "") || [...url.searchParams.keys()].some(key => key !== "cursor") || url.searchParams.getAll("cursor").length > 1 || (cursor !== null && !/^photo-[a-f0-9]{64}$/.test(cursor))) throw new DomainError("VALIDATION_FAILED", "invalid photo purchase list cursor");
      if (method === "GET") {
        const records = await options.runtime.listRecords(actor, { collection: PHOTO_PURCHASE_COLLECTION, limit: 25, ...(cursor ? {cursor} : {}) });
        const items = records.filter(record => record.ownerActorId === actor.actorId).map(record => {
          const scope = record.data.scope as Record<string, unknown>;
          return { purchaseId: record.id, title: scope.title, sku: scope.sku, priceVersion: scope.priceVersion, amountMinor: scope.amountMinor, currency: scope.currency, seriesTitle: scope.seriesTitle ?? null, expectedCount: scope.imageCount, paymentState: record.data.paymentState, createdAt: record.createdAt,
            ...(scope.imageQuality ? {imageQuality:scope.imageQuality,imageWidth:scope.imageWidth,imageHeight:scope.imageHeight,retentionDays:scope.retentionDays} : {}) };
        });
        sendJson(response, 200, { data: { items, nextCursor: records.length === 25 ? records.at(-1)!.id : null }, requestId }); return;
      }
      const input = object(await readJsonBody(request, bodyLimit), "photo purchase");
      const data = await photoPurchases(options).create(actor, input, requireIdempotencyKey(request));
      sendJson(response, 201, { data, requestId }); return;
    }
    const photoPurchaseMatch = /^\/v1\/photo-purchases\/(photo-[a-f0-9]{64})(?:\/(checkout|confirm|fulfill))?$/.exec(path);
    if (photoPurchaseMatch && (method === "GET" || method === "POST")) {
      const actor = await authenticate(options, request, requestId), purchase = photoPurchases(options), id = photoPurchaseMatch[1]!;
      if (actor.purpose !== "age_transformation") throw new DomainError("PURPOSE_REQUIRED", "photo purchase requires age_transformation purpose");
      if (url.search !== "") throw new DomainError("VALIDATION_FAILED", "photo purchase does not accept query parameters");
      if (method === "GET" && !photoPurchaseMatch[2]) { sendJson(response, 200, { data: await purchase.get(actor, id), requestId }); return; }
      if (method === "POST" && photoPurchaseMatch[2]) {
        assertEmptyObject(await readJsonBody(request, bodyLimit), "photo purchase operation"); requireIdempotencyKey(request);
        const action = photoPurchaseMatch[2];
        const data = action === "checkout" ? await purchase.checkout(actor, id) : action === "confirm" ? await purchase.confirm(actor, id) : await purchase.fulfill(actor, id);
        sendJson(response, 200, { data, requestId }); return;
      }
    }
    const photoRetryMatch = /^\/v1\/photo-purchases\/(photo-[a-f0-9]{64})\/items\/([A-Za-z0-9._:-]{1,128})\/retry$/.exec(path);
    if (method === "POST" && photoRetryMatch) {
      const actor = await authenticate(options, request, requestId);
      if (actor.purpose !== "age_transformation") throw new DomainError("PURPOSE_REQUIRED", "photo purchase requires age_transformation purpose");
      const input = object(await readJsonBody(request, bodyLimit), "purchased item retry"); assertExactKeys(input, ["attempt"], "purchased item retry"); requireIdempotencyKey(request);
      const data = await photoPurchases(options).retry(actor, photoRetryMatch[1]!, photoRetryMatch[2]!, requestInteger(input.attempt, "attempt", 1, 3));
      sendJson(response, 200, { data, requestId }); return;
    }
    if (method === "GET" && (path === "/v1/capabilities" || path === "/v1/catalog/capabilities")) {
      sendJson(response, 200, { capabilities: catalog, count: catalog.length, requestId });
      return;
    }
    if (method === "GET" && path === "/v1/catalog") {
      sendJson(response, 200, {
        commands: COMMANDS,
        queries: QUERIES,
        capabilities: catalog,
        requestId,
      });
      return;
    }
    if (method === "GET" && path === "/v1/catalog/skills") {
      const skills = [...new Set(catalog.map((entry) => entry.skill))].sort().map((skill) => ({
        skill,
        batches: catalog.filter((entry) => entry.skill === skill).map((entry) => entry.batchId),
      }));
      sendJson(response, 200, { skills, count: skills.length, requestId });
      return;
    }

    if (method === "POST" && path === "/v1/integrations/evidence-sink/preflight") {
      const context = await authenticate(options, request, requestId);
      assertEmptyObject(await readJsonBody(request, bodyLimit), "request body");
      const permissions = ["evidence:register", "external-event:apply"] as const;
      if (!context.roles.includes("service_account") || permissions.some((permission) => !hasPermission(context, permission))) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Evidence sink preflight requires one service principal authorized for both sink operations",
        );
      }
      sendJson(response, 200, {
        schemaVersion: "ltm.evidence-sink-preflight.v1",
        principal: { actorId: context.actorId, tenantId: context.tenantId },
        permissions,
        requestId,
      });
      return;
    }

    // Native mobile operational telemetry is persisted through B41 after the
    // server minimizes fields and pseudonymizes the authenticated actor. The
    // caller never receives event:receive authority and cannot choose a tenant.
    if (method === "POST" && path === "/v1/mobile/telemetry") {
      const authenticated = await authenticate(options, request, requestId);
      const key = requireIdempotencyKey(request);
      const event = mobileTelemetryEvent(await readJsonBody(request, bodyLimit));
      const actorPseudonym = createHash("sha256")
        .update(`${authenticated.tenantId}\n${authenticated.actorId}`, "utf8")
        .digest("hex");
      const serviceContext: ActorContext = {
        ...authenticated,
        actorId: `mobile-telemetry:${actorPseudonym.slice(0, 32)}`,
        roles: ["service_account"],
        permissions: ["event:receive", "audit:append"],
        purpose: "product_analytics",
        operationId: operationContext(authenticated, "mobile.telemetry", key).operationId!,
      };
      const data = await options.capabilityRegistry.execute(options.runtime, "B41", {
        actor: serviceContext,
        idempotencyKey: key,
        input: {
          eventId: event.eventId,
          eventType: event.name,
          schemaVersion: "ltm.mobile.telemetry.v1",
          occurredAt: event.occurredAt,
          receivedAt: event.occurredAt,
          actorPseudonym,
          dimensions: { surface: "native_mobile", ...event.fields },
          metricNames: [event.name],
        },
      });
      sendJson(response, 200, { data, meta: { requestId, batchId: "B41" } });
      return;
    }

    if (method === "POST" && path === "/v1/wechat/payments") {
      const platform = requireWechatPlatform(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      assertWechatPurpose(context, "commerce");
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      // Price, currency, payer openid, merchant ID, notify URL, and provider
      // state are deliberately not accepted from the client. The broker resolves
      // all of them from its trusted checkout and identity stores.
      assertExactKeys(body, ["checkoutId"], "request body");
      const data = await platform.createPayment(context, {
        checkoutId: requestIdentifier(body.checkoutId, "checkoutId"),
        idempotencyKey: requireIdempotencyKey(request),
      });
      if (String(body.checkoutId).startsWith("photo-")) await photoPurchases(options).assertIntent({ ...context, purpose: "age_transformation" }, body.checkoutId as string, data);
      sendJson(response, 201, { data, meta: { requestId } });
      return;
    }

    const wechatPaymentMatch = /^\/v1\/wechat\/payments\/([A-Za-z0-9][A-Za-z0-9._:-]{7,255})$/.exec(path);
    if (method === "GET" && wechatPaymentMatch?.[1] !== undefined) {
      if (url.search !== "") throw new DomainError("VALIDATION_FAILED", "Payment status does not accept query parameters");
      const platform = requireWechatPlatform(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      assertWechatPurpose(context, "commerce");
      const data = await platform.getPayment(context, { orderId: wechatPaymentMatch[1], requestId });
      sendJson(response, 200, { data, meta: { requestId } });
      return;
    }

    if (method === "GET" && path === "/v1/wechat/subscription-offer") {
      if (url.search !== "") throw new DomainError("VALIDATION_FAILED", "Subscription offer does not accept query parameters");
      const platform = requireWechatPlatform(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      assertWechatPurpose(context, "notifications");
      const data = await platform.getSubscriptionOffer(context, { requestId });
      sendJson(response, 200, { data, meta: { requestId } });
      return;
    }

    if (method === "POST" && path === "/v1/wechat/subscription-authorizations") {
      const platform = requireWechatPlatform(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      assertWechatPurpose(context, "notifications");
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      assertExactKeys(body, ["offerId", "revision", "acceptedTemplateIds"], "request body");
      const data = await platform.authorizeSubscriptions(context, {
        offerId: requestIdentifier(body.offerId, "offerId"),
        revision: requestInteger(body.revision, "revision", 1, 1_000_000),
        acceptedTemplateIds: requestTemplateIds(body.acceptedTemplateIds),
        idempotencyKey: requireIdempotencyKey(request),
      });
      sendJson(response, 201, { data, meta: { requestId } });
      return;
    }

    if (method === "POST" && path === "/v1/wechat/customer-service-grants") {
      const platform = requireWechatPlatform(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      assertWechatPurpose(context, "customer_support");
      assertEmptyObject(await readJsonBody(request, bodyLimit), "request body");
      const data = await platform.createCustomerServiceGrant(context, {
        idempotencyKey: requireIdempotencyKey(request),
      });
      sendJson(response, 201, { data, meta: { requestId } });
      return;
    }

    if (method === "POST" && path === "/v1/uploads") {
      const uploads = requireUploads(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      assertExactKeys(body, ["fileSize", "fileDigest", "digestAlgorithm", "contentType", "clientRequestId"], "request body");
      const fileSize = requestInteger(body.fileSize, "fileSize", 1, 25 * 1024 * 1024);
      const fileDigest = requestSha256Digest(body.fileDigest, "fileDigest");
      if (body.digestAlgorithm !== "sha256") throw new DomainError("VALIDATION_FAILED", "digestAlgorithm must be sha256");
      if (body.contentType !== "image/jpeg") throw new DomainError("VALIDATION_FAILED", "contentType must be image/jpeg");
      const created = await uploads.create(context, {
        fileSize,
        fileDigest,
        digestAlgorithm: "sha256",
        contentType: "image/jpeg",
        clientRequestId: requestIdentifier(body.clientRequestId, "clientRequestId"),
        idempotencyKey: requireIdempotencyKey(request),
      });
      // The broker uses fixed five-MiB multipart parts for every non-final chunk.
      // Surface that value explicitly so clients never guess a resumability contract.
      sendJson(response, 201, { ...created, chunkBytes: 5 * 1024 * 1024 });
      return;
    }

    const uploadMatch = /^\/v1\/uploads\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})\/(chunks|complete|cancel)$/.exec(path);
    if (method === "POST" && uploadMatch?.[2] === "chunks") {
      const uploads = requireUploads(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      const range = requireContentRange(request);
      const bytes = await readBody(request, 5 * 1024 * 1024, "application/octet-stream");
      if (bytes.byteLength !== range.end - range.start + 1 || bytes.byteLength < 1 || bytes.byteLength > 5 * 1024 * 1024) {
        throw new DomainError("VALIDATION_FAILED", "Upload chunk does not match Content-Range");
      }
      const expectedChunkSha256 = requireChunkSha256(request);
      const actualChunkSha256 = createHash("sha256").update(bytes).digest("hex");
      if (!timingSafeEqual(Buffer.from(expectedChunkSha256, "ascii"), Buffer.from(actualChunkSha256, "ascii"))) {
        throw new DomainError("VALIDATION_FAILED", "Upload chunk checksum does not match its bytes");
      }
      const result = await uploads.append(context, {
        uploadId: uploadMatch[1] ?? "",
        bytes,
        ...range,
        idempotencyKey: requireIdempotencyKey(request),
      });
      sendJson(response, 200, result);
      return;
    }
    if (method === "POST" && uploadMatch?.[2] === "complete") {
      const uploads = requireUploads(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      assertExactKeys(body, ["fileDigest", "digestAlgorithm"], "request body");
      if (body.digestAlgorithm !== "sha256") throw new DomainError("VALIDATION_FAILED", "digestAlgorithm must be sha256");
      const result = await uploads.complete(context, {
        uploadId: uploadMatch[1] ?? "",
        fileDigest: requestSha256Digest(body.fileDigest, "fileDigest"),
        digestAlgorithm: "sha256",
        idempotencyKey: requireIdempotencyKey(request),
      });
      sendJson(response, 200, result);
      return;
    }
    if (method === "POST" && uploadMatch?.[2] === "cancel") {
      const uploads = requireUploads(options.clientIntegrations);
      const context = await authenticate(options, request, requestId);
      assertEmptyObject(await readJsonBody(request, bodyLimit), "request body");
      await uploads.cancel(context, { uploadId: uploadMatch[1] ?? "", idempotencyKey: requireIdempotencyKey(request) });
      sendJson(response, 200, { cancelled: true, requestId });
      return;
    }

    if (path === "/v1/timelines/projects" || path.startsWith("/v1/timelines/projects/")) {
      const timelineActor = await authenticate(options, request, requestId, "age_transformation");
      const orchestrator = new AgeTimelineOrchestratorService({ runtime: options.runtime });
      response.setHeader("cache-control", "private, no-store");

      if (method === "POST" && path === "/v1/timelines/projects") {
        const key = requireIdempotencyKey(request);
        const body = await readJsonBody(request, bodyLimit);
        const result = await orchestrator.createProject(timelineActor, body, key);
        sendJson(response, result.status, { data: result.data, meta: { requestId } });
        return;
      }

      const projectMatch =
        /^\/v1\/timelines\/projects\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})(?:\/(nodes\/redo|nodes\/insert|outputs|remedy))?$/.exec(
          path,
        );
      if (projectMatch !== null) {
        const projectId = projectMatch[1]!;
        const sub = projectMatch[2];
        if (method === "GET" && sub === undefined) {
          if (url.search !== "") {
            throw new DomainError("VALIDATION_FAILED", "Timeline project delivery does not accept query parameters");
          }
          const data = await orchestrator.getProjectDelivery(timelineActor, projectId);
          sendJson(response, 200, { data, meta: { requestId } });
          return;
        }
        if (method === "POST" && sub === "nodes/redo") {
          const key = requireIdempotencyKey(request);
          const body = await readJsonBody(request, bodyLimit);
          const result = await orchestrator.mutateProjectNode(timelineActor, projectId, "redo", body, key);
          sendJson(response, result.status, { data: result.data, meta: { requestId } });
          return;
        }
        if (method === "POST" && sub === "nodes/insert") {
          const key = requireIdempotencyKey(request);
          const body = await readJsonBody(request, bodyLimit);
          const result = await orchestrator.mutateProjectNode(timelineActor, projectId, "insert", body, key);
          sendJson(response, result.status, { data: result.data, meta: { requestId } });
          return;
        }
        if (method === "POST" && sub === "outputs") {
          const key = requireIdempotencyKey(request);
          const body = await readJsonBody(request, bodyLimit);
          const result = await orchestrator.recordNodeOutput(timelineActor, projectId, body, key);
          sendJson(response, result.status, { data: result.data, meta: { requestId } });
          return;
        }
        if (method === "POST" && sub === "remedy") {
          const key = requireIdempotencyKey(request);
          const body = await readJsonBody(request, bodyLimit);
          const result = await orchestrator.applyBlockedNodeRefundRemedy(timelineActor, projectId, body, key);
          sendJson(response, result.status, { data: result.data, meta: { requestId } });
          return;
        }
      }
      throw new DomainError("RESOURCE_NOT_FOUND", "Timeline project route was not found");
    }

    const wardrobeMatch = /^\/v1\/timelines\/([A-Za-z0-9](?:[A-Za-z0-9._:-]|%3[Aa]){0,127})\/nodes\/(\d{1,3})\/wardrobe$/.exec(path);
    if (wardrobeMatch && (method === "GET" || method === "POST")) {
      const actor = await authenticate(options, request, requestId), rootId = decodeURIComponent(wardrobeMatch[1]!), age = Number(wardrobeMatch[2]);
      if (String(age) !== wardrobeMatch[2]) throw new DomainError("VALIDATION_FAILED", "wardrobe age path must be canonical");
      if (method === "POST") requireOperatorGeneration(actor);
      const wardrobe = new WardrobeService(options.runtime, options.capabilityRegistry, options.timelineArtifacts);
      const data = method === "GET" ? await wardrobe.context(actor, rootId, age, url.searchParams.get("catalogVersion") ?? undefined) : await wardrobe.create(operationContext(actor, "wardrobe.create", requireIdempotencyKey(request)), rootId, age, object(await readJsonBody(request, bodyLimit), "wardrobe request"), requireIdempotencyKey(request));
      sendJson(response, 200, {data, requestId}); return;
    }
    if(method==="GET"&&path==="/v1/quality/reviews"){
      const actor=await authenticate(options,request,requestId),data=await new PhotoQualityReview(options.runtime,options.timelineArtifacts).list(actor);
      response.setHeader("cache-control","private, no-store");sendJson(response,200,{data,requestId});return;
    }
    if(method==="GET"&&path==="/v1/quality/controls"){
      const actor=await authenticate(options,request,requestId);qualityHuman(options.runtime,actor,"media.quality.control");
      const rows=await listQualityRecords(options.runtime,actor,QUALITY_CONTROLS),data=rows.map(row=>({id:row.id,version:row.version,state:row.data.state,epoch:row.data.epoch,context:row.data.context,modelVersion:row.data.modelVersion,sampleCount:row.data.sampleCount,failureCount:row.data.failureCount,stopReason:row.data.stopReason??null,resumeProposal:row.data.resumeProposal??null}));
      response.setHeader("cache-control","private, no-store");sendJson(response,200,{data,requestId});return;
    }
    const qualityPreview=/^\/v1\/quality\/reviews\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/preview\/(output|reference)$/.exec(path);
    if(method==="GET"&&qualityPreview){
      const actor=await authenticate(options,request,requestId),preview=await new PhotoQualityReview(options.runtime,options.timelineArtifacts).preview(actor,qualityPreview[1]!,qualityPreview[2] as "output"|"reference");
      response.statusCode=200;response.setHeader("cache-control","private, no-store");response.setHeader("content-type",preview.asset.mimeType);response.setHeader("content-disposition","inline");response.setHeader("x-ltm-image-sha256",preview.asset.sha256);
      await streamVerifiedImage(response,preview.bytes);return;
    }
    const qualityAction=/^\/v1\/quality\/(reviews|controls)\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/(decisions|resume)$/.exec(path);
    if(method==="POST"&&qualityAction&&((qualityAction[1]==="reviews"&&qualityAction[3]==="decisions")||(qualityAction[1]==="controls"&&qualityAction[3]==="resume"))){
      const actor=await authenticate(options,request,requestId),input=object(await readJsonBody(request,bodyLimit),"quality operation"),key=requireIdempotencyKey(request),review=qualityAction[1]==="reviews";
      assertExactKeys(input,review?["action","decision","expectedVersion","reason","ticket"]:["action","expectedVersion","reason","ticket"],"quality operation");
      const context=operationContext(actor,review?"quality.review":"quality.resume",key);
      const result=review?await new PhotoQualityReview(options.runtime,options.timelineArtifacts).decide(context,qualityAction[2]!,input as JsonObject,key):await new PhotoQualityGovernance(options.runtime).resume(context,qualityAction[2]!,input as JsonObject,key);
      const data=review?result:{id:result.id,version:result.version,state:(result as import("@ltm/core").RecordEnvelope).data.state,epoch:(result as import("@ltm/core").RecordEnvelope).data.epoch};
      response.setHeader("cache-control","private, no-store");sendJson(response,200,{data,requestId});return;
    }
    const generationMatch = /^\/v1\/timelines\/([A-Za-z0-9](?:[A-Za-z0-9._:-]|%3[Aa]){0,127})\/generate$/.exec(path);
    if (method === "POST" && generationMatch?.[1] !== undefined) {
      const actor = await authenticate(options, request, requestId);
      if (!actor.roles.includes("service_account") || !hasPermission(actor,"media.generation.generate")) throw new DomainError("AUTH_FORBIDDEN","generation requires an authorized service account");
      if (!options.seedream) throw new DomainError("DEPENDENCY_UNAVAILABLE","Seedream Pro is not configured");
      const input = object(await readJsonBody(request,bodyLimit),"generation request");
      assertExactKeys(input,["targetAge"],"generation request");
      if (typeof input.targetAge !== "number") throw new DomainError("VALIDATION_FAILED","generation requires targetAge");
      const data = await options.seedream.generate(operationContext(actor,"seedream.generate",requireIdempotencyKey(request)),decodeURIComponent(generationMatch[1]),input.targetAge);
      sendJson(response,200,{data,requestId});return;
    }
    const photoQualityMatch = /^\/v1\/timelines\/([A-Za-z0-9](?:[A-Za-z0-9._:-]|%3[Aa]){0,127})\/quality$/.exec(path);
    if (method === "POST" && photoQualityMatch?.[1] !== undefined) {
      const actor = await authenticate(options, request, requestId);
      if (!actor.roles.includes("service_account") || !hasPermission(actor,"media.quality.evaluate")) throw new DomainError("AUTH_FORBIDDEN","photo quality requires an authorized service account");
      if (!options.photoQuality) throw new DomainError("DEPENDENCY_UNAVAILABLE","photo scoring is not configured");
      const input=object(await readJsonBody(request,bodyLimit),"photo quality request");
      assertExactKeys(input,["targetAge","asset"],"photo quality request");
      if (typeof input.targetAge!=="number") throw new DomainError("VALIDATION_FAILED","photo scoring requires targetAge");
      const data=await options.photoQuality.evaluate(operationContext(actor,"photo-quality.evaluate",requireIdempotencyKey(request)),decodeURIComponent(photoQualityMatch[1]),input.targetAge,input.asset);
      sendJson(response,200,{data,requestId});return;
    }
    const timelineMatch = /^\/v1\/timelines\/([A-Za-z0-9](?:[A-Za-z0-9._:-]|%3[Aa]){0,127})(?:\/(retry|nodes\/(\d{1,3})\/image))?$/.exec(path);
    if (timelineMatch?.[1] !== undefined && ((method === "GET" && timelineMatch[2] !== "retry") || (method === "POST" && timelineMatch[2] === "retry"))) {
      const actor = await authenticate(options, request, requestId);
      const delivery = new TimelineDeliveryService(options.runtime), commandId = decodeURIComponent(timelineMatch[1]);
      if (method === "POST") {
        const input = object(await readJsonBody(request, bodyLimit), "timeline retry");
        if (Object.keys(input).length !== 2 || Object.keys(input).some(key => !["targetAge", "attempt"].includes(key)) ||
            typeof input.targetAge !== "number" || typeof input.attempt !== "number") throw new DomainError("VALIDATION_FAILED", "retry requires only targetAge and attempt");
        const key = requireIdempotencyKey(request);
        const rootRecord = await options.runtime.getRecord(actor, "generation.timeline-commands", commandId);
        const rootParticipants = Array.isArray(rootRecord.data.participantIds)
          ? (rootRecord.data.participantIds as string[])
          : [...rootRecord.participantIds];
        const sourceAssetId = typeof rootRecord.data.sourceAssetId === "string" ? rootRecord.data.sourceAssetId : "";
        if (rootParticipants.length > 0 && sourceAssetId.length > 0) {
          await options.runtime.assertConsent(actor, {
            participantIds: rootParticipants,
            purpose: "age_transformation",
            scope: { resource: `media.asset:${sourceAssetId}`, action: "transform" },
          });
        }
        await photoPurchases(options).authorizeRetry(actor, commandId);
        const result = await delivery.retry(operationContext(actor, "timeline.retry", key), commandId, input.targetAge, input.attempt);
        sendJson(response, 200, { data: result, requestId }); return;
      }
      const view = await delivery.get(actor, commandId);
      if (timelineMatch[3] !== undefined) {
        const age = Number(timelineMatch[3]), node = view.nodes.find(node => node.targetAge === age);
        if (String(age) !== timelineMatch[3]) throw new DomainError("VALIDATION_FAILED", "timeline age path must be canonical");
        if (node?.status !== "ready" || !node.asset) throw new DomainError("RESOURCE_NOT_FOUND", "timeline image is not publishable");
        if (!options.timelineArtifacts) throw new DomainError("DEPENDENCY_UNAVAILABLE", "timeline image reader is not configured");
        const bytes = await options.timelineArtifacts.read(node.asset, actor);
        if (bytes.byteLength !== node.asset.byteLength || createHash("sha256").update(bytes).digest("hex") !== node.asset.sha256) throw new DomainError("DEPENDENCY_UNAVAILABLE", "timeline image storage binding failed");
        const fresh = (await delivery.get(actor, commandId)).nodes.find(item => item.targetAge === age);
        if (fresh?.status !== "ready" || fresh.asset?.sha256 !== node.asset.sha256) throw new DomainError("VERSION_CONFLICT", "timeline image changed during download");
        response.statusCode = 200;
        response.setHeader("cache-control", "private, no-store");
        response.setHeader("content-type", node.asset.mimeType);
        response.setHeader("content-disposition", `attachment; filename="ai-age-${age}.${node.asset.mimeType === "image/png" ? "png" : "jpg"}"`);
        response.setHeader("x-ltm-image-sha256", node.asset.sha256);
        response.setHeader("x-ltm-ai-generated", "true");
        await streamVerifiedImage(response,bytes);return;
      }
      sendJson(response, 200, { data: { ...view, mediaAvailable: options.timelineArtifacts !== undefined,
        nodes: view.nodes.map(node => ({ ...node, downloadPath: node.status === "ready" && options.timelineArtifacts ? `/v1/timelines/${commandId}/nodes/${node.targetAge}/image` : null })) }, requestId }); return;
    }
    const capabilityMatch = /^\/v1\/capabilities\/(B(?:0[0-9]|[1-9][0-9]|1[01][0-9]|12[0-7]))$/.exec(path);
    if (method === "GET" && capabilityMatch?.[1] !== undefined) {
      const definition = catalog.find((entry) => entry.batchId === capabilityMatch[1]);
      if (definition === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Capability was not found");
      }
      sendJson(response, 200, { capability: definition, requestId });
      return;
    }

    if (method === "POST" && path === "/v1/commands") {
      const authenticated = await authenticate(options, request, requestId);
      const envelope = parseDispatchEnvelope(await readJsonBody(request, bodyLimit), "command");
      const key = requireIdempotencyKey(request);
      const context = operationContext(authenticated, `command:${envelope.operation}`, key);
      const data = await dispatchCommand(
        options.runtime,
        options.externalBusinessEventReducerRegistry ?? externalBusinessEventReducerRegistry,
        context,
        envelope.operation,
        envelope.input,
        key,
      );
      sendJson(response, 200, { data, meta: { requestId, command: envelope.operation } });
      return;
    }
    if (method === "POST" && path === "/v1/queries") {
      const context = await authenticate(options, request, requestId);
      const envelope = parseDispatchEnvelope(await readJsonBody(request, bodyLimit), "query");
      const data = await dispatchQuery(options.runtime, context, envelope.operation, envelope.input);
      sendJson(response, 200, { data, meta: { requestId, query: envelope.operation } });
      return;
    }
    if (method === "POST" && (path === "/v1/capabilities" || capabilityMatch?.[1] !== undefined)) {
      const authenticated = await authenticate(options, request, requestId);
      const key = requireIdempotencyKey(request);
      const body = object(await readJsonBody(request, bodyLimit), "request body");
      const batchId = normalizeCapabilityBatchId(capabilityMatch?.[1] ?? body.batchId);
      if (batchId === "B14") requireOperatorGeneration(authenticated);
      const input = body.input ?? (capabilityMatch?.[1] === undefined ? undefined : body);
      if (batchId === "B15" && options.photoQuality !== undefined && object(input ?? {},"quality input").artifactBinding !== undefined) {
        throw new DomainError("AUTH_FORBIDDEN","bound photo quality must use the configured pixel scorer endpoint");
      }
      const context = operationContext(authenticated, `capability:${batchId}`, key);
      const secured = await secureMediaCapabilityInput(
        options.runtime,
        options.clientIntegrations,
        context,
        batchId,
        input,
        key,
      );
      if (batchId === "B08") {
        await new EditorTemplateComposerService({
          runtime: options.runtime,
          capabilityRegistry: options.capabilityRegistry,
        }).enforceLegacyCapabilityB08(context, secured.input);
      }
      const data = await dispatchCapability(
        options.runtime,
        options.capabilityRegistry,
        secured.authorizedContext ?? context,
        batchId,
        secured.input,
        key,
        secured.portalAuthorization ?? "portal-manifest",
      );
      const controlledData = secured.mediaDeletion === undefined
        ? data
        : controlledMediaDeletionResult(data, secured.mediaDeletion);
      if (batchId === "B25" && (options.domainRuntime !== undefined || options.commerceRepository !== undefined)) {
        const effectiveContext = secured.authorizedContext ?? context;
        const commerceRepo = resolveCommerceRepository(options, fallbackCommerceRepository, effectiveContext.tenantId);
        const b25Output =
          controlledData !== null && typeof controlledData === "object" && !Array.isArray(controlledData) && "output" in controlledData
            ? (controlledData as Record<string, unknown>).output
            : secured.input;
        await syncB25CapabilityToDurableCatalog(commerceRepo, effectiveContext, b25Output, options.clock);
      }
      if (batchId === "B31" && (options.domainRuntime !== undefined || options.partnerRepository !== undefined)) {
        const effectiveContext = secured.authorizedContext ?? context;
        const partnerRepo = resolvePartnerRepository(options, fallbackPartnerRepository, effectiveContext.tenantId);
        const b31Output =
          controlledData !== null && typeof controlledData === "object" && !Array.isArray(controlledData) && "output" in controlledData
            ? object((controlledData as Record<string, unknown>).output, "B31 output")
            : object(secured.input, "B31 input");
        await syncB31CapabilityToDurablePartner(partnerRepo, effectiveContext, b31Output, options.clock);
      }
      if (batchId === "B32" && (options.domainRuntime !== undefined || options.partnerRepository !== undefined)) {
        const effectiveContext = secured.authorizedContext ?? context;
        const partnerRepo = resolvePartnerRepository(options, fallbackPartnerRepository, effectiveContext.tenantId);
        const b32Output =
          controlledData !== null && typeof controlledData === "object" && !Array.isArray(controlledData) && "output" in controlledData
            ? object((controlledData as Record<string, unknown>).output, "B32 output")
            : object(secured.input, "B32 input");
        await syncB32CapabilityToDurableOnboarding(
          partnerRepo,
          effectiveContext,
          b32Output,
          options.clock,
          options.partnerCredentialPepper,
        );
      }
      sendJson(response, 200, { data: controlledData, meta: { requestId, batchId } });
      return;
    }

    if (path.startsWith("/v1/consumer/acquisition/")) {
      const handledAcquisition = await handleConsumerAcquisitionApiRequest(
        options,
        request,
        response,
        method,
        path,
        url,
        requestId,
        bodyLimit,
      );
      if (handledAcquisition) return;
    }

    if (path.startsWith("/v1/media/")) {
      const handledMedia = await handleMediaLifecycleApiRequest(
        options,
        request,
        response,
        method,
        path,
        requestId,
        bodyLimit,
      );
      if (handledMedia) return;
    }

    if (path === "/v1/commerce/b28" || path.startsWith("/v1/commerce/b28/")) {
      const b28Context = await authenticate(options, request, requestId, "commerce");
      const b28IdempotencyKey = headerValue(request, "idempotency-key")?.trim();
      const b28CommerceRepo = resolveCommerceRepository(
        options,
        fallbackCommerceRepository,
        b28Context.tenantId,
      );
      const handledB28 = await handleB28OrdersDigitalDeliveryRequest({
        method,
        path,
        url,
        context: b28Context,
        ...(b28IdempotencyKey === undefined ? {} : { idempotencyKey: b28IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        commerceRepository: b28CommerceRepo,
        ...(options.paymentAdapter === undefined
          ? {}
          : { paymentAdapter: options.paymentAdapter }),
        ...(options.paymentWebhookSecret === undefined
          ? {}
          : {
              paymentWebhookSecret: options.paymentWebhookSecret,
              giftPepperSecret: options.paymentWebhookSecret,
            }),
        ...(options.appEnvironment === undefined
          ? {}
          : { appEnvironment: options.appEnvironment }),
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB28 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB28.status,
          { data: handledB28.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB28.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path.startsWith("/v1/commerce/")) {
      let commerceContext: ActorContext;
      let preReadBody: unknown;
      let hasPreReadBody = false;

      if (path === "/v1/commerce/payments/webhooks" && method === "POST") {
        assertServerResolvedContext(request);
        const rawBytes = await readBody(request, bodyLimit, "application/json");
        const rawBody = rawBytes.toString("utf8");
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(rawBody) as unknown;
        } catch {
          throw new DomainError("VALIDATION_FAILED", "Request body contains invalid JSON", { httpStatus: 400 });
        }
        const payloadObj = object(parsedJson, "payment webhook body");
        const webhookTenantId = requestString(payloadObj.tenantId, "tenantId", 200);
        commerceContext = {
          actorId: "payment-webhook-ingress",
          tenantId: webhookTenantId,
          identityKind: "service_account",
          roles: ["service_account"],
          purpose: "commerce",
          requestId,
        };
        preReadBody = {
          ...payloadObj,
          __rawBody: rawBody,
          __signature: headerValue(request, "x-ltm-webhook-signature") ?? "",
        };
        hasPreReadBody = true;
      } else {
        commerceContext = await authenticate(options, request, requestId, "commerce");
      }

      const idempotencyKey =
        method === "POST" &&
        path !== "/v1/commerce/payments/webhooks" &&
        path !== "/v1/commerce/cart/validate" &&
        path !== "/v1/commerce/checkout/browser-return"
          ? requireIdempotencyKey(request)
          : headerValue(request, "idempotency-key")?.trim();

      const repository = resolveCommerceRepository(options, fallbackCommerceRepository, commerceContext.tenantId);
      const dispatchInput: CommerceHttpDispatchInput & {
        readonly paymentAdapter?: PaymentAdapter;
        readonly paymentWebhookSecret?: string;
      } = {
        method,
        path,
        context: commerceContext,
        ...(idempotencyKey === undefined ? {} : { idempotencyKey }),
        readBody: async () => (hasPreReadBody ? preReadBody : readJsonBody(request, bodyLimit)),
        repository,
        ...(options.clock === undefined ? {} : { now: options.clock }),
        ...(options.paymentAdapter === undefined ? {} : { paymentAdapter: options.paymentAdapter }),
        ...(options.paymentWebhookSecret === undefined ? {} : { paymentWebhookSecret: options.paymentWebhookSecret }),
      };
      const handled = await handleCommerceApiRequest(dispatchInput);
      if (handled !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        sendJson(response, handled.status, { data: handled.data, meta: { requestId } });
        return;
      }
    }

    if (path.startsWith("/v1/partners/tenants")) {
      const partnerContext = await authenticate(options, request, requestId, "partner_control");
      if (method === "POST") {
        requireIdempotencyKey(request);
      }
      const handled = await handlePartnerTenancyRequest({
        method,
        path,
        context: partnerContext,
        readBody: () => readJsonBody(request, bodyLimit),
        resolveRepository: (tenantId: string) =>
          resolvePartnerRepository(options, fallbackPartnerRepository, tenantId),
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handled !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        sendJson(response, handled.status, { data: handled.data, meta: { requestId } });
        return;
      }
    }

    if (path.startsWith("/v1/editor/")) {
      const editorContext = await authenticate(options, request, requestId, "age_transformation");
      const editorService = new EditorTemplateComposerService({
        runtime: options.runtime,
        capabilityRegistry: options.capabilityRegistry,
      });
      response.setHeader("cache-control", "private, no-store");

      if (method === "GET" && path === "/v1/editor/age-schemes") {
        const currentAgeRaw = url.searchParams.get("currentAge");
        if (currentAgeRaw === null || !/^\d{1,3}$/.test(currentAgeRaw)) {
          throw new DomainError("VALIDATION_FAILED", "currentAge query parameter is required (0..120)");
        }
        const presetParam = url.searchParams.get("preset") ?? "default_12_milestones";
        const scheme = resolveAnchoredAgeScheme({
          currentAge: Number(currentAgeRaw),
          preset: presetParam,
        });
        sendJson(response, 200, {
          data: {
            ...scheme,
            defaultMilestones: [...DEFAULT_B08_MILESTONE_AGES],
            providers: EDITOR_PROVIDER_CAPABILITY_MATRIX,
          },
          meta: { requestId },
        });
        return;
      }

      if (method === "GET" && path === "/v1/editor/templates") {
        const includeAll = url.searchParams.get("includeAll") === "true";
        const data = await editorService.listTemplates(editorContext, includeAll);
        sendJson(response, 200, { data, meta: { requestId } });
        return;
      }

      if (method === "POST" && path === "/v1/editor/templates") {
        const key = requireIdempotencyKey(request);
        const body = await readJsonBody(request, bodyLimit);
        const result = await editorService.stageTemplateVersion(editorContext, body, key);
        sendJson(response, result.status, { data: result.data, meta: { requestId } });
        return;
      }

      const tmplActionMatch =
        /^\/v1\/editor\/templates\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/versions\/(\d{1,5})\/(publish|delist)$/.exec(
          path,
        );
      if (method === "POST" && tmplActionMatch !== null) {
        const key = requireIdempotencyKey(request);
        const body = await readJsonBody(request, bodyLimit);
        const templateId = tmplActionMatch[1]!;
        const version = Number(tmplActionMatch[2]!);
        const action = tmplActionMatch[3]!;
        const result =
          action === "publish"
            ? await editorService.approveAndPublishTemplateVersion(editorContext, templateId, version, body, key)
            : await editorService.delistTemplateVersion(editorContext, templateId, version, body, key);
        sendJson(response, result.status, { data: result.data, meta: { requestId } });
        return;
      }

      if (method === "POST" && path === "/v1/editor/orders/pin-template") {
        const key = requireIdempotencyKey(request);
        const body = await readJsonBody(request, bodyLimit);
        const result = await editorService.pinOrderTemplateVersion(editorContext, body, key);
        sendJson(response, result.status, { data: result.data, meta: { requestId } });
        return;
      }

      if (method === "POST" && path === "/v1/editor/compositions") {
        const key = requireIdempotencyKey(request);
        const body = await readJsonBody(request, bodyLimit);
        const result = await editorService.saveCompositionDraft(editorContext, body, key);
        sendJson(response, result.status, { data: result.data, meta: { requestId } });
        return;
      }

      const draftSubMatch =
        /^\/v1\/editor\/compositions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})(?:\/(versions|preview-manifest))?$/.exec(
          path,
        );
      if (method === "GET" && draftSubMatch !== null) {
        const draftId = draftSubMatch[1]!;
        const sub = draftSubMatch[2];
        if (sub === "versions") {
          const data = await editorService.listCompositionDraftVersions(editorContext, draftId);
          sendJson(response, 200, { data, meta: { requestId } });
          return;
        }
        if (sub === "preview-manifest") {
          const data = await editorService.buildPreviewManifest(editorContext, draftId);
          sendJson(response, 200, { data, meta: { requestId } });
          return;
        }
        const versionParam = url.searchParams.get("version");
        let parsedVersion: number | undefined;
        if (versionParam !== null) {
          if (!/^\d{1,5}$/.test(versionParam)) {
            throw new DomainError("VALIDATION_FAILED", "version query parameter must be a positive integer");
          }
          parsedVersion = Number(versionParam);
        }
        const data = await editorService.resumeCompositionDraft(editorContext, draftId, parsedVersion);
        sendJson(response, 200, { data, meta: { requestId } });
        return;
      }
    }

    if (path.startsWith("/v1/partners/onboarding")) {
      const partnerContext = await authenticate(options, request, requestId, "partner_control");
      const idempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handled = await handlePartnerOnboardingRequest({
        method,
        path,
        context: partnerContext,
        ...(idempotencyKey === undefined ? {} : { idempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        repository: resolvePartnerRepository(options, fallbackPartnerRepository, partnerContext.tenantId),
        ...(options.clock === undefined ? {} : { now: options.clock }),
        ...(options.partnerCredentialPepper === undefined
          ? {}
          : { partnerCredentialPepper: options.partnerCredentialPepper }),
      });
      if (handled !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        sendJson(response, handled.status, { data: handled.data, meta: { requestId } });
        return;
      }
    }

    if (path === "/v1/quality/b15" || path.startsWith("/v1/quality/b15/")) {
      const b15Context = await authenticate(options, request, requestId, "quality_assurance");
      const b15IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB15 = await handleB15QualityGateRequest({
        method,
        path,
        url,
        context: b15Context,
        ...(b15IdempotencyKey === undefined ? {} : { idempotencyKey: b15IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB15 !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        if (handledB15.headers !== undefined) {
          for (const [headerName, headerVal] of Object.entries(handledB15.headers)) {
            response.setHeader(headerName, headerVal);
          }
        }
        sendJson(response, handledB15.status, { data: handledB15.data, meta: { requestId } });
        return;
      }
    }

    if (path === "/v1/media/b16" || path.startsWith("/v1/media/b16/")) {
      const b16Context = await authenticate(options, request, requestId, "age_transformation");
      const b16IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB16 = await handleB16VideoPipelineRequest({
        method,
        path,
        url,
        context: b16Context,
        ...(b16IdempotencyKey === undefined ? {} : { idempotencyKey: b16IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB16 !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        if (handledB16.headers !== undefined) {
          for (const [headerName, headerVal] of Object.entries(handledB16.headers)) {
            response.setHeader(headerName, headerVal);
          }
        }
        sendJson(response, handledB16.status, { data: handledB16.data, meta: { requestId } });
        return;
      }
    }

    if (path === "/v1/safety/b17" || path.startsWith("/v1/safety/b17/")) {
      const b17RequiresIdempotency =
        method === "POST" && path !== "/v1/safety/b17/provenance/verify";
      const b17Context = await authenticate(options, request, requestId, "age_transformation");
      const b17IdempotencyKey = b17RequiresIdempotency ? requireIdempotencyKey(request) : undefined;
      const handledB17 = await handleB17SafetyProvenanceRequest({
        method,
        path,
        url,
        context: b17Context,
        ...(b17IdempotencyKey === undefined ? {} : { idempotencyKey: b17IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB17 !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        if (handledB17.headers !== undefined) {
          for (const [headerName, headerVal] of Object.entries(handledB17.headers)) {
            response.setHeader(headerName, headerVal);
          }
        }
        sendJson(response, handledB17.status, { data: handledB17.data, meta: { requestId } });
        return;
      }
    }

    if (path === "/v1/cost/b18" || path.startsWith("/v1/cost/b18/")) {
      const b18RequiresIdempotency =
        method === "POST" &&
        path !== "/v1/cost/b18/cache/lookup" &&
        path !== "/v1/cost/b18/routes/select";
      const b18Context = await authenticate(options, request, requestId, "age_transformation");
      const b18IdempotencyKey = b18RequiresIdempotency ? requireIdempotencyKey(request) : undefined;
      const handledB18 = await handleB18CostQuotaCacheRequest({
        method,
        path,
        url,
        context: b18Context,
        ...(b18IdempotencyKey === undefined ? {} : { idempotencyKey: b18IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB18 !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        if (handledB18.headers !== undefined) {
          for (const [headerName, headerVal] of Object.entries(handledB18.headers)) {
            response.setHeader(headerName, headerVal);
          }
        }
        sendJson(response, handledB18.status, { data: handledB18.data, meta: { requestId } });
        return;
      }
    }

    if (path.startsWith("/v1/public/shares/b10/") || path.startsWith("/v1/public/s/b10/")) {
      assertServerResolvedContext(request);
      response.setHeader("surrogate-control", "max-age=0");
      response.setHeader("x-robots-tag", "noindex, nofollow, noarchive, noimageindex, nosnippet");
      const hasAuthHeader = headerValue(request, "authorization") !== undefined;
      const optionalViewerActor = hasAuthHeader
        ? await authenticate(options, request, requestId, "sharing")
        : null;
      const viewerKey =
        optionalViewerActor !== null
          ? `actor:${optionalViewerActor.tenantId}:${optionalViewerActor.actorId}`
          : `ip:${request.socket.remoteAddress ?? "loopback"}`;
      const rawPasscodeHeader = headerValue(request, "x-share-passcode");
      const passcode = rawPasscodeHeader === undefined ? null : rawPasscodeHeader;
      const handledPublicB10 = await handleB10PublicShareRequest({
        method,
        path,
        url,
        viewerKey,
        viewerActor: optionalViewerActor,
        passcode,
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledPublicB10 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledPublicB10.status,
          { data: handledPublicB10.data, meta: { requestId } },
          handledPublicB10.headers,
        );
        return;
      }
    }

    if (path === "/v1/sharing/b10" || path.startsWith("/v1/sharing/b10/")) {
      const b10RequiresIdempotency =
        method === "POST" && path !== "/v1/sharing/b10/metadata/verify";
      const b10Context = await authenticate(options, request, requestId, "sharing");
      const b10IdempotencyKey = b10RequiresIdempotency ? requireIdempotencyKey(request) : undefined;
      const handledB10 = await handleB10ExportShareAuthenticatedRequest({
        method,
        path,
        url,
        context: b10Context,
        ...(b10IdempotencyKey === undefined ? {} : { idempotencyKey: b10IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB10 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB10.status,
          { data: handledB10.data, meta: { requestId } },
          {
            "cache-control": "private, no-store",
            ...(handledB10.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/library/b11" || path.startsWith("/v1/library/b11/")) {
      const b11Context = await authenticate(options, request, requestId, "family_library");
      const b11IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB11 = await handleB11FamilyLibraryRequest({
        method,
        path,
        url,
        context: b11Context,
        ...(b11IdempotencyKey === undefined ? {} : { idempotencyKey: b11IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB11 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB11.status,
          { data: handledB11.data, meta: { requestId } },
          {
            "cache-control": "private, no-store",
            ...(handledB11.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/family/b19" || path.startsWith("/v1/family/b19/")) {
      const b19Context = await authenticate(options, request, requestId, "family_graph");
      const b19IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB19 = await handleB19FamilyGraphRequest({
        method,
        path,
        url,
        context: b19Context,
        ...(b19IdempotencyKey === undefined ? {} : { idempotencyKey: b19IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB19 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB19.status,
          { data: handledB19.data, meta: { requestId } },
          {
            "cache-control": "private, no-store",
            ...(handledB19.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path.startsWith("/v1/public/child-shares/b21/")) {
      assertServerResolvedContext(request);
      response.setHeader("cache-control", "private, no-store, must-revalidate");
      response.setHeader("surrogate-control", "max-age=0");
      response.setHeader("x-robots-tag", "noindex, nofollow, noarchive, noimageindex, nosnippet");
      const hasAuthHeader = headerValue(request, "authorization") !== undefined;
      const optionalViewerActor = hasAuthHeader
        ? await authenticate(options, request, requestId, "sharing")
        : null;
      const viewerKey =
        optionalViewerActor !== null
          ? `actor:${optionalViewerActor.tenantId}:${optionalViewerActor.actorId}`
          : `ip:${request.socket.remoteAddress ?? "loopback"}`;
      const rawPasscodeHeader = headerValue(request, "x-share-passcode");
      const passcode = rawPasscodeHeader === undefined ? null : rawPasscodeHeader;
      const handledPublicB21 = await handleB21PublicChildShareRequest({
        method,
        path,
        url,
        viewerKey,
        passcode,
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledPublicB21 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledPublicB21.status,
          { data: handledPublicB21.data, meta: { requestId } },
          handledPublicB21.headers,
        );
        return;
      }
    }

    if (path === "/v1/child-safety/b21" || path.startsWith("/v1/child-safety/b21/")) {
      const b21Context = await authenticate(options, request, requestId, "child_safeguarding");
      const b21IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB21 = await handleB21ChildSafeguardsRequest({
        method,
        path,
        url,
        context: b21Context,
        ...(b21IdempotencyKey === undefined ? {} : { idempotencyKey: b21IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB21 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB21.status,
          { data: handledB21.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB21.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/future-self/b22" || path.startsWith("/v1/future-self/b22/")) {
      const b22Context = await authenticate(options, request, requestId, "future_self_narrative");
      const b22IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB22 = await handleB22FutureSelfNarrativeRequest({
        method,
        path,
        url,
        context: b22Context,
        ...(b22IdempotencyKey === undefined ? {} : { idempotencyKey: b22IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB22 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB22.status,
          { data: handledB22.data, meta: { requestId } },
          {
            "cache-control": "private, no-store",
            ...(handledB22.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/family-scenes/b20" || path.startsWith("/v1/family-scenes/b20/")) {
      const b20Context = await authenticate(options, request, requestId, "family_scene");
      const b20IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB20 = await handleB20MultiPersonScenesRequest({
        method,
        path,
        url,
        context: b20Context,
        ...(b20IdempotencyKey === undefined ? {} : { idempotencyKey: b20IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB20 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB20.status,
          { data: handledB20.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB20.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/future-dialogue/b23" || path.startsWith("/v1/future-dialogue/b23/")) {
      const b23Context = await authenticate(options, request, requestId, "future_self_dialogue");
      const b23IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB23 = await handleB23FutureSelfDialogueRequest({
        method,
        path,
        url,
        context: b23Context,
        ...(b23IdempotencyKey === undefined ? {} : { idempotencyKey: b23IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB23 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB23.status,
          { data: handledB23.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB23.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/public/rituals/b24/unsubscribe") {
      assertServerResolvedContext(request);
      response.setHeader("cache-control", "private, no-store, must-revalidate");
      response.setHeader("x-robots-tag", "noindex, nofollow, noarchive, nosnippet");
      const viewerKey = `ip:${request.socket.remoteAddress ?? "loopback"}`;
      const handledPubB24 = await handleB24PublicUnsubscribeRequest({
        method,
        path,
        url,
        viewerKey,
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledPubB24 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledPubB24.status,
          { data: handledPubB24.data, meta: { requestId } },
          handledPubB24.headers,
        );
        return;
      }
    }

    if (path === "/v1/rituals/b24" || path.startsWith("/v1/rituals/b24/")) {
      const b24Context = await authenticate(options, request, requestId, "annual_archive");
      const b24IdempotencyKey = headerValue(request, "idempotency-key")?.trim();
      const handledB24 = await handleB24AnnualArchiveRitualsRequest({
        method,
        path,
        url,
        context: b24Context,
        ...(b24IdempotencyKey === undefined ? {} : { idempotencyKey: b24IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB24 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB24.status,
          { data: handledB24.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB24.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/compliance/b44" || path.startsWith("/v1/compliance/b44/")) {
      const b44Context = await authenticate(options, request, requestId, "compliance_audit");
      const b44IdempotencyKey = headerValue(request, "idempotency-key")?.trim();
      const handledB44 = await handleB44PrivacySecurityComplianceRequest({
        method,
        path,
        url,
        context: b44Context,
        ...(b44IdempotencyKey === undefined ? {} : { idempotencyKey: b44IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB44 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB44.status,
          { data: handledB44.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB44.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/observability/b45" || path.startsWith("/v1/observability/b45/")) {
      const b45Context = await authenticate(options, request, requestId, "product_operation");
      const b45IdempotencyKey = headerValue(request, "idempotency-key")?.trim();
      const handledB45 = await handleB45ObservabilitySloCostRequest({
        method,
        path,
        url,
        context: b45Context,
        ...(b45IdempotencyKey === undefined ? {} : { idempotencyKey: b45IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB45 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB45.status,
          { data: handledB45.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB45.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/operations/b46" || path.startsWith("/v1/operations/b46/")) {
      const b46Context = await authenticate(options, request, requestId, "product_operation");
      const b46IdempotencyKey = headerValue(request, "idempotency-key")?.trim();
      const handledB46 = await handleB46BackupDrIncidentDeletionRequest({
        method,
        path,
        url,
        context: b46Context,
        ...(b46IdempotencyKey === undefined ? {} : { idempotencyKey: b46IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.appEnvironment === undefined
          ? {}
          : { appEnvironment: options.appEnvironment }),
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB46 !== undefined) {
        sendJsonWithHeaders(
          response,
          handledB46.status,
          { data: handledB46.data, meta: { requestId } },
          {
            "cache-control": "private, no-store, must-revalidate",
            ...(handledB46.headers ?? {}),
          },
        );
        return;
      }
    }

    if (path === "/v1/finance/b87" || path.startsWith("/v1/finance/b87/")) {
      const b87Context = await authenticate(options, request, requestId, "finance_operations");
      const b87IdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledB87 = await handleB87DoubleEntryLedgerRequest({
        method,
        path,
        url,
        context: b87Context,
        ...(b87IdempotencyKey === undefined ? {} : { idempotencyKey: b87IdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledB87 !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        sendJson(response, handledB87.status, { data: handledB87.data, meta: { requestId } });
        return;
      }
    }

    if (path === "/v1/generation/jobs" || path.startsWith("/v1/generation/jobs/")) {
      const jobContext = await authenticate(options, request, requestId, "age_transformation");
      const jobIdempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledJob = await handleGenerationJobRequest({
        method,
        path,
        url,
        context: jobContext,
        ...(jobIdempotencyKey === undefined ? {} : { idempotencyKey: jobIdempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        runtime: options.runtime,
        commerceRepository: resolveCommerceRepository(options, fallbackCommerceRepository, jobContext.tenantId),
        ...(options.paymentWebhookSecret === undefined ? {} : { paymentWebhookSecret: options.paymentWebhookSecret }),
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledJob !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        if (handledJob.sse !== undefined) {
          response.statusCode = handledJob.status;
          response.setHeader("content-type", "text/event-stream; charset=utf-8");
          response.setHeader("x-accel-buffering", "no");
          response.end(handledJob.sse);
          return;
        }
        sendJson(response, handledJob.status, { data: handledJob.data, meta: { requestId } });
        return;
      }
    }

    if (path.startsWith("/v1/partners/settlement")) {
      const settlementContext = await authenticate(options, request, requestId, "partner_control");
      const idempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const handledSettlement = await handlePartnerSettlementRequest({
        method,
        path,
        url,
        context: settlementContext,
        ...(idempotencyKey === undefined ? {} : { idempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        repository: resolvePartnerRepository(options, fallbackPartnerRepository, settlementContext.tenantId),
        ...(options.clock === undefined ? {} : { now: options.clock }),
      });
      if (handledSettlement !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        sendJson(response, handledSettlement.status, { data: handledSettlement.data, meta: { requestId } });
        return;
      }
    }

    if (path.startsWith("/v1/partners/platform")) {
      if (/^\/v1\/partners\/platform\/v[0-9]{4}-[0-9]{2}-[0-9]{2}\//.test(path)) {
        for (const forbidden of [
          "x-actor-id",
          "x-actor-role",
          "x-actor-roles",
          "x-role",
          "x-roles",
          "x-permissions",
          "x-impersonate-actor-id",
          "x-step-up-verified",
        ]) {
          if (request.headers[forbidden] !== undefined) {
            throw new DomainError("AUTH_FORBIDDEN", `${forbidden} is server-resolved and must not be client supplied`);
          }
        }
        const signedResult = await handleSignedPartnerSurfaceHttpRequest({
          method,
          path,
          request,
          requestId,
          readRawBody: async () => (await readBody(request, bodyLimit, "application/json")).toString("utf8"),
          runtime: options.runtime,
          resolveRepository: (tenantId: string) =>
            resolvePartnerRepository(options, fallbackPartnerRepository, tenantId),
          ...(options.partnerCredentialPepper === undefined
            ? {}
            : { partnerCredentialPepper: options.partnerCredentialPepper }),
          ...(options.clock === undefined ? {} : { now: options.clock }),
        });
        if (signedResult !== undefined) {
          response.setHeader("cache-control", "private, no-store");
          sendJson(response, signedResult.status, { data: signedResult.data, meta: signedResult.meta });
          return;
        }
      }

      const partnerContext = await authenticate(options, request, requestId, "partner_control");
      const idempotencyKey = method === "POST" ? requireIdempotencyKey(request) : undefined;
      const allowLoopbackWebhookHttp =
        options.appEnvironment?.toLowerCase() === "test" || options.appEnvironment?.toLowerCase() === "development";
      const handledControl = await handlePartnerDeveloperControlRequest({
        method,
        path,
        url,
        context: partnerContext,
        ...(idempotencyKey === undefined ? {} : { idempotencyKey }),
        readBody: () => readJsonBody(request, bodyLimit),
        repository: resolvePartnerRepository(options, fallbackPartnerRepository, partnerContext.tenantId),
        allowLoopbackWebhookHttp,
        ...(options.clock === undefined ? {} : { now: options.clock }),
        ...(options.partnerCredentialPepper === undefined
          ? {}
          : { partnerCredentialPepper: options.partnerCredentialPepper }),
      });
      if (handledControl !== undefined) {
        response.setHeader("cache-control", "private, no-store");
        sendJson(response, handledControl.status, { data: handledControl.data, meta: { requestId } });
        return;
      }
    }

    if (path.startsWith("/v1/") || path.startsWith("/health/")) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Route was not found");
    }
    if ((method === "GET" || method === "HEAD") && staticDirectory !== null) {
      const served = serveStatic(request, response, staticDirectory, path);
      if (served) return;
    }
    throw new DomainError("RESOURCE_NOT_FOUND", "Route was not found");
  } catch (error) {
    writeError(response, error, requestId, logger, method, path);
  }
}

function projectConsumerSession(issued: IssuedInteractiveSession) {
  return {
    accessToken: issued.accessToken,
    expiresAt: issued.accessExpiresAt,
    tenantId: issued.tenantId,
    actorId: issued.actorId,
    roles: issued.roles,
    purpose: "age_transformation",
  };
}

function assertServerResolvedContext(request: IncomingMessage): void {
  for (const header of FORBIDDEN_CONTEXT_HEADERS) {
    if (request.headers[header] !== undefined) {
      throw new DomainError("AUTH_FORBIDDEN", `${header} is server-resolved and must not be client supplied`);
    }
  }
}

async function authenticateConsumerIdentity(
  options: ApiServerOptions,
  request: IncomingMessage,
  requestId: string,
  tenantId: string,
  purpose: "account_upgrade" | "age_transformation",
) {
  assertServerResolvedContext(request);
  const callerPurpose = headerValue(request, "x-purpose");
  if (request.headers["x-ltm-step-up"] !== undefined || (callerPurpose !== undefined && callerPurpose !== purpose)) {
    throw new DomainError("AUTH_FORBIDDEN", "Consumer identity requires the route's server-resolved purpose");
  }
  if (!CONSUMER_IDENTITY_BEARER.test(headerValue(request, "authorization") ?? "")) {
    throw new DomainError("AUTH_UNAUTHENTICATED", "A consumer identity access token is required");
  }
  const accessToken = requireBearerToken(request);
  const authority = new IdentitySessionAuthority(options.runtime);
  const context = await authority.verifyAccessToken({ tenantId, accessToken, purpose, surface: "consumer_ui", requestId });
  await assertBearerTokenNotRevoked(options.runtime, context.tenantId, accessToken);
  return { authority, context, accessToken };
}

async function authenticate(
  options: ApiServerOptions,
  request: IncomingMessage,
  requestId: string,
  fallbackPurpose?: string,
): Promise<ActorContext> {
  assertServerResolvedContext(request);
  const sandboxStepUp = request.headers["x-ltm-step-up"];
  if (sandboxStepUp !== undefined && options.allowSandboxStepUpHeader !== true) {
    throw new DomainError("AUTH_FORBIDDEN", "x-ltm-step-up is disabled outside explicit local sandbox mode");
  }
  if (sandboxStepUp !== undefined && sandboxStepUp !== "true") {
    throw new DomainError("VALIDATION_FAILED", "x-ltm-step-up must be true when supplied");
  }
  const authorizationHeader = headerValue(request, "authorization");
  const authenticated = await options.authenticator.authenticate({
    authorization: authorizationHeader,
    purpose: headerValue(request, "x-purpose") ?? fallbackPurpose,
    requestId,
  });
  const rawBearer = /^Bearer ([^\s]+)$/i.exec(authorizationHeader ?? "")?.[1];
  if (rawBearer !== undefined) {
    await assertBearerTokenNotRevoked(options.runtime, authenticated.tenantId, rawBearer);
  }
  return {
    ...authenticated,
    requestId,
    ...(sandboxStepUp === "true" ? { stepUp: true } : {}),
  };
}

async function clientIntegrationReadiness(
  ports: ClientIntegrationPorts | undefined,
): Promise<readonly { readonly ready: boolean; readonly dependency: string }[]> {
  const checks: Array<Promise<{ readonly ready: boolean; readonly dependency: string }>> = [];
  if (ports?.wechatIdentity !== undefined) checks.push(ports.wechatIdentity.readiness());
  if (ports?.wechatPlatform !== undefined) checks.push(ports.wechatPlatform.readiness());
  if (ports?.resumableUploads !== undefined) checks.push(ports.resumableUploads.readiness());
  return Promise.all(checks);
}

function requireWechatIdentity(ports: ClientIntegrationPorts | undefined) {
  if (ports?.wechatIdentity === undefined) {
    throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "WeChat identity integration is not configured");
  }
  return ports.wechatIdentity;
}

function requireWechatPlatform(ports: ClientIntegrationPorts | undefined) {
  if (ports?.wechatPlatform === undefined) {
    throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "WeChat commerce and messaging integration is not configured");
  }
  return ports.wechatPlatform;
}

function assertWechatPurpose(
  context: ActorContext,
  expected: "commerce" | "notifications" | "customer_support",
): void {
  if (context.purpose !== expected) {
    throw new DomainError("AUTH_FORBIDDEN", `WeChat operation requires ${expected} purpose`);
  }
}

function requireUploads(ports: ClientIntegrationPorts | undefined) {
  if (ports?.resumableUploads === undefined) {
    throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "Resumable upload integration is not configured");
  }
  return ports.resumableUploads;
}

async function secureMediaCapabilityInput(
  runtime: LifeTimeMachineRuntimePort,
  ports: ClientIntegrationPorts | undefined,
  context: ActorContext,
  batchId: unknown,
  input: unknown,
  idempotencyKey: string,
): Promise<{
  readonly input: unknown;
  readonly mediaDeletion?: MediaDeletionProjection;
  readonly authorizedContext?: ActorContext;
  readonly portalAuthorization?: "b05-data-erasure";
}> {
  if (batchId === "B05") {
    const request = object(input, "B05 request body");
    assertExactKeys(request, ["assetId", "reason"], "B05 request body");
    const assetId = requestIdentifier(request.assetId, "assetId");
    const reason = requestString(request.reason, "reason", 500);
    const roles = new Set(context.roles);
    const privileged = roles.has("platform_admin") || roles.has("privacy_officer");
    const dataSubject = roles.has("consumer") || roles.has("guardian") || roles.has("household_admin");
    const purposeAllowed = privileged
      ? ["product_operation", "privacy_compliance", "data_deletion"].includes(context.purpose)
      : ["data_deletion", "privacy_request", "product_operation"].includes(context.purpose);
    if (context.stepUp !== true || (!privileged && !dataSubject) || !purposeAllowed) {
      throw new DomainError("AUTH_FORBIDDEN", "B05 deletion requires step-up data-subject or privacy authority");
    }
    const authorizedContext: ActorContext = {
      ...context,
      permissions: [...new Set([...(context.permissions ?? []), "media.lifecycle.manage"])],
    };
    // This local authority decision is complete before the irreversible broker
    // side effect. The broker independently proves ownership/privacy role and
    // derives every lifecycle policy field and target from its signed registry.
    runtime.authorize(authorizedContext, "media.lifecycle.manage", { tenantId: context.tenantId, sensitive: true });
    const mediaDeletion = await requireUploads(ports).deleteAsset(context, {
      assetId,
      reason,
      idempotencyKey,
    });
    return {
      input: {
        assetId,
        classification: mediaDeletion.classification,
        retentionDays: mediaDeletion.retentionDays,
        encrypted: true,
        deletionTargets: mediaDeletion.deletionTargets,
      },
      mediaDeletion,
      authorizedContext,
      portalAuthorization: "b05-data-erasure",
    };
  }
  if (batchId !== "B07") return { input };
  const request = object(input, "B07 request body");
  assertExactKeys(request, ["assetId", "participantIds"], "B07 request body");
  if (!Array.isArray(request.participantIds) || request.participantIds.length < 1 || request.participantIds.length > 20 ||
      request.participantIds.some((value) => typeof value !== "string") || new Set(request.participantIds).size !== request.participantIds.length) {
    throw new DomainError("VALIDATION_FAILED", "B07 participantIds must be a bounded unique identifier list");
  }
  const participantIds = request.participantIds.map((value) => requestIdentifier(value, "participantId"));
  const assetId = requestIdentifier(request.assetId, "assetId");
  await runtime.assertConsent(context, {
    participantIds,
    purpose: "age_transformation",
    scope: { resource: `media.asset:${assetId}`, action: "ingest" },
  });
  const uploads = requireUploads(ports);
  if (uploads.analyzePreflightMetrics !== undefined) {
    const preflightService = new PhotoIntakePreflightService({
      runtime,
      uploads,
    });
    const preflightVerifiedInput = await preflightService.enforceCapabilityB07Preflight(context, {
      assetId,
      participantIds,
      idempotencyKey,
    });
    return { input: preflightVerifiedInput };
  }
  const intake = await uploads.resolveIntake(context, {
    assetId,
    participantIds,
    idempotencyKey,
  });
  return {
    input: {
      assetId: intake.assetId,
      participantIds,
      mimeType: intake.mimeType,
      byteLength: intake.byteLength,
      faceCount: intake.faceCount,
      magicVerified: true,
      malwareState: "clean",
      metadataStripped: intake.metadataStripped,
      sourceSha256: intake.sourceSha256,
      canonicalSha256: intake.canonicalSha256,
      lineageSha256: intake.lineageSha256,
      scanEvidenceId: intake.scanEvidenceId,
      scannerProvider: intake.scannerProvider,
      scanAssessedAt: intake.scanAssessedAt,
      participantMappingEvidenceId: intake.participantMappingEvidenceId,
      participantMappingProvider: intake.participantMappingProvider,
      participantMappingAssessedAt: intake.participantMappingAssessedAt,
      participantMapComplete: intake.participantMapComplete,
      qualityDimensions: { width: intake.width, height: intake.height },
    },
  };
}

function controlledMediaDeletionResult(data: unknown, deletion: MediaDeletionProjection): Record<string, unknown> {
  if (data === null || typeof data !== "object" || Array.isArray(data)) {
    throw new DomainError("EXTERNAL_ADAPTER_UNAVAILABLE", "B05 returned an invalid controlled result");
  }
  return { ...(data as Record<string, unknown>), mediaDeletion: deletion };
}

function requireBearerToken(request: IncomingMessage): string {
  const match = /^Bearer ([^\s]+)$/i.exec(headerValue(request, "authorization") ?? "");
  if (match?.[1] === undefined || match[1].length < 20 || match[1].length > 8_192) {
    throw new DomainError("AUTH_UNAUTHENTICATED", "A valid bearer token is required");
  }
  return match[1];
}

function requestString(value: unknown, label: string, maximum: number): string {
  if (typeof value !== "string" || value.length < 1 || value.length > maximum || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is invalid`);
  }
  return value;
}

function requestIdentifier(value: unknown, label: string): string {
  const result = requestString(value, label, 256);
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(result)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is invalid`);
  }
  return result;
}

function requestInteger(value: unknown, label: string, minimum: number, maximum: number): number {
  if (!Number.isSafeInteger(value) || (value as number) < minimum || (value as number) > maximum) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer between ${minimum} and ${maximum}`);
  }
  return value as number;
}

function requestSha256Digest(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a lowercase sha256 digest`);
  }
  return value;
}

function requestTemplateIds(value: unknown): readonly string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 3 || new Set(value).size !== value.length ||
      value.some((entry) => typeof entry !== "string" || !/^[A-Za-z0-9_-]{20,80}$/.test(entry))) {
    throw new DomainError("VALIDATION_FAILED", "acceptedTemplateIds must be a bounded unique WeChat template list");
  }
  return [...value] as string[];
}

function mobileTelemetryEvent(value: unknown): {
  readonly eventId: string;
  readonly name: string;
  readonly occurredAt: string;
  readonly fields: Record<string, string | number | boolean>;
} {
  const body = object(value, "mobile telemetry body");
  assertExactKeys(body, ["eventId", "name", "occurredAt", "fields"], "mobile telemetry body");
  const eventId = requestIdentifier(body.eventId, "eventId");
  const name = requestString(body.name, "name", 128);
  if (!/^[A-Za-z][A-Za-z0-9._:-]{1,127}$/.test(name)) throw new DomainError("VALIDATION_FAILED", "mobile telemetry name is invalid");
  const occurredAtRaw = requestString(body.occurredAt, "occurredAt", 64);
  const occurredAtMs = Date.parse(occurredAtRaw);
  const now = Date.now();
  if (!Number.isFinite(occurredAtMs) || occurredAtMs > now + 60_000 || occurredAtMs < now - 7 * 24 * 60 * 60_000) {
    throw new DomainError("VALIDATION_FAILED", "mobile telemetry time is outside the accepted window");
  }
  const fields = object(body.fields, "mobile telemetry fields");
  const allowed = new Set(["platform", "appVersion", "networkType", "status", "errorCode", "durationMs", "bytes", "attempt", "screen", "operation"]);
  if (Object.keys(fields).length < 1 || Object.keys(fields).length > allowed.size || Object.keys(fields).some((field) => !allowed.has(field))) {
    throw new DomainError("VALIDATION_FAILED", "mobile telemetry fields are not allowlisted");
  }
  const normalized: Record<string, string | number | boolean> = {};
  for (const [field, raw] of Object.entries(fields)) {
    if ((typeof raw !== "string" && typeof raw !== "number" && typeof raw !== "boolean") ||
        typeof raw === "string" && (raw.length > 128 || /https?:|file:|content:|bearer|token/i.test(raw)) ||
        typeof raw === "number" && !Number.isFinite(raw)) {
      throw new DomainError("VALIDATION_FAILED", `mobile telemetry field ${field} is unsafe`);
    }
    normalized[field] = raw;
  }
  return { eventId, name, occurredAt: new Date(occurredAtMs).toISOString(), fields: normalized };
}

function assertExactKeys(value: Record<string, unknown>, expected: readonly string[], label: string): void {
  const fields = Object.keys(value);
  if (fields.length !== expected.length || fields.some((field) => !expected.includes(field))) {
    throw new DomainError("VALIDATION_FAILED", `${label} contains unsupported or missing fields`);
  }
}

function assertEmptyObject(value: unknown, label: string): void {
  const body = object(value, label);
  if (Object.keys(body).length !== 0) throw new DomainError("VALIDATION_FAILED", `${label} must be empty`);
}

function requireContentRange(request: IncomingMessage): { readonly start: number; readonly end: number; readonly total: number } {
  const match = /^bytes (0|[1-9]\d*)-(0|[1-9]\d*)\/(0|[1-9]\d*)$/.exec(headerValue(request, "content-range") ?? "");
  if (match?.[1] === undefined || match[2] === undefined || match[3] === undefined) {
    throw new DomainError("VALIDATION_FAILED", "A valid Content-Range header is required");
  }
  const start = Number(match[1]);
  const end = Number(match[2]);
  const total = Number(match[3]);
  if (![start, end, total].every(Number.isSafeInteger) || start > end || end >= total || total > 25 * 1024 * 1024) {
    throw new DomainError("VALIDATION_FAILED", "Content-Range is outside upload bounds");
  }
  return { start, end, total };
}

function requireChunkSha256(request: IncomingMessage): string {
  const value = headerValue(request, "x-chunk-sha256") ?? "";
  if (!/^[a-f0-9]{64}$/.test(value)) {
    throw new DomainError("VALIDATION_FAILED", "A lowercase SHA-256 X-Chunk-Sha256 header is required");
  }
  return value;
}

function requireIdempotencyKey(request: IncomingMessage): string {
  const value = headerValue(request, "idempotency-key")?.trim() ?? "";
  if (value.length === 0 || value.length > 200 || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new DomainError("VALIDATION_FAILED", "A valid Idempotency-Key header is required");
  }
  return value;
}

function operationContext(context: ActorContext, operation: string, idempotencyKeyValue: string): ActorContext {
  const operationId = createHash("sha256")
    .update(`${context.tenantId}\n${context.actorId}\n${operation}\n${idempotencyKeyValue}`, "utf8")
    .digest("hex");
  return { ...context, operationId };
}

function authorizeMetrics(request: IncomingMessage, tokenSha256: string | undefined): void {
  if (tokenSha256 === undefined) return;
  const match = /^Bearer ([^\s]+)$/i.exec(headerValue(request, "authorization") ?? "");
  if (match?.[1] === undefined) {
    throw new DomainError("AUTH_UNAUTHENTICATED", "A metrics bearer token is required");
  }
  const presented = Buffer.from(createHash("sha256").update(match[1], "utf8").digest("hex"), "ascii");
  const expected = Buffer.from(tokenSha256, "ascii");
  if (presented.byteLength !== expected.byteLength || !timingSafeEqual(presented, expected)) {
    throw new DomainError("AUTH_UNAUTHENTICATED", "Metrics bearer token is invalid");
  }
}

function renderMetrics(metrics: ApiMetrics): string {
  const lines = [
    "# HELP ltm_api_uptime_seconds Process uptime for this API server.",
    "# TYPE ltm_api_uptime_seconds gauge",
    `ltm_api_uptime_seconds ${Math.max(0, (Date.now() - metrics.startedAtMs) / 1_000).toFixed(3)}`,
    "# HELP ltm_api_requests_total HTTP requests received.",
    "# TYPE ltm_api_requests_total counter",
    `ltm_api_requests_total ${metrics.requestsTotal}`,
    "# HELP ltm_api_active_requests Requests currently being handled.",
    "# TYPE ltm_api_active_requests gauge",
    `ltm_api_active_requests ${metrics.activeRequests}`,
    "# HELP ltm_api_request_duration_milliseconds_total Aggregate request duration.",
    "# TYPE ltm_api_request_duration_milliseconds_total counter",
    `ltm_api_request_duration_milliseconds_total ${metrics.durationTotalMs.toFixed(3)}`,
    "# HELP ltm_api_responses_total HTTP responses by status code.",
    "# TYPE ltm_api_responses_total counter",
  ];
  for (const [status, count] of [...metrics.responsesByStatus].sort(([left], [right]) => left - right)) {
    lines.push(`ltm_api_responses_total{status="${status}"} ${count}`);
  }
  return `${lines.join("\n")}\n`;
}

async function readJsonBody(request: IncomingMessage, limit: number): Promise<unknown> {
  const bytes = await readBody(request, limit, "application/json");
  try {
    return JSON.parse(bytes.toString("utf8")) as unknown;
  } catch {
    throw new DomainError("VALIDATION_FAILED", "Request body contains invalid JSON", { httpStatus: 400 });
  }
}

async function readBody(request: IncomingMessage, limit: number, requiredContentType: string): Promise<Buffer> {
  const contentType = headerValue(request, "content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (contentType !== requiredContentType) {
    throw new DomainError("VALIDATION_FAILED", `Content-Type must be ${requiredContentType}`, { httpStatus: 415 });
  }
  const contentLength = headerValue(request, "content-length");
  if (contentLength !== undefined) {
    const parsed = Number(contentLength);
    if (!Number.isSafeInteger(parsed) || parsed < 0) {
      throw new DomainError("VALIDATION_FAILED", "Content-Length is invalid", { httpStatus: 400 });
    }
    if (parsed > limit) {
      request.resume();
      throw new DomainError("VALIDATION_FAILED", "Request body exceeds the configured limit", { httpStatus: 413 });
    }
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    size += buffer.byteLength;
    if (size > limit) {
      throw new DomainError("VALIDATION_FAILED", "Request body exceeds the configured limit", { httpStatus: 413 });
    }
    chunks.push(buffer);
  }
  if (size === 0) {
    throw new DomainError("VALIDATION_FAILED", "A JSON request body is required", { httpStatus: 400 });
  }
  return Buffer.concat(chunks);
}

function requestIdFor(request: IncomingMessage): string {
  const candidate = headerValue(request, "x-request-id")?.trim();
  return candidate !== undefined && REQUEST_ID.test(candidate) ? candidate : randomUUID();
}

function headerValue(request: IncomingMessage, name: string): string | undefined {
  const value = request.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

function applySecurityHeaders(response: ServerResponse, browserOidc?: BrowserOidcPublicConfiguration): void {
  const tokenOrigin = browserOidc === undefined ? "" : ` ${new URL(browserOidc.tokenEndpoint).origin}`;
  response.setHeader("content-security-policy", `default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; connect-src 'self'${tokenOrigin}; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'`);
  response.setHeader("cross-origin-opener-policy", "same-origin");
  response.setHeader("cross-origin-resource-policy", "same-origin");
  response.setHeader("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
  response.setHeader("referrer-policy", "no-referrer");
  response.setHeader("strict-transport-security", "max-age=31536000; includeSubDomains");
  response.setHeader("x-content-type-options", "nosniff");
  response.setHeader("x-frame-options", "DENY");
}

function sendJson(response: ServerResponse, status: number, value: unknown): void {
  sendJsonWithHeaders(response, status, value);
}

function sendJsonWithHeaders(
  response: ServerResponse,
  status: number,
  value: unknown,
  headers?: Readonly<Record<string, string>>,
): void {
  const body = Buffer.from(JSON.stringify(value), "utf8");
  response.statusCode = status;
  response.setHeader("cache-control", "no-store");
  if (headers !== undefined) {
    for (const [headerName, headerVal] of Object.entries(headers)) {
      response.setHeader(headerName, headerVal);
    }
  }
  response.setHeader("content-type", "application/json; charset=utf-8");
  response.setHeader("content-length", body.byteLength);
  response.end(body);
}

function sendText(response: ServerResponse, status: number, value: string, contentType: string): void {
  const body = Buffer.from(value, "utf8");
  response.statusCode = status;
  response.setHeader("cache-control", "no-store");
  response.setHeader("content-type", contentType);
  response.setHeader("content-length", body.byteLength);
  response.end(body);
}

function writeError(
  response: ServerResponse,
  error: unknown,
  requestId: string,
  logger: (entry: ApiLogEntry) => void,
  method: string,
  path: string,
): void {
  if (response.headersSent) {
    response.destroy();
    return;
  }
  if (isDomainError(error)) {
    if (error.httpStatus === 401) response.setHeader("www-authenticate", "Bearer");
    sendJson(response, error.httpStatus, {
      error: {
        code: error.code,
        message: error.message,
        retryable: error.retryable,
        details: error.details,
      },
      requestId,
    });
    logger({ level: "info", event: "request.rejected", requestId, method, path, status: error.httpStatus });
    return;
  }
  logger({
    level: "error",
    event: "request.failed",
    requestId,
    method,
    path,
    status: 500,
    error: error instanceof Error ? error.name : "UnknownError",
  });
  sendJson(response, 500, {
    error: { code: "INTERNAL_ERROR", message: "Internal server error", retryable: false, details: {} },
    requestId,
  });
}

function serveStatic(
  request: IncomingMessage,
  response: ServerResponse,
  directory: string,
  path: string,
): boolean {
  if (!existsSync(directory)) return false;
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    throw new DomainError("VALIDATION_FAILED", "Request path is invalid", { httpStatus: 400 });
  }
  const segments = decoded.split("/").filter(Boolean);
  if (segments.some((segment) => segment.startsWith(".") || segment === ".." || segment.includes("\0"))) {
    throw new DomainError("AUTH_FORBIDDEN", "Static path is not allowed");
  }
  const base = realpathSync(directory);
  const requested = resolve(base, `.${decoded === "/" ? "/index.html" : decoded}`);
  let candidate = requested;
  if (!existsSync(candidate) || !statSync(candidate).isFile()) {
    if (request.headers.accept?.includes("text/html") && extname(decoded) === "") {
      candidate = resolve(base, "index.html");
    } else {
      return false;
    }
  }
  if (!existsSync(candidate) || !statSync(candidate).isFile()) return false;
  const realCandidate = realpathSync(candidate);
  if (realCandidate !== base && !realCandidate.startsWith(`${base}${sep}`)) {
    throw new DomainError("AUTH_FORBIDDEN", "Static path escapes the configured directory");
  }
  const body = readFileSync(realCandidate);
  response.statusCode = 200;
  response.setHeader("content-type", MIME_TYPES[extname(realCandidate).toLowerCase()] ?? "application/octet-stream");
  response.setHeader("content-length", body.byteLength);
  response.setHeader(
    "cache-control",
    isContentHashedAsset(realCandidate) ? "public, max-age=31536000, immutable" : "no-cache",
  );
  response.end(request.method === "HEAD" ? undefined : body);
  return true;
}

function isContentHashedAsset(path: string): boolean {
  const filename = path.split(sep).at(-1) ?? "";
  return /-[a-f0-9]{8,64}\.[A-Za-z0-9]+$/i.test(filename) || /\.[a-f0-9]{8,64}\.[A-Za-z0-9]+$/i.test(filename);
}

function photoPurchases(options: ApiServerOptions): PhotoPurchaseService {
  const platform = options.clientIntegrations?.wechatPlatform;
  const payments = platform?.preparePhotoCheckout ? {
    preparePhotoCheckout: platform.preparePhotoCheckout.bind(platform), getPayment: platform.getPayment.bind(platform),
  } : undefined;
  return new PhotoPurchaseService(options.runtime, options.capabilityRegistry, options.timelineArtifacts, payments);
}

function requireOperatorGeneration(actor: ActorContext): void {
  if (!actor.roles.some(role => ["platform_admin", "service_account", "studio_operator"].includes(role))) {
    throw new DomainError("AUTH_FORBIDDEN", "consumer generation requires a server-verified paid photo purchase");
  }
}

function resolveCommerceRepository(
  options: ApiServerOptions,
  fallbackRepository: CommerceFinanceRepository,
  tenantId: string,
): CommerceFinanceRepository {
  if (options.commerceRepository !== undefined) return options.commerceRepository;
  if (options.domainRuntime !== undefined) return options.domainRuntime.forTenant(tenantId).commerce;
  if (options.appEnvironment?.toLowerCase() === "production") {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      "Production commerce API requires canonical PostgreSQL domainRuntime",
    );
  }
  return fallbackRepository;
}

function resolvePartnerRepository(
  options: ApiServerOptions,
  fallbackRepository: PartnerSettlementRepository,
  tenantId: string,
): PartnerSettlementRepository {
  if (options.partnerRepository !== undefined) return options.partnerRepository;
  if (options.domainRuntime !== undefined) return options.domainRuntime.forTenant(tenantId).partner;
  if (options.appEnvironment?.toLowerCase() === "production") {
    throw new DomainError(
      "DEPENDENCY_UNAVAILABLE",
      "Production partner control-plane API requires canonical PostgreSQL domainRuntime",
    );
  }
  return fallbackRepository;
}

function mapPartnerError(error: unknown): never {
  if (error instanceof DomainError) throw error;
  if (error instanceof PartnerError) {
    switch (error.code) {
      case "VALIDATION":
        throw new DomainError("VALIDATION_FAILED", error.message);
      case "AUTHORIZATION":
        throw new DomainError("AUTH_FORBIDDEN", error.message);
      case "NOT_FOUND":
        throw new DomainError("RESOURCE_NOT_FOUND", error.message);
      case "CONFLICT":
        throw new DomainError("VERSION_CONFLICT", error.message);
      case "DEPENDENCY":
        throw new DomainError("DEPENDENCY_UNAVAILABLE", error.message, { retryable: true });
    }
  }
  throw error;
}

function requirePartnerAdminOrPlatform(context: ActorContext): void {
  const allowed = context.roles.some((r) =>
    ["partner_admin", "platform_admin", "service_account"].includes(r),
  );
  if (!allowed && !hasPermission(context, "partner.tenant.manage")) {
    throw new DomainError("AUTH_FORBIDDEN", "partner tenant administration requires partner_admin or platform_admin");
  }
}

async function syncB31CapabilityToDurablePartner(
  repository: PartnerSettlementRepository,
  context: ActorContext,
  payload: Record<string, unknown>,
  clock?: () => Date,
): Promise<void> {
  const svc = new PartnerTenantService(clock);
  try {
    await svc.hydrateFromRepository(repository, context.tenantId);
    let nextVersion = 1;
    try {
      nextVersion = svc.effectivePolicy(context.tenantId).version + 1;
    } catch {
      nextVersion = 1;
    }
    const region = typeof payload.region === "string" ? payload.region : "GLOBAL";
    const partnerId = typeof payload.partnerId === "string" ? payload.partnerId : `partner:${context.tenantId}`;
    svc.publishPolicy({
      tenantId: context.tenantId,
      version: nextVersion,
      regions: [region],
      products: ["illustrative_timeline"],
      retentionDays: 30,
      brands: [partnerId],
      models: ["seedream-illustrative"],
      budgetMinor: 100_000,
      sharingAllowed: true,
      exportAllowed: true,
      humanReviewRequired: false,
      participantConsentRequired: true,
      childSafetyRequired: true,
      aiLabelRequired: true,
    });
    const existingNodes = svc.exportDurableState(context.tenantId).nodes;
    if (!existingNodes.some((n) => n.id === partnerId)) {
      svc.addNode({
        id: partnerId,
        tenantId: context.tenantId,
        kind: "partner",
        roles: ["partner_admin"],
        dataDomains: ["orders", "captures", "analytics"],
        active: payload.status !== "suspended",
      });
    }
    await svc.persistToRepository(repository, context.tenantId);
  } catch (error) {
    mapPartnerError(error);
  }
}

const PARTNER_NODE_KINDS = new Set<PartnerNodeKind>([
  "partner",
  "brand",
  "store",
  "team",
  "employee",
  "service_account",
  "device",
]);

async function handlePartnerTenancyRequest(input: {
  readonly method: string;
  readonly path: string;
  readonly context: ActorContext;
  readonly readBody: () => Promise<unknown>;
  readonly resolveRepository: (tenantId: string) => PartnerSettlementRepository;
  readonly now?: () => Date;
}): Promise<Readonly<{ status: number; data: unknown }> | undefined> {
  const { method, path, context } = input;
  const svc = new PartnerTenantService(input.now);
  const ownRepo = input.resolveRepository(context.tenantId);

  try {
    await svc.hydrateFromRepository(ownRepo, context.tenantId);

    // 1. POST / GET /v1/partners/tenants/policies (B31-R03 + white-label statutory disclosure lock)
    if (path === "/v1/partners/tenants/policies" && method === "POST") {
      requirePartnerAdminOrPlatform(context);
      const body = object(await input.readBody(), "partner policy body");
      if (body.tenantId !== undefined && body.tenantId !== context.tenantId) {
        throw new DomainError("TENANT_SCOPE_MISMATCH", "policy tenantId must match server-resolved tenant scope");
      }
      const whiteLabel =
        body.whiteLabel !== undefined && body.whiteLabel !== null
          ? object(body.whiteLabel, "whiteLabel")
          : undefined;
      svc.publishPolicy({
        tenantId: context.tenantId,
        version: typeof body.version === "number" ? body.version : 1,
        regions: Array.isArray(body.regions) ? body.regions.map(String) : [],
        products: Array.isArray(body.products) ? body.products.map(String) : [],
        retentionDays: typeof body.retentionDays === "number" ? body.retentionDays : 0,
        brands: Array.isArray(body.brands) ? body.brands.map(String) : [],
        models: Array.isArray(body.models) ? body.models.map(String) : [],
        budgetMinor: typeof body.budgetMinor === "number" ? body.budgetMinor : -1,
        sharingAllowed: Boolean(body.sharingAllowed),
        exportAllowed: Boolean(body.exportAllowed),
        humanReviewRequired: Boolean(body.humanReviewRequired),
        participantConsentRequired: body.participantConsentRequired as true,
        childSafetyRequired: body.childSafetyRequired as true,
        aiLabelRequired: body.aiLabelRequired as true,
        ...(whiteLabel === undefined
          ? {}
          : {
              whiteLabel: {
                ...(typeof whiteLabel.customBrandName === "string" ? { customBrandName: whiteLabel.customBrandName } : {}),
                ...(typeof whiteLabel.hideAiDisclosure === "boolean" ? { hideAiDisclosure: whiteLabel.hideAiDisclosure } : {}),
                ...(typeof whiteLabel.hidePrivacyNotice === "boolean" ? { hidePrivacyNotice: whiteLabel.hidePrivacyNotice } : {}),
                ...(typeof whiteLabel.hideVendorDisclosure === "boolean"
                  ? { hideVendorDisclosure: whiteLabel.hideVendorDisclosure }
                  : {}),
              },
            }),
      });
      await svc.persistToRepository(ownRepo, context.tenantId);
      return { status: 201, data: svc.effectivePolicy(context.tenantId) };
    }

    if (path === "/v1/partners/tenants/policies" && method === "GET") {
      return { status: 200, data: svc.effectivePolicy(context.tenantId) };
    }

    // 2. POST /v1/partners/tenants/nodes (B31-R01 7-level hierarchy)
    if (path === "/v1/partners/tenants/nodes" && method === "POST") {
      requirePartnerAdminOrPlatform(context);
      const body = object(await input.readBody(), "partner node body");
      const kind = typeof body.kind === "string" ? (body.kind as PartnerNodeKind) : undefined;
      if (kind === undefined || !PARTNER_NODE_KINDS.has(kind) || typeof body.id !== "string") {
        throw new DomainError("VALIDATION_FAILED", "partner node requires valid id and kind");
      }
      const targetNodeTenant = typeof body.tenantId === "string" ? body.tenantId : context.tenantId;
      svc.addNode({
        id: body.id,
        tenantId: targetNodeTenant,
        kind,
        ...(typeof body.parentId === "string" ? { parentId: body.parentId } : {}),
        roles: Array.isArray(body.roles) ? body.roles.map(String) : [],
        dataDomains: Array.isArray(body.dataDomains) ? body.dataDomains.map(String) : [],
        active: body.active !== false,
      });
      if (targetNodeTenant !== context.tenantId) {
        throw new DomainError("AUTH_FORBIDDEN", "cannot add organization node outside authenticated tenant");
      }
      await svc.persistToRepository(ownRepo, context.tenantId);
      return {
        status: 201,
        data: svc.exportDurableState(context.tenantId).nodes.find((n) => n.id === body.id),
      };
    }

    // 3. POST /v1/partners/tenants/nodes/:nodeId/reparent (Negative Case: 门店被转移到另一伙伴)
    const reparentMatch = /^\/v1\/partners\/tenants\/nodes\/([A-Za-z0-9._:-]+)\/reparent$/u.exec(path);
    if (reparentMatch?.[1] !== undefined && method === "POST") {
      requirePartnerAdminOrPlatform(context);
      const body = object(await input.readBody(), "reparent node body");
      if (typeof body.newParentId !== "string") {
        throw new DomainError("VALIDATION_FAILED", "newParentId is required");
      }
      if (typeof body.targetTenantId === "string" && body.targetTenantId !== context.tenantId) {
        const targetRepo = input.resolveRepository(body.targetTenantId);
        await svc.hydrateFromRepository(targetRepo, body.targetTenantId);
      }
      const moved = svc.reparentNode({
        nodeId: decodeURIComponent(reparentMatch[1]),
        newParentId: body.newParentId,
        actorTenantId: context.tenantId,
      });
      await svc.persistToRepository(ownRepo, context.tenantId);
      return { status: 200, data: moved };
    }

    // 4. POST /v1/partners/tenants/nodes/:nodeId/authorize
    const authNodeMatch = /^\/v1\/partners\/tenants\/nodes\/([A-Za-z0-9._:-]+)\/authorize$/u.exec(path);
    if (authNodeMatch?.[1] !== undefined && method === "POST") {
      const body = object(await input.readBody(), "authorize node body");
      if (typeof body.role !== "string" || typeof body.dataDomain !== "string") {
        throw new DomainError("VALIDATION_FAILED", "role and dataDomain are required");
      }
      const authorized = svc.authorize({
        nodeId: decodeURIComponent(authNodeMatch[1]),
        tenantId: context.tenantId,
        role: body.role,
        dataDomain: body.dataDomain,
      });
      return { status: 200, data: authorized };
    }

    // 5. POST /v1/partners/tenants/isolation-keys/validate (B31-R02 + Negative Case: 缓存键遗漏 tenant_id)
    if (path === "/v1/partners/tenants/isolation-keys/validate" && method === "POST") {
      const body = object(await input.readBody(), "isolation key validation body");
      if (body.candidateKeys !== undefined && body.candidateKeys !== null) {
        const candidate = object(body.candidateKeys, "candidateKeys");
        const verified = svc.assertTenantScopedKeys(context.tenantId, {
          ...(typeof candidate.databaseTenantId === "string" ? { databaseTenantId: candidate.databaseTenantId } : {}),
          ...(typeof candidate.objectKey === "string" ? { objectKey: candidate.objectKey } : {}),
          ...(typeof candidate.cacheKey === "string" ? { cacheKey: candidate.cacheKey } : {}),
          ...(typeof candidate.queuePartition === "string" ? { queuePartition: candidate.queuePartition } : {}),
          ...(typeof candidate.analyticsTenantId === "string" ? { analyticsTenantId: candidate.analyticsTenantId } : {}),
        });
        return { status: 200, data: { valid: true, keys: verified } };
      }
      if (typeof body.resourceId !== "string") {
        throw new DomainError("VALIDATION_FAILED", "resourceId or candidateKeys is required");
      }
      return { status: 200, data: { valid: true, keys: svc.isolationKeys(context.tenantId, body.resourceId) } };
    }

    // 6. POST /v1/partners/tenants/settlement-access (Constraint #2)
    if (path === "/v1/partners/tenants/settlement-access" && method === "POST") {
      const body = object(await input.readBody(), "settlement access body");
      const targetTenantId = typeof body.targetTenantId === "string" ? body.targetTenantId : context.tenantId;
      const scope = body.scope === "platform_internal_ledger" ? "platform_internal_ledger" : "partner_settlement";
      if (targetTenantId !== context.tenantId) {
        await svc.hydrateFromRepository(input.resolveRepository(targetTenantId), targetTenantId);
      }
      const decision = svc.authorizeSettlementAccess({
        actorId: context.actorId,
        actorTenantId: context.tenantId,
        actorRoles: context.roles,
        targetTenantId,
        scope,
        ...(typeof body.grantId === "string" ? { grantId: body.grantId } : {}),
      });
      if (decision.auditedCrossTenant) {
        await svc.persistToRepository(input.resolveRepository(targetTenantId), targetTenantId);
      }
      return { status: 200, data: decision };
    }

    // 7. POST /v1/partners/tenants/cross-tenant-grants (B31-R04 <=1h two-person platform grant)
    if (path === "/v1/partners/tenants/cross-tenant-grants" && method === "POST") {
      if (!context.roles.includes("platform_admin")) {
        throw new DomainError("AUTH_FORBIDDEN", "cross-tenant grants require platform_admin");
      }
      const body = object(await input.readBody(), "cross-tenant grant body");
      if (
        typeof body.targetTenantId !== "string" ||
        typeof body.ticketId !== "string" ||
        typeof body.reason !== "string" ||
        typeof body.expiresAt !== "string" ||
        typeof body.approvedBy !== "string"
      ) {
        throw new DomainError("VALIDATION_FAILED", "targetTenantId, ticketId, reason, expiresAt, and approvedBy are required");
      }
      const targetRepo = input.resolveRepository(body.targetTenantId);
      await svc.hydrateFromRepository(targetRepo, body.targetTenantId);
      const grant = svc.grantPlatformAccess({
        operatorId: context.actorId,
        tenantId: body.targetTenantId,
        ticketId: body.ticketId,
        reason: body.reason,
        expiresAt: body.expiresAt,
        approvedBy: body.approvedBy,
      });
      await svc.persistToRepository(targetRepo, body.targetTenantId);
      return { status: 201, data: grant };
    }

    // 8. POST /v1/partners/tenants/customer-assets & /search (B31-R04 cross-partner search ban)
    if (path === "/v1/partners/tenants/customer-assets" && method === "POST") {
      requirePartnerAdminOrPlatform(context);
      const body = object(await input.readBody(), "customer asset body");
      if (
        typeof body.partnerId !== "string" ||
        typeof body.assetId !== "string" ||
        typeof body.customerPseudonym !== "string"
      ) {
        throw new DomainError("VALIDATION_FAILED", "partnerId, assetId, and customerPseudonym are required");
      }
      svc.registerScopedCustomerAsset({
        tenantId: context.tenantId,
        partnerId: body.partnerId,
        assetId: body.assetId,
        customerPseudonym: body.customerPseudonym,
      });
      await svc.persistToRepository(ownRepo, context.tenantId);
      return { status: 201, data: { registered: true, assetId: body.assetId, tenantId: context.tenantId } };
    }

    if (path === "/v1/partners/tenants/customer-assets/search" && method === "POST") {
      const body = object(await input.readBody(), "customer asset search body");
      const targetTenantId = typeof body.targetTenantId === "string" ? body.targetTenantId : context.tenantId;
      const targetRepo = input.resolveRepository(targetTenantId);
      if (targetTenantId !== context.tenantId) {
        await svc.hydrateFromRepository(targetRepo, targetTenantId);
      }
      const results = svc.searchScopedCustomerAssets({
        actorId: context.actorId,
        actorTenantId: context.tenantId,
        actorRoles: context.roles,
        targetTenantId,
        query: typeof body.query === "string" ? body.query : "",
        ...(typeof body.grantId === "string" ? { grantId: body.grantId } : {}),
      });
      if (targetTenantId !== context.tenantId) {
        await svc.persistToRepository(targetRepo, targetTenantId);
      }
      return { status: 200, data: { results, auditCount: svc.audit(targetTenantId).length } };
    }

    // 9. POST /v1/partners/tenants/analytics/aggregate (Constraint #3 k-anonymity suppression)
    if (path === "/v1/partners/tenants/analytics/aggregate" && method === "POST") {
      const body = object(await input.readBody(), "analytics aggregation body");
      if (!Array.isArray(body.cohorts)) {
        throw new DomainError("VALIDATION_FAILED", "cohorts array is required");
      }
      const cohorts = body.cohorts.map((item, idx) => {
        const c = object(item, `cohorts[${idx}]`);
        return {
          dimensionKey: typeof c.dimensionKey === "string" ? c.dimensionKey : `cohort-${idx}`,
          distinctParticipantIds: Array.isArray(c.distinctParticipantIds) ? c.distinctParticipantIds.map(String) : [],
          metricTotal: typeof c.metricTotal === "number" ? c.metricTotal : 0,
        };
      });
      const aggregated = svc.aggregateKAnonymousAnalytics({
        tenantId: context.tenantId,
        cohorts,
        ...(typeof body.minimumCohortSize === "number" ? { minimumCohortSize: body.minimumCohortSize } : {}),
      });
      return { status: 200, data: { cohorts: aggregated } };
    }

    // 10. POST /v1/partners/tenants/offboarding (B31-R05 ordered offboarding)
    if (path === "/v1/partners/tenants/offboarding" && method === "POST") {
      requirePartnerAdminOrPlatform(context);
      const body = object(await input.readBody(), "offboarding body");
      const action = body.action;
      if (action === "begin") {
        const status = svc.beginOffboarding(context.tenantId);
        await svc.persistToRepository(ownRepo, context.tenantId);
        return { status: 200, data: status };
      }
      if (action === "export" || action === "revoke_keys" || action === "drain_orders" || action === "delete") {
        const status = svc.recordOffboarding({
          tenantId: context.tenantId,
          step: action,
          ...(typeof body.receiptSha256 === "string" ? { receiptSha256: body.receiptSha256 } : {}),
          ...(typeof body.inFlightDisposition === "string" ? { inFlightDisposition: body.inFlightDisposition } : {}),
        });
        await svc.persistToRepository(ownRepo, context.tenantId);
        return { status: 200, data: status };
      }
      throw new DomainError("VALIDATION_FAILED", "offboarding action must be begin, export, revoke_keys, drain_orders, or delete");
    }

    return undefined;
  } catch (error) {
    mapPartnerError(error);
  }
}

const MEDIA_LEGAL_HOLDS_COLLECTION = "media.legal-holds";
const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";
const MEDIA_DELETION_ALERTS_COLLECTION = "media.deletion-alert-queue";

function mediaSystemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "system-media-lifecycle-governor",
    tenantId,
    roles: ["platform_admin"],
    permissions: ["record:create", "record:read", "record:update", "record:list", "media.lifecycle.manage"],
    purpose: "product_operation",
    requestId,
    stepUp: true,
  };
}

function assertPrivacyStepUpAuthority(context: ActorContext, actionLabel: string): void {
  const roles = new Set(context.roles);
  const allowedRole = roles.has("platform_admin") || roles.has("privacy_officer");
  const allowedPurpose = ["product_operation", "privacy_compliance", "legal_hold", "data_deletion"].includes(context.purpose);
  if (!allowedRole || !allowedPurpose || context.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} requires step-up privacy_officer or platform_admin authority`);
  }
}

function assertMaintenanceAuthority(context: ActorContext, actionLabel: string): void {
  const roles = new Set(context.roles);
  const allowedRole = roles.has("platform_admin") || roles.has("privacy_officer") || roles.has("service_account");
  if (!allowedRole) {
    throw new DomainError("AUTH_FORBIDDEN", `${actionLabel} requires platform_admin, privacy_officer, or service_account authority`);
  }
}

async function enqueueMediaLifecycleAlert(
  runtime: LifeTimeMachineRuntimePort,
  tenantId: string,
  requestId: string,
  alert: {
    readonly kind: "deletion_target_gap" | "maintenance_gap" | "orphan_object_detected";
    readonly assetId?: string;
    readonly errorCode: string;
    readonly detail: string;
    readonly raisedByActorId: string;
    readonly orphanCount?: number;
    readonly pendingCount?: number;
  },
): Promise<string> {
  const alertId = `media-alert-${randomUUID()}`;
  const sys = mediaSystemActor(tenantId, requestId);
  const raisedAt = runtime.currentTime().toISOString();
  await runtime.createRecord(sys, {
    collection: MEDIA_DELETION_ALERTS_COLLECTION,
    id: alertId,
    processingPurpose: "product_operation",
    ownerActorId: alert.raisedByActorId,
    data: {
      alertId,
      kind: alert.kind,
      ...(alert.assetId === undefined ? {} : { assetId: alert.assetId }),
      errorCode: alert.errorCode,
      detail: alert.detail,
      status: "open_manual_queue",
      raisedByActorId: alert.raisedByActorId,
      ...(alert.orphanCount === undefined ? {} : { orphanCount: alert.orphanCount }),
      ...(alert.pendingCount === undefined ? {} : { pendingCount: alert.pendingCount }),
      raisedAt,
    },
    idempotencyKey: `media-alert:${alertId}`,
  });
  await runtime.appendAudit(sys, {
    action: "media.deletion.alert_queued",
    resourceType: MEDIA_DELETION_ALERTS_COLLECTION,
    resourceId: alertId,
    details: {
      kind: alert.kind,
      ...(alert.assetId === undefined ? {} : { assetId: alert.assetId }),
      errorCode: alert.errorCode,
      status: "open_manual_queue",
    },
  });
  return alertId;
}

async function handleMediaLifecycleApiRequest(
  options: ApiServerOptions,
  request: IncomingMessage,
  response: ServerResponse,
  method: string,
  path: string,
  requestId: string,
  bodyLimit: number,
): Promise<boolean> {
  // 1. POST /v1/media/assets/:assetId/download-urls (B05-R03 short-lived, audience & purpose bound signed URL)
  const downloadIssueMatch = /^\/v1\/media\/assets\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})\/download-urls$/.exec(path);
  if (method === "POST" && downloadIssueMatch?.[1] !== undefined) {
    const assetId = requestIdentifier(downloadIssueMatch[1], "assetId");
    const uploads = requireUploads(options.clientIntegrations);
    if (uploads.issueDownloadAuthorization === undefined) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Media download authorization broker is not configured");
    }
    const context = await authenticate(options, request, requestId);
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "download URL request body");
    if (body.publicBucket === true || body.permanentUrl === true) {
      throw new DomainError("VALIDATION_FAILED", "Public buckets and permanent media links are strictly prohibited");
    }
    const allowedKeys = ["ttlSeconds", "audience", "purpose"].filter((key) => body[key] !== undefined);
    assertExactKeys(body, allowedKeys, "download URL request body");
    const ttlSeconds = body.ttlSeconds === undefined ? 300 : requestInteger(body.ttlSeconds, "ttlSeconds", 1, 900);
    const audience = body.audience === undefined ? context.actorId : requestIdentifier(body.audience, "audience");
    const purpose = body.purpose === undefined ? context.purpose : requestString(body.purpose, "purpose", 120);
    if (audience !== context.actorId || purpose !== context.purpose) {
      throw new DomainError("AUTH_FORBIDDEN", "Signed media download URL must bind to the authenticated actor audience and purpose");
    }
    const issued = await uploads.issueDownloadAuthorization(context, {
      assetId,
      audience,
      purpose,
      ttlSeconds,
      idempotencyKey,
    });
    await options.runtime.appendAudit(mediaSystemActor(context.tenantId, requestId), {
      action: "media.download_url.issued",
      resourceType: "media.asset",
      resourceId: assetId,
      details: {
        actorId: context.actorId,
        audience,
        purpose,
        ttlSeconds,
        expiresAt: issued.expiresAt,
      },
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 201, {
      data: {
        assetId,
        audience,
        purpose,
        ttlSeconds,
        downloadUrl: issued.downloadUrl,
        apiDownloadPath: `/v1/media/downloads/${issued.token}`,
        token: issued.token,
        expiresAt: issued.expiresAt,
      },
      requestId,
    });
    return true;
  }

  // 2. GET /v1/media/downloads/:token (B05-R03 verified audience/purpose-bound download stream)
  const downloadReadMatch = /^\/v1\/media\/downloads\/([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/.exec(path);
  if (method === "GET" && downloadReadMatch?.[1] !== undefined) {
    const uploads = requireUploads(options.clientIntegrations);
    if (uploads.readAuthorizedMedia === undefined) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Media download broker is not configured");
    }
    const context = await authenticate(options, request, requestId);
    const media = await uploads.readAuthorizedMedia(context, { token: downloadReadMatch[1] });
    response.statusCode = 200;
    response.setHeader("cache-control", "private, no-store");
    response.setHeader("x-content-type-options", "nosniff");
    response.setHeader("content-type", "image/jpeg");
    response.setHeader("content-length", String(media.bytes.byteLength));
    response.setHeader("digest", `sha-256=:${Buffer.from(media.canonicalSha256, "hex").toString("base64")}:`);
    response.setHeader("x-ltm-media-reference", media.mediaReference);
    response.setHeader("x-ltm-authorization-expires-at", media.expiresAt);
    await streamVerifiedImage(response, media.bytes);
    return true;
  }

  // 3. POST /v1/media/assets/:assetId/legal-holds (B05-R02 & Constraint #3: reason, authority, expiresAt mandatory)
  const legalHoldPlaceMatch = /^\/v1\/media\/assets\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})\/legal-holds$/.exec(path);
  if (method === "POST" && legalHoldPlaceMatch?.[1] !== undefined) {
    const assetId = requestIdentifier(legalHoldPlaceMatch[1], "assetId");
    const uploads = requireUploads(options.clientIntegrations);
    if (uploads.placeLegalHold === undefined) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Media legal hold broker is not configured");
    }
    const context = await authenticate(options, request, requestId);
    assertPrivacyStepUpAuthority(context, "Placing a media legal hold");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "legal hold request body");
    assertExactKeys(body, ["reason", "authority", "expiresAt"], "legal hold request body");
    const reason = requestString(body.reason, "reason", 500);
    const authority = requestString(body.authority, "authority", 500);
    const expiresAt = requestString(body.expiresAt, "expiresAt", 64);
    const expiresMs = Date.parse(expiresAt);
    if (!Number.isFinite(expiresMs) || expiresMs <= options.runtime.currentTime().getTime()) {
      throw new DomainError("VALIDATION_FAILED", "Legal hold requires a valid future expiresAt timestamp");
    }
    const legalHold = await uploads.placeLegalHold(context, {
      assetId,
      reason,
      authority,
      expiresAt: new Date(expiresMs).toISOString(),
      idempotencyKey,
    });
    const sys = mediaSystemActor(context.tenantId, requestId);
    await options.runtime.createRecord(sys, {
      collection: MEDIA_LEGAL_HOLDS_COLLECTION,
      id: legalHold.holdId,
      processingPurpose: "product_operation",
      ownerActorId: context.actorId,
      data: {
        assetId,
        ...legalHold,
      },
      idempotencyKey: `b05-hold-place:${idempotencyKey}`,
    });
    await options.runtime.appendAudit(sys, {
      action: "media.legal_hold.placed",
      resourceType: MEDIA_LEGAL_HOLDS_COLLECTION,
      resourceId: legalHold.holdId,
      details: { assetId, authority, placedByActorId: context.actorId, expiresAt: legalHold.expiresAt ?? expiresAt },
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 201, { data: { assetId, legalHold }, requestId });
    return true;
  }

  // 4. POST /v1/media/assets/:assetId/legal-holds/:holdId/release (B05-R02 & Constraint #3 release workflow)
  const legalHoldReleaseMatch = /^\/v1\/media\/assets\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})\/legal-holds\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})\/release$/.exec(path);
  if (method === "POST" && legalHoldReleaseMatch?.[1] !== undefined && legalHoldReleaseMatch[2] !== undefined) {
    const assetId = requestIdentifier(legalHoldReleaseMatch[1], "assetId");
    const holdId = requestIdentifier(legalHoldReleaseMatch[2], "holdId");
    const uploads = requireUploads(options.clientIntegrations);
    if (uploads.releaseLegalHold === undefined) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Media legal hold broker is not configured");
    }
    const context = await authenticate(options, request, requestId);
    assertPrivacyStepUpAuthority(context, "Releasing a media legal hold");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "legal hold release request body");
    assertExactKeys(body, ["reason", "authority"], "legal hold release request body");
    const reason = requestString(body.reason, "reason", 500);
    const authority = requestString(body.authority, "authority", 500);
    const legalHold = await uploads.releaseLegalHold(context, {
      assetId,
      holdId,
      reason,
      authority,
      idempotencyKey,
    });
    const sys = mediaSystemActor(context.tenantId, requestId);
    try {
      const existing = await options.runtime.getRecord<JsonObject>(sys, MEDIA_LEGAL_HOLDS_COLLECTION, holdId);
      await options.runtime.updateRecord(sys, {
        collection: MEDIA_LEGAL_HOLDS_COLLECTION,
        id: holdId,
        expectedVersion: existing.version,
        ownerActorId: existing.ownerActorId ?? context.actorId,
        data: { ...existing.data, assetId, ...legalHold },
        idempotencyKey: `b05-hold-release:${idempotencyKey}`,
      });
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND")) throw error;
    }
    await options.runtime.appendAudit(sys, {
      action: "media.legal_hold.released",
      resourceType: MEDIA_LEGAL_HOLDS_COLLECTION,
      resourceId: holdId,
      details: { assetId, releaseAuthority: authority, releasedByActorId: context.actorId },
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: { assetId, legalHold }, requestId });
    return true;
  }

  // 5. POST | GET /v1/media/assets/:assetId/deletion-receipts (B05-R04 deletion receipt API & B05-R05 failure alert queue)
  const deletionReceiptMatch = /^\/v1\/media\/assets\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})\/deletion-receipts$/.exec(path);
  if (deletionReceiptMatch?.[1] !== undefined && (method === "POST" || method === "GET")) {
    const assetId = requestIdentifier(deletionReceiptMatch[1], "assetId");
    const context = await authenticate(options, request, requestId);
    const sys = mediaSystemActor(context.tenantId, requestId);
    if (method === "GET") {
      const envelope = await options.runtime.getRecord<JsonObject>(sys, MEDIA_DELETION_RECEIPTS_COLLECTION, assetId);
      const privileged = context.roles.includes("platform_admin") || context.roles.includes("privacy_officer") || context.roles.includes("auditor");
      if (!privileged && envelope.ownerActorId !== context.actorId) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Deletion receipt was not found");
      }
      response.setHeader("cache-control", "private, no-store");
      sendJson(response, 200, { data: envelope.data, requestId });
      return true;
    }

    const uploads = requireUploads(options.clientIntegrations);
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "deletion receipt request body");
    assertExactKeys(body, ["reason"], "deletion receipt request body");
    const reason = requestString(body.reason, "reason", 500);
    const roles = new Set(context.roles);
    const privileged = roles.has("platform_admin") || roles.has("privacy_officer");
    const dataSubject = roles.has("consumer") || roles.has("guardian") || roles.has("household_admin");
    const purposeAllowed = privileged
      ? ["product_operation", "privacy_compliance", "data_deletion"].includes(context.purpose)
      : ["data_deletion", "privacy_request", "product_operation"].includes(context.purpose);
    if (context.stepUp !== true || (!privileged && !dataSubject) || !purposeAllowed) {
      throw new DomainError("AUTH_FORBIDDEN", "Verifiable media deletion requires step-up data-subject or privacy authority");
    }

    // Check across all paginated pages if an active legal hold is recorded in durable runtime
    const nowMs = options.runtime.currentTime().getTime();
    let holdCursor: string | undefined;
    for (;;) {
      const holdsPage = await options.runtime.scanRecordPage<JsonObject>(sys, {
        collection: MEDIA_LEGAL_HOLDS_COLLECTION,
        limit: 200,
        ...(holdCursor === undefined ? {} : { cursor: holdCursor }),
      });
      const activeRuntimeHold = holdsPage.records.find(
        (record) =>
          record.data.assetId === assetId &&
          record.data.releasedAt === undefined &&
          (typeof record.data.expiresAt !== "string" || Date.parse(record.data.expiresAt) > nowMs),
      );
      if (activeRuntimeHold !== undefined) {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Media asset ${assetId} is protected by active legal hold ${activeRuntimeHold.id}`,
        );
      }
      if (holdsPage.nextCursor === undefined) {
        break;
      }
      holdCursor = holdsPage.nextCursor;
    }

    let deletion: MediaDeletionProjection;
    try {
      deletion = await uploads.deleteAsset(context, {
        assetId,
        reason,
        idempotencyKey,
      });
    } catch (error) {
      if (error instanceof DomainError && error.code === "VERSION_CONFLICT") {
        throw error;
      }
      const errorCode = error instanceof DomainError ? error.code : "DEPENDENCY_UNAVAILABLE";
      await enqueueMediaLifecycleAlert(options.runtime, context.tenantId, requestId, {
        kind: "deletion_target_gap",
        assetId,
        errorCode,
        detail: error instanceof Error ? error.message : "deletion orchestration incomplete",
        raisedByActorId: context.actorId,
      });
      throw error;
    }

    const receiptBundle: JsonObject = {
      assetId,
      requestedByActorId: context.actorId,
      deletion: deletion as unknown as JsonObject,
    };
    try {
      await options.runtime.createRecord(sys, {
        collection: MEDIA_DELETION_RECEIPTS_COLLECTION,
        id: assetId,
        processingPurpose: "product_operation",
        ownerActorId: context.actorId,
        data: receiptBundle,
        idempotencyKey: `b05-del-receipt:${idempotencyKey}`,
      });
    } catch (error) {
      if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
    }
    await options.runtime.appendAudit(sys, {
      action: "media.deletion.verified",
      resourceType: MEDIA_DELETION_RECEIPTS_COLLECTION,
      resourceId: assetId,
      details: {
        deletionRequestId: deletion.deletionRequestId,
        auditId: deletion.auditId,
        classification: deletion.classification,
        targetCount: deletion.targetReceipts.length,
        policySha256: deletion.policySha256,
      },
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: receiptBundle, requestId });
    return true;
  }

  // 6. POST /v1/media/lifecycle/maintenance (B05-R05 expiry task & backup/target revalidation)
  if (method === "POST" && path === "/v1/media/lifecycle/maintenance") {
    const uploads = requireUploads(options.clientIntegrations);
    if (uploads.runLifecycleMaintenance === undefined) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Media lifecycle maintenance broker is not configured");
    }
    const context = await authenticate(options, request, requestId);
    assertMaintenanceAuthority(context, "Media lifecycle maintenance");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "lifecycle maintenance request body");
    const allowed = body.cursor === undefined ? ["limit"] : ["limit", "cursor"];
    assertExactKeys(body, allowed, "lifecycle maintenance request body");
    const limit = requestInteger(body.limit, "limit", 1, 1_000);
    const cursor = body.cursor === undefined ? undefined : requestString(body.cursor, "cursor", 32);
    const maintenance = await uploads.runLifecycleMaintenance(context, {
      limit,
      ...(cursor === undefined ? {} : { cursor }),
      idempotencyKey,
    });
    let alertId: string | null = null;
    if (maintenance.pending > 0 || maintenance.resurrectionDetected > 0) {
      alertId = await enqueueMediaLifecycleAlert(options.runtime, context.tenantId, requestId, {
        kind: "maintenance_gap",
        errorCode: maintenance.resurrectionDetected > 0 ? "RESURRECTION_DETECTED" : "DELETION_PENDING",
        detail: `maintenance observed pending=${maintenance.pending}, resurrectionDetected=${maintenance.resurrectionDetected}`,
        raisedByActorId: context.actorId,
        pendingCount: maintenance.pending + maintenance.resurrectionDetected,
      });
    }
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: { ...maintenance, alertId }, requestId });
    return true;
  }

  // 7. POST /v1/media/lifecycle/orphan-scan (B05-R05 orphan object detection & alert queue)
  if (method === "POST" && path === "/v1/media/lifecycle/orphan-scan") {
    const uploads = requireUploads(options.clientIntegrations);
    if (uploads.scanOrphans === undefined) {
      throw new DomainError("DEPENDENCY_UNAVAILABLE", "Media orphan scan broker is not configured");
    }
    const context = await authenticate(options, request, requestId);
    assertMaintenanceAuthority(context, "Media orphan scan");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "orphan scan request body");
    assertExactKeys(body, ["maximumObjects"], "orphan scan request body");
    const maximumObjects = requestInteger(body.maximumObjects, "maximumObjects", 1, 10_000);
    const scan = await uploads.scanOrphans(context, {
      maximumObjects,
      idempotencyKey,
    });
    let alertId: string | null = null;
    if (scan.orphanObjectKeys.length > 0) {
      alertId = await enqueueMediaLifecycleAlert(options.runtime, context.tenantId, requestId, {
        kind: "orphan_object_detected",
        errorCode: "ORPHAN_DETECTED",
        detail: `detected ${scan.orphanObjectKeys.length} unreferenced storage object(s)`,
        raisedByActorId: context.actorId,
        orphanCount: scan.orphanObjectKeys.length,
      });
    }
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: { ...scan, alertId }, requestId });
    return true;
  }

  // 8. GET /v1/media/lifecycle/alerts (B05-R05 manual queue inspection)
  if (method === "GET" && path === "/v1/media/lifecycle/alerts") {
    const context = await authenticate(options, request, requestId);
    assertMaintenanceAuthority(context, "Listing media deletion alerts");
    const sys = mediaSystemActor(context.tenantId, requestId);
    const page = await options.runtime.scanRecordPage<JsonObject>(sys, {
      collection: MEDIA_DELETION_ALERTS_COLLECTION,
      limit: 200,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, {
      data: {
        alerts: page.records.map((record) => record.data),
      },
      requestId,
    });
    return true;
  }

  // 9. POST /v1/media/intakes/preflight (B07-R01..R05 photo intake, per-person declaration, quality preflight & override)
  if (method === "POST" && path === "/v1/media/intakes/preflight") {
    const uploads = requireUploads(options.clientIntegrations);
    const context = await authenticate(options, request, requestId, "age_transformation");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = await readJsonBody(request, bodyLimit);
    const preflightService = new PhotoIntakePreflightService({
      runtime: options.runtime,
      capabilityRegistry: options.capabilityRegistry,
      uploads,
    });
    const result = await preflightService.executePreflight(context, body, idempotencyKey);
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: result, requestId });
    return true;
  }

  // 10. GET /v1/media/intakes/:assetId (B07 persisted preflight dossier + guidance + outcome attribution)
  const intakeDossierMatch = /^\/v1\/media\/intakes\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})$/.exec(path);
  if (intakeDossierMatch?.[1] !== undefined && intakeDossierMatch[1] !== "preflight" && method === "GET") {
    const uploads = requireUploads(options.clientIntegrations);
    const context = await authenticate(options, request, requestId, "age_transformation");
    const preflightService = new PhotoIntakePreflightService({
      runtime: options.runtime,
      capabilityRegistry: options.capabilityRegistry,
      uploads,
    });
    const result = await preflightService.getPreflightDossier(context, intakeDossierMatch[1]);
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: result, requestId });
    return true;
  }

  // 11. POST /v1/media/intakes/:assetId/outcome-binding (B07-R05 trusted workload/support outcome & refund attribution)
  const intakeOutcomeMatch = /^\/v1\/media\/intakes\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})\/outcome-binding$/.exec(path);
  if (intakeOutcomeMatch?.[1] !== undefined && method === "POST") {
    const uploads = requireUploads(options.clientIntegrations);
    const context = await authenticate(options, request, requestId, "age_transformation");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = await readJsonBody(request, bodyLimit);
    const preflightService = new PhotoIntakePreflightService({
      runtime: options.runtime,
      capabilityRegistry: options.capabilityRegistry,
      uploads,
    });
    const binding = await preflightService.bindGenerationOutcome(
      context,
      intakeOutcomeMatch[1],
      body,
      idempotencyKey,
    );
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 201, { data: binding, requestId });
    return true;
  }

  return false;
}

async function handleConsumerAcquisitionApiRequest(
  options: ApiServerOptions,
  request: IncomingMessage,
  response: ServerResponse,
  method: string,
  path: string,
  url: URL,
  requestId: string,
  bodyLimit: number,
): Promise<boolean> {
  const tenantId = options.consumerGuestTenantId;
  if (tenantId === undefined) {
    throw new DomainError("DEPENDENCY_UNAVAILABLE", "Consumer guest acquisition authority is not configured");
  }
  const shareLinkSecret = options.acquisitionShareLinkSecret;
  if (typeof shareLinkSecret !== "string" || shareLinkSecret.length < 24) {
    throw new DomainError(
      "CONFIGURATION_INVALID",
      "Consumer acquisition share-link signing secret is not configured",
    );
  }
  const service = new ConsumerGuestAcquisitionService({
    runtime: options.runtime,
    shareLinkSecret,
  });

  // 1. GET | POST /v1/consumer/acquisition/landing (B06-R01 accessible landing variants & B06-R03 share link verification)
  if (path === "/v1/consumer/acquisition/landing" && (method === "GET" || method === "POST")) {
    assertServerResolvedContext(request);
    if (method === "GET") {
      const landing = service.resolveLandingPage({
        tenantId,
        experience: url.searchParams.get("experience") ?? "future_at_80",
        ...(url.searchParams.get("accessibilityMode") === null
          ? {}
          : { accessibilityMode: url.searchParams.get("accessibilityMode") }),
        ...(url.searchParams.get("experiment") === null ? {} : { experiment: url.searchParams.get("experiment") }),
        ...(url.searchParams.get("shareToken") === null ? {} : { shareToken: url.searchParams.get("shareToken") }),
      });
      response.setHeader("cache-control", "private, no-store");
      sendJson(response, 200, { data: landing, requestId });
      return true;
    }
    const body = object(await readJsonBody(request, bodyLimit), "landing request body");
    const landing = service.resolveLandingPage({
      tenantId,
      experience: body.experience,
      accessibilityMode: body.accessibilityMode,
      experiment: body.experiment,
      customHeadline: body.customHeadline,
      weakenPrivacyDisclosure: body.weakenPrivacyDisclosure,
      shareToken: body.shareToken,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: landing, requestId });
    return true;
  }

  // 2. POST /v1/consumer/acquisition/share-links (authorized workload issues signed deep/share link)
  if (path === "/v1/consumer/acquisition/share-links" && method === "POST") {
    const issuer = await authenticate(options, request, requestId, CONSUMER_GUEST_ISSUANCE);
    if (
      issuer.tenantId !== tenantId ||
      resolveIdentityPrincipalKind(issuer) !== "service_account" ||
      !issuer.roles.includes("service_account") ||
      issuer.permissions?.includes("identity:guest:issue") !== true
    ) {
      throw new DomainError("AUTH_FORBIDDEN", "Share link issuance requires an authorized workload in the consumer tenant");
    }
    requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "share link body");
    const ttlSeconds = requestInteger(body.ttlSeconds ?? 3600, "ttlSeconds", -3600, 30 * 86_400);
    const expiresAt = new Date(options.runtime.currentTime().getTime() + ttlSeconds * 1_000).toISOString();
    const shareToken = issueSignedAcquisitionShareToken({
      secret: shareLinkSecret,
      tenantId,
      experience: body.experience as AcquisitionExperienceKind,
      source: requestIdentifier(body.source, "source"),
      creative: requestIdentifier(body.creative, "creative"),
      experiment: requestIdentifier(body.experiment ?? "control", "experiment"),
      ...(body.partner === undefined ? {} : { partner: requestIdentifier(body.partner, "partner") }),
      ...(body.referralCode === undefined ? {} : { referralCode: requestIdentifier(body.referralCode, "referralCode") }),
      expiresAt,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 201, { data: { shareToken, expiresAt }, requestId });
    return true;
  }

  // 3. POST | GET /v1/consumer/acquisition/journeys & GET /v1/consumer/acquisition/journeys/:guestActorId
  if (path === "/v1/consumer/acquisition/journeys" && method === "POST") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "guest journey start body");
    const journey = await service.startJourney(context, {
      experience: body.experience,
      accessibilityMode: body.accessibilityMode,
      attribution: body.attribution,
      shareToken: body.shareToken,
      retentionHours: body.retentionHours,
      idempotencyKey,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 201, { data: { journey }, requestId });
    return true;
  }

  if (path === "/v1/consumer/acquisition/journeys" && method === "GET") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    const journey = await service.getOwnJourney(context);
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: { journey }, requestId });
    return true;
  }

  const journeyByIdMatch = /^\/v1\/consumer\/acquisition\/journeys\/([A-Za-z0-9][A-Za-z0-9._:-]{0,255})$/.exec(path);
  if (journeyByIdMatch?.[1] !== undefined && method === "GET") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    const journey = await service.getJourneyByGuestId(context, journeyByIdMatch[1]);
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: { journey }, requestId });
    return true;
  }

  // 4. POST /v1/consumer/acquisition/disclosures (B06-R04 pre-upload mandatory disclosures)
  if (path === "/v1/consumer/acquisition/disclosures" && method === "POST") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "disclosures body");
    const journey = await service.acceptDisclosures(context, {
      illustrativeAging: body.illustrativeAging,
      aiGeneratedLabel: body.aiGeneratedLabel,
      participantAuthorization: body.participantAuthorization,
      retentionDays: body.retentionDays,
      pricingTerms: body.pricingTerms,
      refundBoundary: body.refundBoundary,
      idempotencyKey,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: { journey }, requestId });
    return true;
  }

  // 5. POST /v1/consumer/acquisition/upload-preflight (B06-R04 preflight gate + server-side milestone fallback)
  if (path === "/v1/consumer/acquisition/upload-preflight" && method === "POST") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "upload preflight body");
    const preflight = await service.preflightUploadAndCreateDraft(context, {
      draftId: body.draftId,
      templateId: body.templateId,
      targetAges: body.targetAges,
      idempotencyKey,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 201, { data: preflight, requestId });
    return true;
  }

  // 6. POST /v1/consumer/acquisition/protected-action (B06-R02 cross_device_save | payment | family_collaboration upgrade gate)
  if (path === "/v1/consumer/acquisition/protected-action" && method === "POST") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "protected action body");
    const decision = service.assertProtectedActionAllowed(context, body.action);
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: decision, requestId });
    return true;
  }

  // 7. POST /v1/consumer/acquisition/funnel-events (B06-R05 deduplicated photo-free funnel telemetry)
  if (path === "/v1/consumer/acquisition/funnel-events" && method === "POST") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "funnel event body");
    const recorded = await service.recordFunnelEvent(context, {
      eventId: body.eventId,
      name: body.name,
      occurredAt: body.occurredAt,
      properties: body.properties,
      idempotencyKey,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, recorded.deduplicated ? 200 : 201, { data: recorded, requestId });
    return true;
  }

  // 8. POST /v1/consumer/acquisition/checkpoints (B06-R05 low-bandwidth / mobile / ad-blocker recovery)
  if (path === "/v1/consumer/acquisition/checkpoints" && method === "POST") {
    const { context } = await authenticateConsumerIdentity(options, request, requestId, tenantId, "age_transformation");
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "checkpoint body");
    const journey = await service.saveRecoveryCheckpoint(context, {
      step: body.step,
      draftId: body.draftId,
      networkProfile: body.networkProfile,
      adBlockerDetected: body.adBlockerDetected,
      idempotencyKey,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, { data: { journey }, requestId });
    return true;
  }

  // 9. POST /v1/consumer/acquisition/existing-accounts (workload seeds existing email account for conflict check)
  if (path === "/v1/consumer/acquisition/existing-accounts" && method === "POST") {
    const issuer = await authenticate(options, request, requestId, CONSUMER_GUEST_ISSUANCE);
    if (
      issuer.tenantId !== tenantId ||
      resolveIdentityPrincipalKind(issuer) !== "service_account" ||
      !issuer.roles.includes("service_account") ||
      issuer.permissions?.includes("identity:guest:issue") !== true
    ) {
      throw new DomainError("AUTH_FORBIDDEN", "Account registration requires an authorized workload");
    }
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "existing account body");
    const registered = await service.registerExistingEmailAccount({
      tenantId,
      email: requestString(body.email, "email", 254),
      password: requestString(body.password, "password", 256),
      idempotencyKey,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 201, { data: registered, requestId });
    return true;
  }

  // 10. POST /v1/consumer/acquisition/upgrade (B06-R02 email-checked guest -> consumer atomic upgrade & draft merge)
  if (path === "/v1/consumer/acquisition/upgrade" && method === "POST") {
    const { context, accessToken } = await authenticateConsumerIdentity(
      options,
      request,
      requestId,
      tenantId,
      "account_upgrade",
    );
    const idempotencyKey = requireIdempotencyKey(request);
    const body = object(await readJsonBody(request, bodyLimit), "guest email upgrade body");
    assertExactKeys(body, ["email", "password"], "guest email upgrade body");
    const upgraded = await service.upgradeGuestWithEmail({
      tenantId,
      guestContext: context,
      guestAccessToken: accessToken,
      email: body.email,
      password: body.password,
      idempotencyKey,
    });
    response.setHeader("cache-control", "private, no-store");
    sendJson(response, 200, {
      data: {
        session: projectConsumerSession(upgraded.session),
        migratedRecordIds: upgraded.migratedRecordIds,
        upgradedAccountId: upgraded.upgradedAccountId,
      },
      requestId,
    });
    return true;
  }

  return false;
}

/** Call only after byte integrity, ownership and current authorization checks.
 * Streaming keeps HD previews/downloads above the serverless buffer limit usable. */
async function streamVerifiedImage(response:ServerResponse,bytes:Uint8Array):Promise<void>{
  response.flushHeaders();
  for(let offset=0;offset<bytes.byteLength;offset+=64*1024){
    if(response.destroyed)return;
    if(!response.write(bytes.subarray(offset,offset+64*1024))){
      await new Promise<void>(resolve=>{
        const done=()=>{response.off("drain",done);response.off("close",done);resolve();};
        response.once("drain",done);response.once("close",done);
      });
    }
  }
  if(!response.destroyed)response.end();
}
