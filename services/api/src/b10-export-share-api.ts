import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B17_EMBEDDED_PROVENANCE_URN,
  B17_SYNTHETIC_LABEL_STANDARD,
} from "./b17-safety-provenance-engine.js";
import {
  B10_BRAND_WATERMARK_MODES,
  B10_CONTAINER_FORMATS,
  B10_EXPORT_FORMATS,
  B10_EXPORT_RESOLUTIONS,
  B10_IMPLICIT_WATERMARK_BAND_COUNT,
  B10_IMPLICIT_WATERMARK_QUORUM,
  B10_PLAN_POLICY_TABLE,
  B10_PLAN_TIERS,
  B10_REVOCATION_SLO_SECONDS,
  B10_SHARE_ACCESS_MODES,
  B10_SHARE_EVENT_TYPES,
  B10_SHARE_VISIBILITIES,
  B10_STATUTORY_SERVICE_PROVIDER_ID,
  B10_STATUTORY_SERVICE_PROVIDER_NAME,
  B10_SUPPORTED_POLICY_VERSIONS,
  assertB10PublicSharePayloadMinimized,
} from "./b10-export-share-engine.js";
import {
  ALLOWED_B10_PURPOSES,
  B10ExportShareService,
} from "./b10-export-share-service.js";

export interface B10AuthenticatedHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export interface B10PublicShareHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly viewerKey: string;
  readonly viewerActor: ActorContext | null;
  readonly passcode: string | null;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B10HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
const TOKEN_SEGMENT = "[A-Za-z0-9._%~-]{3,256}";

const EXPORT_ITEM_ROUTE = new RegExp(`^/v1/sharing/b10/exports/(${ID})$`, "u");
const SHARE_ITEM_ROUTE = new RegExp(`^/v1/sharing/b10/shares/(${ID})$`, "u");
const SHARE_REVOKE_ROUTE = new RegExp(`^/v1/sharing/b10/shares/(${ID})/revoke$`, "u");
const SHARE_EVENTS_OWNER_ROUTE = new RegExp(`^/v1/sharing/b10/shares/(${ID})/events$`, "u");

const PUBLIC_SHARE_VIEW_ROUTE = new RegExp(`^/v1/public/shares/b10/(${TOKEN_SEGMENT})$`, "u");
const PUBLIC_SHARE_CARD_ROUTE = new RegExp(`^/v1/public/shares/b10/(${TOKEN_SEGMENT})/card$`, "u");
const PUBLIC_SHARE_MEDIA_ROUTE = new RegExp(`^/v1/public/shares/b10/(${TOKEN_SEGMENT})/media$`, "u");
const PUBLIC_SHARE_EVENTS_ROUTE = new RegExp(`^/v1/public/shares/b10/(${TOKEN_SEGMENT})/events$`, "u");
const PUBLIC_SHARE_REPORT_ROUTE = new RegExp(`^/v1/public/shares/b10/(${TOKEN_SEGMENT})/report$`, "u");
const PUBLIC_SHORTLINK_VIEW_ROUTE = new RegExp(`^/v1/public/s/b10/(${TOKEN_SEGMENT})$`, "u");

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  for (const key of url.searchParams.keys()) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}' on ${label}`);
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..128 chars) is required for B10 export/share mutations",
    );
  }
  return key.trim();
}

function decodeTokenSegment(rawSegment: string): string {
  try {
    return decodeURIComponent(rawSegment);
  } catch {
    throw new DomainError("VALIDATION_FAILED", "Malformed URL-encoded share token segment", {
      httpStatus: 400,
    });
  }
}

function parseTokenKindParam(url: URL): "b10sh" | "b10s" {
  const kind = url.searchParams.get("kind");
  if (kind === null || kind === "b10sh") return "b10sh";
  if (kind === "b10s") return "b10s";
  throw new DomainError("VALIDATION_FAILED", "Query parameter 'kind' must be 'b10sh' or 'b10s'");
}

function buildPublicAntiCacheHeaders(robotsHeader: string): Readonly<Record<string, string>> {
  return Object.freeze({
    "cache-control": "private, no-store, must-revalidate",
    "surrogate-control": "max-age=0",
    "x-robots-tag": robotsHeader,
    "x-ltm-ai-generated": "true",
    "x-ltm-provenance-urn": B17_EMBEDDED_PROVENANCE_URN,
  });
}

export async function handleB10ExportShareAuthenticatedRequest(
  input: B10AuthenticatedHttpInput,
): Promise<B10HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/sharing/b10" && !path.startsWith("/v1/sharing/b10/")) {
    return undefined;
  }

  if (!ALLOWED_B10_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B10 export/share routes do not permit purpose '${context.purpose}'`,
    );
  }

  const service = new B10ExportShareService(runtime, {
    ...(input.now === undefined ? {} : { now: input.now }),
  });

  // 1. GET /v1/sharing/b10/policy
  if (method === "GET" && path === "/v1/sharing/b10/policy") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    if (context.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot query B10 export/share policy");
    }
    return {
      status: 200,
      data: {
        supportedPolicyVersions: B10_SUPPORTED_POLICY_VERSIONS,
        planTiers: B10_PLAN_TIERS,
        planPolicyTable: B10_PLAN_POLICY_TABLE,
        exportFormats: B10_EXPORT_FORMATS,
        containerFormats: B10_CONTAINER_FORMATS,
        resolutions: B10_EXPORT_RESOLUTIONS,
        brandWatermarkModes: B10_BRAND_WATERMARK_MODES,
        shareVisibilities: B10_SHARE_VISIBILITIES,
        defaultShareVisibility: "private",
        shareAccessModes: B10_SHARE_ACCESS_MODES,
        shareEventTypes: B10_SHARE_EVENT_TYPES,
        revocationTargetSloSeconds: B10_REVOCATION_SLO_SECONDS,
        implicitWatermarkBandCount: B10_IMPLICIT_WATERMARK_BAND_COUNT,
        implicitWatermarkQuorum: B10_IMPLICIT_WATERMARK_QUORUM,
        embeddedProvenanceUrn: B17_EMBEDDED_PROVENANCE_URN,
        syntheticLabelStandard: B17_SYNTHETIC_LABEL_STANDARD,
        statutoryServiceProviderId: B10_STATUTORY_SERVICE_PROVIDER_ID,
        statutoryServiceProviderName: B10_STATUTORY_SERVICE_PROVIDER_NAME,
        statutoryProviderIdentityImmutable: true,
        paidAiLabelRemovalAllowed: false,
      },
    };
  }

  // 2. POST /v1/sharing/b10/entitlements
  if (method === "POST" && path === "/v1/sharing/b10/entitlements") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertPlanEntitlement(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { entitlement: res.value, replayed: res.replayed },
    };
  }

  // 3. POST /v1/sharing/b10/exports
  if (method === "POST" && path === "/v1/sharing/b10/exports") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createExportPackage(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B17_EMBEDDED_PROVENANCE_URN,
        "x-ltm-trace-id": res.value.bundle.visibleOverlay.traceId,
      },
      data: { exportPackage: res.value, replayed: res.replayed },
    };
  }

  // 4. GET /v1/sharing/b10/exports/:exportId
  const exportMatch = EXPORT_ITEM_ROUTE.exec(path);
  if (method === "GET" && exportMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const exportPackage = await service.getExportPackage(context, exportMatch[1]!);
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B17_EMBEDDED_PROVENANCE_URN,
        "x-ltm-trace-id": exportPackage.bundle.visibleOverlay.traceId,
      },
      data: { exportPackage },
    };
  }

  // 5. POST /v1/sharing/b10/metadata/verify (read-only verifier, no Idempotency-Key required)
  if (method === "POST" && path === "/v1/sharing/b10/metadata/verify") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const body = await input.readBody();
    const verification = await service.verifyExportedArtifactMetadata(context, body);
    return {
      status: 200,
      data: { verification },
    };
  }

  // 6. POST /v1/sharing/b10/shares
  if (method === "POST" && path === "/v1/sharing/b10/shares") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createShareLink(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { ...res.value, replayed: res.replayed },
    };
  }

  // 7. GET /v1/sharing/b10/shares
  if (method === "GET" && path === "/v1/sharing/b10/shares") {
    assertAllowedQueryParams(url, ["subjectOwnerActorId"], `${method} ${path}`);
    const subjectOwnerParam = url.searchParams.get("subjectOwnerActorId") ?? undefined;
    const shares = await service.listSharesForOwner(context, subjectOwnerParam);
    return {
      status: 200,
      data: { shares },
    };
  }

  // 8. GET /v1/sharing/b10/shares/:shareId
  const shareItemMatch = SHARE_ITEM_ROUTE.exec(path);
  if (method === "GET" && shareItemMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const share = await service.getShareForOwner(context, shareItemMatch[1]!);
    return {
      status: 200,
      data: { share },
    };
  }

  // 9. POST /v1/sharing/b10/shares/:shareId/revoke
  const shareRevokeMatch = SHARE_REVOKE_ROUTE.exec(path);
  if (method === "POST" && shareRevokeMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.revokeShare(context, shareRevokeMatch[1]!, body, key);
    return {
      status: 200,
      headers: {
        "cache-control": "private, no-store, must-revalidate",
        "surrogate-control": "max-age=0",
      },
      data: { ...res.value, replayed: res.replayed },
    };
  }

  // 10. GET /v1/sharing/b10/shares/:shareId/events
  const shareEventsMatch = SHARE_EVENTS_OWNER_ROUTE.exec(path);
  if (method === "GET" && shareEventsMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const events = await service.listShareEventsForOwner(context, shareEventsMatch[1]!);
    return {
      status: 200,
      data: { events },
    };
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `B10 export/share route '${method} ${path}' was not found`);
}

function buildMinimizedPublicResponse(
  status: number,
  robotsHeader: string,
  data: unknown,
): B10HttpResult {
  assertB10PublicSharePayloadMinimized(data);
  return {
    status,
    headers: buildPublicAntiCacheHeaders(robotsHeader),
    data,
  };
}

export async function handleB10PublicShareRequest(
  input: B10PublicShareHttpInput,
): Promise<B10HttpResult | undefined> {
  const { method, path, url, runtime } = input;
  if (!path.startsWith("/v1/public/shares/b10/") && !path.startsWith("/v1/public/s/b10/")) {
    return undefined;
  }

  const service = new B10ExportShareService(runtime, {
    ...(input.now === undefined ? {} : { now: input.now }),
  });

  // 1. Short-link view: GET /v1/public/s/b10/:shortCode
  const shortLinkMatch = PUBLIC_SHORTLINK_VIEW_ROUTE.exec(path);
  if (method === "GET" && shortLinkMatch !== null) {
    assertAllowedQueryParams(url, ["channel", "dedupeToken"], `${method} ${path}`);
    const shortCode = decodeTokenSegment(shortLinkMatch[1]!);
    const channel = url.searchParams.get("channel") ?? "short_link";
    const dedupeToken = url.searchParams.get("dedupeToken") ?? undefined;
    const res = await service.accessPublicShareView({
      rawTokenOrShortCode: shortCode,
      tokenKind: "b10s",
      viewerKey: input.viewerKey,
      viewerActor: input.viewerActor,
      passcode: input.passcode,
      channel,
      ...(dedupeToken === undefined ? {} : { dedupeToken }),
    });
    return buildMinimizedPublicResponse(200, res.robotsHeader, { view: res.view });
  }

  // 2. Full-token view: GET /v1/public/shares/b10/:token
  const viewMatch = PUBLIC_SHARE_VIEW_ROUTE.exec(path);
  if (method === "GET" && viewMatch !== null) {
    assertAllowedQueryParams(url, ["kind", "channel", "dedupeToken"], `${method} ${path}`);
    const rawToken = decodeTokenSegment(viewMatch[1]!);
    const tokenKind = parseTokenKindParam(url);
    const channel = url.searchParams.get("channel") ?? undefined;
    const dedupeToken = url.searchParams.get("dedupeToken") ?? undefined;
    const res = await service.accessPublicShareView({
      rawTokenOrShortCode: rawToken,
      tokenKind,
      viewerKey: input.viewerKey,
      viewerActor: input.viewerActor,
      passcode: input.passcode,
      ...(channel === undefined ? {} : { channel }),
      ...(dedupeToken === undefined ? {} : { dedupeToken }),
    });
    return buildMinimizedPublicResponse(200, res.robotsHeader, { view: res.view });
  }

  // 3. Social crawler card: GET /v1/public/shares/b10/:token/card
  const cardMatch = PUBLIC_SHARE_CARD_ROUTE.exec(path);
  if (method === "GET" && cardMatch !== null) {
    assertAllowedQueryParams(url, ["kind"], `${method} ${path}`);
    const rawToken = decodeTokenSegment(cardMatch[1]!);
    const tokenKind = parseTokenKindParam(url);
    const res = await service.getPublicShareCrawlerCard({
      rawTokenOrShortCode: rawToken,
      tokenKind,
      viewerKey: input.viewerKey,
    });
    return buildMinimizedPublicResponse(200, res.robotsHeader, { card: res.card });
  }

  // 4. Time-limited signed media access: GET /v1/public/shares/b10/:token/media
  const mediaMatch = PUBLIC_SHARE_MEDIA_ROUTE.exec(path);
  if (method === "GET" && mediaMatch !== null) {
    assertAllowedQueryParams(url, ["kind", "surface", "v", "exp", "sig"], `${method} ${path}`);
    const rawToken = decodeTokenSegment(mediaMatch[1]!);
    const tokenKind = parseTokenKindParam(url);
    const surfaceRaw = url.searchParams.get("surface");
    const surface: "media" | "preview_card" =
      surfaceRaw === null || surfaceRaw === "media"
        ? "media"
        : surfaceRaw === "preview_card"
          ? "preview_card"
          : (() => {
              throw new DomainError(
                "VALIDATION_FAILED",
                "Query parameter 'surface' must be 'media' or 'preview_card'",
              );
            })();
    const res = await service.downloadSignedShareMedia({
      rawTokenOrShortCode: rawToken,
      tokenKind,
      surface,
      versionParam: url.searchParams.get("v"),
      expMsParam: url.searchParams.get("exp"),
      sigParam: url.searchParams.get("sig"),
      viewerKey: input.viewerKey,
      viewerActor: input.viewerActor,
      passcode: input.passcode,
    });
    return buildMinimizedPublicResponse(200, res.robotsHeader, { media: res });
  }

  // 5. Public viewer telemetry events (open / save / conversion): POST /v1/public/shares/b10/:token/events
  const eventsMatch = PUBLIC_SHARE_EVENTS_ROUTE.exec(path);
  if (method === "POST" && eventsMatch !== null) {
    assertAllowedQueryParams(url, ["kind"], `${method} ${path}`);
    const rawToken = decodeTokenSegment(eventsMatch[1]!);
    const tokenKind = parseTokenKindParam(url);
    const body = await input.readBody();
    const event = await service.recordPublicShareEvent({
      rawTokenOrShortCode: rawToken,
      tokenKind,
      viewerKey: input.viewerKey,
      viewerActor: input.viewerActor,
      passcode: input.passcode,
      rawBody: body,
    });
    return buildMinimizedPublicResponse(
      201,
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
      { event },
    );
  }

  // 6. Public safety/abuse report (immediate protective suspension): POST /v1/public/shares/b10/:token/report
  const reportMatch = PUBLIC_SHARE_REPORT_ROUTE.exec(path);
  if (method === "POST" && reportMatch !== null) {
    assertAllowedQueryParams(url, ["kind"], `${method} ${path}`);
    const rawToken = decodeTokenSegment(reportMatch[1]!);
    const tokenKind = parseTokenKindParam(url);
    const body = await input.readBody();
    const reportResult = await service.reportPublicShare({
      rawTokenOrShortCode: rawToken,
      tokenKind,
      viewerKey: input.viewerKey,
      viewerActor: input.viewerActor,
      passcode: input.passcode,
      rawBody: body,
    });
    return buildMinimizedPublicResponse(
      201,
      "noindex, nofollow, noarchive, noimageindex, nosnippet",
      reportResult,
    );
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `B10 public share route '${method} ${path}' was not found`);
}
