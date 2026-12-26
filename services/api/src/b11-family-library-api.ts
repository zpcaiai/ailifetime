import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B11_ASSET_LAYERS,
  B11_ASSET_LIFECYCLE_STATES,
  B11_DERIVED_ITEM_KINDS,
  B11_HOUSEHOLD_ROLES,
  B11_LIFECYCLE_EVENT_KINDS,
  B11_PAID_ORDER_STATUSES,
  B11_STORAGE_PLAN_TABLE,
  B11_STORAGE_PLAN_TIERS,
  B11_SUPPORTED_POLICY_VERSIONS,
  assertB11ClosedObjectKeys,
} from "./b11-family-library-engine.js";
import {
  ALLOWED_B11_PURPOSES,
  B11FamilyLibraryService,
} from "./b11-family-library-service.js";

export interface B11FamilyLibraryHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B11HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";

const HOUSEHOLD_ITEM_ROUTE = new RegExp(`^/v1/library/b11/households/(${ID})$`, "u");
const HOUSEHOLD_INVITATIONS_ROUTE = new RegExp(`^/v1/library/b11/households/(${ID})/invitations$`, "u");
const HOUSEHOLD_INVITATION_REVOKE_ROUTE = new RegExp(
  `^/v1/library/b11/households/(${ID})/invitations/(${ID})/revoke$`,
  "u",
);
const HOUSEHOLD_INVITATION_ACCEPT_ROUTE = new RegExp(
  `^/v1/library/b11/households/(${ID})/invitations/(${ID})/accept$`,
  "u",
);
const HOUSEHOLD_LIFECYCLE_EVENTS_ROUTE = new RegExp(
  `^/v1/library/b11/households/(${ID})/lifecycle-events$`,
  "u",
);

const ASSET_GOVERNANCE_ROUTE = new RegExp(`^/v1/library/b11/assets/(${ID})/governance$`, "u");
const ASSET_DOWNLOAD_ROUTE = new RegExp(`^/v1/library/b11/assets/(${ID})/download$`, "u");
const ASSET_FAVORITE_ROUTE = new RegExp(`^/v1/library/b11/assets/(${ID})/favorite$`, "u");
const ASSET_ORDERS_ROUTE = new RegExp(`^/v1/library/b11/assets/(${ID})/orders$`, "u");
const ASSET_ARCHIVE_ROUTE = new RegExp(`^/v1/library/b11/assets/(${ID})/archive$`, "u");
const ASSET_RESTORE_ROUTE = new RegExp(`^/v1/library/b11/assets/(${ID})/restore$`, "u");
const ASSET_PURPOSE_AUTH_ROUTE = new RegExp(
  `^/v1/library/b11/assets/(${ID})/purpose-authorizations$`,
  "u",
);
const ASSET_DELETE_REQ_ROUTE = new RegExp(`^/v1/library/b11/assets/(${ID})/delete-requests$`, "u");

const CONFLICT_APPEALS_ROUTE = new RegExp(
  `^/v1/library/b11/deletion-conflicts/(${ID})/appeals$`,
  "u",
);
const CONFLICT_RESOLVE_ROUTE = new RegExp(
  `^/v1/library/b11/deletion-conflicts/(${ID})/resolve$`,
  "u",
);

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of url.searchParams.keys()) {
    if (!allowedSet.has(key) || url.searchParams.getAll(key).length > 1) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected or duplicate query parameter '${key}' on ${label}`);
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..128 chars) is required for B11 family library mutations",
    );
  }
  return key.trim();
}

function requirePlainBodyObject(raw: unknown, label: string): Record<string, unknown> {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return raw as Record<string, unknown>;
}

export async function handleB11FamilyLibraryRequest(
  input: B11FamilyLibraryHttpInput,
): Promise<B11HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/library/b11" && !path.startsWith("/v1/library/b11/")) {
    return undefined;
  }

  if (context.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B11 account and family library endpoints; upgrade account first",
    );
  }

  if (!ALLOWED_B11_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `PURPOSE_MISMATCH: B11 family library routes do not permit purpose '${context.purpose}'`,
    );
  }

  const service = new B11FamilyLibraryService(runtime, {
    ...(input.now === undefined ? {} : { now: input.now }),
  });

  // 1. GET /v1/library/b11/policy
  if (method === "GET" && path === "/v1/library/b11/policy") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    return {
      status: 200,
      data: {
        supportedPolicyVersions: B11_SUPPORTED_POLICY_VERSIONS,
        storagePlanTiers: B11_STORAGE_PLAN_TIERS,
        storagePlanTable: B11_STORAGE_PLAN_TABLE,
        assetLayers: B11_ASSET_LAYERS,
        derivedItemKinds: B11_DERIVED_ITEM_KINDS,
        assetLifecycleStates: B11_ASSET_LIFECYCLE_STATES,
        householdRoles: B11_HOUSEHOLD_ROLES,
        paidOrderStatuses: B11_PAID_ORDER_STATUSES,
        lifecycleEventKinds: B11_LIFECYCLE_EVENT_KINDS,
        implicitIdentityAutoMergeAllowed: false,
        adultProxyMarketingOrPublicShareAllowed: false,
        crossTenantDedupAllowed: false,
        silentQuotaDeletionAllowed: false,
      },
    };
  }

  // 2. POST /v1/library/b11/verified-emails
  if (method === "POST" && path === "/v1/library/b11/verified-emails") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.bindVerifiedAccountEmail(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: {
        verifiedEmail: {
          actorId: res.value.actorId,
          tenantId: res.value.tenantId,
          maskedEmailHint: res.value.maskedEmailHint,
          verifiedByActorId: res.value.verifiedByActorId,
          updatedAt: res.value.updatedAt,
        },
        replayed: res.replayed,
      },
    };
  }

  // 3. POST /v1/library/b11/storage-entitlements
  if (method === "POST" && path === "/v1/library/b11/storage-entitlements") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertStorageEntitlement(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { entitlement: res.value, replayed: res.replayed },
    };
  }

  // 4. POST /v1/library/b11/households
  if (method === "POST" && path === "/v1/library/b11/households") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createHouseholdSpace(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { household: res.value, replayed: res.replayed },
    };
  }

  // 5. GET /v1/library/b11/households/:householdId
  const householdMatch = HOUSEHOLD_ITEM_ROUTE.exec(path);
  if (method === "GET" && householdMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const household = await service.getHouseholdSpace(context, householdMatch[1]!);
    return {
      status: 200,
      data: { household },
    };
  }

  // 6. POST /v1/library/b11/households/:householdId/invitations
  const inviteSendMatch = HOUSEHOLD_INVITATIONS_ROUTE.exec(path);
  if (method === "POST" && inviteSendMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.sendHouseholdInvitation(context, inviteSendMatch[1]!, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { ...res.value, replayed: res.replayed },
    };
  }

  // 7. POST /v1/library/b11/households/:householdId/invitations/:invitationId/revoke
  const inviteRevokeMatch = HOUSEHOLD_INVITATION_REVOKE_ROUTE.exec(path);
  if (method === "POST" && inviteRevokeMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.revokeHouseholdInvitation(
      context,
      inviteRevokeMatch[1]!,
      inviteRevokeMatch[2]!,
      body,
      key,
    );
    return {
      status: 200,
      data: { invitation: res.value, replayed: res.replayed },
    };
  }

  // 8. POST /v1/library/b11/households/:householdId/invitations/:invitationId/accept
  const inviteAcceptMatch = HOUSEHOLD_INVITATION_ACCEPT_ROUTE.exec(path);
  if (method === "POST" && inviteAcceptMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.acceptHouseholdInvitation(
      context,
      inviteAcceptMatch[1]!,
      inviteAcceptMatch[2]!,
      body,
      key,
    );
    return {
      status: 200,
      data: { household: res.value, replayed: res.replayed },
    };
  }

  // 9. POST /v1/library/b11/households/:householdId/lifecycle-events
  const lifecycleMatch = HOUSEHOLD_LIFECYCLE_EVENTS_ROUTE.exec(path);
  if (method === "POST" && lifecycleMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.executeHouseholdLifecycleEvent(context, lifecycleMatch[1]!, body, key);
    return {
      status: 200,
      data: { ...res.value, replayed: res.replayed },
    };
  }

  // 10. GET /v1/library/b11/views?libraryScopeId=...
  if (method === "GET" && path === "/v1/library/b11/views") {
    assertAllowedQueryParams(url, ["libraryScopeId"], `${method} ${path}`);
    const scopeParam = url.searchParams.get("libraryScopeId") ?? undefined;
    const view = await service.getLayeredLibraryView(context, scopeParam);
    return {
      status: 200,
      data: { view },
    };
  }

  // 11. POST /v1/library/b11/person-aliases
  if (method === "POST" && path === "/v1/library/b11/person-aliases") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertPersonAlias(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { personAlias: res.value, replayed: res.replayed },
    };
  }

  // 12. POST /v1/library/b11/albums
  if (method === "POST" && path === "/v1/library/b11/albums") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertAlbum(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { album: res.value, replayed: res.replayed },
    };
  }

  // 13. POST /v1/library/b11/assets
  if (method === "POST" && path === "/v1/library/b11/assets") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.registerLibraryAsset(context, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { ...res.value, replayed: res.replayed },
    };
  }

  // 14. GET /v1/library/b11/assets/:assetId/governance
  const govMatch = ASSET_GOVERNANCE_ROUTE.exec(path);
  if (method === "GET" && govMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const governance = await service.getAssetGovernanceCard(context, govMatch[1]!);
    return {
      status: 200,
      data: { governance },
    };
  }

  // 15. GET /v1/library/b11/assets/:assetId/download?exp=...&sig=...
  const dlMatch = ASSET_DOWNLOAD_ROUTE.exec(path);
  if (method === "GET" && dlMatch !== null) {
    assertAllowedQueryParams(url, ["exp", "sig"], `${method} ${path}`);
    const download = await service.downloadSignedLibraryAsset(context, dlMatch[1]!, {
      expParam: url.searchParams.get("exp"),
      sigParam: url.searchParams.get("sig"),
    });
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": download.layer === "derived_work" ? "true" : "false",
      },
      data: { download },
    };
  }

  // 16. POST /v1/library/b11/assets/:assetId/favorite
  const favMatch = ASSET_FAVORITE_ROUTE.exec(path);
  if (method === "POST" && favMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.setAssetFavorite(context, favMatch[1]!, body, key);
    return {
      status: 200,
      data: { asset: res.value, replayed: res.replayed },
    };
  }

  // 17. POST /v1/library/b11/assets/:assetId/orders
  const ordMatch = ASSET_ORDERS_ROUTE.exec(path);
  if (method === "POST" && ordMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.bindPaidOrderToAsset(context, ordMatch[1]!, body, key);
    return {
      status: 200,
      data: { asset: res.value, replayed: res.replayed },
    };
  }

  // 18. POST /v1/library/b11/assets/:assetId/archive
  const archMatch = ASSET_ARCHIVE_ROUTE.exec(path);
  if (method === "POST" && archMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = requirePlainBodyObject(await input.readBody(), "archiveAssetBody");
    assertB11ClosedObjectKeys(body, [], "archiveAssetBody");
    const res = await service.archiveLibraryAsset(context, archMatch[1]!, key);
    return {
      status: 200,
      data: { asset: res.value, replayed: res.replayed },
    };
  }

  // 19. POST /v1/library/b11/assets/:assetId/restore
  const restMatch = ASSET_RESTORE_ROUTE.exec(path);
  if (method === "POST" && restMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = requirePlainBodyObject(await input.readBody(), "restoreAssetBody");
    assertB11ClosedObjectKeys(body, [], "restoreAssetBody");
    const res = await service.restoreLibraryAsset(context, restMatch[1]!, key);
    return {
      status: 200,
      data: { asset: res.value, replayed: res.replayed },
    };
  }

  // 20. POST /v1/library/b11/assets/:assetId/purpose-authorizations
  const purpMatch = ASSET_PURPOSE_AUTH_ROUTE.exec(path);
  if (method === "POST" && purpMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.authorizeSharedAssetPurpose(context, purpMatch[1]!, body, key);
    return {
      status: 200,
      data: { authorization: res.value, replayed: res.replayed },
    };
  }

  // 21. POST /v1/library/b11/assets/:assetId/delete-requests
  const delMatch = ASSET_DELETE_REQ_ROUTE.exec(path);
  if (method === "POST" && delMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.requestAssetDeletion(context, delMatch[1]!, body, key);
    return {
      status: res.value.conflict !== null ? 202 : 200,
      data: { ...res.value, replayed: res.replayed },
    };
  }

  // 22. POST /v1/library/b11/quota/expiry-evaluate
  if (method === "POST" && path === "/v1/library/b11/quota/expiry-evaluate") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = requirePlainBodyObject(await input.readBody(), "quotaExpiryBody");
    assertB11ClosedObjectKeys(body, ["libraryScopeId"], "quotaExpiryBody");
    const res = await service.evaluateQuotaExpiryGovernance(context, body.libraryScopeId, key);
    return {
      status: 200,
      data: { ...res.value, replayed: res.replayed },
    };
  }

  // 23. POST /v1/library/b11/deletion-conflicts/:conflictId/appeals
  const appealMatch = CONFLICT_APPEALS_ROUTE.exec(path);
  if (method === "POST" && appealMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.submitDeletionConflictAppeal(context, appealMatch[1]!, body, key);
    return {
      status: res.replayed ? 200 : 201,
      data: { conflict: res.value, replayed: res.replayed },
    };
  }

  // 24. POST /v1/library/b11/deletion-conflicts/:conflictId/resolve
  const resolveMatch = CONFLICT_RESOLVE_ROUTE.exec(path);
  if (method === "POST" && resolveMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.resolveDeletionConflict(context, resolveMatch[1]!, body, key);
    return {
      status: 200,
      data: { conflict: res.value, replayed: res.replayed },
    };
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `B11 family library route '${method} ${path}' was not found`);
}
