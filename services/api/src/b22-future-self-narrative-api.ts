import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B22_ARTIFACT_KINDS,
  B22_EPISTEMIC_LAYERS,
  B22_HIGH_RISK_RESOURCE_DOMAINS,
  B22_ILLUSTRATIVE_DISCLOSURE,
  B22_NARRATIVE_THEMES,
  B22_SUPPORTED_POLICY_VERSIONS,
} from "./b22-future-self-narrative-engine.js";
import {
  ALLOWED_B22_PURPOSES,
  B22FutureSelfNarrativeService,
} from "./b22-future-self-narrative-service.js";

export interface B22FutureSelfNarrativeHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B22HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{1,127}";

const PROFILE_ITEM_ROUTE = new RegExp(`^/v1/future-self/b22/profiles/(${ID})$`, "u");
const PROFILE_DELETE_ROUTE = new RegExp(
  `^/v1/future-self/b22/profiles/(${ID})/delete$`,
  "u",
);
const NARRATIVE_ITEM_ROUTE = new RegExp(`^/v1/future-self/b22/narratives/(${ID})$`, "u");
const NARRATIVE_DELETE_ROUTE = new RegExp(
  `^/v1/future-self/b22/narratives/(${ID})/delete$`,
  "u",
);
const NARRATIVE_CAPSULE_ROUTE = new RegExp(
  `^/v1/future-self/b22/narratives/(${ID})/time-capsule$`,
  "u",
);
const NARRATIVE_PRINTABLE_ROUTE = new RegExp(
  `^/v1/future-self/b22/narratives/(${ID})/printable-template$`,
  "u",
);
const NARRATIVE_ARCHIVE_B11_ROUTE = new RegExp(
  `^/v1/future-self/b22/narratives/(${ID})/archive-b11$`,
  "u",
);
const MEMORY_DELETE_ROUTE = new RegExp(
  `^/v1/future-self/b22/memories/(${ID})/delete$`,
  "u",
);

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
  if (typeof key !== "string" || key.trim().length < 4 || key.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (4..128 chars) is required for B22 future-self narrative mutations",
    );
  }
  return key.trim();
}

export async function handleB22FutureSelfNarrativeRequest(
  input: B22FutureSelfNarrativeHttpInput,
): Promise<B22HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/future-self/b22" && !path.startsWith("/v1/future-self/b22/")) {
    return undefined;
  }

  if (context.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B22 future-self narrative endpoints; sign in with an authenticated account",
    );
  }

  if (!ALLOWED_B22_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${context.purpose}' is not permitted on B22 future-self narrative endpoints`,
    );
  }

  const service = new B22FutureSelfNarrativeService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy & epistemic/safety metadata
  if (method === "GET" && (path === "/v1/future-self/b22" || path === "/v1/future-self/b22/policy")) {
    assertAllowedQueryParams(url, [], "GET /v1/future-self/b22/policy");
    return Object.freeze({
      status: 200,
      data: Object.freeze({
        batchId: "B22",
        supportedPolicyVersions: B22_SUPPORTED_POLICY_VERSIONS,
        narrativeThemes: B22_NARRATIVE_THEMES,
        epistemicLayers: B22_EPISTEMIC_LAYERS,
        artifactKinds: B22_ARTIFACT_KINDS,
        highRiskResourceDomains: B22_HIGH_RISK_RESOURCE_DOMAINS,
        illustrativeDisclosure: B22_ILLUSTRATIVE_DISCLOSURE,
        invariants: Object.freeze({
          futureSelfPersonaNeverClaimsRealExistenceOrForesight: true,
          noFearBasedInsuranceOrHealthCoercion: true,
          sensitiveGoalsNeverSharedWithFamilyOrPartnersByDefault: true,
          noPhotoBasedPersonalityHealthOrSocioeconomicInference: true,
          memorySaveAndHardDeleteUserControlled: true,
          profileAndNarrativeDeleteEndpointsAvailable: true,
          envelopeCryptoErasureEnabled: true,
        }),
      }),
    });
  }

  // 2. Upsert future-self profile (themes + skippable sensitive questions)
  if (method === "POST" && path === "/v1/future-self/b22/profiles") {
    assertAllowedQueryParams(url, [], "POST /v1/future-self/b22/profiles");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.upsertFutureSelfProfile(context, body, idem);
    const status = res.replayed || res.value.outcome === "crisis_support_handoff" ? 200 : 201;
    return Object.freeze({
      status,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 3. Get future-self profile (owner-private)
  const profMatch = PROFILE_ITEM_ROUTE.exec(path);
  if (method === "GET" && profMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/future-self/b22/profiles/:profileId");
    const data = await service.getFutureSelfProfile(context, profMatch[1]);
    return Object.freeze({ status: 200, data });
  }

  // 3b. Delete & cryptographically purge future-self profile
  const profDelMatch = PROFILE_DELETE_ROUTE.exec(path);
  if (method === "POST" && profDelMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-self/b22/profiles/:profileId/delete",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.deleteFutureSelfProfile(context, profDelMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 4. Generate 5-artifact future-self narrative bundle + sealed time-capsule
  if (method === "POST" && path === "/v1/future-self/b22/narratives") {
    assertAllowedQueryParams(url, [], "POST /v1/future-self/b22/narratives");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.generateFutureSelfNarrativeBundle(context, body, idem);
    const status = res.replayed || res.value.outcome === "crisis_support_handoff" ? 200 : 201;
    return Object.freeze({
      status,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 5. Get narrative bundle & time-capsule status
  const narMatch = NARRATIVE_ITEM_ROUTE.exec(path);
  if (method === "GET" && narMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/future-self/b22/narratives/:narrativeId");
    const data = await service.getNarrativeBundle(context, narMatch[1]);
    return Object.freeze({ status: 200, data });
  }

  // 5b. Delete & cryptographically purge narrative bundle + time-capsule
  const narDelMatch = NARRATIVE_DELETE_ROUTE.exec(path);
  if (method === "POST" && narDelMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-self/b22/narratives/:narrativeId/delete",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.deleteNarrativeBundle(context, narDelMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 6. Schedule / reschedule time-capsule unlock date
  const capMatch = NARRATIVE_CAPSULE_ROUTE.exec(path);
  if (method === "POST" && capMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-self/b22/narratives/:narrativeId/time-capsule",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.scheduleTimeCapsuleUnlock(context, capMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 7. Get printable time-capsule template
  const printMatch = NARRATIVE_PRINTABLE_ROUTE.exec(path);
  if (method === "GET" && printMatch !== null) {
    assertAllowedQueryParams(
      url,
      ["includeSensitiveGoals"],
      "GET /v1/future-self/b22/narratives/:narrativeId/printable-template",
    );
    const rawFlag = url.searchParams.get("includeSensitiveGoals");
    if (rawFlag !== null && rawFlag !== "true" && rawFlag !== "false") {
      throw new DomainError(
        "VALIDATION_FAILED",
        "includeSensitiveGoals query parameter must be 'true' or 'false'",
      );
    }
    const data = await service.getPrintableTimeCapsuleTemplate(context, printMatch[1], {
      includeSensitiveGoals: rawFlag === "true",
    });
    return Object.freeze({ status: 200, data });
  }

  // 8. Archive narrative / printable time-capsule to B11 personal or household library
  const archMatch = NARRATIVE_ARCHIVE_B11_ROUTE.exec(path);
  if (method === "POST" && archMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-self/b22/narratives/:narrativeId/archive-b11",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.archiveNarrativeToB11Library(context, archMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 9. Save user-controlled narrative memory entry
  if (method === "POST" && path === "/v1/future-self/b22/memories") {
    assertAllowedQueryParams(url, [], "POST /v1/future-self/b22/memories");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.saveNarrativeMemoryEntry(context, body, idem);
    const status = res.replayed || res.value.outcome === "crisis_support_handoff" ? 200 : 201;
    return Object.freeze({
      status,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 10. List owner's active narrative memories
  if (method === "GET" && path === "/v1/future-self/b22/memories") {
    assertAllowedQueryParams(url, ["participantId"], "GET /v1/future-self/b22/memories");
    const participantId = url.searchParams.get("participantId");
    const entries = await service.listNarrativeMemoryEntries(context, participantId);
    return Object.freeze({
      status: 200,
      data: Object.freeze({ memories: entries }),
    });
  }

  // 11. Delete & cryptographically scrub narrative memory entry
  const delMatch = MEMORY_DELETE_ROUTE.exec(path);
  if (method === "POST" && delMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-self/b22/memories/:memoryId/delete",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.deleteNarrativeMemoryEntry(context, delMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  throw new DomainError(
    "RESOURCE_NOT_FOUND",
    `Unsupported B22 future-self narrative endpoint: ${method} ${path}`,
  );
}
