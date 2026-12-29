import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  ALLOWED_B20_PURPOSES,
  B20MultiPersonScenesService,
} from "./b20-multi-person-scenes-service.js";

export interface B20MultiPersonScenesHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B20HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{1,127}";

const SCENE_ITEM_ROUTE = new RegExp(`^/v1/family-scenes/b20/scenes/(${ID})$`, "u");
const SCENE_QUALITY_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/scenes/(${ID})/quality-evaluate$`,
  "u",
);
const SCENE_REDO_SLOT_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/scenes/(${ID})/redo-slot$`,
  "u",
);
const SCENE_SHARES_ROUTE = new RegExp(`^/v1/family-scenes/b20/scenes/(${ID})/shares$`, "u");
const SCENE_PRINT_ORDERS_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/scenes/(${ID})/print-orders$`,
  "u",
);
const PRINT_ORDER_ENTER_PROD_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/print-orders/(${ID})/enter-production$`,
  "u",
);
const PRINT_ORDER_SHIP_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/print-orders/(${ID})/ship$`,
  "u",
);
const SCENE_SHOWCASE_CONSENTS_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/scenes/(${ID})/showcase-consents$`,
  "u",
);
const SCENE_SHOWCASE_SAMPLES_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/scenes/(${ID})/showcase-samples$`,
  "u",
);
const SCENE_WITHDRAW_ROUTE = new RegExp(
  `^/v1/family-scenes/b20/scenes/(${ID})/withdraw$`,
  "u",
);

const B20_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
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
  if (typeof key !== "string" || key.trim().length < 4 || key.trim().length > 200) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (4..200 chars) is required for B20 multi-person scene mutations",
    );
  }
  return key.trim();
}

function withB20Headers(
  extra?: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  return extra ? { ...B20_SECURITY_HEADERS, ...extra } : B20_SECURITY_HEADERS;
}

export async function handleB20MultiPersonScenesRequest(
  input: B20MultiPersonScenesHttpInput,
): Promise<B20HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/family-scenes/b20" && !path.startsWith("/v1/family-scenes/b20/")) {
    return undefined;
  }

  if (context.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B20 multi-person family scene endpoints",
    );
  }

  if (!ALLOWED_B20_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${context.purpose}' is not permitted on B20 multi-person family scene endpoints`,
    );
  }

  const service = new B20MultiPersonScenesService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy & multi-person quality thresholds contract
  if (
    method === "GET" &&
    (path === "/v1/family-scenes/b20" || path === "/v1/family-scenes/b20/policy")
  ) {
    assertAllowedQueryParams(url, [], "GET /v1/family-scenes/b20/policy");
    return Object.freeze({
      status: 200,
      headers: withB20Headers(),
      data: service.getPolicyDescriptor(),
    });
  }

  // 2. Register channel template (B20-R05)
  if (method === "POST" && path === "/v1/family-scenes/b20/templates") {
    assertAllowedQueryParams(url, [], "POST /v1/family-scenes/b20/templates");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.registerChannelTemplate(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 3. Create multi-person family scene (B20-R01, B20-R02, B20-R05)
  if (method === "POST" && path === "/v1/family-scenes/b20/scenes") {
    assertAllowedQueryParams(url, [], "POST /v1/family-scenes/b20/scenes");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createMultiPersonScene(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 4. Get multi-person scene
  const sceneItemMatch = SCENE_ITEM_ROUTE.exec(path);
  if (method === "GET" && sceneItemMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/family-scenes/b20/scenes/:sceneId");
    const scene = await service.getMultiPersonScene(context, sceneItemMatch[1]);
    return Object.freeze({
      status: 200,
      data: scene,
      headers: withB20Headers(),
    });
  }

  // 5. Evaluate 6-axis multi-person quality gate (B20-R03, Negative Cases 1 & 2)
  const qualityMatch = SCENE_QUALITY_ROUTE.exec(path);
  if (method === "POST" && qualityMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/family-scenes/b20/scenes/:sceneId/quality-evaluate",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.evaluateMultiPersonSceneQuality(
      context,
      qualityMatch[1],
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 6. Single-person local node redo (B20-R04)
  const redoMatch = SCENE_REDO_SLOT_ROUTE.exec(path);
  if (method === "POST" && redoMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family-scenes/b20/scenes/:sceneId/redo-slot");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.redoSingleParticipantSlot(context, redoMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 7. Create scene share
  const shareMatch = SCENE_SHARES_ROUTE.exec(path);
  if (method === "POST" && shareMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family-scenes/b20/scenes/:sceneId/shares");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createSceneShare(context, shareMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 8. Submit print production order
  const printMatch = SCENE_PRINT_ORDERS_ROUTE.exec(path);
  if (method === "POST" && printMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/family-scenes/b20/scenes/:sceneId/print-orders",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.submitPrintProductionOrder(context, printMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 9. Advance print order into physical production & ship
  const enterProdMatch = PRINT_ORDER_ENTER_PROD_ROUTE.exec(path);
  if (method === "POST" && enterProdMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/family-scenes/b20/print-orders/:orderId/enter-production",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const res = await service.markPrintOrderEnteredProduction(context, enterProdMatch[1], idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  const shipMatch = PRINT_ORDER_SHIP_ROUTE.exec(path);
  if (method === "POST" && shipMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family-scenes/b20/print-orders/:orderId/ship");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const res = await service.shipPrintProductionOrder(context, shipMatch[1], idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 10. Per-participant separate showcase authorization & channel sample publish (B20-R05)
  const showcaseConsentMatch = SCENE_SHOWCASE_CONSENTS_ROUTE.exec(path);
  if (method === "POST" && showcaseConsentMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/family-scenes/b20/scenes/:sceneId/showcase-consents",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.grantParticipantShowcaseConsent(
      context,
      showcaseConsentMatch[1],
      body,
      idem,
    );
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  const showcaseSampleMatch = SCENE_SHOWCASE_SAMPLES_ROUTE.exec(path);
  if (method === "POST" && showcaseSampleMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/family-scenes/b20/scenes/:sceneId/showcase-samples",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.publishChannelShowcaseSample(
      context,
      showcaseSampleMatch[1],
      body,
      idem,
    );
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 11. Member withdrawal & in-production print quarantine cascade (Constraint 3, Negative Case 3)
  const withdrawMatch = SCENE_WITHDRAW_ROUTE.exec(path);
  if (method === "POST" && withdrawMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family-scenes/b20/scenes/:sceneId/withdraw");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.withdrawParticipantFromScene(context, withdrawMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB20Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  throw new DomainError(
    "RESOURCE_NOT_FOUND",
    `Unsupported B20 multi-person family scenes route: ${method} ${path}`,
  );
}
