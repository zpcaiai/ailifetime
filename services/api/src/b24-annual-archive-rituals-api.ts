import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B24AnnualArchiveRitualsService,
  assertAuthenticatedB24Actor,
} from "./b24-annual-archive-rituals-service.js";
import { assertB24ClosedObjectKeys } from "./b24-annual-archive-rituals-engine.js";

export interface B24AnnualArchiveRitualsHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export interface B24PublicUnsubscribeHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly viewerKey: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B24HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";

const RITUAL_ITEM_ROUTE = new RegExp(`^/v1/rituals/b24/subscriptions/(${ID})$`, "u");
const RITUAL_CONTROLS_ROUTE = new RegExp(
  `^/v1/rituals/b24/subscriptions/(${ID})/reminder-controls$`,
  "u",
);
const RITUAL_DISPATCH_EVAL_ROUTE = new RegExp(
  `^/v1/rituals/b24/subscriptions/(${ID})/evaluate-reminder$`,
  "u",
);
const RITUAL_REFRESH_JOBS_ROUTE = new RegExp(
  `^/v1/rituals/b24/subscriptions/(${ID})/refresh-jobs$`,
  "u",
);
const RITUAL_DELIVERABLES_ROUTE = new RegExp(
  `^/v1/rituals/b24/subscriptions/(${ID})/deliverables$`,
  "u",
);
const RITUAL_SUBSCRIPTION_EXPIRY_ROUTE = new RegExp(
  `^/v1/rituals/b24/subscriptions/(${ID})/subscription-expiry$`,
  "u",
);

const B24_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, must-revalidate",
  "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
});

// Bounded per-viewer public unsubscribe probe rate limiter (prevents brute-force token probing)
const PUBLIC_UNSUB_PROBES = new Map<string, { windowStartMs: number; count: number }>();
const PUBLIC_UNSUB_WINDOW_MS = 60_000;
const PUBLIC_UNSUB_MAX_PER_MIN = 30;

function enforcePublicUnsubscribeProbeBudget(viewerKey: string, nowMs: number): void {
  if (PUBLIC_UNSUB_PROBES.size > 4096) {
    for (const [k, v] of PUBLIC_UNSUB_PROBES) {
      if (nowMs - v.windowStartMs > PUBLIC_UNSUB_WINDOW_MS) {
        PUBLIC_UNSUB_PROBES.delete(k);
      }
    }
  }
  const cur = PUBLIC_UNSUB_PROBES.get(viewerKey);
  if (!cur || nowMs - cur.windowStartMs >= PUBLIC_UNSUB_WINDOW_MS) {
    PUBLIC_UNSUB_PROBES.set(viewerKey, { windowStartMs: nowMs, count: 1 });
    return;
  }
  if (cur.count >= PUBLIC_UNSUB_MAX_PER_MIN) {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "Too many one-click unsubscribe token probes; please wait before retrying",
      { httpStatus: 429, retryable: true },
    );
  }
  cur.count += 1;
}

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
      "Idempotency-Key header (8..128 chars) is required for B24 annual archive and ritual mutations",
    );
  }
  return key.trim();
}

function withB24Headers(
  extra?: Readonly<Record<string, string>>,
): Readonly<Record<string, string>> {
  return extra ? { ...B24_SECURITY_HEADERS, ...extra } : B24_SECURITY_HEADERS;
}

export async function handleB24PublicUnsubscribeRequest(
  input: B24PublicUnsubscribeHttpInput,
): Promise<B24HttpResult | undefined> {
  if (input.path !== "/v1/public/rituals/b24/unsubscribe") {
    return undefined;
  }
  if (input.method !== "POST" && input.method !== "GET") {
    throw new DomainError("RESOURCE_NOT_FOUND", "Unsupported method on B24 public unsubscribe");
  }
  const now = input.now === undefined ? new Date() : input.now();
  enforcePublicUnsubscribeProbeBudget(input.viewerKey, now.getTime());

  assertAllowedQueryParams(input.url, ["token"], `${input.method} ${input.path}`);
  let token: unknown = input.url.searchParams.get("token");
  if (token === null && input.method === "POST") {
    const body = assertB24ClosedObjectKeys(
      await input.readBody(),
      ["token"],
      "POST /v1/public/rituals/b24/unsubscribe",
    );
    token = body.token;
  }

  const service = new B24AnnualArchiveRitualsService(
    input.runtime,
    input.now === undefined ? {} : { now: input.now },
  );
  const receipt = await service.oneClickUnsubscribeByToken(token);
  return Object.freeze({
    status: 200,
    headers: withB24Headers(),
    data: receipt,
  });
}

export async function handleB24AnnualArchiveRitualsRequest(
  input: B24AnnualArchiveRitualsHttpInput,
): Promise<B24HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/rituals/b24" && !path.startsWith("/v1/rituals/b24/")) {
    return undefined;
  }

  // Always run authentication/role/purpose verification BEFORE query/route/idempotency checks!
  assertAuthenticatedB24Actor(context, method === "GET" ? "read" : "mutate");

  const service = new B24AnnualArchiveRitualsService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy descriptor
  if (method === "GET" && (path === "/v1/rituals/b24" || path === "/v1/rituals/b24/policy")) {
    assertAllowedQueryParams(url, [], "GET /v1/rituals/b24/policy");
    return Object.freeze({
      status: 200,
      headers: withB24Headers(),
      data: service.getPolicyDescriptor(context),
    });
  }

  // 2. Ritual subscriptions: create, list, get
  if (path === "/v1/rituals/b24/subscriptions") {
    assertAllowedQueryParams(url, [], `${method} /v1/rituals/b24/subscriptions`);
    if (method === "GET") {
      const subscriptions = await service.listRitualSubscriptions(context);
      return Object.freeze({
        status: 200,
        headers: withB24Headers(),
        data: Object.freeze({ subscriptions }),
      });
    }
    if (method === "POST") {
      const idem = requireIdempotencyHeader(input.idempotencyKey);
      const body = await input.readBody();
      const res = await service.createRitualSubscription(context, body, idem);
      return Object.freeze({
        status: res.replayed ? 200 : 201,
        data: res.value,
        headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
      });
    }
  }

  const itemMatch = RITUAL_ITEM_ROUTE.exec(path);
  if (method === "GET" && itemMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/rituals/b24/subscriptions/:ritualId");
    const ritual = await service.getRitualSubscription(context, itemMatch[1]);
    return Object.freeze({
      status: 200,
      headers: withB24Headers(),
      data: ritual,
    });
  }

  // 3. Reminder controls (pause, frequency, quiet hours, member shield, anti-shame/FOMO copy)
  const controlsMatch = RITUAL_CONTROLS_ROUTE.exec(path);
  if (method === "POST" && controlsMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/rituals/b24/subscriptions/:ritualId/reminder-controls",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.updateReminderControls(context, controlsMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 4. Evaluate & dispatch reminder
  const evalMatch = RITUAL_DISPATCH_EVAL_ROUTE.exec(path);
  if (method === "POST" && evalMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/rituals/b24/subscriptions/:ritualId/evaluate-reminder",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.evaluateAndDispatchRitualReminder(context, evalMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 5. Member sensitivity mode (deceased / estranged immediate push cutoff)
  if (method === "POST" && path === "/v1/rituals/b24/member-sensitivity") {
    assertAllowedQueryParams(url, [], "POST /v1/rituals/b24/member-sensitivity");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.setMemberSensitivityMode(context, body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 6. Minor reaching legal majority & adult self-reconfirmation (Constraint 2)
  if (method === "POST" && path === "/v1/rituals/b24/majority-transitions") {
    assertAllowedQueryParams(url, [], "POST /v1/rituals/b24/majority-transitions");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordMinorMajorityTransition(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  if (method === "POST" && path === "/v1/rituals/b24/majority-transitions/reconfirm") {
    assertAllowedQueryParams(url, [], "POST /v1/rituals/b24/majority-transitions/reconfirm");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.reconfirmAdultMajorityPermissions(context, body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 7. Annual refresh job (non-medical photo/timeline comparison + cycle single-charge dedup)
  const refreshMatch = RITUAL_REFRESH_JOBS_ROUTE.exec(path);
  if (method === "POST" && refreshMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/rituals/b24/subscriptions/:ritualId/refresh-jobs");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createAnnualRefreshJob(context, refreshMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 8. Deliverables & physical gift reorder (version & participant consent inheritance)
  const delivMatch = RITUAL_DELIVERABLES_ROUTE.exec(path);
  if (method === "POST" && delivMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/rituals/b24/subscriptions/:ritualId/deliverables");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createDeliverableOrGiftReorder(context, delivMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 9. Subscription expiry paid-permanent work preservation (Constraint 3)
  const expiryMatch = RITUAL_SUBSCRIPTION_EXPIRY_ROUTE.exec(path);
  if (method === "POST" && expiryMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/rituals/b24/subscriptions/:ritualId/subscription-expiry",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.applySubscriptionExpiryState(context, expiryMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 10. Legacy contact & account closure plan (B24-R05)
  if (method === "POST" && path === "/v1/rituals/b24/legacy-closure-plan") {
    assertAllowedQueryParams(url, [], "POST /v1/rituals/b24/legacy-closure-plan");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.configureLegacyContactAndClosurePlan(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 11. Open-format BagIt + JSON-LD family archive export (B24-R05)
  if (method === "POST" && path === "/v1/rituals/b24/archive-exports") {
    assertAllowedQueryParams(url, [], "POST /v1/rituals/b24/archive-exports");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.exportOpenFormatFamilyArchive(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB24Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `B24 annual archive route not found: ${method} ${path}`);
}
