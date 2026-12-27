import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B23_AI_PERSONA_DISCLOSURE_EN,
  B23_AI_PERSONA_DISCLOSURE_ZH,
  B23_APPROVED_MINOR_PILOT_TEMPLATES,
  B23_CRISIS_CATEGORIES,
  B23_CRISIS_NON_DIAGNOSTIC_DISCLAIMER_ZH,
  B23_DEFAULT_MEMORY_ENABLED,
  B23_DIALOGUE_MODES,
  B23_GENERAL_MEMORY_DEFAULT_TTL_DAYS,
  B23_GENERAL_MEMORY_MAX_TTL_DAYS,
  B23_INTERACTION_FORMATS,
  B23_MEMORY_CATEGORIES,
  B23_MEMORY_SENSITIVITY_TIERS,
  B23_PRESSURE_CATEGORIES,
  B23_SENSITIVE_MEMORY_DEFAULT_TTL_DAYS,
  B23_SENSITIVE_MEMORY_MAX_TTL_DAYS,
  B23_SESSION_LIMITS,
  B23_SUPPORTED_POLICY_VERSIONS,
} from "./b23-future-self-dialogue-engine.js";
import {
  ALLOWED_B23_PURPOSES,
  B23FutureSelfDialogueService,
} from "./b23-future-self-dialogue-service.js";

export interface B23FutureSelfDialogueHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B23HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{1,127}";

const MINOR_REVIEW_DECISION_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/minor-pilot-reviews/(${ID})/decision$`,
  "u",
);
const SESSION_ITEM_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/sessions/(${ID})$`,
  "u",
);
const SESSION_TURNS_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/sessions/(${ID})/turns$`,
  "u",
);
const SESSION_MODE_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/sessions/(${ID})/mode$`,
  "u",
);
const SESSION_DELETE_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/sessions/(${ID})/delete$`,
  "u",
);
const MEMORY_ITEM_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/memories/(${ID})$`,
  "u",
);
const MEMORY_EDIT_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/memories/(${ID})/edit$`,
  "u",
);
const MEMORY_DELETE_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/memories/(${ID})/delete$`,
  "u",
);
const CRISIS_ESCALATION_REVIEW_ROUTE = new RegExp(
  `^/v1/future-dialogue/b23/crisis-escalations/(${ID})/review$`,
  "u",
);

const B23_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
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
  if (typeof key !== "string" || key.trim().length < 4 || key.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (4..128 chars) is required for B23 future-self dialogue mutations",
    );
  }
  return key.trim();
}

function withB23Headers(extra?: Readonly<Record<string, string>>): Readonly<Record<string, string>> {
  return extra ? { ...B23_SECURITY_HEADERS, ...extra } : B23_SECURITY_HEADERS;
}

export async function handleB23FutureSelfDialogueRequest(
  input: B23FutureSelfDialogueHttpInput,
): Promise<B23HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/future-dialogue/b23" && !path.startsWith("/v1/future-dialogue/b23/")) {
    return undefined;
  }

  if (context.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B23 future-self dialogue endpoints; sign in with an authenticated account",
    );
  }

  if (!ALLOWED_B23_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${context.purpose}' is not permitted on B23 future-self dialogue endpoints`,
    );
  }

  const service = new B23FutureSelfDialogueService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy & anthropomorphic interaction safety contract metadata
  if (
    method === "GET" &&
    (path === "/v1/future-dialogue/b23" || path === "/v1/future-dialogue/b23/policy")
  ) {
    assertAllowedQueryParams(url, [], "GET /v1/future-dialogue/b23/policy");
    return Object.freeze({
      status: 200,
      headers: withB23Headers(),
      data: Object.freeze({
        batchId: "B23",
        supportedPolicyVersions: B23_SUPPORTED_POLICY_VERSIONS,
        dialogueModes: B23_DIALOGUE_MODES,
        interactionFormats: B23_INTERACTION_FORMATS,
        memoryPolicy: Object.freeze({
          defaultMemoryEnabled: B23_DEFAULT_MEMORY_ENABLED,
          categories: B23_MEMORY_CATEGORIES,
          sensitivityTiers: B23_MEMORY_SENSITIVITY_TIERS,
          generalDefaultTtlDays: B23_GENERAL_MEMORY_DEFAULT_TTL_DAYS,
          generalMaxTtlDays: B23_GENERAL_MEMORY_MAX_TTL_DAYS,
          sensitiveDefaultTtlDays: B23_SENSITIVE_MEMORY_DEFAULT_TTL_DAYS,
          sensitiveMaxTtlDays: B23_SENSITIVE_MEMORY_MAX_TTL_DAYS,
        }),
        sessionLimits: B23_SESSION_LIMITS,
        crisisCategories: B23_CRISIS_CATEGORIES,
        prohibitedPressureCategories: B23_PRESSURE_CATEGORIES,
        approvedMinorPilotTemplates: Object.values(B23_APPROVED_MINOR_PILOT_TEMPLATES).map(
          (tpl) => ({
            templateId: tpl.templateId,
            title: tpl.title,
            allowedAgeBands: tpl.allowedAgeBands,
            allowsFreeTextOpenDialogue: tpl.allowsFreeTextOpenDialogue,
            allowsLongTermMemory: tpl.allowsLongTermMemory,
            cardIds: Object.keys(tpl.cards),
          }),
        ),
        continuousAiDisclosureBannerZh: B23_AI_PERSONA_DISCLOSURE_ZH,
        continuousAiDisclosureBannerEn: B23_AI_PERSONA_DISCLOSURE_EN,
        crisisNonDiagnosticDisclaimerZh: B23_CRISIS_NON_DIAGNOSTIC_DISCLAIMER_ZH,
        invariants: Object.freeze({
          continuousAiAndFictionalPersonaDisclosureEveryTurn: true,
          noConsciousnessRealMemorySupernaturalOrHumanReplacementClaim: true,
          longTermMemoryDefaultOffWithPerItemViewEditExportDisableDelete: true,
          sensitiveMemoryShorterRetentionEnforced: true,
          exclusivityIsolationPhrasesStrictlyForbidden: true,
          noCommercialPoliticalReligiousOrFinancialPersonaPressure: true,
          crisisHandlingNonDiagnosticAndNoEmergencyAvailabilityGuarantee: true,
          crisisClassifierFailClosedWhenUnavailable: true,
          minorOpenEndedDialogueForbiddenByDefault: true,
          zeroPlaintextEnvelopeCryptoErasureEnabled: true,
        }),
      }),
    });
  }

  // 2. Crisis classifier provider health governance (503 fail-closed control plane)
  if (path === "/v1/future-dialogue/b23/classifier-health") {
    assertAllowedQueryParams(url, [], "/v1/future-dialogue/b23/classifier-health");
    if (method === "GET") {
      const health = await service.getCrisisClassifierHealth(context);
      return Object.freeze({
        status: 200,
        headers: withB23Headers(),
        data: Object.freeze({ classifierHealth: health }),
      });
    }
    if (method === "POST") {
      const idem = requireIdempotencyHeader(input.idempotencyKey);
      const body = await input.readBody();
      const res = await service.upsertCrisisClassifierHealth(context, body, idem);
      return Object.freeze({
        status: 200,
        data: res.value,
        headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
      });
    }
  }

  // 3. Minor pilot independent ethics/safety review workflow (B23-R05)
  if (method === "POST" && path === "/v1/future-dialogue/b23/minor-pilot-reviews") {
    assertAllowedQueryParams(url, [], "POST /v1/future-dialogue/b23/minor-pilot-reviews");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.submitMinorPilotIndependentReview(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  const minorRevDecisionMatch = MINOR_REVIEW_DECISION_ROUTE.exec(path);
  if (method === "POST" && minorRevDecisionMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-dialogue/b23/minor-pilot-reviews/:reviewId/decision",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.approveMinorPilotIndependentReview(
      context,
      minorRevDecisionMatch[1],
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 4. Create dialogue session
  if (method === "POST" && path === "/v1/future-dialogue/b23/sessions") {
    assertAllowedQueryParams(url, [], "POST /v1/future-dialogue/b23/sessions");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createDialogueSession(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 5. Get dialogue session + decrypted turns
  const sessMatch = SESSION_ITEM_ROUTE.exec(path);
  if (method === "GET" && sessMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/future-dialogue/b23/sessions/:sessionId");
    const data = await service.getDialogueSession(context, sessMatch[1]);
    return Object.freeze({
      status: 200,
      headers: withB23Headers(),
      data,
    });
  }

  // 6. Send dialogue turn
  const turnMatch = SESSION_TURNS_ROUTE.exec(path);
  if (method === "POST" && turnMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-dialogue/b23/sessions/:sessionId/turns",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.sendDialogueTurn(context, turnMatch[1], body, idem);
    const status =
      res.replayed || res.value.outcome === "crisis_intervention_halted" ? 200 : 201;
    return Object.freeze({
      status,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 7. One-click switch dialogue mode (standard_assistant <-> future_self_persona)
  const modeMatch = SESSION_MODE_ROUTE.exec(path);
  if (method === "POST" && modeMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-dialogue/b23/sessions/:sessionId/mode",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.switchDialogueSessionMode(context, modeMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 8. Delete & cryptographically purge dialogue session + turns
  const sessDelMatch = SESSION_DELETE_ROUTE.exec(path);
  if (method === "POST" && sessDelMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-dialogue/b23/sessions/:sessionId/delete",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.deleteDialogueSession(context, sessDelMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 9. Global memory enable/disable preference
  if (method === "POST" && path === "/v1/future-dialogue/b23/memory-preferences") {
    assertAllowedQueryParams(url, [], "POST /v1/future-dialogue/b23/memory-preferences");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.setGlobalMemoryPreference(context, body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 10. Create memory item & list memory items
  if (path === "/v1/future-dialogue/b23/memories") {
    if (method === "POST") {
      assertAllowedQueryParams(url, [], "POST /v1/future-dialogue/b23/memories");
      const idem = requireIdempotencyHeader(input.idempotencyKey);
      const body = await input.readBody();
      const res = await service.createMemoryItem(context, body, idem);
      return Object.freeze({
        status: res.replayed ? 200 : 201,
        data: res.value,
        headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
      });
    }
    if (method === "GET") {
      assertAllowedQueryParams(
        url,
        ["participantId"],
        "GET /v1/future-dialogue/b23/memories",
      );
      const participantId = url.searchParams.get("participantId");
      if (!participantId) {
        throw new DomainError("VALIDATION_FAILED", "participantId query parameter is required");
      }
      const items = await service.listMemoryItems(context, participantId);
      return Object.freeze({
        status: 200,
        headers: withB23Headers(),
        data: Object.freeze({ items, count: items.length }),
      });
    }
  }

  // 11. Export memory items bundle (must match BEFORE /memories/:memoryId!)
  if (method === "GET" && path === "/v1/future-dialogue/b23/memories/export") {
    assertAllowedQueryParams(
      url,
      ["participantId"],
      "GET /v1/future-dialogue/b23/memories/export",
    );
    const participantId = url.searchParams.get("participantId");
    if (!participantId) {
      throw new DomainError("VALIDATION_FAILED", "participantId query parameter is required");
    }
    const bundle = await service.exportMemoryItems(context, participantId);
    return Object.freeze({
      status: 200,
      headers: withB23Headers(),
      data: bundle,
    });
  }

  // 12. Get single memory item
  const memItemMatch = MEMORY_ITEM_ROUTE.exec(path);
  if (method === "GET" && memItemMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/future-dialogue/b23/memories/:memoryId");
    const item = await service.getMemoryItem(context, memItemMatch[1]);
    return Object.freeze({
      status: 200,
      headers: withB23Headers(),
      data: item,
    });
  }

  // 13. Edit single memory item (rotates DEK & destroys old DEK)
  const memEditMatch = MEMORY_EDIT_ROUTE.exec(path);
  if (method === "POST" && memEditMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-dialogue/b23/memories/:memoryId/edit",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.updateMemoryItem(context, memEditMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 14. Delete & cryptographically purge single memory item
  const memDelMatch = MEMORY_DELETE_ROUTE.exec(path);
  if (method === "POST" && memDelMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-dialogue/b23/memories/:memoryId/delete",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.deleteMemoryItem(context, memDelMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  // 15. List & review crisis escalations (human step-up safety reviewer)
  if (method === "GET" && path === "/v1/future-dialogue/b23/crisis-escalations") {
    assertAllowedQueryParams(
      url,
      ["status"],
      "GET /v1/future-dialogue/b23/crisis-escalations",
    );
    const statusParam = url.searchParams.get("status") ?? undefined;
    const escalations = await service.listCrisisEscalations(context, statusParam);
    return Object.freeze({
      status: 200,
      headers: withB23Headers(),
      data: Object.freeze({ escalations, count: escalations.length }),
    });
  }

  const escRevMatch = CRISIS_ESCALATION_REVIEW_ROUTE.exec(path);
  if (method === "POST" && escRevMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/future-dialogue/b23/crisis-escalations/:escalationId/review",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.reviewCrisisEscalation(context, escRevMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: withB23Headers({ "x-idempotency-replayed": String(res.replayed) }),
    });
  }

  throw new DomainError(
    "RESOURCE_NOT_FOUND",
    `No B23 future-self dialogue route matches ${method} ${path}`,
  );
}
