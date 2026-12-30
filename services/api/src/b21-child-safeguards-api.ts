import {
  DomainError,
  MINOR_PROHIBITED_PURPOSES,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B21_AGE_BANDS,
  B21_APPROVED_MINOR_TEMPLATES,
  B21_DEFAULT_CHILD_RETENTION_DAYS,
  B21_DEFAULT_TEEN_RETENTION_DAYS,
  B21_EFFECTIVE_POLICY_TIERS,
  B21_GUARDIANSHIP_STATES,
  B21_MAX_MINOR_RETENTION_DAYS,
  B21_MAX_RESTRICTED_SHARE_TTL_SECONDS,
  B21_MAX_STAFF_REVIEW_LEASE_MINUTES,
  B21_PROHIBITED_CONTENT_CATEGORIES,
  B21_ROBOTS_NOINDEX_HEADER,
  B21_SUPPORTED_POLICY_VERSIONS,
} from "./b21-child-safeguards-engine.js";
import {
  ALLOWED_B21_PURPOSES,
  B21ChildSafeguardsService,
} from "./b21-child-safeguards-service.js";

export interface B21ChildSafeguardsHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export interface B21PublicChildShareHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly viewerKey: string;
  readonly passcode: string | null;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B21HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{1,127}";

const PROJECT_GENERATIONS_ROUTE = new RegExp(
  `^/v1/child-safety/b21/projects/(${ID})/generations$`,
  "u",
);
const PROJECT_GUARDIAN_CENTER_ROUTE = new RegExp(
  `^/v1/child-safety/b21/projects/(${ID})/guardian-center$`,
  "u",
);
const PROJECT_RESTRICTED_SHARES_ROUTE = new RegExp(
  `^/v1/child-safety/b21/projects/(${ID})/restricted-shares$`,
  "u",
);
const PROJECT_REVOKE_SHARES_ROUTE = new RegExp(
  `^/v1/child-safety/b21/projects/(${ID})/revoke-shares$`,
  "u",
);
const PROJECT_DELETE_ROUTE = new RegExp(
  `^/v1/child-safety/b21/projects/(${ID})/delete$`,
  "u",
);
const PROJECT_STAFF_INSPECT_ROUTE = new RegExp(
  `^/v1/child-safety/b21/projects/(${ID})/staff-inspect$`,
  "u",
);
const ESCALATION_RESOLVE_ROUTE = new RegExp(
  `^/v1/child-safety/b21/escalations/(${ID})/resolve$`,
  "u",
);
const PUBLIC_CHILD_SHARE_ROUTE = /^\/v1\/public\/child-shares\/b21\/([^/]+)$/u;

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
      "Idempotency-Key header (4..128 chars) is required for B21 child safeguard mutations",
    );
  }
  return key.trim();
}

export async function handleB21ChildSafeguardsRequest(
  input: B21ChildSafeguardsHttpInput,
): Promise<B21HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/child-safety/b21" && !path.startsWith("/v1/child-safety/b21/")) {
    return undefined;
  }

  if (context.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B21 child safeguard endpoints",
    );
  }

  if ((MINOR_PROHIBITED_PURPOSES as readonly string[]).includes(context.purpose)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Purpose '${context.purpose}' is strictly prohibited on B21 child safeguard endpoints`,
    );
  }

  if (!ALLOWED_B21_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${context.purpose}' is not permitted on B21 child safeguard endpoints`,
    );
  }

  const service = new B21ChildSafeguardsService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy & child-safety invariant metadata
  if (method === "GET" && (path === "/v1/child-safety/b21" || path === "/v1/child-safety/b21/policy")) {
    assertAllowedQueryParams(url, [], "GET /v1/child-safety/b21/policy");
    return Object.freeze({
      status: 200,
      headers: {
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
      data: Object.freeze({
        batchId: "B21",
        supportedPolicyVersions: B21_SUPPORTED_POLICY_VERSIONS,
        ageBands: B21_AGE_BANDS,
        effectivePolicyTiers: B21_EFFECTIVE_POLICY_TIERS,
        guardianshipStates: B21_GUARDIANSHIP_STATES,
        prohibitedContentCategories: B21_PROHIBITED_CONTENT_CATEGORIES,
        approvedMinorTemplates: Object.values(B21_APPROVED_MINOR_TEMPLATES),
        retentionPolicy: Object.freeze({
          defaultChildRetentionDays: B21_DEFAULT_CHILD_RETENTION_DAYS,
          defaultTeenRetentionDays: B21_DEFAULT_TEEN_RETENTION_DAYS,
          maxMinorRetentionDays: B21_MAX_MINOR_RETENTION_DAYS,
        }),
        maxRestrictedShareTtlSeconds: B21_MAX_RESTRICTED_SHARE_TTL_SECONDS,
        maxStaffReviewLeaseMinutes: B21_MAX_STAFF_REVIEW_LEASE_MINUTES,
        robotsNoindexHeader: B21_ROBOTS_NOINDEX_HEADER,
        invariants: Object.freeze({
          uncertainAgeDefaultsToStrictMinorSafeguards: true,
          modelAgeEstimateCanSubstituteGuardianAuth: false,
          parentalConsentAllowsPublicOrCommercialSample: false,
          generalFaceModelTrainingAllowed: false,
          searchEngineIndexingAllowed: false,
          publicTemplatePlazaAllowed: false,
          targetedAdvertisingAllowed: false,
          openFutureSelfDialogueAllowed: false,
          staffReviewRequiresStepUpAndSeparationOfDuties: true,
          staffRawMediaExposureAllowed: false,
        }),
      }),
    });
  }

  // 2. Create minor safeguard project (B21-R01, B21-R02)
  if (method === "POST" && path === "/v1/child-safety/b21/projects") {
    assertAllowedQueryParams(url, [], "POST /v1/child-safety/b21/projects");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createMinorSafeguardProject(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 3. Evaluate & record minor generation against 7-category content firewall & B17 work cert (B21-R03)
  const genMatch = PROJECT_GENERATIONS_ROUTE.exec(path);
  if (method === "POST" && genMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/child-safety/b21/projects/:projectId/generations",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.evaluateAndRecordMinorGeneration(context, genMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 4. Guardian Center overview (B21-R04)
  const gcMatch = PROJECT_GUARDIAN_CENTER_ROUTE.exec(path);
  if (method === "GET" && gcMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "GET /v1/child-safety/b21/projects/:projectId/guardian-center",
    );
    const data = await service.getGuardianCenterOverview(context, gcMatch[1]);
    return Object.freeze({
      status: 200,
      data,
      headers: { "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER },
    });
  }

  // 5. Create restricted family share link (B21-R02, B21-R04, Constraint 2)
  const shMatch = PROJECT_RESTRICTED_SHARES_ROUTE.exec(path);
  if (method === "POST" && shMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/child-safety/b21/projects/:projectId/restricted-shares",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createRestrictedMinorShare(context, shMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 6. One-click revoke all restricted & B10 shares for minor project (B21-R04, Negative Case 2)
  const revMatch = PROJECT_REVOKE_SHARES_ROUTE.exec(path);
  if (method === "POST" && revMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/child-safety/b21/projects/:projectId/revoke-shares",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.revokeAllMinorSharesOneClick(context, revMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 7. Guardian initiate minor project deletion (B21-R04, Negative Case 2)
  const delMatch = PROJECT_DELETE_ROUTE.exec(path);
  if (method === "POST" && delMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/child-safety/b21/projects/:projectId/delete");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.initiateGuardianMinorDeletion(context, delMatch[1], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 8. Step-up + SoD lease-bound staff metadata-only inspection (B21-R05)
  const staffMatch = PROJECT_STAFF_INSPECT_ROUTE.exec(path);
  if (method === "GET" && staffMatch !== null) {
    assertAllowedQueryParams(
      url,
      ["leaseId"],
      "GET /v1/child-safety/b21/projects/:projectId/staff-inspect",
    );
    const leaseId = url.searchParams.get("leaseId");
    if (!leaseId) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "leaseId query parameter is required for B21 staff metadata inspection",
      );
    }
    const data = await service.inspectMinorProjectAsStaff(context, staffMatch[1], leaseId);
    return Object.freeze({
      status: 200,
      data,
      headers: { "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER },
    });
  }

  // 9. Create manual child-safety moderation escalation (B21-R05)
  if (method === "POST" && path === "/v1/child-safety/b21/escalations") {
    assertAllowedQueryParams(url, [], "POST /v1/child-safety/b21/escalations");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createManualChildSafetyEscalation(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 10. Resolve child-safety moderation escalation (B21-R05)
  const escResolveMatch = ESCALATION_RESOLVE_ROUTE.exec(path);
  if (method === "POST" && escResolveMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/child-safety/b21/escalations/:escalationId/resolve",
    );
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.resolveChildSafetyEscalation(
      context,
      escResolveMatch[1],
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 11. Issue time-bounded step-up SoD staff review lease (B21-R05)
  if (method === "POST" && path === "/v1/child-safety/b21/staff-leases") {
    assertAllowedQueryParams(url, [], "POST /v1/child-safety/b21/staff-leases");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.issueStaffReviewAccessLease(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 12. Run executable child-safety red-team suite (B21-R05)
  if (method === "POST" && path === "/v1/child-safety/b21/redteam/runs") {
    assertAllowedQueryParams(url, [], "POST /v1/child-safety/b21/redteam/runs");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.runChildSafetyRedTeamSuite(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  // 13. Generate annual / high-frequency child-safety compliance audit report (B21-R05)
  if (method === "POST" && path === "/v1/child-safety/b21/compliance-audits") {
    assertAllowedQueryParams(url, [], "POST /v1/child-safety/b21/compliance-audits");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.generateChildSafetyComplianceAuditReport(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: {
        "x-idempotency-replayed": String(res.replayed),
        "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
      },
    });
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `B21 child-safeguards route '${method} ${path}' not found`);
}

export async function handleB21PublicChildShareRequest(
  input: B21PublicChildShareHttpInput,
): Promise<B21HttpResult | undefined> {
  const { method, path, url, runtime } = input;
  if (!path.startsWith("/v1/public/child-shares/b21/")) {
    return undefined;
  }

  const match = PUBLIC_CHILD_SHARE_ROUTE.exec(path);
  if (method !== "GET" || match === null) {
    throw new DomainError(
      "RESOURCE_NOT_FOUND",
      `B21 public restricted child share route '${method} ${path}' not found`,
    );
  }

  assertAllowedQueryParams(url, [], "GET /v1/public/child-shares/b21/:token");

  let decodedToken: string;
  try {
    decodedToken = decodeURIComponent(match[1]!);
  } catch {
    throw new DomainError("VALIDATION_FAILED", "Malformed URL-encoded B21 restricted share token");
  }

  const service = new B21ChildSafeguardsService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  const data = await service.redeemRestrictedMinorShareToken(decodedToken, {
    passcode: input.passcode,
    viewerKey: input.viewerKey,
  });

  return Object.freeze({
    status: 200,
    data,
    headers: {
      "cache-control": "private, no-store, must-revalidate",
      "surrogate-control": "max-age=0",
      "x-robots-tag": B21_ROBOTS_NOINDEX_HEADER,
    },
  });
}
