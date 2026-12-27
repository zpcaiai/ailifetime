import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B19_DECLARED_RELATIONSHIP_TYPES,
  B19_FREEZE_RESOLUTION_OUTCOMES,
  B19_FREEZE_TRIGGERS,
  B19_GRAPH_ROLES,
  B19_MINIMIZED_EVIDENCE_CLASSES,
  B19_MINIMIZED_EVIDENCE_SUMMARY_CODES,
  B19_PARTICIPANT_DECISION_KINDS,
  B19_PROJECT_STAGES,
  B19_ROLE_POLICY_TABLE,
  B19_SUPPORTED_POLICY_VERSIONS,
} from "./b19-family-graph-engine.js";
import {
  ALLOWED_B19_PURPOSES,
  B19FamilyGraphService,
} from "./b19-family-graph-service.js";

export interface B19FamilyGraphHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B19HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{1,127}";

const GRAPH_ITEM_ROUTE = new RegExp(`^/v1/family/b19/graphs/(${ID})$`, "u");
const GRAPH_MINORS_ROUTE = new RegExp(`^/v1/family/b19/graphs/(${ID})/minors$`, "u");
const GRAPH_RELATIONSHIPS_ROUTE = new RegExp(`^/v1/family/b19/graphs/(${ID})/relationships$`, "u");
const GRAPH_RELATIONSHIP_RESPOND_ROUTE = new RegExp(
  `^/v1/family/b19/graphs/(${ID})/relationships/(${ID})/respond$`,
  "u",
);
const GRAPH_INVITATIONS_ROUTE = new RegExp(`^/v1/family/b19/graphs/(${ID})/invitations$`, "u");
const GRAPH_INVITATION_REVOKE_ROUTE = new RegExp(
  `^/v1/family/b19/graphs/(${ID})/invitations/(${ID})/revoke$`,
  "u",
);
const GRAPH_INVITATION_CLAIM_ROUTE = new RegExp(
  `^/v1/family/b19/graphs/(${ID})/invitations/(${ID})/claim$`,
  "u",
);
const GRAPH_ROLE_LEASES_ROUTE = new RegExp(`^/v1/family/b19/graphs/(${ID})/role-leases$`, "u");
const GRAPH_ROLE_LEASE_REVOKE_ROUTE = new RegExp(
  `^/v1/family/b19/graphs/(${ID})/role-leases/(${ID})/revoke$`,
  "u",
);
const GRAPH_PROJECTS_ROUTE = new RegExp(`^/v1/family/b19/graphs/(${ID})/projects$`, "u");
const GRAPH_PARTICIPANT_WORKS_ROUTE = new RegExp(
  `^/v1/family/b19/graphs/(${ID})/participants/(${ID})/related-works$`,
  "u",
);
const GRAPH_FREEZES_ROUTE = new RegExp(`^/v1/family/b19/graphs/(${ID})/freezes$`, "u");
const GRAPH_FREEZE_RESOLVE_ROUTE = new RegExp(
  `^/v1/family/b19/graphs/(${ID})/freezes/(${ID})/resolve$`,
  "u",
);
const PROJECT_CONSENTS_ROUTE = new RegExp(`^/v1/family/b19/projects/(${ID})/consents$`, "u");
const PROJECT_STAGE_MATRIX_ROUTE = new RegExp(`^/v1/family/b19/projects/(${ID})/stage-matrix$`, "u");

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of url.searchParams.keys()) {
    if (!allowedSet.has(key) || url.searchParams.getAll(key).length > 1) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected or duplicate query parameter '${key}' on ${label}`);
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 4 || key.trim().length > 128) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (4..128 chars) is required for B19 family graph mutations",
    );
  }
  return key.trim();
}

export async function handleB19FamilyGraphRequest(
  input: B19FamilyGraphHttpInput,
): Promise<B19HttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/family/b19" && !path.startsWith("/v1/family/b19/")) {
    return undefined;
  }

  if (context.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B19 family graph and consent endpoints; upgrade account first",
    );
  }

  if (!ALLOWED_B19_PURPOSES.has(context.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${context.purpose}' is not permitted on B19 family graph endpoints`,
    );
  }

  const service = new B19FamilyGraphService(
    runtime,
    input.now === undefined ? {} : { now: input.now },
  );

  // 1. Policy & capability metadata
  if (method === "GET" && (path === "/v1/family/b19" || path === "/v1/family/b19/policy")) {
    assertAllowedQueryParams(url, [], "GET /v1/family/b19/policy");
    return Object.freeze({
      status: 200,
      data: Object.freeze({
        batchId: "B19",
        supportedPolicyVersions: B19_SUPPORTED_POLICY_VERSIONS,
        declaredRelationshipTypes: B19_DECLARED_RELATIONSHIP_TYPES,
        projectStages: B19_PROJECT_STAGES,
        participantDecisionKinds: B19_PARTICIPANT_DECISION_KINDS,
        graphRoles: B19_GRAPH_ROLES,
        rolePolicyTable: B19_ROLE_POLICY_TABLE,
        freezeTriggers: B19_FREEZE_TRIGGERS,
        minimizedEvidenceClasses: B19_MINIMIZED_EVIDENCE_CLASSES,
        minimizedEvidenceSummaryCodes: B19_MINIMIZED_EVIDENCE_SUMMARY_CODES,
        freezeResolutionOutcomes: B19_FREEZE_RESOLUTION_OUTCOMES,
        invariants: Object.freeze({
          noBiometricOrSurnameKinshipProof: true,
          householdAdminCannotProxyAdultConsent: true,
          rejectPreservesOtherServiceEligibility: true,
          noAdProfilingOrInsurancePricingFromRelationships: true,
        }),
      }),
    });
  }

  // 2. Verified identity binding
  if (method === "POST" && path === "/v1/family/b19/verified-identities") {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/verified-identities");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.bindVerifiedIdentity(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 3. Create family graph
  if (method === "POST" && path === "/v1/family/b19/graphs") {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createFamilyGraph(context, body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 4. Get family graph
  const graphMatch = GRAPH_ITEM_ROUTE.exec(path);
  if (method === "GET" && graphMatch !== null) {
    assertAllowedQueryParams(url, [], "GET /v1/family/b19/graphs/:graphId");
    const data = await service.getFamilyGraph(context, graphMatch[1]);
    return Object.freeze({ status: 200, data });
  }

  // 5. Register minor participant in graph
  const minorsMatch = GRAPH_MINORS_ROUTE.exec(path);
  if (method === "POST" && minorsMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/minors");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.registerMinorParticipantInGraph(context, minorsMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 6. Declare relationship edge
  const relMatch = GRAPH_RELATIONSHIPS_ROUTE.exec(path);
  if (method === "POST" && relMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/relationships");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.declareRelationshipEdge(context, relMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 7. Counterparty respond to relationship edge (confirm | reject | report_forged)
  const relRespondMatch = GRAPH_RELATIONSHIP_RESPOND_ROUTE.exec(path);
  if (method === "POST" && relRespondMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/relationships/:edgeId/respond");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.respondToRelationshipEdge(
      context,
      relRespondMatch[1],
      relRespondMatch[2],
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 8. Send participant or role invitation
  const invMatch = GRAPH_INVITATIONS_ROUTE.exec(path);
  if (method === "POST" && invMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/invitations");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.sendParticipantOrRoleInvitation(context, invMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 9. Revoke invitation
  const invRevokeMatch = GRAPH_INVITATION_REVOKE_ROUTE.exec(path);
  if (method === "POST" && invRevokeMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/invitations/:invitationId/revoke");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.revokeInvitation(context, invRevokeMatch[1], invRevokeMatch[2], body, idem);
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 10. Claim invitation
  const invClaimMatch = GRAPH_INVITATION_CLAIM_ROUTE.exec(path);
  if (method === "POST" && invClaimMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/invitations/:invitationId/claim");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.claimInvitation(
      context,
      invClaimMatch[1],
      invClaimMatch[2],
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 11. Assign independent role lease
  const leasesMatch = GRAPH_ROLE_LEASES_ROUTE.exec(path);
  if (method === "POST" && leasesMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/role-leases");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.assignRoleLease(context, leasesMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 12. Revoke independent role lease
  const leaseRevokeMatch = GRAPH_ROLE_LEASE_REVOKE_ROUTE.exec(path);
  if (method === "POST" && leaseRevokeMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/role-leases/:leaseId/revoke");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.revokeRoleLease(
      context,
      leaseRevokeMatch[1],
      leaseRevokeMatch[2],
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 13. Create family project
  const projectsMatch = GRAPH_PROJECTS_ROUTE.exec(path);
  if (method === "POST" && projectsMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/projects");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createFamilyProject(context, projectsMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 14. List participant related works
  const relatedWorksMatch = GRAPH_PARTICIPANT_WORKS_ROUTE.exec(path);
  if (method === "GET" && relatedWorksMatch !== null) {
    assertAllowedQueryParams(
      url,
      [],
      "GET /v1/family/b19/graphs/:graphId/participants/:participantId/related-works",
    );
    const works = await service.listParticipantRelatedWorks(
      context,
      relatedWorksMatch[1],
      relatedWorksMatch[2],
    );
    return Object.freeze({
      status: 200,
      data: Object.freeze({ works }),
    });
  }

  // 15. Trigger dispute / divorce / guardianship-change / member-exit freeze
  const freezesMatch = GRAPH_FREEZES_ROUTE.exec(path);
  if (method === "POST" && freezesMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/freezes");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.triggerDisputeOrLifecycleFreeze(context, freezesMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 16. Resolve dispute / lifecycle freeze with minimized evidence
  const freezeResolveMatch = GRAPH_FREEZE_RESOLVE_ROUTE.exec(path);
  if (method === "POST" && freezeResolveMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/graphs/:graphId/freezes/:freezeId/resolve");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.resolveDisputeFreeze(
      context,
      freezeResolveMatch[1],
      freezeResolveMatch[2],
      body,
      idem,
    );
    return Object.freeze({
      status: 200,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 17. Record per-person project stage consent decision (accept | reject | restrict_purposes | withdraw)
  const projConsentsMatch = PROJECT_CONSENTS_ROUTE.exec(path);
  if (method === "POST" && projConsentsMatch !== null) {
    assertAllowedQueryParams(url, [], "POST /v1/family/b19/projects/:projectId/consents");
    const idem = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordParticipantStageConsent(context, projConsentsMatch[1], body, idem);
    return Object.freeze({
      status: res.replayed ? 200 : 201,
      data: res.value,
      headers: { "x-idempotency-replayed": String(res.replayed) },
    });
  }

  // 18. Evaluate 5-stage per-person authorization matrix
  const matrixMatch = PROJECT_STAGE_MATRIX_ROUTE.exec(path);
  if (method === "GET" && matrixMatch !== null) {
    assertAllowedQueryParams(url, ["stage"], "GET /v1/family/b19/projects/:projectId/stage-matrix");
    const stage = url.searchParams.get("stage");
    if (!stage) {
      throw new DomainError("VALIDATION_FAILED", "Query parameter 'stage' is required");
    }
    const matrix = await service.evaluateProjectStageMatrix(context, matrixMatch[1], stage);
    return Object.freeze({
      status: 200,
      data: matrix,
    });
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `Unsupported B19 family graph endpoint: ${method} ${path}`);
}
