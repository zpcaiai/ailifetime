import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  B17_DEFAULT_VISIBLE_AI_LABEL,
  B17_EMBEDDED_PROVENANCE_URN,
  B17_MEMORIAL_AI_RECONSTRUCTION_LABEL,
  B17_SUPPORTED_POLICY_VERSIONS,
  B17_SYNTHETIC_LABEL_STANDARD,
  DEFAULT_B17_CATEGORY_THRESHOLDS,
  type B17SigningKeyMaterial,
} from "./b17-safety-provenance-engine.js";
import { B17SafetyProvenanceService } from "./b17-safety-provenance-service.js";

export interface B17SafetyProvenanceHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
  readonly signingKey?: B17SigningKeyMaterial;
}

export type B17SafetyProvenanceHttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,119}";
const DOSSIER_ITEM_ROUTE = new RegExp(`^/v1/safety/b17/enhanced-authorizations/(${ID})$`, "u");
const CERT_ITEM_ROUTE = new RegExp(`^/v1/safety/b17/certificates/(${ID})$`, "u");
const REPORT_ITEM_ROUTE = new RegExp(`^/v1/safety/b17/reports/(${ID})$`, "u");
const REPORT_TRIAGE_ROUTE = new RegExp(`^/v1/safety/b17/reports/(${ID})/triage$`, "u");
const REPORT_APPEAL_ROUTE = new RegExp(`^/v1/safety/b17/reports/(${ID})/appeals$`, "u");
const REPORT_DECISION_ROUTE = new RegExp(`^/v1/safety/b17/reports/(${ID})/decision$`, "u");
const CIRCUIT_ITEM_ROUTE = new RegExp(`^/v1/safety/b17/circuits/(model|template|channel)/(${ID})$`, "u");
const CIRCUIT_OVERRIDE_ROUTE = new RegExp(
  `^/v1/safety/b17/circuits/(model|template|channel)/(${ID})/override$`,
  "u",
);

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  for (const key of url.searchParams.keys()) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}' on ${label}`);
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 200) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..200 chars) is required for B17 safety/provenance mutations",
    );
  }
  return key.trim();
}

export async function handleB17SafetyProvenanceRequest(
  input: B17SafetyProvenanceHttpInput,
): Promise<B17SafetyProvenanceHttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/safety/b17" && !path.startsWith("/v1/safety/b17/")) {
    return undefined;
  }

  if (context.purpose !== "age_transformation" && context.purpose !== "product_operation") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B17 safety/provenance routes require purpose 'age_transformation' or 'product_operation', received '${context.purpose}'`,
    );
  }

  const service = new B17SafetyProvenanceService(runtime, {
    ...(input.now === undefined ? {} : { clock: input.now }),
    ...(input.signingKey === undefined ? {} : { signingKey: input.signingKey }),
  });

  // 1. Policy & Labeling Metadata Contract
  if (method === "GET" && path === "/v1/safety/b17/policy") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    if (context.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot query B17 safety policy");
    }
    return {
      status: 200,
      data: {
        supportedPolicyVersions: B17_SUPPORTED_POLICY_VERSIONS,
        defaultThresholds: DEFAULT_B17_CATEGORY_THRESHOLDS,
        defaultVisibleAiLabel: B17_DEFAULT_VISIBLE_AI_LABEL,
        memorialVisibleAiLabel: B17_MEMORIAL_AI_RECONSTRUCTION_LABEL,
        embeddedProvenanceUrn: B17_EMBEDDED_PROVENANCE_URN,
        syntheticLabelStandard: B17_SYNTHETIC_LABEL_STANDARD,
        usageScope: "content_safety_moderation_only",
        paidTierSafetyBypassAllowed: false,
      },
    };
  }

  // 2. Enhanced Authorization Dossiers (B17-R02, Negative Case 1, Constraint 3)
  if (method === "POST" && path === "/v1/safety/b17/enhanced-authorizations") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const dossier = await service.approveEnhancedAuthorizationDossier(context, body, key);
    return { status: 201, data: { dossier } };
  }

  const dossierMatch = DOSSIER_ITEM_ROUTE.exec(path);
  if (method === "GET" && dossierMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const dossier = await service.getEnhancedAuthorizationDossier(context, dossierMatch[1]!);
    return { status: 200, data: { dossier } };
  }

  // 3. Preflight Moderation (B17-R01, B17-R02, B17-R05)
  if (method === "POST" && path === "/v1/safety/b17/preflight") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const preflight = await service.evaluatePreflightModeration(context, body, key);
    return { status: 200, data: { preflight } };
  }

  // 4. Post-Generation Work Certification & Provenance Verification (B17-R01..R03, R05)
  if (method === "POST" && path === "/v1/safety/b17/certificates") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const certificate = await service.certifyWorkSafetyAndProvenance(context, body, key);
    return {
      status: 201,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B17_EMBEDDED_PROVENANCE_URN,
        "x-ltm-trace-id": certificate.traceId,
      },
      data: { certificate },
    };
  }

  const certMatch = CERT_ITEM_ROUTE.exec(path);
  if (method === "GET" && certMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const projection = await service.getWorkSafetyProjection(context, certMatch[1]!);
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B17_EMBEDDED_PROVENANCE_URN,
        "x-ltm-trace-id": projection.certificate.traceId,
      },
      data: projection,
    };
  }

  if (method === "POST" && path === "/v1/safety/b17/provenance/verify") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const body = await input.readBody();
    const verification = await service.verifyWorkProvenanceIntegrity(context, body);
    return { status: 200, data: verification };
  }

  // 5. Report, Temporary Takedown, Evidence Preservation, Appeal & Two-Person Counter-Review (B17-R04)
  if (method === "POST" && path === "/v1/safety/b17/reports") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const report = await service.submitSafetyReport(context, body, key);
    return { status: 201, data: { report } };
  }

  const reportItemMatch = REPORT_ITEM_ROUTE.exec(path);
  if (method === "GET" && reportItemMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const report = await service.getSafetyReport(context, reportItemMatch[1]!);
    return { status: 200, data: { report } };
  }

  const triageMatch = REPORT_TRIAGE_ROUTE.exec(path);
  if (method === "POST" && triageMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const report = await service.triageSafetyReport(context, triageMatch[1]!, body, key);
    return { status: 200, data: { report } };
  }

  const appealMatch = REPORT_APPEAL_ROUTE.exec(path);
  if (method === "POST" && appealMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const report = await service.submitReportAppeal(context, appealMatch[1]!, body, key);
    return { status: 200, data: { report } };
  }

  const decisionMatch = REPORT_DECISION_ROUTE.exec(path);
  if (method === "POST" && decisionMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const report = await service.decideSafetyReport(context, decisionMatch[1]!, body, key);
    return { status: 200, data: { report } };
  }

  // 6. Model / Template / Channel Risk Circuit Breakers (B17-R05)
  const circuitMatch = CIRCUIT_ITEM_ROUTE.exec(path);
  if (method === "GET" && circuitMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const circuit = await service.getRiskCircuitState(context, circuitMatch[1]!, circuitMatch[2]!);
    return { status: 200, data: { circuit } };
  }

  const circuitOverrideMatch = CIRCUIT_OVERRIDE_ROUTE.exec(path);
  if (method === "POST" && circuitOverrideMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const circuit = await service.overrideRiskCircuitBreaker(
      context,
      circuitOverrideMatch[1]!,
      circuitOverrideMatch[2]!,
      body,
      key,
    );
    return { status: 200, data: { circuit } };
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `Unknown B17 safety/provenance route '${method} ${path}'`);
}
