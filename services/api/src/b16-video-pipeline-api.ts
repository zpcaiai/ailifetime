import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import { B16VideoAudioCaptionPipelineService } from "./b16-video-pipeline-service.js";
import {
  B16_DERIVATIVE_PROFILES,
  B16_DERIVATIVE_PROFILE_SPECS,
  B16_EMBEDDED_C2PA_GENERATOR,
  B16_VISIBLE_AI_DISCLOSURE,
} from "./b16-video-render-graph.js";

export interface B16VideoPipelineHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B16VideoPipelineHttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,119}";
const LICENSE_ITEM_ROUTE = new RegExp(`^/v1/media/b16/licenses/(${ID})$`, "u");
const RENDER_JOB_ITEM_ROUTE = new RegExp(`^/v1/media/b16/render-jobs/(${ID})$`, "u");
const RENDER_JOB_EXEC_ROUTE = new RegExp(`^/v1/media/b16/render-jobs/(${ID})/execute$`, "u");
const RENDER_JOB_MANIFEST_ROUTE = new RegExp(`^/v1/media/b16/render-jobs/(${ID})/audio-caption-manifest$`, "u");
const RENDER_JOB_DERIVATIVE_ROUTE = new RegExp(
  `^/v1/media/b16/render-jobs/(${ID})/derivatives/([A-Za-z0-9_-]{1,64})$`,
  "u",
);
const PRINT_QR_VERIFY_ROUTE = new RegExp(`^/v1/media/b16/print-qr/(${ID})$`, "u");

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
      "Idempotency-Key header (8..200 chars) is required for B16 video pipeline mutations",
    );
  }
  return key.trim();
}

export async function handleB16VideoPipelineRequest(
  input: B16VideoPipelineHttpInput,
): Promise<B16VideoPipelineHttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/media/b16" && !path.startsWith("/v1/media/b16/")) {
    return undefined;
  }

  if (context.purpose !== "age_transformation") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B16 video pipeline routes require purpose 'age_transformation', received '${context.purpose}'`,
    );
  }

  const service = new B16VideoAudioCaptionPipelineService(runtime, input.now);

  // ---- 1. Transcode profiles contract (B16-R04, Constraint 3) --------------------------------------------
  if (method === "GET" && path === "/v1/media/b16/transcode-profiles") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    if (context.identityKind === "anonymous_guest") {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guests cannot query B16 transcode profiles");
    }
    return {
      status: 200,
      data: {
        profileIds: B16_DERIVATIVE_PROFILES,
        profiles: B16_DERIVATIVE_PROFILE_SPECS,
        visibleAiDisclosure: B16_VISIBLE_AI_DISCLOSURE,
        embeddedProvenanceUrn: B16_EMBEDDED_C2PA_GENERATOR,
      },
    };
  }

  // ---- 2. Licensed audio/music asset rights catalog (B16-R03, B16-R05, Negative Case 2) ------------------
  if (method === "POST" && path === "/v1/media/b16/licenses") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const license = await service.registerLicensedAsset(context, body, key);
    return { status: 201, data: { license } };
  }

  const licenseMatch = LICENSE_ITEM_ROUTE.exec(path);
  if (method === "GET" && licenseMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const license = await service.getLicensedAsset(context, licenseMatch[1]!);
    return { status: 200, data: { license } };
  }

  // ---- 3. Render job creation, stage execution/retry, projection & manifest (B16-R01..R05) --------------
  if (method === "POST" && path === "/v1/media/b16/render-jobs") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const job = await service.createRenderJob(context, body, key);
    return {
      status: 201,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B16_EMBEDDED_C2PA_GENERATOR,
      },
      data: { job },
    };
  }

  const jobItemMatch = RENDER_JOB_ITEM_ROUTE.exec(path);
  if (method === "GET" && jobItemMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const projection = await service.getRenderJobProjection(context, jobItemMatch[1]!);
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B16_EMBEDDED_C2PA_GENERATOR,
      },
      data: projection,
    };
  }

  const execMatch = RENDER_JOB_EXEC_ROUTE.exec(path);
  if (method === "POST" && execMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const execution = await service.executeOrRetryStages(context, execMatch[1]!, body, key);
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B16_EMBEDDED_C2PA_GENERATOR,
      },
      data: execution,
    };
  }

  const manifestMatch = RENDER_JOB_MANIFEST_ROUTE.exec(path);
  if (method === "GET" && manifestMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const projection = await service.getRenderJobProjection(context, manifestMatch[1]!);
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B16_EMBEDDED_C2PA_GENERATOR,
      },
      data: {
        renderId: projection.job.renderId,
        projectId: projection.job.projectId,
        sourceAssetId: projection.job.sourceAssetId,
        containsMinor: projection.job.containsMinor,
        audioCaptionManifest: projection.job.audioCaptionManifest,
      },
    };
  }

  // ---- 4. Derivative profiles & Print QR verification (B16-R04, Constraint 3) ----------------------------
  const derivMatch = RENDER_JOB_DERIVATIVE_ROUTE.exec(path);
  if (method === "GET" && derivMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const derivative = await service.getDerivativeArtifact(context, derivMatch[1]!, derivMatch[2]!);
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": derivative.embeddedProvenanceUrn,
        "x-ltm-master-sha256": derivative.masterSha256,
        "x-ltm-derivative-sha256": derivative.derivativeSha256,
      },
      data: { derivative },
    };
  }

  const qrMatch = PRINT_QR_VERIFY_ROUTE.exec(path);
  if (method === "GET" && qrMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const qrVerification = await service.verifyPrintQrCard(context, qrMatch[1]!);
    return {
      status: 200,
      headers: {
        "x-ltm-ai-generated": "true",
        "x-ltm-provenance-urn": B16_EMBEDDED_C2PA_GENERATOR,
      },
      data: { qrVerification },
    };
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `B16 video pipeline route '${method} ${path}' was not found`);
}
