import {
  B47DomainError,
  type B47ArtifactManifest,
  type B47CiGateResult,
  type B47DependencyDigestCheck,
  type B47IacResourceState,
  type B47MigrationGateInput,
  type B47RolloutEvaluationInput,
} from "./b47-cicd-iac-rollback-engine.js";
import type { B47CicdIacRollbackService } from "./b47-cicd-iac-rollback-service.js";

export interface B47HttpInput {
  readonly method: string;
  readonly path: string;
  readonly tenantId: string;
  readonly actorId: string;
  readonly readBody: () => Promise<Record<string, unknown>>;
  readonly service: B47CicdIacRollbackService;
}

export interface B47HttpResult {
  readonly status: number;
  readonly data: unknown;
  readonly headers: Readonly<Record<string, string>>;
}

const B47_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, must-revalidate",
  "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
});

const ID_RE = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
const RELEASE_GET_RE = new RegExp(`^/v1/operations/b47/releases/(${ID_RE})$`, "u");
const RELEASE_ROLLOUT_RE = new RegExp(`^/v1/operations/b47/releases/(${ID_RE})/rollout$`, "u");

function respond(status: number, data: unknown): B47HttpResult {
  return Object.freeze({ status, data, headers: B47_SECURITY_HEADERS });
}

export async function handleB47CicdIacRollbackRequest(
  input: B47HttpInput,
): Promise<B47HttpResult | undefined> {
  const { method, path, tenantId, actorId, service } = input;
  if (path !== "/v1/operations/b47" && !path.startsWith("/v1/operations/b47/")) {
    return undefined;
  }

  try {
    if (!tenantId || !actorId) {
      throw new B47DomainError("B47_AUTH_REQUIRED", "Authenticated tenantId and actorId are required.", 401);
    }

    if (method === "POST" && path === "/v1/operations/b47/releases") {
      const body = await input.readBody();
      const result = await service.registerReleaseCandidate({
        tenantId,
        releaseId: String(body.releaseId ?? ""),
        manifest: body.manifest as B47ArtifactManifest,
        gates: (body.gates as B47CiGateResult[]) ?? [],
        dependencies: (body.dependencies as B47DependencyDigestCheck[]) ?? [],
      });
      return respond(201, result);
    }

    if (method === "POST" && path === "/v1/operations/b47/iac/check") {
      const body = await input.readBody();
      const result = await service.checkIacCompliance(
        (body.resources as B47IacResourceState[]) ?? [],
      );
      return respond(result.compliant ? 200 : 422, result);
    }

    if (method === "POST" && path === "/v1/operations/b47/migrations/check") {
      const body = await input.readBody();
      const result = await service.recordMigrationGateCheck(
        tenantId,
        body as unknown as B47MigrationGateInput,
      );
      return respond(result.allowed ? 200 : 422, result);
    }

    const rolloutMatch = RELEASE_ROLLOUT_RE.exec(path);
    if (method === "POST" && rolloutMatch) {
      const body = await input.readBody();
      const result = await service.executeRolloutTransition({
        tenantId,
        releaseId: rolloutMatch[1]!,
        manifest: body.manifest as B47ArtifactManifest,
        rolloutInput: body.rolloutInput as Omit<B47RolloutEvaluationInput, "currentStage">,
      });
      return respond(200, result);
    }

    const getMatch = RELEASE_GET_RE.exec(path);
    if (method === "GET" && getMatch) {
      const release = await service.getRelease(tenantId, getMatch[1]!);
      if (!release) {
        return respond(404, { code: "B47_RELEASE_NOT_FOUND", message: "Release not found." });
      }
      return respond(200, { release });
    }

    return respond(404, { code: "B47_NOT_FOUND", message: `Unknown B47 endpoint: ${method} ${path}` });
  } catch (err) {
    if (err instanceof B47DomainError) {
      return respond(err.httpStatus, { code: err.code, message: err.message });
    }
    throw err;
  }
}
