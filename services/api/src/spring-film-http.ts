import { createHash } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { DomainError, SPRING_FILM_PURPOSE, type ActorContext } from "@ltm/core";
import type { SpringFilmScopedMediaVault } from "./spring-film-media.js";
import type { SpringFilmService } from "./spring-film.js";

function headerText(request: IncomingMessage, name: string): string | undefined {
  const raw = request.headers[name.toLowerCase()];
  if (Array.isArray(raw)) return raw[0];
  return raw;
}

function requireIdempotencyKeyHeader(request: IncomingMessage): string {
  const key = headerText(request, "idempotency-key")?.trim();
  if (!key || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/.test(key)) {
    throw new DomainError("VALIDATION_FAILED", "Idempotency-Key header is required");
  }
  return key;
}

function parseIfMatchRevision(request: IncomingMessage): number {
  const raw = headerText(request, "if-match")?.trim();
  if (!raw) {
    throw new DomainError("VALIDATION_FAILED", "If-Match header is required for cast approval");
  }
  const unquoted = raw.startsWith('"') && raw.endsWith('"') ? raw.slice(1, -1) : raw;
  const rev = Number(unquoted);
  if (!Number.isSafeInteger(rev) || rev < 1 || String(rev) !== unquoted) {
    throw new DomainError("VALIDATION_FAILED", "If-Match must contain a positive integer revision ETag");
  }
  return rev;
}

async function readBoundedJsonObject(request: IncomingMessage, maxBytes = 64 * 1024): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of request) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new DomainError("VALIDATION_FAILED", "Request body exceeds maximum size", { httpStatus: 413 });
    }
    chunks.push(buf);
  }
  if (total === 0) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new DomainError("VALIDATION_FAILED", "Request body must be valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new DomainError("VALIDATION_FAILED", "Request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

function writeJson(response: ServerResponse, statusCode: number, payload: unknown, extraHeaders: Record<string, string> = {}): void {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  response.statusCode = statusCode;
  response.setHeader("cache-control", "private, no-store");
  response.setHeader("content-type", "application/json; charset=utf-8");
  response.setHeader("content-length", String(body.byteLength));
  for (const [k, v] of Object.entries(extraHeaders)) response.setHeader(k, v);
  response.end(body);
}

/**
 * Handles all /v1/spring-films* production HTTP endpoints per contracts/implementation.md.
 * Returns true if the route matched and was handled, false otherwise.
 */
export async function handleSpringFilmHttpRoutes(input: {
  readonly method: string;
  readonly url: URL;
  readonly request: IncomingMessage;
  readonly response: ServerResponse;
  readonly requestId: string;
  readonly authenticateRequest: () => Promise<ActorContext>;
  readonly service: SpringFilmService | undefined;
  readonly vault: SpringFilmScopedMediaVault | undefined;
}): Promise<boolean> {
  const { method, url, request, response, requestId } = input;
  const path = url.pathname;
  if (!path.startsWith("/v1/spring-films")) return false;

  if (!input.service || !input.vault) {
    throw new DomainError("DEPENDENCY_UNAVAILABLE", "Spring film service is not configured on this server");
  }
  const actor = await input.authenticateRequest();
  if (actor.purpose !== SPRING_FILM_PURPOSE) {
    throw new DomainError("PURPOSE_REQUIRED", "Spring film API requires independent spring_film purpose");
  }

  // 1. POST /v1/spring-films/quote
  if (method === "POST" && path === "/v1/spring-films/quote") {
    const body = await readBoundedJsonObject(request);
    const data = input.service.quote(actor, body);
    writeJson(response, 200, { data, requestId });
    return true;
  }

  // 2. POST /v1/spring-films
  if (method === "POST" && path === "/v1/spring-films") {
    const key = requireIdempotencyKeyHeader(request);
    const body = await readBoundedJsonObject(request);
    const data = await input.service.create(actor, body, key);
    writeJson(response, 202, { data, requestId }, {
      etag: `"${data.revision}"`,
      ...(data.replayed ? { "x-idempotent-replayed": "true" } : {}),
    });
    return true;
  }

  // 3. GET / DELETE /v1/spring-films/{jobId}
  const jobMatch = /^\/v1\/spring-films\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(path);
  if (jobMatch && jobMatch[1] !== "quote") {
    const jobId = jobMatch[1]!;
    if (method === "GET") {
      const data = input.service.getStatus(actor, jobId);
      writeJson(response, 200, { data, requestId }, { etag: `"${data.revision}"` });
      return true;
    }
    if (method === "DELETE") {
      const key = requireIdempotencyKeyHeader(request);
      const data = await input.service.deleteJob(actor, jobId, key);
      writeJson(response, 200, { data, requestId });
      return true;
    }
  }

  // 4. POST /v1/spring-films/{jobId}/approve
  const approveMatch = /^\/v1\/spring-films\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/approve$/.exec(path);
  if (method === "POST" && approveMatch) {
    const key = requireIdempotencyKeyHeader(request);
    const expectedRevision = parseIfMatchRevision(request);
    const body = await readBoundedJsonObject(request);
    const keys = Object.keys(body);
    if (keys.some((k) => k !== "castDigest" && k !== "checklistConfirmed")) {
      throw new DomainError("VALIDATION_FAILED", "approve accepts only castDigest and checklistConfirmed");
    }
    const data = input.service.approveCast(
      actor,
      approveMatch[1]!,
      {
        expectedRevision,
        castDigest: String(body.castDigest ?? ""),
        checklistConfirmed: body.checklistConfirmed === true,
      },
      key,
    );
    writeJson(response, 200, { data, requestId }, { etag: `"${data.revision}"` });
    return true;
  }

  // 5. POST /v1/spring-films/{jobId}/shots/{n}/retry
  const retryMatch = /^\/v1\/spring-films\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/shots\/(\d+)\/retry$/.exec(path);
  if (method === "POST" && retryMatch) {
    const key = requireIdempotencyKeyHeader(request);
    const body = await readBoundedJsonObject(request);
    if (Object.keys(body).length > 0) {
      throw new DomainError("VALIDATION_FAILED", "shot retry accepts an empty JSON object");
    }
    const shotNo = Number(retryMatch[2]!);
    if (String(shotNo) !== retryMatch[2]) {
      throw new DomainError("VALIDATION_FAILED", "shot number must be canonical");
    }
    const data = input.service.retryShot(actor, retryMatch[1]!, shotNo, key);
    writeJson(response, 200, { data, requestId });
    return true;
  }

  // 6. POST /v1/spring-films/{jobId}/cancel
  const cancelMatch = /^\/v1\/spring-films\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/cancel$/.exec(path);
  if (method === "POST" && cancelMatch) {
    const key = requireIdempotencyKeyHeader(request);
    const body = await readBoundedJsonObject(request);
    if (Object.keys(body).length > 0) {
      throw new DomainError("VALIDATION_FAILED", "cancel accepts an empty JSON object");
    }
    const data = input.service.cancel(actor, cancelMatch[1]!, key);
    writeJson(response, 200, { data, requestId });
    return true;
  }

  // 7. POST /v1/spring-films/{jobId}/review (Human visual review gate before READY)
  const reviewMatch = /^\/v1\/spring-films\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/review$/.exec(path);
  if (method === "POST" && reviewMatch) {
    const key = requireIdempotencyKeyHeader(request);
    const body = await readBoundedJsonObject(request);
    const decision = body.decision;
    if (decision !== "approve" && decision !== "reject") {
      throw new DomainError("VALIDATION_FAILED", "review decision must be approve or reject");
    }
    const data = input.service.approveVisualReview(
      actor,
      reviewMatch[1]!,
      {
        decision,
        ...(typeof body.reason === "string" ? { reason: body.reason } : {}),
      },
      key,
    );
    writeJson(response, 200, { data, requestId });
    return true;
  }

  // 8. GET /v1/spring-films/{jobId}/delivery
  const deliveryMatch = /^\/v1\/spring-films\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/delivery$/.exec(path);
  if (method === "GET" && deliveryMatch) {
    const data = await input.service.getDelivery(actor, deliveryMatch[1]!);
    writeJson(response, 200, { data, requestId });
    return true;
  }

  // 9. GET /v1/spring-films/{jobId}/media/{assetId}?token=...
  const mediaMatch = /^\/v1\/spring-films\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/media\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(path);
  if (method === "GET" && mediaMatch) {
    const token = url.searchParams.get("token") ?? "";
    // Verify job ownership & active consent before streaming private bytes
    input.service.getStatus(actor, mediaMatch[1]!);
    const { record, bytes } = await input.vault.readWithDownloadToken(actor, token);
    if (record.jobId !== mediaMatch[1] || record.assetId !== mediaMatch[2]) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Media token does not match requested job asset");
    }
    const payload = Buffer.from(bytes);
    response.statusCode = 200;
    response.setHeader("cache-control", "private, no-store");
    response.setHeader("content-type", record.mimeType);
    response.setHeader("content-length", String(payload.byteLength));
    response.setHeader("x-ltm-media-sha256", createHash("sha256").update(payload).digest("hex"));
    response.end(payload);
    return true;
  }

  throw new DomainError("RESOURCE_NOT_FOUND", `Unknown spring-film endpoint ${method} ${path}`);
}
