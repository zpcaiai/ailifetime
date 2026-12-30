const api = require("../../services/api");
const session = require("../../services/session");
const upload = require("../../services/upload");
const policy = require("./policy");

const PURPOSE = "spring_film";
const MAX_SPRING_SOURCE_BYTES = 10 * 1024 * 1024;
const MIN_DIMENSION = 512;
const MAX_PIXELS = 25000000;

async function preflightSource(path) {
  const [info, file] = await Promise.all([upload.imageInfo(path), upload.fileStat(path)]);
  const kind = String(info.type || "").toLowerCase();
  const contentType = kind === "jpeg" || kind === "jpg" ? "image/jpeg" : kind === "png" ? "image/png" : "";
  if (!contentType) throw new Error("SPRING_FILM_MEDIA_FORMAT_INVALID");
  if (!Number.isSafeInteger(file.size) || file.size < 1 || file.size > MAX_SPRING_SOURCE_BYTES) {
    throw new Error("SPRING_FILM_MEDIA_SIZE_INVALID");
  }
  if (!Number.isSafeInteger(info.width) || !Number.isSafeInteger(info.height) ||
      info.width < MIN_DIMENSION || info.height < MIN_DIMENSION || info.width * info.height > MAX_PIXELS) {
    throw new Error("SPRING_FILM_MEDIA_DIMENSIONS_INVALID");
  }
  const digest = await upload.fileSha256(path, file.size);
  return { path, width: info.width, height: info.height, size: file.size, contentType, digest, digestAlgorithm: "sha256" };
}

function uploadPrivateSource(file, onProgress, signal) {
  return upload.resumableUpload(file, onProgress, signal, { purpose: PURPOSE });
}

function grantConsent(sourceAssetId, consentId) {
  const active = session.requireSession();
  return api.requestForPurpose("/v1/commands", PURPOSE, {
    data: {
      command: "consent.grant",
      input: {
        id: consentId,
        participantId: active.actorId,
        grantorCapacity: "self",
        purpose: PURPOSE,
        scope: { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "spring_film", "delete"] },
        policyVersion: policy.version,
      },
    },
    headers: { "Idempotency-Key": api.idempotencyKey("spring-film-consent") },
  });
}

function quote(input) {
  return api.requestForPurpose("/v1/spring-films/quote", PURPOSE, {
    data: {
      aspect: input.aspect,
      motif: input.motif,
      imageModel: input.imageModel,
      videoModel: input.videoModel,
      includeOptionalTails: Boolean(input.includeOptionalTails),
    },
  });
}

function create(input, key) {
  if (!input || input.adultSingleConfirmed !== true) {
    return Promise.reject(new Error("ADULT_SINGLE_CONFIRMATION_REQUIRED"));
  }
  if ("tenantId" in input || "actorId" in input || "userId" in input || "price" in input) {
    return Promise.reject(new Error("CALLER_IDENTITY_OR_PRICE_OVERRIDE_FORBIDDEN"));
  }
  return api.requestForPurpose("/v1/spring-films", PURPOSE, {
    data: {
      sourceAssetId: input.sourceAssetId,
      consentId: input.consentId,
      quoteId: input.quoteId,
      maxCostMinor: input.maxCostMinor,
      greeting: input.greeting || "",
      planDigest: input.planDigest,
      adultSingleConfirmed: true,
    },
    headers: { "Idempotency-Key": key || api.idempotencyKey("spring-film-create") },
  });
}

function get(jobId) {
  return api.requestForPurpose(`/v1/spring-films/${encodeURIComponent(jobId)}`, PURPOSE, { method: "GET" });
}

function approveCast(jobId, input, key) {
  if (!Number.isSafeInteger(input?.expectedRevision) || input.expectedRevision < 1) {
    return Promise.reject(new Error("REVISION_REQUIRED"));
  }
  return api.requestForPurpose(`/v1/spring-films/${encodeURIComponent(jobId)}/approve`, PURPOSE, {
    data: { castDigest: input.castDigest, checklistConfirmed: true },
    headers: {
      "If-Match": `"${input.expectedRevision}"`,
      "Idempotency-Key": key || api.idempotencyKey("spring-film-approve"),
    },
  });
}

function retryShot(jobId, shotNumber, key) {
  return api.requestForPurpose(`/v1/spring-films/${encodeURIComponent(jobId)}/shots/${Number(shotNumber)}/retry`, PURPOSE, {
    data: {},
    headers: { "Idempotency-Key": key || api.idempotencyKey("spring-film-retry") },
  });
}

function cancel(jobId, key) {
  return api.requestForPurpose(`/v1/spring-films/${encodeURIComponent(jobId)}/cancel`, PURPOSE, {
    data: {},
    headers: { "Idempotency-Key": key || api.idempotencyKey("spring-film-cancel") },
  });
}

function delivery(jobId) {
  return api.requestForPurpose(`/v1/spring-films/${encodeURIComponent(jobId)}/delivery`, PURPOSE, { method: "GET" });
}

function remove(jobId, key) {
  return api.requestForPurpose(`/v1/spring-films/${encodeURIComponent(jobId)}`, PURPOSE, {
    method: "DELETE",
    headers: { "Idempotency-Key": key || api.idempotencyKey("spring-film-delete") },
  });
}

module.exports = {
  PURPOSE,
  MAX_SPRING_SOURCE_BYTES,
  preflightSource,
  uploadPrivateSource,
  grantConsent,
  quote,
  create,
  get,
  approveCast,
  retryShot,
  cancel,
  delivery,
  remove,
};
