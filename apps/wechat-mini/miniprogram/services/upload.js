const api = require("./api");
const { createSha256 } = require("./sha256");

// Five MiB is the minimum non-final multipart part size used by production object stores.
const CHUNK_BYTES = 5 * 1024 * 1024;
// Stay below the default serverless ingress ceiling. All native-client uploads
// fit one final S3 part; the server's non-final multipart minimum stays intact.
const MAX_BYTES = 4 * 1024 * 1024;
const NATIVE_READ_TIMEOUT_MS = 30_000;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const SHA256 = /^[a-f0-9]{64}$/;

async function preflight(path) {
  const [info, file] = await Promise.all([imageInfo(path), fileStat(path)]);
  if (!new Set(["jpeg", "jpg"]).has(String(info.type).toLowerCase())) throw new Error("SANITIZED_MEDIA_MUST_BE_JPEG");
  if (!Number.isSafeInteger(file.size) || file.size < 1 || file.size > MAX_BYTES) throw new Error("MEDIA_SIZE_INVALID");
  if (!Number.isSafeInteger(info.width) || !Number.isSafeInteger(info.height) || info.width < 512 || info.height < 512) {
    throw new Error("MEDIA_RESOLUTION_TOO_LOW");
  }
  const digest = await fileSha256(path, file.size);
  return { path, width: info.width, height: info.height, size: file.size, digest, digestAlgorithm: "sha256" };
}

async function sanitize(path, isCurrent = () => true) {
  if (!isCurrent()) throw new Error("MEDIA_OPERATION_CANCELLED");
  const info = await imageInfo(path);
  if (!isCurrent()) throw new Error("MEDIA_OPERATION_CANCELLED");
  if (!Number.isSafeInteger(info?.width) || !Number.isSafeInteger(info?.height) ||
      info.width < 1 || info.height < 1 || info.width > 65535 || info.height > 65535) {
    throw new Error("MEDIA_DIMENSIONS_INVALID");
  }
  const scale = Math.min(1, 2048 / Math.max(info.width, info.height));
  const result = await call(wx.compressImage, { src: path, quality: 88,
    compressedWidth: Math.max(1, Math.round(info.width * scale)),
    compressedHeight: Math.max(1, Math.round(info.height * scale)) });
  return result.tempFilePath;
}

async function resumableUpload(file, onProgress, signal = { cancelled: false }) {
  file = file && { ...file };
  if (signal.cancelled) throw new Error("UPLOAD_CANCELLED");
  if (!Number.isSafeInteger(file?.size) || file.size < 1 || file.size > MAX_BYTES) throw new Error("MEDIA_SIZE_INVALID");
  if (file.digestAlgorithm !== "sha256" || typeof file.digest !== "string" || !SHA256.test(file.digest)) throw new Error("MEDIA_DIGEST_INVALID");
  const request = api.boundRequestForPurpose("age_transformation");
  const clientRequestId = await api.idempotencyKey("wechat-upload", { native: true });
  await checkCancelled(signal);
  const createKey = await api.idempotencyKey("upload-create", { native: true });
  await checkCancelled(signal);
  let created;
  try { created = await request("/v1/uploads", {
    data: {
      fileSize: file.size,
      fileDigest: file.digest,
      digestAlgorithm: file.digestAlgorithm,
      contentType: "image/jpeg",
      clientRequestId,
    },
    headers: { "Idempotency-Key": createKey },
  }); } catch (error) { throw uploadReconciliationError(error); }
  // Native photos fit one final S3 part. A partial offset cannot represent a
  // previously accepted non-final part under the server's five-MiB minimum.
  if (!created || typeof created.uploadId !== "string" || !IDENTIFIER.test(created.uploadId) ||
      (created.nextOffset !== 0 && created.nextOffset !== file.size) ||
      !Number.isSafeInteger(created.chunkBytes) || created.chunkBytes < file.size) throw uploadReconciliationError(new Error("UPLOAD_SESSION_INVALID"));
  let completionDispatched = false;
  try {
  let offset = created.nextOffset;
  const filesystem = wx.getFileSystemManager();
  while (offset < file.size) {
    if (signal.cancelled) {
      throw new Error("UPLOAD_CANCELLED");
    }
    const length = Math.min(CHUNK_BYTES, file.size - offset);
    const bytes = await readChunk(filesystem, file.path, offset, length);
    await checkCancelled(signal);
    const chunkDigest = createSha256();
    chunkDigest.update(new Uint8Array(bytes));
    const result = await request(`/v1/uploads/${encodeURIComponent(created.uploadId)}/chunks`, {
      data: bytes,
      headers: {
        "Content-Type": "application/octet-stream",
        "Content-Range": `bytes ${offset}-${offset + length - 1}/${file.size}`,
        "X-Chunk-Sha256": chunkDigest.digestHex(),
        "Idempotency-Key": `${created.uploadId}-${offset}`,
      },
      timeout: 30000,
    });
    if (!result || result.nextOffset !== offset + length) throw new Error("UPLOAD_OFFSET_MISMATCH");
    offset = result.nextOffset;
    onProgress(Math.floor(offset * 100 / file.size));
  }
  await checkCancelled(signal);
  completionDispatched = true;
  const completed = await request(`/v1/uploads/${encodeURIComponent(created.uploadId)}/complete`, {
    data: { fileDigest: file.digest, digestAlgorithm: file.digestAlgorithm },
    headers: { "Idempotency-Key": `${created.uploadId}-complete` },
  });
  // The server may already have made the media available. Its cancel endpoint
  // only aborts active uploads; cancellation here fences client delivery.
  if (signal.cancelled) throw new Error("UPLOAD_CANCELLED");
  if (!completed || completed.uploadId !== created.uploadId || completed.state !== "available" ||
      typeof completed.assetId !== "string" || !IDENTIFIER.test(completed.assetId)) throw new Error("UPLOAD_COMPLETION_INVALID");
  return completed;
  } catch (error) {
    if (completionDispatched) throw uploadReconciliationError(error, created.uploadId);
    try {
      const cancelKey = await api.idempotencyKey("upload-cancel", { native: true });
      const cancelled = await request(`/v1/uploads/${encodeURIComponent(created.uploadId)}/cancel`, { data: {}, headers: { "Idempotency-Key": cancelKey } });
      if (cancelled?.cancelled !== true) throw new Error("UPLOAD_ABORT_UNCONFIRMED");
    } catch {
      throw uploadReconciliationError(error, created.uploadId);
    }
    throw error;
  }
}
async function checkCancelled(signal) {
  if (!signal.cancelled) return;
  throw new Error("UPLOAD_CANCELLED");
}

function uploadReconciliationError(error, uploadId) {
  const result = new Error(typeof error?.message === "string" ? error.message : "UPLOAD_FAILED");
  result.requiresReconciliation = true;
  if (typeof uploadId === "string" && IDENTIFIER.test(uploadId)) result.uploadId = uploadId;
  return result;
}

function imageInfo(src) {
  return readNative(wx.getImageInfo, { src }, "MEDIA_OPERATION_FAILED");
}
async function fileStat(path) {
  const filesystem = wx.getFileSystemManager();
  const value = await readNative(filesystem.stat.bind(filesystem), { path }, "MEDIA_STAT_FAILED");
  const size = value?.stats?.size;
  if (!Number.isSafeInteger(size)) throw new Error("MEDIA_STAT_INVALID");
  return { size };
}
async function fileSha256(path, size) {
  const filesystem = wx.getFileSystemManager();
  const hasher = createSha256();
  let position = 0;
  while (position < size) {
    const length = Math.min(CHUNK_BYTES, size - position);
    const bytes = await readChunk(filesystem, path, position, length);
    hasher.update(new Uint8Array(bytes));
    position += length;
  }
  return hasher.digestHex();
}
function call(fn, options) { return new Promise((resolve, reject) => fn({ ...options, success: resolve, fail: () => reject(new Error("MEDIA_OPERATION_FAILED")) })); }

// Only read-only native operations can time out here. The picker and compression
// must report their results so the page can account for any generated file.
function readNative(read, options, failureCode) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let timer;
    const finish = (settle, value) => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      settle(value);
    };
    read({ ...options,
      success: value => finish(resolve, value),
      fail: () => finish(reject, new Error(failureCode)),
    });
    if (!settled) {
      timer = setTimeout(() => finish(reject, new Error("MEDIA_NATIVE_READ_TIMEOUT")), NATIVE_READ_TIMEOUT_MS);
    }
  });
}

async function readChunk(filesystem, filePath, position, length) {
  const value = await readNative(filesystem.readFile.bind(filesystem), { filePath, position, length }, "MEDIA_READ_FAILED");
  try {
    const size = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength").get.call(value.data);
    if (size !== length) throw new Error("INVALID_LENGTH");
    return value.data;
  } catch { throw new Error("MEDIA_READ_LENGTH_MISMATCH"); }
}

module.exports = { preflight, sanitize, resumableUpload, CHUNK_BYTES, MAX_BYTES };
