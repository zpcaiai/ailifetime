export type PhotoRequest = (path: string, options?: {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: unknown;
  responseType?: 'arraybuffer';
}) => Promise<unknown>;

// The shared upload contract allows a short final part. Keep this single-part
// request within the deployed Vercel ingress limit, including on mobile.
const MAX_PHOTO_BYTES = 4 * 1024 * 1024;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/;
const sha256 = /^[a-f0-9]{64}$/;
type Call<Options, Result> = (options: Options & {
  success: (result: Result) => void;
  fail: () => void;
}) => void;

interface FileSystem {
  unlinkSync: (filePath: string) => unknown;
  getFileInfo: Call<{ filePath: string; digestAlgorithm: 'sha256' }, { size: number; digest: string }>;
  readFile: Call<{ filePath: string; position: number; length: number }, { data: ArrayBuffer }>;
}
interface PhotoPlatform {
  chooseImage: Call<{ count: number; sourceType: string[] }, { tempFilePaths: string[] }>;
  compressImage: Call<{ src: string; quality: number; compressedWidth: number; compressedHeight: number }, { tempFilePath: string }>;
  getImageInfo: Call<{ src: string }, { type: string; width: number; height: number }>;
  getFileSystemManager: () => FileSystem;
}
declare const xhs: Partial<PhotoPlatform> | undefined;

function call<Options, Result>(fn: Call<Options, Result>, options: Options): Promise<Result> {
  return new Promise((resolve, reject) => fn({
    ...options, success: resolve, fail: () => reject(new Error('PHOTO_NATIVE_OPERATION_FAILED')),
  }));
}

function readNativePhoto<Options, Result>(fn: Call<Options, Result>, options: Options): Promise<Result> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('PHOTO_NATIVE_READ_TIMEOUT')), 30_000);
  });
  return Promise.race([call(fn, options), deadline]).finally(() => clearTimeout(timer));
}

function live(isCurrent: () => boolean) {
  if (!isCurrent()) throw new Error('PHOTO_UPLOAD_CANCELLED');
}

function uploadReconciliationError(error: unknown, uploadId?: string) {
  const result: Error & { requiresReconciliation: true; uploadId?: string } = Object.assign(
    new Error(error instanceof Error ? error.message : 'PHOTO_UPLOAD_FAILED'),
    { requiresReconciliation: true as const },
  );
  if (typeof uploadId === 'string' && id.test(uploadId)) result.uploadId = uploadId;
  return result;
}

let uploading = false;
// A failed deletion remains pending within this runtime. Never start another
// private copy until its predecessor is removed. This is not crash recovery.
type PendingUploadCopy = { fs: FileSystem; filePath: string; digest?: string;
  outcomeError?: ReturnType<typeof uploadReconciliationError> };
let pendingCleanup: PendingUploadCopy | undefined;
function cleanUploadCopy() {
  if (!pendingCleanup) return;
  const owned = pendingCleanup;
  try {
    if (owned.fs.unlinkSync(owned.filePath) === false) throw new Error('PHOTO_UNLINK_REJECTED');
  } catch (cause) {
    const cleanup = Object.assign(new Error('PHOTO_UPLOAD_CLEANUP_FAILED', { cause }), { cleanupRequired: true });
    if (owned.outcomeError) {
      throw Object.assign(uploadReconciliationError(owned.outcomeError, owned.outcomeError.uploadId),
        { cleanupRequired: true, cause: cleanup });
    }
    throw cleanup;
  }
  pendingCleanup = undefined;
}

export async function chooseAndUploadXhsPhoto(
  request: PhotoRequest,
  operationKey: string,
  isCurrent: () => boolean,
  pendingDigestsForSession?: () => Set<string>,
): Promise<{ assetId: string }> {
  if (uploading) throw new Error('PHOTO_UPLOAD_BUSY');
  uploading = true;
  try {
    cleanUploadCopy();
    live(isCurrent);
    return await chooseAndUpload(request, operationKey, isCurrent, pendingDigestsForSession?.());
  } finally { uploading = false; }
}

async function chooseAndUpload(request: PhotoRequest, operationKey: string,
  isCurrent: () => boolean, pendingDigests?: Set<string>): Promise<{ assetId: string }> {
  if (typeof xhs === 'undefined' || !xhs?.chooseImage || !xhs.compressImage ||
      !xhs.getImageInfo || !xhs.getFileSystemManager) throw new Error('XHS_PHOTO_UNAVAILABLE');
  const fs = xhs.getFileSystemManager();
  if (!fs?.getFileInfo || !fs.readFile || !fs.unlinkSync) throw new Error('XHS_PHOTO_UNAVAILABLE');
  const picked = await call(xhs.chooseImage.bind(xhs), { count: 1, sourceType: ['album'] });
  live(isCurrent);
  const selected = picked?.tempFilePaths?.[0];
  if (typeof selected !== 'string' || !selected) throw new Error('PHOTO_SOURCE_INVALID');
  const original = await readNativePhoto(xhs.getImageInfo.bind(xhs), { src: selected });
  live(isCurrent);
  if (!Number.isSafeInteger(original?.width) || !Number.isSafeInteger(original?.height) ||
      original.width < 1 || original.height < 1 || original.width > 65535 || original.height > 65535) {
    throw new Error('PHOTO_SOURCE_INVALID');
  }
  const scale = Math.min(1, 2048 / Math.max(original.width, original.height));
  const compressed = await call(xhs.compressImage.bind(xhs), { src: selected, quality: 88,
    compressedWidth: Math.max(1, Math.round(original.width * scale)),
    compressedHeight: Math.max(1, Math.round(original.height * scale)) });
  const filePath = compressed?.tempFilePath;
  if (typeof filePath !== 'string' || !filePath || filePath === selected) throw new Error('PHOTO_SOURCE_INVALID');
  const owned: PendingUploadCopy = { fs, filePath };
  pendingCleanup = owned;
  let completed = false;
  try {
    const result = await uploadCopy(request, operationKey, isCurrent, owned, xhs.getImageInfo.bind(xhs), pendingDigests);
    // A completed remote upload must not turn into a generic retry prompt if
    // removal of its local private copy fails. Retain this until cleanup.
    owned.outcomeError = uploadReconciliationError(new Error('PHOTO_UPLOAD_CLEANUP_FAILED'), result.uploadId);
    completed = true;
    return { assetId: result.assetId };
  } catch (error) {
    if (error instanceof Error && 'requiresReconciliation' in error && error.requiresReconciliation === true) {
      owned.outcomeError = uploadReconciliationError(error,
        'uploadId' in error && typeof error.uploadId === 'string' ? error.uploadId : undefined);
    }
    throw error;
  }
  finally {
    if (owned.outcomeError && owned.digest) pendingDigests?.add(owned.digest);
    cleanUploadCopy();
    if (completed && owned.digest) pendingDigests?.delete(owned.digest);
  }
}

async function uploadCopy(request: PhotoRequest, operationKey: string,
  isCurrent: () => boolean, owned: PendingUploadCopy, getImageInfo: PhotoPlatform['getImageInfo'],
  pendingDigests?: Set<string>): Promise<{ uploadId: string; assetId: string }> {
  const { fs, filePath } = owned;
  live(isCurrent);
  const [info, file] = await Promise.all([
    readNativePhoto(getImageInfo, { src: filePath }),
    readNativePhoto(fs.getFileInfo.bind(fs), { filePath, digestAlgorithm: 'sha256' as const }),
  ]);
  if (!['jpeg', 'jpg'].includes(info?.type?.toLowerCase()) ||
      !Number.isInteger(info.width) || !Number.isInteger(info.height) || info.width < 512 || info.height < 512) {
    throw new Error('PHOTO_JPEG_RESOLUTION_INVALID');
  }
  const digest = file?.digest?.toLowerCase();
  if (!Number.isSafeInteger(file?.size) || file.size < 4 || file.size > MAX_PHOTO_BYTES ||
      typeof digest !== 'string' || !sha256.test(digest)) {
    throw new Error('PHOTO_SIZE_OR_DIGEST_INVALID');
  }
  live(isCurrent);
  owned.digest = digest;
  if (pendingDigests?.has(digest)) {
    throw uploadReconciliationError(new Error('PHOTO_UPLOAD_RECONCILIATION_REQUIRED'));
  }
  const read = await readNativePhoto(fs.readFile.bind(fs), { filePath, position: 0, length: file.size });
  const length = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, 'byteLength')?.get?.call(read?.data);
  if (length !== file.size) throw new Error('PHOTO_READ_LENGTH_INVALID');
  const view = new Uint8Array(read.data);
  if (view[0] !== 0xff || view[1] !== 0xd8 || view[2] !== 0xff) throw new Error('PHOTO_JPEG_RESOLUTION_INVALID');
  live(isCurrent);

  let created: { uploadId?: string; nextOffset?: number; chunkBytes?: number } | null;
  try { created = await request('/v1/uploads', {
    headers: { 'Idempotency-Key': operationKey },
    body: { fileSize: file.size, fileDigest: digest, digestAlgorithm: 'sha256', contentType: 'image/jpeg',
      clientRequestId: operationKey },
  }) as typeof created; }
  catch (error) { throw uploadReconciliationError(error); }
  if (typeof created?.uploadId !== 'string' || !id.test(created.uploadId)) {
    throw uploadReconciliationError(new Error('PHOTO_UPLOAD_SESSION_INVALID'));
  }
  const uploadId = created.uploadId;
  const path = `/v1/uploads/${encodeURIComponent(uploadId)}`;
  let completionDispatched = false;
  try {
    live(isCurrent);
    if ((created.nextOffset !== 0 && created.nextOffset !== file.size) ||
        !Number.isSafeInteger(created.chunkBytes) || (created.chunkBytes ?? 0) < file.size) {
      throw new Error('PHOTO_UPLOAD_SESSION_INVALID');
    }
    if (created.nextOffset === 0) {
      const appended = await request(`${path}/chunks`, {
        headers: { 'Content-Type': 'application/octet-stream', 'Content-Range': `bytes 0-${file.size - 1}/${file.size}`,
          'X-Chunk-Sha256': digest, 'Idempotency-Key': `${operationKey}-chunk` },
        body: read.data,
      }) as { nextOffset?: number } | null;
      if (appended?.nextOffset !== file.size) throw new Error('PHOTO_UPLOAD_OFFSET_INVALID');
    }
    live(isCurrent);
    completionDispatched = true;
    const result = await request(`${path}/complete`, {
      headers: { 'Idempotency-Key': `${operationKey}-complete` },
      body: { fileDigest: digest, digestAlgorithm: 'sha256' },
    }) as { uploadId?: string; assetId?: string; state?: string } | null;
    if (result?.uploadId !== uploadId || result.state !== 'available' ||
        typeof result.assetId !== 'string' || !id.test(result.assetId)) {
      throw new Error('PHOTO_UPLOAD_RESULT_INVALID');
    }
    live(isCurrent);
    return { uploadId, assetId: result.assetId };
  } catch (error) {
    // Completion may have made media available even when its reply is lost.
    // The cancellation endpoint only aborts active uploads.
    if (completionDispatched) throw uploadReconciliationError(error, uploadId);
    try {
      const cancelled = await request(`${path}/cancel`, {
        headers: { 'Idempotency-Key': `${operationKey}-cancel` }, body: {},
      }) as { cancelled?: boolean } | null;
      if (cancelled?.cancelled !== true) throw new Error('PHOTO_UPLOAD_ABORT_UNCONFIRMED');
    } catch { throw uploadReconciliationError(error, uploadId); }
    throw error;
  }
}
