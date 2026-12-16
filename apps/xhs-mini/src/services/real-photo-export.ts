import type { PhotoRequest } from './real-photo-upload';
import { refreshXhsPhotoPurchase, type PhotoPurchase } from './real-photo-generation';

type Call<Options, Result> = (options: Options & {
  success: (result: Result) => void;
  fail: () => void;
}) => void;

interface ExportFileSystem {
  mkdirSync: (path: string) => void;
  rmdirSync: (path: string) => unknown;
  readdirSync: (path: string) => string[];
  readFileSync: (path: string, encoding: 'utf8') => string;
  unlinkSync: (path: string) => unknown;
  writeFileSync: (path: string, data: ArrayBuffer | string) => void;
  getFileInfo: Call<{ filePath: string; digestAlgorithm: 'sha256' }, { size: number; digest: string }>;
}
interface ExportPlatform {
  env: { USER_DATA_PATH: string };
  getFileSystemManager: () => ExportFileSystem;
  saveImageToPhotosAlbum: Call<{ filePath: string }, unknown>;
}
declare const xhs: Partial<ExportPlatform> | undefined;
const OWNER = 'ltm.private-photo-export.v1\n';
let exporting = false;
const unacknowledgedAlbumWrites = new WeakMap<PhotoRequest, Set<string>>();

function platform() {
  if (typeof xhs === 'undefined' || !xhs?.saveImageToPhotosAlbum || !xhs.getFileSystemManager ||
      typeof xhs.env?.USER_DATA_PATH !== 'string' || !xhs.env.USER_DATA_PATH) throw new Error('XHS_EXPORT_UNAVAILABLE');
  const fs = xhs.getFileSystemManager();
  if (!fs?.mkdirSync || !fs.rmdirSync || !fs.readdirSync || !fs.readFileSync || !fs.writeFileSync || !fs.unlinkSync || !fs.getFileInfo) {
    throw new Error('XHS_EXPORT_UNAVAILABLE');
  }
  return { fs, root: xhs.env.USER_DATA_PATH, save: xhs.saveImageToPhotosAlbum.bind(xhs) };
}

function requireOwnership(fs: ExportFileSystem, directory: string) {
  if (fs.readFileSync(`${directory}/.owner`, 'utf8') !== OWNER) throw new Error('PHOTO_EXPORT_RECONCILIATION_REQUIRED');
}

function clean(fs: ExportFileSystem, directory: string) {
  requireOwnership(fs, directory);
  const entries = fs.readdirSync(directory);
  if (entries.some(name => !['.owner', 'result.jpg', 'result.png'].includes(name))) throw new Error('PHOTO_EXPORT_RECONCILIATION_REQUIRED');
  const remove = (name: string) => {
    requireOwnership(fs, directory);
    if (fs.unlinkSync(`${directory}/${name}`) === false || fs.readdirSync(directory).includes(name)) {
      throw new Error('PHOTO_EXPORT_DELETE_INCOMPLETE');
    }
  };
  for (const name of ['result.jpg', 'result.png']) {
    if (entries.includes(name)) remove(name);
  }
  requireOwnership(fs, directory);
  const remaining = fs.readdirSync(directory);
  if (remaining.some(name => name !== '.owner')) throw new Error('PHOTO_EXPORT_RECONCILIATION_REQUIRED');
  if (remaining.includes('.owner')) remove('.owner');
  try {
    const slash = directory.lastIndexOf('/');
    if (fs.rmdirSync(directory) === false || fs.readdirSync(directory.slice(0, slash)).includes(directory.slice(slash + 1))) {
      throw new Error('PHOTO_EXPORT_DELETE_INCOMPLETE');
    }
  } catch (cause) {
    // The images are gone, but retain ownership of a directory that could not
    // be removed. Never overwrite a marker introduced by another writer.
    if (!fs.readdirSync(directory).includes('.owner')) {
      fs.writeFileSync(`${directory}/.owner`, OWNER);
      if (fs.readFileSync(`${directory}/.owner`, 'utf8') !== OWNER) throw new Error('PHOTO_EXPORT_MARKER_RESTORE_FAILED');
    }
    throw cause;
  }
}

function reconcile(fs: ExportFileSystem, root: string) {
  try {
    const names = fs.readdirSync(root).filter(name => /^ltm-export-[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(name));
    if (names.length > 64) throw new Error('PHOTO_EXPORT_RECONCILIATION_REQUIRED');
    for (const name of names) {
      const directory = `${root}/${name}`;
      if (fs.readdirSync(directory).includes('.owner') && fs.readFileSync(`${directory}/.owner`, 'utf8') === OWNER) clean(fs, directory);
    }
  } catch (cause) { throw new Error('PHOTO_EXPORT_CLEANUP_FAILED', { cause }); }
}

export function reconcileXhsPhotoExports(): void {
  if (exporting) throw new Error('PHOTO_EXPORT_BUSY');
  const { fs, root } = platform();
  reconcile(fs, root);
}

function live(isCurrent: () => boolean) {
  if (!isCurrent()) throw new Error('PHOTO_EXPORT_CANCELLED');
}

function call<Options, Result>(fn: Call<Options, Result>, options: Options, error: string): Promise<Result> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(error)), 30_000);
    try {
      fn({ ...options,
        success: result => { clearTimeout(timer); resolve(result); },
        fail: () => { clearTimeout(timer); reject(new Error(error)); },
      });
    } catch (cause) { clearTimeout(timer); reject(cause); }
  });
}

// Always re-read through the captured authenticated request. No cached preview,
// public URL or previous account's local image may authorize an album write.
export async function saveXhsPhotoResult(
  request: PhotoRequest,
  quote: Pick<PhotoPurchase, 'purchaseId' | 'amountMinor'>,
  operationKey: string,
  isCurrent: () => boolean,
): Promise<void> {
  if (exporting) throw new Error('PHOTO_EXPORT_BUSY');
  exporting = true;
  try { await save(request, quote, operationKey, isCurrent); }
  finally { exporting = false; }
}

async function save(request: PhotoRequest, quote: Pick<PhotoPurchase, 'purchaseId' | 'amountMinor'>,
  operationKey: string, isCurrent: () => boolean): Promise<void> {
  live(isCurrent);
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(operationKey)) throw new Error('PHOTO_EXPORT_KEY_INVALID');
  const native = platform(), { fs, root } = native;
  reconcile(fs, root);
  const current = await refreshXhsPhotoPurchase(request, quote.purchaseId, quote);
  live(isCurrent);
  const image = current.result;
  if (!image) throw new Error('PHOTO_RESULT_NOT_READY');
  const receiptKey = JSON.stringify([current.purchaseId, image.downloadPath, image.sha256, image.byteLength, image.mimeType]);
  const confirmedWrites = unacknowledgedAlbumWrites.get(request) ?? new Set<string>();
  if (confirmedWrites.delete(receiptKey)) return;

  const bytes = await request(image.downloadPath, { method: 'GET', responseType: 'arraybuffer' });
  live(isCurrent);
  let byteLength: number;
  try {
    // The intrinsic getter verifies the actual buffer across JS realms.
    byteLength = Reflect.get(ArrayBuffer.prototype, 'byteLength', bytes);
  } catch (cause) {
    throw new Error('PHOTO_RESULT_INTEGRITY_FAILED', { cause });
  }
  if (byteLength !== image.byteLength) throw new Error('PHOTO_RESULT_INTEGRITY_FAILED');
  const directory = `${root}/ltm-export-${operationKey}`;
  const filename = image.mimeType === 'image/jpeg' ? 'result.jpg' : 'result.png';
  const filePath = `${directory}/${filename}`;
  // Exclusive directory creation prevents overwriting/deleting another operation.
  fs.mkdirSync(directory);
  try {
    fs.writeFileSync(`${directory}/.owner`, OWNER);
    requireOwnership(fs, directory);
    fs.writeFileSync(filePath, bytes as ArrayBuffer);
    const info = await call(fs.getFileInfo.bind(fs), { filePath, digestAlgorithm: 'sha256' as const }, 'PHOTO_RESULT_VERIFY_FAILED');
    live(isCurrent);
    if (info.size !== image.byteLength || info.digest !== image.sha256) throw new Error('PHOTO_RESULT_INTEGRITY_FAILED');
    const fresh = await refreshXhsPhotoPurchase(request, quote.purchaseId, quote);
    live(isCurrent);
    if (!fresh.result || fresh.result.downloadPath !== image.downloadPath || fresh.result.sha256 !== image.sha256 ||
        fresh.result.byteLength !== image.byteLength || fresh.result.mimeType !== image.mimeType) throw new Error('PHOTO_RESULT_CHANGED');
    requireOwnership(fs, directory);
    await call(native.save, { filePath }, 'PHOTO_ALBUM_SAVE_FAILED');
    // Keep the native acknowledgement while cleanup or the visible result is pending.
    confirmedWrites.add(receiptKey);
    unacknowledgedAlbumWrites.set(request, confirmedWrites);
    live(isCurrent);
  } finally {
    try {
      // Also handles partial writes and preserves a marker if image cleanup fails.
      clean(fs, directory);
    } catch (cause) { throw new Error('PHOTO_EXPORT_CLEANUP_FAILED', { cause }); }
  }
  confirmedWrites.delete(receiptKey);
}
