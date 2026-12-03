import type { PhotoRequest } from './real-photo-upload';
import { refreshXhsPhotoPurchase, type PhotoPurchase } from './real-photo-generation';

type Call<Options, Result> = (options: Options & {
  success: (result: Result) => void;
  fail: () => void;
}) => void;

interface ExportFileSystem {
  mkdirSync: (path: string) => void;
  rmdirSync: (path: string) => void;
  readdirSync: (path: string) => string[];
  unlinkSync: (path: string) => void;
  writeFileSync: (path: string, data: ArrayBuffer) => void;
  getFileInfo: Call<{ filePath: string; digestAlgorithm: 'sha256' }, { size: number; digest: string }>;
}
interface ExportPlatform {
  env: { USER_DATA_PATH: string };
  getFileSystemManager: () => ExportFileSystem;
  saveImageToPhotosAlbum: Call<{ filePath: string }, unknown>;
}
declare const xhs: Partial<ExportPlatform> | undefined;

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
  live(isCurrent);
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$/.test(operationKey)) throw new Error('PHOTO_EXPORT_KEY_INVALID');
  if (typeof xhs === 'undefined' || !xhs?.saveImageToPhotosAlbum || !xhs.getFileSystemManager ||
      typeof xhs.env?.USER_DATA_PATH !== 'string' || !xhs.env.USER_DATA_PATH) throw new Error('XHS_EXPORT_UNAVAILABLE');
  const fs = xhs.getFileSystemManager();
  if (!fs?.mkdirSync || !fs.rmdirSync || !fs.readdirSync || !fs.writeFileSync || !fs.unlinkSync || !fs.getFileInfo) {
    throw new Error('XHS_EXPORT_UNAVAILABLE');
  }
  const current = await refreshXhsPhotoPurchase(request, quote.purchaseId, quote);
  live(isCurrent);
  const image = current.result;
  if (!image) throw new Error('PHOTO_RESULT_NOT_READY');
  const bytes = await request(image.downloadPath, { method: 'GET', responseType: 'arraybuffer' });
  live(isCurrent);
  if (!(bytes instanceof ArrayBuffer) || bytes.byteLength !== image.byteLength) throw new Error('PHOTO_RESULT_INTEGRITY_FAILED');
  const directory = `${xhs.env.USER_DATA_PATH}/ltm-export-${operationKey}`;
  const filename = image.mimeType === 'image/jpeg' ? 'result.jpg' : 'result.png';
  const filePath = `${directory}/${filename}`;
  // Exclusive directory creation prevents overwriting/deleting another operation.
  fs.mkdirSync(directory);
  try {
    fs.writeFileSync(filePath, bytes);
    const info = await call(fs.getFileInfo.bind(fs), { filePath, digestAlgorithm: 'sha256' as const }, 'PHOTO_RESULT_VERIFY_FAILED');
    live(isCurrent);
    if (info.size !== image.byteLength || info.digest !== image.sha256) throw new Error('PHOTO_RESULT_INTEGRITY_FAILED');
    const fresh = await refreshXhsPhotoPurchase(request, quote.purchaseId, quote);
    live(isCurrent);
    if (!fresh.result || fresh.result.downloadPath !== image.downloadPath || fresh.result.sha256 !== image.sha256 ||
        fresh.result.byteLength !== image.byteLength || fresh.result.mimeType !== image.mimeType) throw new Error('PHOTO_RESULT_CHANGED');
    await call(xhs.saveImageToPhotosAlbum.bind(xhs), { filePath }, 'PHOTO_ALBUM_SAVE_FAILED');
    live(isCurrent);
  } finally {
    try {
      // Also handles a partially written file after a disk/quota failure.
      if (fs.readdirSync(directory).includes(filename)) fs.unlinkSync(filePath);
      fs.rmdirSync(directory);
    } catch (cause) { throw new Error('PHOTO_EXPORT_CLEANUP_FAILED', { cause }); }
  }
}
