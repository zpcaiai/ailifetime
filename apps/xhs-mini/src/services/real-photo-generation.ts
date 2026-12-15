import type { PhotoRequest } from './real-photo-upload';

export const PHOTO_CONSENT_VERSION = 'age-transformation-consent-v1';
export const PHOTO_CONSENT_TEXT = '用途=AI年龄主题艺术创作;声明=非真实未来预测且持续显示AI标识;范围=本次授权参与者的构图与生成;保留=原始上传会话最长24小时;撤回=可在账户内撤回并停止后续处理';

const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const purchasePattern = /^photo-[a-f0-9]{64}$/;
const paymentStates = ['pending', 'paid', 'closed', 'refunded', 'failed'];
const purchaseStates = ['awaiting_payment', 'processing', 'partial', 'ready', 'blocked', 'closed', 'refunded', 'failed'];

export interface PhotoPurchase {
  purchaseId: string;
  amountMinor: number;
  scopeSha256: string;
  priceVersion: string;
  targetAge: number;
  state: string;
  paymentState: string;
  readyCount: number;
  result?: PhotoResult;
}

export interface PhotoResult {
  downloadPath: string;
  sha256: string;
  mimeType: 'image/jpeg' | 'image/png';
  byteLength: number;
}

function readyResult(data: Record<string, unknown>): PhotoResult | undefined {
  if (data.readyCount !== 1) return undefined;
  const terminal = ['closed', 'refunded', 'failed'].includes(String(data.paymentState)) && data.state === data.paymentState;
  if ((data.paymentState !== 'paid' && !terminal) ||
      (data.paymentState === 'paid' && data.state !== 'ready') || !Array.isArray(data.items) || data.items.length !== 1) {
    throw new Error('PHOTO_RESULT_INVALID');
  }
  const item = data.items[0];
  const asset = item?.asset;
  if (!item || item.status !== 'ready' || item.commandId !== `${data.purchaseId}:age` ||
      !Number.isInteger(item.targetAge) || item.targetAge < 0 || item.targetAge > 100 ||
      item.itemId !== `age-${item.targetAge}` ||
      item.downloadPath !== `/v1/timelines/${encodeURIComponent(item.commandId)}/nodes/${item.targetAge}/image` ||
      !asset || typeof asset.id !== 'string' || !identifier.test(asset.id) ||
      typeof asset.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(asset.sha256) ||
      !['image/jpeg', 'image/png'].includes(asset.mimeType) || !Number.isSafeInteger(asset.byteLength) ||
      asset.byteLength < 1 || asset.byteLength > 25 * 1024 * 1024 ||
      !Number.isInteger(asset.width) || asset.width < 1 || asset.width > 8192 ||
      !Number.isInteger(asset.height) || asset.height < 1 || asset.height > 8192) {
    throw new Error('PHOTO_RESULT_INVALID');
  }
  return { downloadPath: item.downloadPath, sha256: asset.sha256, mimeType: asset.mimeType, byteLength: asset.byteLength };
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('PHOTO_RESPONSE_INVALID');
  return value as Record<string, unknown>;
}

export type PhotoQuote = Pick<PhotoPurchase, 'purchaseId' | 'amountMinor'> &
  Partial<Pick<PhotoPurchase, 'scopeSha256' | 'priceVersion' | 'targetAge'>>;

export interface PhotoPurchaseSummary {
  purchaseId: string;
  title: string;
  sku: string;
  priceVersion: string;
  amountMinor: number;
  paymentState: string;
  expectedCount: number;
  createdAt: string;
}

export async function listXhsPhotoPurchases(request: PhotoRequest, cursor?: string): Promise<{
  items: PhotoPurchaseSummary[]; nextCursor: string | null;
}> {
  if (cursor !== undefined && !purchasePattern.test(cursor)) throw new Error('PHOTO_HISTORY_INVALID');
  const response = await request('/v1/photo-purchases' + (cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''), { method: 'GET' });
  const data = object(object(response).data);
  if (!Array.isArray(data.items) || data.items.length > 25 ||
      (data.nextCursor !== null && (typeof data.nextCursor !== 'string' ||
        !purchasePattern.test(data.nextCursor) || data.nextCursor === cursor))) throw new Error('PHOTO_HISTORY_INVALID');
  const seen = new Set<string>();
  const items = data.items.map((value: unknown): PhotoPurchaseSummary => {
    const row = object(value);
    if (typeof row.purchaseId !== 'string' || !purchasePattern.test(row.purchaseId) || seen.has(row.purchaseId) ||
        typeof row.title !== 'string' || !row.title.trim() || row.title.length > 200 ||
        typeof row.sku !== 'string' || !identifier.test(row.sku) ||
        typeof row.priceVersion !== 'string' || !identifier.test(row.priceVersion) || row.currency !== 'CNY' ||
        typeof row.amountMinor !== 'number' || !Number.isSafeInteger(row.amountMinor) || row.amountMinor < 1 ||
        typeof row.expectedCount !== 'number' || !Number.isInteger(row.expectedCount) || row.expectedCount < 1 || row.expectedCount > 100 ||
        (row.sku === 'selected-age' && row.expectedCount !== 1) ||
        typeof row.paymentState !== 'string' || !paymentStates.includes(row.paymentState) ||
        typeof row.createdAt !== 'string' || row.createdAt.length > 64 || !Number.isFinite(Date.parse(row.createdAt))) {
      throw new Error('PHOTO_HISTORY_INVALID');
    }
    seen.add(row.purchaseId);
    return { purchaseId: row.purchaseId, title: row.title, sku: row.sku, priceVersion: row.priceVersion,
      amountMinor: row.amountMinor, expectedCount: row.expectedCount, paymentState: row.paymentState, createdAt: row.createdAt };
  });
  return { items, nextCursor: data.nextCursor as string | null };
}

function purchase(response: unknown, expectedId?: string, expectedQuote?: PhotoQuote): PhotoPurchase {
  const data = object(object(response).data);
  if (data.schemaVersion !== 'ltm.photo-purchase.v1' || data.sku !== 'selected-age' || data.currency !== 'CNY' ||
      typeof data.purchaseId !== 'string' || !purchasePattern.test(data.purchaseId) ||
      (expectedId && data.purchaseId !== expectedId) || typeof data.amountMinor !== 'number' ||
      !Number.isSafeInteger(data.amountMinor) || data.amountMinor < 1 ||
      typeof data.scopeSha256 !== 'string' || !/^[a-f0-9]{64}$/.test(data.scopeSha256) ||
      typeof data.priceVersion !== 'string' || !identifier.test(data.priceVersion) || data.expectedCount !== 1 ||
      typeof data.state !== 'string' || !purchaseStates.includes(data.state) ||
      typeof data.paymentState !== 'string' || !paymentStates.includes(data.paymentState) ||
      (data.readyCount !== 0 && data.readyCount !== 1)) {
    throw new Error('PHOTO_PURCHASE_INVALID');
  }
  if (expectedQuote && (expectedQuote.purchaseId !== data.purchaseId || expectedQuote.amountMinor !== data.amountMinor)) {
    throw new Error('PHOTO_QUOTE_CHANGED');
  }
  const result = readyResult(data);
  if (!Array.isArray(data.items) || data.items.length !== 1 || !data.items[0] ||
      !Number.isInteger(data.items[0].targetAge) || data.items[0].targetAge < 0 || data.items[0].targetAge > 100 ||
      data.items[0].itemId !== `age-${data.items[0].targetAge}` ||
      !['awaiting_payment', 'unsubmitted', 'pending', 'retrying', 'ready', 'failed', 'review', 'reconciliation_required'].includes(data.items[0].status) ||
      data.readyCount !== Number(data.items[0].status === 'ready') || (data.state === 'ready' && data.readyCount !== 1)) {
    throw new Error('PHOTO_PURCHASE_INVALID');
  }
  const targetAge = data.items[0].targetAge as number;
  if (expectedQuote && ((expectedQuote.scopeSha256 !== undefined && expectedQuote.scopeSha256 !== data.scopeSha256) ||
      (expectedQuote.priceVersion !== undefined && expectedQuote.priceVersion !== data.priceVersion) ||
      (expectedQuote.targetAge !== undefined && expectedQuote.targetAge !== targetAge))) throw new Error('PHOTO_QUOTE_CHANGED');
  return { purchaseId: data.purchaseId, amountMinor: data.amountMinor, state: data.state,
    scopeSha256: data.scopeSha256, priceVersion: data.priceVersion, targetAge,
    paymentState: data.paymentState, readyCount: data.readyCount, ...(result && data.paymentState === 'paid' ? { result } : {}) };
}

export async function verifiedPhotoActor(request: PhotoRequest): Promise<string> {
  const session = object(object(await request('/v1/session', { method: 'GET' })).session);
  if (session.authenticationState !== 'server_verified' || session.purpose !== 'age_transformation' ||
      !Array.isArray(session.roles) || !session.roles.includes('consumer') ||
      typeof session.actorId !== 'string' || !identifier.test(session.actorId)) {
    throw new Error('PHOTO_PRINCIPAL_INVALID');
  }
  return session.actorId;
}

export async function createXhsPhotoPurchase(
  request: PhotoRequest,
  input: { assetId: string; actorId: string; currentAge: number; targetAge: number },
  key: string,
  isCurrent: () => boolean,
): Promise<PhotoPurchase> {
  const { assetId, actorId, currentAge, targetAge } = input;
  if (!identifier.test(assetId) || !identifier.test(actorId) || !Number.isInteger(currentAge) ||
      currentAge < 18 || currentAge > 100 || !Number.isInteger(targetAge) || targetAge < 0 || targetAge > 100) {
    throw new Error('PHOTO_INPUT_INVALID');
  }
  const post = (path: string, action: string, body: unknown) => {
    if (!isCurrent()) throw new Error('PHOTO_OPERATION_CANCELLED');
    return request(path, { headers: { 'Idempotency-Key': `${key}-${action}` }, body });
  };
  const templateId = 'timeline-classic-v1';
  await post('/v1/commands', 'consent', { command: 'consent.grant', input: {
    id: `${key}-consent`, participantId: actorId, grantorCapacity: 'self', purpose: 'age_transformation',
    scope: { resource: `media.asset:${assetId}`, actions: ['ingest', 'transform'] },
    policyVersion: PHOTO_CONSENT_VERSION,
  } });
  const intake = await post('/v1/capabilities/B07', 'intake', { assetId, participantIds: [actorId] });
  if (object(object(intake).data).state !== 'persisted') throw new Error('PHOTO_INTAKE_NOT_ACCEPTED');
  await post('/v1/capabilities/B08', 'draft', {
    draftId: `${key}-draft`, sourceAssetId: assetId, templateId, participantIds: [actorId], targetAges: [targetAge],
    composition: { sourceAssetIds: [assetId], layout: 'timeline' }, illustrativeLabel: true,
  });
  const quoted = purchase(await post('/v1/photo-purchases', 'purchase', { sku: 'selected-age', generation: {
    sourceAssetId: assetId, templateId, participantIds: [actorId], targetAges: [targetAge], currentAge,
    timelineProfile: 'single-age-v1', seed: `${key}-seed`, promptPolicyVersion: 'age-policy-v1', illustrativeLabel: true,
  } }));
  if (quoted.targetAge !== targetAge) throw new Error('PHOTO_QUOTE_CHANGED');
  return quoted;
}

export async function refreshXhsPhotoPurchase(request: PhotoRequest, purchaseId: string, expectedQuote?: PhotoQuote): Promise<PhotoPurchase> {
  if (!purchasePattern.test(purchaseId)) throw new Error('PHOTO_PURCHASE_INVALID');
  return purchase(await request(`/v1/photo-purchases/${purchaseId}`, { method: 'GET' }), purchaseId, expectedQuote);
}

export async function fulfillXhsPhotoPurchase(
  request: PhotoRequest, purchaseId: string, expectedQuote?: PhotoQuote, isCurrent?: () => boolean,
): Promise<PhotoPurchase> {
  const current = await refreshXhsPhotoPurchase(request, purchaseId, expectedQuote);
  if (current.paymentState !== 'paid') throw new Error('PHOTO_PAYMENT_NOT_CONFIRMED');
  if (isCurrent?.() === false) throw new Error('PHOTO_OPERATION_CANCELLED');
  return purchase(await request(`/v1/photo-purchases/${purchaseId}/fulfill`, {
    body: {}, headers: { 'Idempotency-Key': `${purchaseId}-fulfill` },
  }), purchaseId, current);
}
