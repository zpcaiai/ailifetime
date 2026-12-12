import type { PhotoRequest as SessionRequest } from './real-photo-upload';

export type PrivacyAction = 'delete' | 'withdraw';
export interface PrivacyCase {
  requestId: string;
  requestType: string;
  status: string;
  submittedAt: string;
  dueAt: string;
  completedAt: string | null;
  progress: { total: number; succeeded: number; pending: number; blocked: number; failed: number };
  review: { approvals: number; denials: number; requiredDistinctReviewers: 2 };
}
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const types = ['access', 'correction', 'export', 'withdraw', 'delete', 'restrict_processing', 'appeal'];
const statuses = ['propagation_pending', 'review_pending', 'awaiting_second_review', 'escalated', 'completed', 'denied'];
const taskStates = ['pending', 'succeeded', 'blocked', 'failed'];
const targets = ['primary_record_store', 'object_storage', 'cache', 'derived_artifacts', 'search_index', 'processing_queue', 'log_references', 'downstream_processors'];
function invalid(): never { throw new Error('PRIVACY_RESPONSE_INVALID'); }
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid();
  return value as Record<string, unknown>;
}
function integer(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) return invalid();
  return value;
}
function date(value: unknown): string {
  if (typeof value !== 'string' || value.length > 64 || !Number.isFinite(Date.parse(value))) return invalid();
  return value;
}
function live(isCurrent: () => boolean) {
  if (!isCurrent()) throw new Error('PRIVACY_OPERATION_CANCELLED');
}

export function projectPrivacyCase(value: unknown): PrivacyCase {
  const row = object(value), p = object(row.progress), r = object(row.review);
  if (typeof row.requestId !== 'string' || !id.test(row.requestId) ||
      typeof row.requestType !== 'string' || !types.includes(row.requestType) ||
      typeof row.status !== 'string' || !statuses.includes(row.status) ||
      typeof row.subjectReference !== 'string' || !/^subject_[a-f0-9]{16}$/.test(row.subjectReference) ||
      typeof row.requestedProcessingPurpose !== 'string' || !/^[a-z][a-z0-9_:-]{0,119}$/.test(row.requestedProcessingPurpose) ||
      !Array.isArray(row.tasks) || row.tasks.length > 20_000 || r.requiredDistinctReviewers !== 2) return invalid();
  const parentRequestId = row.parentRequestId === undefined ? null : row.parentRequestId;
  if (row.requestType === 'appeal') {
    if (typeof parentRequestId !== 'string' || !id.test(parentRequestId) || parentRequestId === row.requestId) return invalid();
  } else if (parentRequestId !== null) return invalid();
  const progress = { total: integer(p.total), succeeded: integer(p.succeeded), pending: integer(p.pending),
    blocked: integer(p.blocked), failed: integer(p.failed) };
  const counts = { total: row.tasks.length, succeeded: 0, pending: 0, blocked: 0, failed: 0 };
  const seen = new Set<string>();
  for (const raw of row.tasks) {
    const task = object(raw);
    if (typeof task.taskId !== 'string' || !id.test(task.taskId) || seen.has(task.taskId) ||
        typeof task.target !== 'string' || !targets.includes(task.target) ||
        typeof task.state !== 'string' || !taskStates.includes(task.state) ||
        (task.assetReference !== null && (typeof task.assetReference !== 'string' || !/^asset_[a-f0-9]{16}$/.test(task.assetReference)))) return invalid();
    integer(task.attempts); seen.add(task.taskId);
    counts[task.state as 'pending' | 'succeeded' | 'blocked' | 'failed']++;
  }
  for (const key of ['total', 'succeeded', 'pending', 'blocked', 'failed'] as const) {
    if (progress[key] !== counts[key]) return invalid();
  }
  const submittedAt = date(row.submittedAt), dueAt = date(row.dueAt);
  const completedAt = row.completedAt === null ? null : date(row.completedAt);
  const review = { approvals: integer(r.approvals), denials: integer(r.denials), requiredDistinctReviewers: 2 as const };
  if (Date.parse(dueAt) < Date.parse(submittedAt) ||
      (completedAt !== null && Date.parse(completedAt) < Date.parse(submittedAt)) ||
      review.approvals + review.denials > 2 ||
      (row.status !== 'completed' && completedAt !== null) ||
      (row.status === 'denied' && (progress.succeeded !== progress.total || review.denials !== 2)) ||
      (row.status === 'completed' && (completedAt === null || progress.succeeded !== progress.total ||
        review.approvals < 2 || review.denials !== 0))) return invalid();
  return { requestId: row.requestId, requestType: row.requestType, status: row.status,
    submittedAt, dueAt, completedAt, progress, review };
}

async function verifiedSelf(request: SessionRequest, isCurrent: () => boolean): Promise<string> {
  live(isCurrent);
  const session = object(object(await request('/v1/session', { method: 'GET' })).session);
  live(isCurrent);
  if (session.authenticationState !== 'server_verified' || session.purpose !== 'privacy_rights' ||
      !Array.isArray(session.roles) || !session.roles.includes('consumer') ||
      typeof session.actorId !== 'string' || !id.test(session.actorId) ||
      typeof session.tenantId !== 'string' || !id.test(session.tenantId)) throw new Error('PRIVACY_SESSION_REQUIRED');
  return session.actorId;
}

export async function submitPrivacyForSelf(request: SessionRequest, action: PrivacyAction, key: string,
  isCurrent: () => boolean): Promise<PrivacyCase> {
  if (!['delete', 'withdraw'].includes(action) || typeof key !== 'string' || key.length < 16 || !id.test(key)) {
    throw new Error('PRIVACY_REQUEST_INVALID');
  }
  const actorId = await verifiedSelf(request, isCurrent);
  const response = object(object(await request('/v1/commands', { method: 'POST',
    headers: { 'Idempotency-Key': key }, body: { command: 'rights-request.submit', input: {
      requestId: key, participantId: actorId, requestType: action, requestedProcessingPurpose: 'all',
    } },
  })).data);
  live(isCurrent);
  const raw = Object.prototype.hasOwnProperty.call(response, 'value') ? response.value : response;
  const result = projectPrivacyCase(raw);
  if (result.requestId !== key || result.requestType !== action || object(raw).requestedProcessingPurpose !== 'all') {
    throw new Error('PRIVACY_RECEIPT_MISMATCH');
  }
  return result;
}

export async function listPrivacyRequests(request: SessionRequest, isCurrent: () => boolean): Promise<PrivacyCase[]> {
  await verifiedSelf(request, isCurrent);
  const data = object(await request('/v1/queries', { method: 'POST',
    body: { query: 'rights-request.list', input: { limit: 50 } },
  })).data;
  live(isCurrent);
  if (!Array.isArray(data) || data.length > 50) return invalid();
  const cases = data.map(projectPrivacyCase);
  if (new Set(cases.map(c => c.requestId)).size !== cases.length) return invalid();
  return cases;
}
