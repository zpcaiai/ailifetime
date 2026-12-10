const api = require("./api");

const REQUEST_TYPES = new Set([
  "access", "correction", "export", "withdraw", "delete", "restrict_processing", "appeal",
]);
const STATUSES = new Set(['propagation_pending', 'review_pending', 'awaiting_second_review', 'escalated', 'completed', 'denied']);
const TASK_STATES = new Set(['pending', 'succeeded', 'blocked', 'failed']);
const TARGETS = new Set(['primary_record_store', 'object_storage', 'cache', 'derived_artifacts', 'search_index', 'processing_queue', 'log_references', 'downstream_processors']);

async function submit(input) {
  const participantId = identifier(input && input.participantId, "PARTICIPANT_ID_INVALID");
  const requestType = input && input.requestType;
  if (!REQUEST_TYPES.has(requestType)) throw new Error("RIGHTS_REQUEST_TYPE_INVALID");
  const requestedProcessingPurpose = typeof input.requestedProcessingPurpose === "string"
    ? input.requestedProcessingPurpose.trim() : "";
  if (requestedProcessingPurpose !== "all" && !/^[a-z][a-z0-9_:-]{0,119}$/.test(requestedProcessingPurpose)) {
    throw new Error("RIGHTS_PURPOSE_INVALID");
  }
  const request = api.boundRequestForPurpose("privacy_rights");
  const requestId = input.requestId === undefined ? await api.idempotencyKey("rights", { native: true }) : identifier(input.requestId, "RIGHTS_REQUEST_ID_INVALID");
  if (requestId.length < 16) throw new Error("RIGHTS_REQUEST_ID_INVALID");
  const payload = { requestId, participantId, requestType, requestedProcessingPurpose };
  if (requestType === "correction") {
    const correctionFields = [...new Set((input.correctionFields || []).map((value) => String(value).trim())
      .filter((value) => value !== ""))];
    const correctionPayloadSha256 = typeof input.correctionPayloadSha256 === "string"
      ? input.correctionPayloadSha256.trim().toLowerCase() : "";
    if (correctionFields.length < 1 || correctionFields.length > 50 ||
        correctionFields.some((field) => !/^[a-z][a-z0-9_.-]{0,79}$/.test(field)) ||
        !/^[a-f0-9]{64}$/.test(correctionPayloadSha256)) throw new Error("RIGHTS_CORRECTION_BINDING_INVALID");
    payload.correctionFields = correctionFields;
    payload.correctionPayloadSha256 = correctionPayloadSha256;
  }
  if (requestType === "appeal") {
    payload.parentRequestId = identifier(input.parentRequestId, "RIGHTS_PARENT_INVALID");
    if (payload.parentRequestId === requestId) throw new Error("RIGHTS_PARENT_INVALID");
  }
  const envelope = await request("/v1/commands", {
    data: { command: "rights-request.submit", input: payload },
    headers: { "Idempotency-Key": requestId },
  });
  const data = objectValue(envelope && envelope.data, "RIGHTS_RESPONSE_INVALID");
  const result = project(Object.prototype.hasOwnProperty.call(data, "value") ? data.value : data);
  if (result.requestId !== requestId || result.requestType !== requestType || result.requestedProcessingPurpose !== requestedProcessingPurpose ||
      result.parentRequestId !== (payload.parentRequestId ?? null)) {
    throw new Error("RIGHTS_RECEIPT_MISMATCH");
  }
  return result;
}

async function list(limit = 50) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error("RIGHTS_LIMIT_INVALID");
  const envelope = await api.requestForPurpose("/v1/queries", "privacy_rights", {
    data: { query: "rights-request.list", input: { limit } },
  });
  if (!envelope || !Array.isArray(envelope.data) || envelope.data.length > limit) throw new Error("RIGHTS_RESPONSE_INVALID");
  const rows = envelope.data.map(project);
  if (new Set(rows.map(row => row.requestId)).size !== rows.length) throw new Error("RIGHTS_RESPONSE_INVALID");
  return rows;
}

function project(value) {
  const source = objectValue(value, "RIGHTS_PROJECTION_INVALID");
  const requestId = identifier(source.requestId, "RIGHTS_PROJECTION_INVALID");
  if (!REQUEST_TYPES.has(source.requestType) || !STATUSES.has(source.status) ||
      typeof source.subjectReference !== "string" || !/^subject_[a-f0-9]{16}$/.test(source.subjectReference) ||
      typeof source.requestedProcessingPurpose !== 'string' || !/^[a-z][a-z0-9_:-]{0,119}$/.test(source.requestedProcessingPurpose) ||
      !Array.isArray(source.tasks) || source.tasks.length > 20000) throw new Error("RIGHTS_PROJECTION_INVALID");
  const parentRequestId = source.parentRequestId === undefined ? null : source.parentRequestId;
  if (source.requestType === "appeal") {
    if (identifier(parentRequestId, "RIGHTS_PROJECTION_INVALID") === requestId) invalidProjection();
  } else if (parentRequestId !== null) invalidProjection();
  const result = {
    requestId,
    requestType: source.requestType,
    subjectReference: source.subjectReference,
    requestedProcessingPurpose: source.requestedProcessingPurpose,
    status: source.status,
    submittedAt: timestamp(source.submittedAt),
    dueAt: timestamp(source.dueAt),
    overdue: source.overdue === true,
    completedAt: source.completedAt === null ? null : timestamp(source.completedAt),
    parentRequestId,
    progress: closedProgress(source.progress),
    tasks: source.tasks.map((raw) => {
      const task = objectValue(raw, "RIGHTS_PROJECTION_INVALID");
      return {
        taskId: identifier(task.taskId, "RIGHTS_PROJECTION_INVALID"),
        target: TARGETS.has(task.target) ? task.target : invalidProjection(),
        assetReference: task.assetReference === null ||
          (typeof task.assetReference === "string" && /^asset_[a-f0-9]{16}$/.test(task.assetReference))
          ? task.assetReference : invalidProjection(),
        state: TASK_STATES.has(task.state) ? task.state : invalidProjection(),
        attempts: integer(task.attempts),
      };
    }),
    review: closedReview(source.review),
    explanationCode: typeof source.explanationCode === "string" ? source.explanationCode : invalidProjection(),
  };
  const counts = { total: result.tasks.length, pending: 0, succeeded: 0, blocked: 0, failed: 0 };
  for (const task of result.tasks) counts[task.state]++;
  if (new Set(result.tasks.map(task => task.taskId)).size !== result.tasks.length ||
      Object.keys(counts).some(key => counts[key] !== result.progress[key]) ||
      Date.parse(result.dueAt) < Date.parse(result.submittedAt) ||
      (result.completedAt !== null && Date.parse(result.completedAt) < Date.parse(result.submittedAt)) ||
      result.review.approvals + result.review.denials > 2 ||
      (result.status !== 'completed' && result.completedAt !== null) ||
      (result.status === 'denied' && (result.progress.total !== result.progress.succeeded || result.review.denials !== 2)) ||
      (result.status === 'completed' && (result.completedAt === null || result.progress.total !== result.progress.succeeded ||
        result.review.approvals < 2 || result.review.denials !== 0))) invalidProjection();
  return result;
}

function timestamp(value) {
  return typeof value === 'string' && value.length <= 64 && Number.isFinite(Date.parse(value)) ? value : invalidProjection();
}

function closedProgress(value) {
  const progress = objectValue(value, "RIGHTS_PROJECTION_INVALID");
  return {
    total: integer(progress.total),
    succeeded: integer(progress.succeeded),
    pending: integer(progress.pending),
    blocked: integer(progress.blocked),
    failed: integer(progress.failed),
  };
}

function closedReview(value) {
  const review = objectValue(value, "RIGHTS_PROJECTION_INVALID");
  return {
    approvals: integer(review.approvals),
    denials: integer(review.denials),
    requiredDistinctReviewers: review.requiredDistinctReviewers === 2 ? 2 : invalidProjection(),
  };
}

function integer(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : invalidProjection();
}

function identifier(value, code) {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)) throw new Error(code);
  return value;
}

function objectValue(value, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(code);
  return value;
}

function invalidProjection() { throw new Error("RIGHTS_PROJECTION_INVALID"); }

module.exports = { REQUEST_TYPES, submit, list, project };
