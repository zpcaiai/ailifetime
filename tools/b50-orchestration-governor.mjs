import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, posix, relative, resolve, sep } from "node:path";

export const B50_WORKFLOW_STATES = Object.freeze([
  "planned",
  "ready",
  "running",
  "blocked",
  "failed",
  "review",
  "merged",
  "factory_attested",
  "certified",
]);

const CORE_SHARED_CONTRACT_PATTERNS = Object.freeze([
  { kind: "openapi_contract", match: (p) => p === "services/api/openapi.yaml" || /(?:^|\/)openapi[^/]*\.(?:ya?ml|json)$/iu.test(p) },
  { kind: "postgres_migration_sequence", match: (p) => p === "infra/postgres/migrations" || p.startsWith("infra/postgres/migrations/") },
  { kind: "canonical_contracts", match: (p) => p === "contracts" || p.startsWith("contracts/") },
]);

const NON_RETRYABLE_FAILURE_CLASSES = new Set([
  "authorization",
  "consent",
  "policy",
  "malformed_input",
  "deterministic_contract_violation",
]);

export function sha256Hex(content) {
  return createHash("sha256").update(content).digest("hex");
}

function normalizeRelPath(rawPath) {
  if (typeof rawPath !== "string" || rawPath.trim() === "") {
    throw new Error("B50_INVALID_PATH: path must be a non-empty string");
  }
  const slashNormalized = rawPath.trim().replaceAll("\\", "/").replace(/^\.\/+/u, "").replace(/\/+$/u, "");
  const normalized = posix.normalize(slashNormalized);
  if (normalized === "" || normalized === "." || normalized === ".." || normalized.startsWith("../") || isAbsolute(normalized)) {
    throw new Error(`B50_PATH_ESCAPE: relative repository path required, got '${rawPath}'`);
  }
  return normalized;
}

function pathsOverlap(leftRaw, rightRaw) {
  const left = normalizeRelPath(leftRaw);
  const right = normalizeRelPath(rightRaw);
  return left === right || left.startsWith(`${right}/`) || right.startsWith(`${left}/`);
}

function classifySharedContractKinds(paths) {
  const kinds = new Set();
  for (const raw of paths) {
    const p = normalizeRelPath(raw);
    for (const rule of CORE_SHARED_CONTRACT_PATTERNS) {
      if (rule.match(p)) {
        kinds.add(rule.kind);
      }
    }
    if (p === "infra/postgres" || p === "services/api") {
      // Broad directory lock implicitly covers shared contract or migration sequence inside it
      if (p === "infra/postgres") kinds.add("postgres_migration_sequence");
      if (p === "services/api") kinds.add("openapi_contract");
    }
  }
  return [...kinds].sort();
}

function runGit(cwd, args) {
  const res = spawnSync("git", args, { cwd, encoding: "utf8", timeout: 15_000 });
  if (res.error) {
    throw new Error(`B50_GIT_EXEC_FAILED: git ${args.join(" ")}: ${res.error.message}`);
  }
  return res;
}

function defaultVerifyCompletionReport(repoRoot, expectedBatchId, reportRelOrAbs) {
  const reportPath = isAbsolute(reportRelOrAbs) ? resolve(reportRelOrAbs) : resolve(repoRoot, reportRelOrAbs);
  const relToRepo = relative(repoRoot, reportPath);
  if (relToRepo === ".." || relToRepo.startsWith(`..${sep}`) || isAbsolute(relToRepo)) {
    return { valid: false, reason: "completion report escapes repository root" };
  }
  if (!existsSync(reportPath) || !statSync(reportPath).isFile()) {
    return { valid: false, reason: "completion report file does not exist" };
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(reportPath, "utf8"));
  } catch {
    return { valid: false, reason: "completion report is not valid JSON" };
  }
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    parsed.batch_id !== expectedBatchId ||
    parsed.status !== "passed" ||
    typeof parsed.commit !== "string" ||
    !/^[a-f0-9]{40}$/iu.test(parsed.commit) ||
    !Array.isArray(parsed.tests) ||
    parsed.tests.length === 0 ||
    !Array.isArray(parsed.evidence) ||
    parsed.evidence.length === 0 ||
    parsed.traceability === null ||
    typeof parsed.traceability !== "object"
  ) {
    return { valid: false, reason: "completion report failed mandatory schema/status/commit/evidence checks" };
  }
  for (let i = 1; i <= 5; i += 1) {
    const reqId = `${expectedBatchId}-R0${i}`;
    const trace = parsed.traceability[reqId];
    if (
      trace === null ||
      typeof trace !== "object" ||
      !Array.isArray(trace.source_files) ||
      trace.source_files.length === 0 ||
      !Array.isArray(trace.tests) ||
      trace.tests.length === 0 ||
      !Array.isArray(trace.evidence) ||
      trace.evidence.length === 0
    ) {
      return { valid: false, reason: `completion report lacks complete traceability for ${reqId}` };
    }
  }
  const bytes = readFileSync(reportPath);
  return {
    valid: true,
    reportPath,
    sha256: sha256Hex(bytes),
    commit: parsed.commit,
  };
}

/**
 * B50-R01: Parse the batch manifest DAG, detect cycles, and transition batches to `ready`
 * ONLY when every upstream dependency has an attested state AND a validated completion report.
 */
export function evaluateDagReadiness({
  repoRoot,
  manifestBatches,
  stateBatches,
  verifyCompletionReport = defaultVerifyCompletionReport,
}) {
  if (!Array.isArray(manifestBatches) || manifestBatches.length === 0) {
    throw new Error("B50_INVALID_MANIFEST: manifestBatches must be a non-empty array");
  }
  const byId = new Map();
  for (const batch of manifestBatches) {
    if (!batch || typeof batch.id !== "string" || byId.has(batch.id)) {
      throw new Error(`B50_DUPLICATE_OR_INVALID_BATCH: ${String(batch?.id)}`);
    }
    byId.set(batch.id, batch);
  }

  // Topological cycle check (Kahn's algorithm)
  const inDegree = new Map();
  const dependents = new Map();
  for (const [id, batch] of byId.entries()) {
    const deps = Array.isArray(batch.depends_on) ? batch.depends_on : [];
    for (const dep of deps) {
      if (!byId.has(dep)) {
        throw new Error(`B50_UNKNOWN_DEPENDENCY: ${id} depends on unknown batch ${dep}`);
      }
      dependents.set(dep, [...(dependents.get(dep) ?? []), id]);
    }
    inDegree.set(id, deps.length);
  }
  const queue = [...inDegree.entries()].filter(([, deg]) => deg === 0).map(([id]) => id);
  let visited = 0;
  while (queue.length > 0) {
    const cur = queue.shift();
    visited += 1;
    for (const next of dependents.get(cur) ?? []) {
      const nextDeg = (inDegree.get(next) ?? 0) - 1;
      inDegree.set(next, nextDeg);
      if (nextDeg === 0) queue.push(next);
    }
  }
  if (visited !== byId.size) {
    throw new Error("B50_DAG_CYCLE_DETECTED: batch dependency graph contains a cycle");
  }

  const readyBatchIds = [];
  const blockedByDependencies = {};

  for (const batch of manifestBatches) {
    const current = stateBatches?.[batch.id];
    const currentState = current?.state ?? "planned";
    if (currentState !== "planned" && currentState !== "ready") {
      continue;
    }
    const deps = Array.isArray(batch.depends_on) ? batch.depends_on : [];
    const unmet = [];
    for (const depId of deps) {
      const depEntry = stateBatches?.[depId];
      const depState = depEntry?.state;
      const isAttested = depState === "factory_attested" || depState === "certified";
      if (!isAttested) {
        unmet.push({ dependencyId: depId, reason: `state is '${depState ?? "missing"}', expected 'factory_attested'` });
        continue;
      }
      const reportRef = depEntry?.completion_report;
      if (typeof reportRef !== "string" || reportRef.trim() === "") {
        unmet.push({ dependencyId: depId, reason: "missing completion_report path" });
        continue;
      }
      const check = verifyCompletionReport(repoRoot, depId, reportRef);
      if (!check.valid) {
        unmet.push({ dependencyId: depId, reason: check.reason ?? "completion report failed verification" });
      }
    }
    if (unmet.length === 0) {
      readyBatchIds.push(batch.id);
    } else {
      blockedByDependencies[batch.id] = unmet;
    }
  }

  return Object.freeze({
    readyBatchIds: Object.freeze(readyBatchIds),
    blockedByDependencies: Object.freeze(blockedByDependencies),
    totalBatches: byId.size,
  });
}

/**
 * B50-R02: Enforce isolated worktree/branch, file-lock disjointness, vendored skill-package
 * immutability, and explicit contract-owner serialization for shared OpenAPI/contracts/migrations.
 */
export function detectWorktreeAndContractConflicts({
  candidateBatchId,
  candidateWorktree,
  candidateBranch,
  candidateAllowedPaths,
  candidateSharedContracts = [],
  contractOwnerBatchId = null,
  activeBatches = {},
}) {
  if (typeof candidateBatchId !== "string" || candidateBatchId.trim() === "") {
    throw new Error("B50_INVALID_CANDIDATE: candidateBatchId is required");
  }
  if (typeof candidateWorktree !== "string" || candidateWorktree.trim() === "") {
    throw new Error("B50_INVALID_WORKTREE: candidateWorktree is required");
  }
  if (typeof candidateBranch !== "string" || candidateBranch.trim() === "" || candidateBranch === "main") {
    throw new Error("B50_INVALID_BRANCH: each batch requires an isolated non-main feature branch");
  }
  if (!Array.isArray(candidateAllowedPaths) || candidateAllowedPaths.length === 0) {
    throw new Error("B50_EMPTY_ALLOWED_PATHS: candidateAllowedPaths must declare explicit write ownership");
  }

  const normalizedAllowed = candidateAllowedPaths.map(normalizeRelPath);
  const normalizedShared = candidateSharedContracts.map(normalizeRelPath);
  const allCandidatePaths = [...new Set([...normalizedAllowed, ...normalizedShared])];

  for (const p of allCandidatePaths) {
    if (pathsOverlap(p, ".ai-life-time-machine/skill-package")) {
      return Object.freeze({
        allowed: false,
        code: "VENDORED_SKILL_PACKAGE_IMMUTABLE",
        conflicts: Object.freeze([{ path: p, reason: "vendored factory skill-package is checksum-sealed and read-only" }]),
      });
    }
  }

  const conflicts = [];
  const candidateContractKinds = classifySharedContractKinds(allCandidatePaths);
  const resolvedCandidateWorktree = resolve(candidateWorktree);

  for (const [otherBatchId, entry] of Object.entries(activeBatches)) {
    if (otherBatchId === candidateBatchId || !entry) continue;
    if (entry.state !== "running" && entry.state !== "review") continue;

    if (typeof entry.worktree === "string" && entry.worktree.trim() !== "" && resolve(entry.worktree) === resolvedCandidateWorktree) {
      conflicts.push({
        type: "DUPLICATE_WORKTREE",
        otherBatchId,
        detail: `worktree '${candidateWorktree}' is already leased to ${otherBatchId}`,
      });
    }
    if (typeof entry.branch === "string" && entry.branch.trim() === candidateBranch.trim()) {
      conflicts.push({
        type: "DUPLICATE_BRANCH",
        otherBatchId,
        detail: `branch '${candidateBranch}' is already leased to ${otherBatchId}`,
      });
    }

    const otherAllowed = Array.isArray(entry.allowed_paths) ? entry.allowed_paths.map(normalizeRelPath) : [];
    const otherShared = Array.isArray(entry.shared_contracts) ? entry.shared_contracts.map(normalizeRelPath) : [];
    const allOtherPaths = [...new Set([...otherAllowed, ...otherShared])];

    for (const left of normalizedAllowed) {
      for (const right of otherAllowed) {
        if (pathsOverlap(left, right)) {
          conflicts.push({
            type: "OVERLAPPING_FILE_LOCK",
            otherBatchId,
            path: left,
            otherPath: right,
            detail: `path '${left}' overlaps with '${right}' owned by ${otherBatchId}`,
          });
        }
      }
    }

    const otherContractKinds = classifySharedContractKinds(allOtherPaths);
    const sharedKinds = candidateContractKinds.filter((k) => otherContractKinds.includes(k));
    for (const kind of sharedKinds) {
      const agreedOwner =
        typeof contractOwnerBatchId === "string" &&
        contractOwnerBatchId.trim() !== "" &&
        entry.contract_owner_batch_id === contractOwnerBatchId &&
        contractOwnerBatchId === candidateBatchId &&
        entry.shared_contract_delegated_to === candidateBatchId;
      if (!agreedOwner) {
        conflicts.push({
          type: "UNCOORDINATED_SHARED_CONTRACT_CONFLICT",
          contractKind: kind,
          otherBatchId,
          detail: `uncoordinated concurrent modification of ${kind} between ${candidateBatchId} and ${otherBatchId}`,
        });
      }
    }
  }

  return Object.freeze({
    allowed: conflicts.length === 0,
    code: conflicts.length === 0 ? "OK" : conflicts[0].type,
    sharedContractKinds: Object.freeze(candidateContractKinds),
    conflicts: Object.freeze(conflicts),
  });
}

/**
 * B50-R03: Build a deterministic, content-hashed Agent context package binding baseline,
 * Skill, Batch reference, contracts, verified dependency evidence digests, allowed paths,
 * forbidden operations, bounded repair budget, and repo-native acceptance commands.
 */
export function buildAgentContextPackage({
  repoRoot,
  batchId,
  baselineReportPath = "evidence/baseline/baseline-report.md",
  manifestBatches,
  stateBatches,
  allowedPaths,
  sharedContracts = [],
  forbiddenOperations = [],
  acceptanceCommands = [],
  maxRepairAttempts = 3,
  maxRepairCostMinor = 1500,
}) {
  const root = resolve(repoRoot);
  const batch = manifestBatches.find((item) => item.id === batchId);
  if (!batch) {
    throw new Error(`B50_BATCH_NOT_FOUND: unknown batch '${batchId}'`);
  }
  const normalizedAllowed = (allowedPaths ?? batch.target_modules ?? []).map(normalizeRelPath);
  if (normalizedAllowed.length === 0) {
    throw new Error(`B50_CONTEXT_NO_ALLOWED_PATHS: batch '${batchId}' has no declared allowedPaths`);
  }
  if (!Array.isArray(acceptanceCommands) || acceptanceCommands.length === 0) {
    throw new Error(`B50_CONTEXT_NO_ACCEPTANCE_COMMANDS: batch '${batchId}' requires deterministic acceptanceCommands`);
  }

  const verifiedDependencies = [];
  for (const depId of batch.depends_on ?? []) {
    const depState = stateBatches?.[depId];
    const check = defaultVerifyCompletionReport(root, depId, depState?.completion_report ?? "");
    if (!check.valid) {
      throw new Error(`B50_UNVERIFIED_DEPENDENCY_FOR_CONTEXT: ${depId}: ${check.reason}`);
    }
    verifiedDependencies.push({
      batchId: depId,
      reportPath: relative(root, check.reportPath).replaceAll("\\", "/"),
      sha256: check.sha256,
      commit: check.commit,
    });
  }

  const baselineAbs = resolve(root, baselineReportPath);
  const baselineSha256 = existsSync(baselineAbs) && statSync(baselineAbs).isFile()
    ? sha256Hex(readFileSync(baselineAbs))
    : null;

  const mandatoryForbidden = [
    "production_account_access",
    "real_customer_media_access",
    "vendored_skill_package_mutation",
    "force_push_main",
    "promote_local_state_to_production_certified",
  ];
  const mergedForbidden = [...new Set([...mandatoryForbidden, ...forbiddenOperations])].sort();

  const unsignedPackage = {
    schemaVersion: "ltm.b50.context-package.v1",
    scope: "code_implementation_only",
    productionCertification: "NOT_CERTIFIED",
    productionReleaseApproved: false,
    batchId: batch.id,
    title: batch.title,
    skill: batch.skill,
    skillEntry: `skills/${batch.skill}/SKILL.md`,
    batchReference: batch.reference,
    requirementIds: [...batch.requirement_ids],
    baselineReport: {
      path: normalizeRelPath(baselineReportPath),
      sha256: baselineSha256,
    },
    relatedContracts: [
      "contracts/error-catalog.yaml",
      "services/api/openapi.yaml",
      ".ai-life-time-machine/skill-package/schemas/completion-report.schema.json",
    ],
    verifiedDependencies,
    allowedPaths: normalizedAllowed,
    sharedContracts: sharedContracts.map(normalizeRelPath),
    forbiddenOperations: mergedForbidden,
    repairBudget: {
      maxAttempts: maxRepairAttempts,
      maxCostMinor: maxRepairCostMinor,
    },
    acceptanceCommands: [...acceptanceCommands],
  };

  const packageSha256 = sha256Hex(JSON.stringify(unsignedPackage));
  return Object.freeze({
    ...unsignedPackage,
    packageSha256,
  });
}

/**
 * B50-R04 + Negative Case `Agent 失联但锁未释放`:
 * Reclaim an expired running lease ONLY after `lease_expires_at <= nowIso`, while strictly
 * preserving the agent's worktree, uncommitted diff, untracked files, and log artifacts on disk.
 */
export function reclaimDisconnectedLeasePreservingWorktree({
  stateBatches,
  batchId,
  nowIso,
  reclaimedBy,
  logPaths = [],
}) {
  const entry = stateBatches?.[batchId];
  if (!entry) {
    throw new Error(`B50_BATCH_NOT_FOUND: '${batchId}' is missing from stateBatches`);
  }
  if (entry.state !== "running") {
    throw new Error(`B50_LEASE_RECLAIM_INVALID_STATE: batch '${batchId}' is '${entry.state}', expected 'running'`);
  }
  if (typeof reclaimedBy !== "string" || reclaimedBy.trim() === "") {
    throw new Error("B50_RECLAIMED_BY_REQUIRED: reclaimedBy identifier is required");
  }
  const nowMs = Date.parse(nowIso);
  const expiresMs = Date.parse(entry.lease_expires_at ?? "");
  if (Number.isNaN(nowMs) || Number.isNaN(expiresMs)) {
    throw new Error("B50_INVALID_LEASE_TIMESTAMP: nowIso and lease_expires_at must be valid ISO-8601 timestamps");
  }
  if (expiresMs > nowMs) {
    throw new Error(`B50_LEASE_STILL_ACTIVE: lease owned by '${entry.lease_owner}' does not expire until ${entry.lease_expires_at}`);
  }

  const worktreePath = entry.worktree;
  let headCommit = null;
  let dirtyFiles = [];
  let uncommittedDiffSha256 = null;
  let worktreeExists = false;

  if (typeof worktreePath === "string" && worktreePath.trim() !== "" && existsSync(worktreePath)) {
    worktreeExists = true;
    const headRes = runGit(worktreePath, ["rev-parse", "HEAD"]);
    if (headRes.status === 0) {
      headCommit = headRes.stdout.trim();
    }
    const statusRes = runGit(worktreePath, ["status", "--porcelain"]);
    if (statusRes.status === 0) {
      dirtyFiles = statusRes.stdout
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
    }
    const diffRes = runGit(worktreePath, ["diff", "HEAD"]);
    if (diffRes.status === 0) {
      uncommittedDiffSha256 = sha256Hex(diffRes.stdout);
    }
  }

  const preservedLogs = logPaths
    .filter((p) => typeof p === "string" && existsSync(p) && statSync(p).isFile())
    .map((p) => ({
      path: p,
      sha256: sha256Hex(readFileSync(p)),
    }));

  const recoveryCheckpoint = Object.freeze({
    previousOwner: entry.lease_owner ?? null,
    reclaimedBy: reclaimedBy.trim(),
    reclaimedAt: new Date(nowMs).toISOString(),
    preservedWorktree: worktreePath ?? null,
    preservedBranch: entry.branch ?? null,
    worktreeExists,
    headCommit,
    dirtyFiles: Object.freeze(dirtyFiles),
    uncommittedDiffSha256,
    preservedLogs: Object.freeze(preservedLogs),
  });

  const updatedBatch = Object.freeze({
    ...entry,
    state: "ready",
    lease_owner: null,
    lease_expires_at: null,
    allowed_paths: [],
    recovery_checkpoint: recoveryCheckpoint,
    notes: [
      entry.notes ?? "",
      `expired_lease_reclaimed_by=${reclaimedBy.trim()} worktree_preserved=true dirty_count=${dirtyFiles.length}`,
    ]
      .filter(Boolean)
      .join(" | "),
  });

  return Object.freeze({
    updatedBatch,
    recoveryCheckpoint,
  });
}

/**
 * B50 Constraint #3: Cap automatic implementation/verification repair loops by both attempt count
 * (default <= 3) and monetary/token cost budget, escalating to human review with explicit root cause.
 */
export function recordBoundedRepairAttempt({
  ledger = {},
  batchId,
  attemptCostMinor,
  failureClass,
  rootCause,
  recoveryPlan,
  maxAttempts = 3,
  maxCostMinor = 1500,
  nowIso = new Date().toISOString(),
}) {
  if (typeof batchId !== "string" || batchId.trim() === "") {
    throw new Error("B50_INVALID_BATCH_ID: batchId is required");
  }
  if (!Number.isSafeInteger(attemptCostMinor) || attemptCostMinor < 0) {
    throw new Error("B50_INVALID_REPAIR_COST: attemptCostMinor must be a non-negative integer");
  }
  if (typeof rootCause !== "string" || rootCause.trim().length < 5) {
    throw new Error("B50_ROOT_CAUSE_REQUIRED: rootCause explanation is required for repair governance");
  }

  const prior = ledger[batchId] ?? { attemptCount: 0, totalCostMinor: 0, history: [] };
  const attemptCount = prior.attemptCount + 1;
  const totalCostMinor = prior.totalCostMinor + attemptCostMinor;
  const nonRetryable = NON_RETRYABLE_FAILURE_CLASSES.has(failureClass);
  const attemptsExceeded = attemptCount > maxAttempts;
  const budgetExceeded = totalCostMinor > maxCostMinor;
  const escalate = nonRetryable || attemptsExceeded || budgetExceeded;

  const escalationReason = nonRetryable
    ? `NON_RETRYABLE_FAILURE_CLASS:${failureClass}`
    : attemptsExceeded
      ? `MAX_REPAIR_ATTEMPTS_EXCEEDED:${attemptCount}>${maxAttempts}`
      : budgetExceeded
        ? `MAX_REPAIR_BUDGET_EXCEEDED:${totalCostMinor}>${maxCostMinor}`
        : null;

  const record = Object.freeze({
    batchId,
    attemptCount,
    totalCostMinor,
    maxAttempts,
    maxCostMinor,
    state: escalate ? "blocked" : "running",
    retryAllowed: !escalate,
    humanEscalationRequired: escalate,
    escalationReason,
    rootCause: rootCause.trim(),
    recoveryPlan: (recoveryPlan ?? "Inspect preserved worktree diff, logs, and failing gate output before manual resume.").trim(),
    updatedAt: nowIso,
    history: Object.freeze([
      ...prior.history,
      Object.freeze({
        attempt: attemptCount,
        costMinor: attemptCostMinor,
        failureClass,
        rootCause: rootCause.trim(),
        at: nowIso,
      }),
    ]),
  });

  return Object.freeze({
    record,
    nextLedger: Object.freeze({
      ...ledger,
      [batchId]: record,
    }),
  });
}

/**
 * B50-R05 + Negative Case `PR 合并后依赖批次基线变旧`:
 * Verify that the batch worktree includes the latest main/upstream dependency commits (no stale base),
 * has a clean working tree, and restricts `baseCommit..HEAD` diff to `allowedPaths U sharedContracts`.
 */
export function detectStaleBaseAndDiffViolations({
  worktreePath,
  baseCommit,
  allowedPaths,
  sharedContracts = [],
  upstreamDependencyCommits = {},
  currentMainCommit = null,
}) {
  const worktree = resolve(worktreePath);
  const headRes = runGit(worktree, ["rev-parse", "HEAD"]);
  if (headRes.status !== 0) {
    throw new Error(`B50_GIT_HEAD_UNREADABLE: ${headRes.stderr}`);
  }
  const headCommit = headRes.stdout.trim();

  let behindMain = false;
  if (typeof currentMainCommit === "string" && currentMainCommit.trim() !== "") {
    const mainAnc = runGit(worktree, ["merge-base", "--is-ancestor", currentMainCommit.trim(), headCommit]);
    if (mainAnc.status !== 0) {
      behindMain = true;
    }
  }

  const staleDependencies = [];
  for (const [depId, depCommit] of Object.entries(upstreamDependencyCommits)) {
    if (typeof depCommit !== "string" || depCommit.trim() === "") continue;
    const anc = runGit(worktree, ["merge-base", "--is-ancestor", depCommit.trim(), headCommit]);
    if (anc.status !== 0) {
      staleDependencies.push({ dependencyId: depId, requiredCommit: depCommit.trim() });
    }
  }

  const permitted = [...allowedPaths, ...sharedContracts].map(normalizeRelPath);
  const diffRes = runGit(worktree, ["diff", "--name-only", `${baseCommit}..${headCommit}`]);
  if (diffRes.status !== 0) {
    throw new Error(`B50_GIT_DIFF_FAILED: ${diffRes.stderr}`);
  }
  const changedFiles = diffRes.stdout
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map(normalizeRelPath);

  const outOfScopeFiles = changedFiles.filter(
    (changed) => !permitted.some((allowed) => pathsOverlap(changed, allowed)),
  );

  const statusRes = runGit(worktree, ["status", "--porcelain"]);
  const uncommittedFiles = statusRes.status === 0
    ? statusRes.stdout.split("\n").map((l) => l.trim()).filter(Boolean)
    : ["UNKNOWN_DIRTY_STATE"];

  const staleBaseDetected = behindMain || staleDependencies.length > 0;
  const gateAllowed = !staleBaseDetected && outOfScopeFiles.length === 0 && uncommittedFiles.length === 0;

  return Object.freeze({
    headCommit,
    baseCommit,
    behindMain,
    staleDependencies: Object.freeze(staleDependencies),
    staleBaseDetected,
    changedFiles: Object.freeze(changedFiles),
    outOfScopeFiles: Object.freeze(outOfScopeFiles),
    uncommittedFiles: Object.freeze(uncommittedFiles),
    gateAllowed,
  });
}

/**
 * B50-R05: Assemble auditable PR & completion metadata ONLY after diff/stale-base checks,
 * deterministic batch gates, evidence artifacts, and R01..R05 traceability have all passed.
 */
export function buildVerifiedPrMetadata({
  batchId,
  title,
  branch,
  baseCommit,
  diffCheck,
  gateResults,
  evidencePaths,
  traceability,
}) {
  if (!diffCheck || diffCheck.gateAllowed !== true) {
    throw new Error(
      `UNVERIFIED_BATCH_CANNOT_COMPLETE: diff or stale-base check failed (staleBase=${Boolean(diffCheck?.staleBaseDetected)}, outOfScope=${diffCheck?.outOfScopeFiles?.length ?? "unknown"})`,
    );
  }
  if (!Array.isArray(gateResults) || gateResults.length === 0 || gateResults.some((g) => g.exitCode !== 0)) {
    throw new Error("UNVERIFIED_BATCH_CANNOT_COMPLETE: all deterministic batch gate commands must execute with exitCode === 0");
  }
  if (!Array.isArray(evidencePaths) || evidencePaths.length === 0) {
    throw new Error("UNVERIFIED_BATCH_CANNOT_COMPLETE: reproducible evidence artifacts are required");
  }
  for (let i = 1; i <= 5; i += 1) {
    const reqId = `${batchId}-R0${i}`;
    const item = traceability?.[reqId];
    if (
      !item ||
      !Array.isArray(item.source_files) ||
      item.source_files.length === 0 ||
      !Array.isArray(item.symbols) ||
      item.symbols.length === 0 ||
      !Array.isArray(item.tests) ||
      item.tests.length === 0 ||
      !Array.isArray(item.evidence) ||
      item.evidence.length === 0
    ) {
      throw new Error(`UNVERIFIED_BATCH_CANNOT_COMPLETE: incomplete traceability for ${reqId}`);
    }
  }

  return Object.freeze({
    batchId,
    title,
    branch,
    baseCommit,
    resultCommit: diffCheck.headCommit,
    changedFiles: diffCheck.changedFiles,
    gateCommandsPassed: gateResults.length,
    evidenceCount: evidencePaths.length,
    workflowTargetState: "review",
    scope: "code_implementation_only",
    productionReleaseApproved: false,
    externalCertification: "NOT_CERTIFIED",
  });
}
