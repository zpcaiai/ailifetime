import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  buildAgentContextPackage,
  buildVerifiedPrMetadata,
  detectStaleBaseAndDiffViolations,
  detectWorktreeAndContractConflicts,
  evaluateDagReadiness,
  reclaimDisconnectedLeasePreservingWorktree,
  recordBoundedRepairAttempt,
} from "./b50-orchestration-governor.mjs";

function initGitSandbox(testContext) {
  const sandbox = mkdtempSync(join(tmpdir(), "ltm-b50-governor-"));
  testContext.after(() => rmSync(sandbox, { recursive: true, force: true, maxRetries: 3, retryDelay: 25 }));
  const repo = join(sandbox, "repo");
  mkdirSync(repo, { recursive: true });
  for (const args of [
    ["init", "--initial-branch=main"],
    ["config", "user.email", "b50-test@example.invalid"],
    ["config", "user.name", "B50 Governor Test"],
  ]) {
    const res = spawnSync("git", args, { cwd: repo, encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
  }
  mkdirSync(join(repo, "evidence/baseline"), { recursive: true });
  mkdirSync(join(repo, "evidence/completion"), { recursive: true });
  mkdirSync(join(repo, "tools"), { recursive: true });
  writeFileSync(join(repo, "evidence/baseline/baseline-report.md"), "# Baseline\ncommit: initial\n");
  writeFileSync(join(repo, "tools/seed.txt"), "seed\n");
  assert.equal(spawnSync("git", ["add", "."], { cwd: repo }).status, 0);
  assert.equal(spawnSync("git", ["commit", "-m", "initial"], { cwd: repo }).status, 0);
  const baseCommit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).stdout.trim();
  return { sandbox, repo, baseCommit };
}

function writeValidCompletionReport(repo, batchId, commit) {
  const relPath = `evidence/completion/${batchId}.json`;
  const traceability = {};
  for (let i = 1; i <= 5; i += 1) {
    traceability[`${batchId}-R0${i}`] = {
      source_files: ["tools/seed.txt"],
      symbols: ["seedSymbol"],
      tests: ["tools/b50-orchestration-governor.test.mjs"],
      evidence: [`evidence/${batchId}/traceability.json`],
    };
  }
  const report = {
    batch_id: batchId,
    status: "passed",
    commit,
    changed_files: ["tools/seed.txt"],
    entrypoints: ["tools/seed.txt"],
    tests: ["node --test tools/b50-orchestration-governor.test.mjs"],
    evidence: [`evidence/${batchId}/traceability.json`],
    migrations: [],
    risks: [],
    follow_ups: [],
    traceability,
  };
  writeFileSync(join(repo, relPath), `${JSON.stringify(report, null, 2)}\n`);
  return relPath;
}

test("B50-R01 & B50-R03: DAG readiness requires schema-valid completion reports and builds deterministic Agent context packages", (t) => {
  const { repo, baseCommit } = initGitSandbox(t);
  const manifestBatches = [
    {
      id: "B00",
      title: "Repository Baseline",
      skill: "orchestrating-life-time-machine",
      reference: ".ai-life-time-machine/skill-package/skills/orchestrating-life-time-machine/references/B00.md",
      depends_on: [],
      requirement_ids: ["B00-R01", "B00-R02", "B00-R03", "B00-R04", "B00-R05"],
    },
    {
      id: "B01",
      title: "Architecture",
      skill: "bootstrapping-life-time-machine-platform",
      reference: ".ai-life-time-machine/skill-package/skills/bootstrapping-life-time-machine-platform/references/B01.md",
      depends_on: ["B00"],
      requirement_ids: ["B01-R01", "B01-R02", "B01-R03", "B01-R04", "B01-R05"],
    },
  ];

  // B00 marked factory_attested WITHOUT valid completion report on disk -> B01 MUST NOT enter ready
  const premature = evaluateDagReadiness({
    repoRoot: repo,
    manifestBatches,
    stateBatches: {
      B00: { state: "factory_attested", completion_report: "evidence/completion/B00-missing.json" },
      B01: { state: "planned" },
    },
  });
  assert.deepEqual(premature.readyBatchIds, []);
  assert.equal(premature.blockedByDependencies.B01.length, 1);

  // Write valid B00 report -> B01 enters ready and context package seals dependency SHA-256
  const b00Report = writeValidCompletionReport(repo, "B00", baseCommit);
  const verified = evaluateDagReadiness({
    repoRoot: repo,
    manifestBatches,
    stateBatches: {
      B00: { state: "factory_attested", completion_report: b00Report },
      B01: { state: "planned" },
    },
  });
  assert.deepEqual(verified.readyBatchIds, ["B01"]);

  const pkg = buildAgentContextPackage({
    repoRoot: repo,
    batchId: "B01",
    manifestBatches,
    stateBatches: {
      B00: { state: "factory_attested", completion_report: b00Report },
    },
    allowedPaths: ["packages/core/src"],
    acceptanceCommands: ["pnpm --filter @ltm/core test"],
  });
  assert.equal(pkg.scope, "code_implementation_only");
  assert.equal(pkg.productionCertification, "NOT_CERTIFIED");
  assert.equal(pkg.productionReleaseApproved, false);
  assert.equal(pkg.verifiedDependencies.length, 1);
  assert.equal(pkg.verifiedDependencies[0].batchId, "B00");
  assert.match(pkg.verifiedDependencies[0].sha256, /^[a-f0-9]{64}$/);
  assert.match(pkg.baselineReport.sha256, /^[a-f0-9]{64}$/);
  assert.equal(pkg.repairBudget.maxAttempts, 3);
});

test("B50-R02 & Negative Case `共享 OpenAPI 冲突`: blocks uncoordinated shared OpenAPI, migration sequence, overlapping paths, and vendored package writes", () => {
  const activeBatches = {
    B25: {
      state: "running",
      worktree: "/tmp/wt-b25",
      branch: "feat/b25",
      allowed_paths: ["services/commerce-platform/src"],
      shared_contracts: ["services/api/openapi.yaml"],
    },
  };

  // 1. Negative Case: 共享 OpenAPI 冲突 (two agents touching services/api/openapi.yaml without coordination)
  const openapiConflict = detectWorktreeAndContractConflicts({
    candidateBatchId: "B31",
    candidateWorktree: "/tmp/wt-b31",
    candidateBranch: "feat/b31",
    candidateAllowedPaths: ["services/partner-channel-platform/src"],
    candidateSharedContracts: ["services/api/openapi.yaml"],
    activeBatches,
  });
  assert.equal(openapiConflict.allowed, false);
  assert.equal(openapiConflict.code, "UNCOORDINATED_SHARED_CONTRACT_CONFLICT");
  assert.equal(openapiConflict.conflicts[0].contractKind, "openapi_contract");

  // 2. Concurrent migration sequence collision (infra/postgres/migrations/*)
  const migrationConflict = detectWorktreeAndContractConflicts({
    candidateBatchId: "B26",
    candidateWorktree: "/tmp/wt-b26",
    candidateBranch: "feat/b26",
    candidateAllowedPaths: ["infra/postgres/migrations/008_payments.sql"],
    activeBatches: {
      B15: {
        state: "running",
        worktree: "/tmp/wt-b15",
        branch: "feat/b15",
        allowed_paths: ["infra/postgres/migrations/008_tenancy.sql"],
      },
    },
  });
  assert.equal(migrationConflict.allowed, false);
  assert.equal(migrationConflict.code, "UNCOORDINATED_SHARED_CONTRACT_CONFLICT");
  assert.equal(migrationConflict.conflicts[0].contractKind, "postgres_migration_sequence");

  // 3. Sealed vendored skill-package protection
  const vendorMutation = detectWorktreeAndContractConflicts({
    candidateBatchId: "B50",
    candidateWorktree: "/tmp/wt-b50",
    candidateBranch: "feat/b50",
    candidateAllowedPaths: [".ai-life-time-machine/skill-package/manifests/batches.json"],
    activeBatches: {},
  });
  assert.equal(vendorMutation.allowed, false);
  assert.equal(vendorMutation.code, "VENDORED_SKILL_PACKAGE_IMMUTABLE");

  // 4. Disjoint paths & worktrees succeed cleanly
  const clean = detectWorktreeAndContractConflicts({
    candidateBatchId: "B50",
    candidateWorktree: "/tmp/wt-b50",
    candidateBranch: "feat/b50",
    candidateAllowedPaths: ["tools/b50-orchestration-governor.mjs"],
    activeBatches,
  });
  assert.equal(clean.allowed, true);
  assert.equal(clean.code, "OK");
});

test("B50-R04, Constraint #2/#3 & Negative Case `Agent 失联但锁未释放`: reclaims expired lease while preserving dirty worktree/logs and caps auto-repair loops", (t) => {
  const { sandbox, repo } = initGitSandbox(t);
  const worktree = join(sandbox, "wt-b26-disconnected");
  const addWt = spawnSync("git", ["worktree", "add", "-b", "feat/b26", worktree, "HEAD"], {
    cwd: repo,
    encoding: "utf8",
  });
  assert.equal(addWt.status, 0, addWt.stderr);

  // Disconnected agent left uncommitted work and a diagnostic log file
  const dirtySourcePath = join(worktree, "tools/seed.txt");
  const uncommittedContent = "seed\npartial-agent-progress-must-not-be-deleted\n";
  writeFileSync(dirtySourcePath, uncommittedContent);
  const agentLogPath = join(sandbox, "agent-b26.log");
  writeFileSync(agentLogPath, "step 1 ok\nlost heartbeat at step 2\n");

  const stateBatches = {
    B26: {
      state: "running",
      lease_owner: "codex-worker-7",
      lease_expires_at: "2026-12-20T01:00:00.000Z",
      worktree,
      branch: "feat/b26",
      allowed_paths: ["tools"],
      notes: "started B26",
    },
  };

  // Active lease BEFORE expiry cannot be stolen!
  assert.throws(
    () =>
      reclaimDisconnectedLeasePreservingWorktree({
        stateBatches,
        batchId: "B26",
        nowIso: "2026-12-20T00:59:00.000Z",
        reclaimedBy: "coordinator",
      }),
    /B50_LEASE_STILL_ACTIVE/,
  );

  // After expiry: reclaim succeeds AND preserves uncommitted diff + log byte-for-byte!
  const reclaimed = reclaimDisconnectedLeasePreservingWorktree({
    stateBatches,
    batchId: "B26",
    nowIso: "2026-12-20T01:05:00.000Z",
    reclaimedBy: "coordinator",
    logPaths: [agentLogPath],
  });
  assert.equal(reclaimed.updatedBatch.state, "ready");
  assert.equal(reclaimed.updatedBatch.lease_owner, null);
  assert.equal(readFileSync(dirtySourcePath, "utf8"), uncommittedContent);
  assert.equal(readFileSync(agentLogPath, "utf8"), "step 1 ok\nlost heartbeat at step 2\n");
  assert.equal(reclaimed.recoveryCheckpoint.previousOwner, "codex-worker-7");
  assert.ok(reclaimed.recoveryCheckpoint.dirtyFiles.some((line) => line.includes("tools/seed.txt")));
  assert.match(reclaimed.recoveryCheckpoint.uncommittedDiffSha256, /^[a-f0-9]{64}$/);
  assert.equal(reclaimed.recoveryCheckpoint.preservedLogs.length, 1);

  // Bounded repair loop: attempts 1..3 allowed within cost budget; attempt 4 escalates to human with root cause!
  let ledger = {};
  for (let i = 1; i <= 3; i += 1) {
    const step = recordBoundedRepairAttempt({
      ledger,
      batchId: "B26",
      attemptCostMinor: 300,
      failureClass: "transient_test_failure",
      rootCause: `PostgreSQL inbox constraint mismatch on attempt ${i}`,
      maxAttempts: 3,
      maxCostMinor: 1500,
    });
    assert.equal(step.record.retryAllowed, true);
    assert.equal(step.record.state, "running");
    ledger = step.nextLedger;
  }
  const escalated = recordBoundedRepairAttempt({
    ledger,
    batchId: "B26",
    attemptCostMinor: 300,
    failureClass: "transient_test_failure",
    rootCause: "Persistent schema drift in ltm.inbox column projection",
    maxAttempts: 3,
    maxCostMinor: 1500,
  });
  assert.equal(escalated.record.state, "blocked");
  assert.equal(escalated.record.retryAllowed, false);
  assert.equal(escalated.record.humanEscalationRequired, true);
  assert.match(escalated.record.escalationReason, /MAX_REPAIR_ATTEMPTS_EXCEEDED/);
  assert.match(escalated.record.rootCause, /Persistent schema drift/);
});

test("B50-R05 & Negative Case `PR 合并后依赖批次基线变旧`: detects stale dependency baselines after upstream PR merges, rejects out-of-scope diffs, and gates PR completion", (t) => {
  const { sandbox, repo, baseCommit } = initGitSandbox(t);

  // Feature worktree branched at initial baseCommit
  const worktreeB26 = join(sandbox, "wt-b26");
  assert.equal(
    spawnSync("git", ["worktree", "add", "-b", "feat/b26-pr", worktreeB26, baseCommit], { cwd: repo }).status,
    0,
  );
  mkdirSync(join(worktreeB26, "services/commerce"), { recursive: true });
  writeFileSync(join(worktreeB26, "services/commerce/pay.js"), "export const ok = true;\n");
  assert.equal(spawnSync("git", ["add", "."], { cwd: worktreeB26 }).status, 0);
  assert.equal(spawnSync("git", ["commit", "-m", "feat: b26 payment"], { cwd: worktreeB26 }).status, 0);

  // Meanwhile, upstream dependency B25 merges a new PR commit onto main!
  writeFileSync(join(repo, "tools/upstream-b25.txt"), "b25 merged on main\n");
  assert.equal(spawnSync("git", ["add", "."], { cwd: repo }).status, 0);
  assert.equal(spawnSync("git", ["commit", "-m", "Merge PR: B25 catalog pricing"], { cwd: repo }).status, 0);
  const newMainCommit = spawnSync("git", ["rev-parse", "HEAD"], { cwd: repo, encoding: "utf8" }).stdout.trim();

  // Negative Case: PR 合并后依赖批次基线变旧 -> staleBaseDetected === true, gateAllowed === false!
  const staleCheck = detectStaleBaseAndDiffViolations({
    worktreePath: worktreeB26,
    baseCommit,
    allowedPaths: ["services/commerce"],
    upstreamDependencyCommits: { B25: newMainCommit },
    currentMainCommit: newMainCommit,
  });
  assert.equal(staleCheck.staleBaseDetected, true);
  assert.equal(staleCheck.behindMain, true);
  assert.equal(staleCheck.staleDependencies.length, 1);
  assert.equal(staleCheck.staleDependencies[0].dependencyId, "B25");
  assert.equal(staleCheck.gateAllowed, false);

  assert.throws(
    () =>
      buildVerifiedPrMetadata({
        batchId: "B26",
        title: "Checkout & Payment",
        branch: "feat/b26-pr",
        baseCommit,
        diffCheck: staleCheck,
        gateResults: [{ command: "pnpm test", exitCode: 0 }],
        evidencePaths: ["evidence/B26/completion-report.json"],
        traceability: {},
      }),
    /UNVERIFIED_BATCH_CANNOT_COMPLETE/,
  );

  // Rebase worktreeB26 onto newMainCommit -> stale base resolved, verified PR metadata succeeds!
  assert.equal(spawnSync("git", ["rebase", newMainCommit], { cwd: worktreeB26 }).status, 0);
  const freshCheck = detectStaleBaseAndDiffViolations({
    worktreePath: worktreeB26,
    baseCommit: newMainCommit,
    allowedPaths: ["services/commerce"],
    upstreamDependencyCommits: { B25: newMainCommit },
    currentMainCommit: newMainCommit,
  });
  assert.equal(freshCheck.staleBaseDetected, false);
  assert.deepEqual(freshCheck.outOfScopeFiles, []);
  assert.equal(freshCheck.gateAllowed, true);

  const traceability = {};
  for (let i = 1; i <= 5; i += 1) {
    traceability[`B26-R0${i}`] = {
      source_files: ["services/commerce/pay.js"],
      symbols: ["ok"],
      tests: ["tools/b50-orchestration-governor.test.mjs"],
      evidence: ["evidence/B26/traceability.json"],
    };
  }
  const prMeta = buildVerifiedPrMetadata({
    batchId: "B26",
    title: "Checkout & Payment",
    branch: "feat/b26-pr",
    baseCommit: newMainCommit,
    diffCheck: freshCheck,
    gateResults: [{ command: "node --test", exitCode: 0 }],
    evidencePaths: ["evidence/B26/traceability.json"],
    traceability,
  });
  assert.equal(prMeta.workflowTargetState, "review");
  assert.equal(prMeta.productionReleaseApproved, false);
  assert.equal(prMeta.externalCertification, "NOT_CERTIFIED");
});
