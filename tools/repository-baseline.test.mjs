import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { collectRepositoryBaseline } from "./repository-baseline.mjs";
import './repository-baseline-bundle.test.mjs';

const root = new URL("..", import.meta.url).pathname;

test("B00 inventories PNPM members and preserves other source directories", (context) => {
  const fixture = mkdtempSync(join(tmpdir(), "ltm-baseline-workspace-"));
  context.after(() => rmSync(fixture, { recursive: true, force: true }));
  const manifests = ".ai-life-time-machine/skill-package/manifests";
  for (const directory of [manifests, "apps/member", "apps/excluded", "apps/documents", "services/python"]) {
    mkdirSync(join(fixture, directory), { recursive: true });
  }
  copyFileSync(join(root, manifests, "batches.json"), join(fixture, manifests, "batches.json"));
  writeFileSync(join(fixture, "package.json"), '{"name":"fixture-root","private":true,"scripts":{}}\n');
  writeFileSync(join(fixture, "pnpm-workspace.yaml"), 'packages:\n  - apps/*\n  - "!apps/excluded"\n');
  writeFileSync(join(fixture, "apps/member/package.json"), '{"name":"fixture-member","version":"1.0.0"}\n');
  writeFileSync(join(fixture, "apps/excluded/package.json"), '{"name":"fixture-excluded","version":"1.0.0"}\n');
  writeFileSync(join(fixture, "apps/documents/README.md"), "# Docs\n");
  writeFileSync(join(fixture, "services/python/worker.py"), 'print("fixture")\n');

  const { report } = collectRepositoryBaseline({ root: fixture });
  assert.equal(report.inventory.repository.kind, "monorepo");
  assert.deepEqual(report.inventory.workspacePackages, ["apps/member"]);
  assert.ok(report.inventory.buildManifests.includes("apps/excluded/package.json"));
  assert.ok(report.inventory.languages.some((language) => language.name === "Python" && language.fileCount === 1));
});

test("B00 recognizes unannotated findings after an annotated fixture match", (context) => {
  const fixture = mkdtempSync(join(tmpdir(), "ltm-baseline-secret-"));
  context.after(() => rmSync(fixture, { recursive: true, force: true }));
  const manifests = ".ai-life-time-machine/skill-package/manifests";
  mkdirSync(join(fixture, manifests), { recursive: true });
  copyFileSync(join(root, manifests, "batches.json"), join(fixture, manifests, "batches.json"));
  writeFileSync(join(fixture, "package.json"), '{"scripts":{}}\n');
  const marker = ["-----BEGIN", "PRIVATE KEY-----"].join(" ");
  const annotated = `${marker} // secret-scan: allow-test-fixture\n`;
  writeFileSync(join(fixture, "annotated.test.ts"), annotated);
  writeFileSync(join(fixture, "later.ts"), annotated + marker + "\n");
  writeFileSync(join(fixture, "baseline-only.ts"), ["sk", "live", "A".repeat(12)].join("-"));
  writeFileSync(join(fixture, "canonical-only.js"), ["ghp", "A".repeat(36)].join("_"));

  const result = collectRepositoryBaseline({ root: fixture });
  const risk = JSON.parse(readFileSync(join(result.outputDirectory, "risk-register.json"), "utf8"));
  assert.deepEqual(risk.secretScan, { status: "failed", findings: ["baseline-only.ts", "canonical-only.js", "later.ts"] });
});

test("secret scanner CLI with no Git inventory emits no passing report", (context) => {
  const fixture = mkdtempSync(join(tmpdir(), "ltm-secret-no-git-"));
  context.after(() => rmSync(fixture, { recursive: true, force: true }));
  const result = spawnSync(process.execPath, [join(root, "tools/secret-scan.mjs")], {
    cwd: fixture,
    env: { ...process.env, GIT_DIR: join(fixture, "unavailable.git") },
    encoding: "utf8",
  });
  assert.ifError(result.error);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /SECRET_SCAN git file inventory failed/);
});

test("B00 repository baseline emits machine-readable inventory without promoting unrun commands", () => {
  mkdirSync(join(root, ".artifacts"), { recursive: true });
  const temporary = mkdtempSync(join(root, ".artifacts/ltm-repository-baseline-test-"));
  try {
    const output = join(temporary, "evidence");
    const result = collectRepositoryBaseline({ root, outputDirectory: output });
    assert.equal(result.report.inventory.repository.kind, "monorepo");
    assert.equal(result.report.inventory.skillCount, 22);
    assert.equal(result.report.status, "OBSERVED");
    const inventory = JSON.parse(readFileSync(join(output, "inventory.json"), "utf8"));
    const plan = JSON.parse(readFileSync(join(output, "dependency-plan.json"), "utf8"));
    const risks = JSON.parse(readFileSync(join(output, "risk-register.json"), "utf8"));
    const commandLog = readFileSync(join(output, "command-log.ndjson"), "utf8").trim().split("\n").map(JSON.parse);
    assert.equal(inventory.databases.postgres, true);
    assert.equal(inventory.databases.redis, true);
    assert.equal(inventory.databases.objectStorage, true);
    assert.equal(plan.batches.length, 128);
    assert.equal(plan.batches.every((batch) => batch.sourceFiles.length === 1 && batch.decision === "reuse"), true);
    assert.equal(commandLog.some((entry) => entry.status === "passed"), false);
    assert.equal(commandLog.find((entry) => entry.name === "build")?.status, "skipped");
    assert.equal(commandLog.find((entry) => entry.name === "test:e2e")?.status, "missing");
    assert.equal(risks.technicalDebt.some((item) => item.id === "unrun:test:e2e"), true);
    assert.match(readFileSync(join(output, "baseline-report.md"), "utf8"), /never promoted to passed/);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});

test("B00 baseline refuses to overwrite the repository or follow an output symlink", () => {
  assert.throws(() => collectRepositoryBaseline({ root, outputDirectory: root }), /cannot replace the repository/);
  mkdirSync(join(root, ".artifacts"), { recursive: true });
  const temporary = mkdtempSync(join(root, ".artifacts/ltm-repository-baseline-link-"));
  try {
    const actual = join(temporary, "actual");
    const linked = join(temporary, "linked");
    mkdirSync(join(actual, "nested"), { recursive: true });
    symlinkSync(actual, linked, "dir");
    assert.throws(
      () => collectRepositoryBaseline({ root, outputDirectory: join(linked, "nested") }),
      /ancestor cannot be a symbolic link/,
    );
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
});
