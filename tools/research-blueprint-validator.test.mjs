import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const VALIDATOR_SCRIPT = resolve(REPO_ROOT, "tools/research-blueprint-validator.mjs");

test("B52 research-blueprint-validator verifies clean repository catalog and fails closed on missing or drifted artifacts", () => {
  // 1. Committed docs/research/B52-RESEARCH-BLUEPRINT-CATALOG.md passes --check
  const repoCheckRaw = execFileSync(process.execPath, [VALIDATOR_SCRIPT, "--check"], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  const repoCheck = JSON.parse(repoCheckRaw.trim());
  assert.equal(repoCheck.status, "PASS");
  assert.equal(repoCheck.personaCount, 8);
  assert.equal(repoCheck.blueprintCount, 8);
  assert.equal(repoCheck.protocolCount, 2);
  assert.equal(repoCheck.studyCount, 2);
  assert.equal(repoCheck.traceCount, 5);
  assert.match(repoCheck.snapshotSha256, /^[a-f0-9]{64}$/);
  assert.match(repoCheck.markdownSha256, /^[a-f0-9]{64}$/);

  // 2. Empty directory fails closed with RESEARCH_CATALOG_MISSING
  const tempDir = mkdtempSync(join(tmpdir(), "ltm-b52-validator-"));
  try {
    assert.throws(
      () =>
        execFileSync(process.execPath, [VALIDATOR_SCRIPT, "--check", "--output-dir", tempDir], {
          cwd: REPO_ROOT,
          encoding: "utf8",
          stdio: "pipe",
        }),
      (err) => typeof err === "object" && err !== null && String(err.stderr).includes("RESEARCH_CATALOG_MISSING"),
    );

    // 3. Generation writes byte-identical artifact that passes --check
    const genRaw = execFileSync(process.execPath, [VALIDATOR_SCRIPT, "--output-dir", tempDir], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    const gen = JSON.parse(genRaw.trim());
    assert.equal(gen.status, "GENERATED");
    assert.equal(gen.markdownSha256, repoCheck.markdownSha256);

    const checkGeneratedRaw = execFileSync(
      process.execPath,
      [VALIDATOR_SCRIPT, "--check", "--output-dir", tempDir],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    assert.equal(JSON.parse(checkGeneratedRaw.trim()).status, "PASS");

    // 4. Mutating the generated catalog fails closed with RESEARCH_CATALOG_DRIFT
    writeFileSync(join(tempDir, "B52-RESEARCH-BLUEPRINT-CATALOG.md"), "# tampered\n", "utf8");
    assert.throws(
      () =>
        execFileSync(process.execPath, [VALIDATOR_SCRIPT, "--check", "--output-dir", tempDir], {
          cwd: REPO_ROOT,
          encoding: "utf8",
          stdio: "pipe",
        }),
      (err) => typeof err === "object" && err !== null && String(err.stderr).includes("RESEARCH_CATALOG_DRIFT"),
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});
