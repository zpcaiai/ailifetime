import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { MANDATORY_STATUTORY_BATCHES, PROFILE_PRESETS } from "../packages/experience-governance/dist/index.js";
import {
  buildReplayableExecutionPlan,
  closeBatchDependencies,
  compilePresetExecutionPlan,
  loadBatchesCatalog,
  loadProfileDocument,
  ProfileValidationError,
  validateProjectProfileDocument,
} from "./profile-validator.mjs";

const cliPath = fileURLToPath(new URL("./profile-validator.mjs", import.meta.url));

test("B51-R01, B51-R02, and B51-R05 validate active project-profile.json and all 7 JSON/YAML presets with deterministic CI replay digests", async () => {
  const catalog = await loadBatchesCatalog();
  assert.equal(catalog.orderedIds.length, 128);

  const activeDoc = await loadProfileDocument();
  const planA = buildReplayableExecutionPlan(activeDoc, catalog);
  const planB = buildReplayableExecutionPlan(structuredClone(activeDoc), catalog);
  assert.equal(planA.profileId, "full-commercial");
  assert.equal(planA.selectedBatches.length, 128);
  assert.equal(planA.replaySha256, planB.replaySha256);
  assert.match(planA.replaySha256, /^[a-f0-9]{64}$/);

  const presetNames = Object.keys(PROFILE_PRESETS).sort();
  assert.equal(presetNames.length, 7);
  for (const presetName of presetNames) {
    const presetPlan = await compilePresetExecutionPlan(presetName, { batchesCatalog: catalog });
    assert.equal(presetPlan.profileId, presetName);
    for (const statutory of MANDATORY_STATUTORY_BATCHES) {
      assert.equal(
        presetPlan.selectedBatches.includes(statutory),
        true,
        `${presetName} missing mandatory statutory batch ${statutory}`,
      );
    }
    assert.match(presetPlan.replaySha256, /^[a-f0-9]{64}$/);
  }

  const cliOutput = JSON.parse(
    execFileSync(process.execPath, [cliPath, "--all-presets", "--check"], { encoding: "utf8" }).trim(),
  );
  assert.equal(cliOutput.status, "VERIFIED");
  assert.equal(cliOutput.presetsVerified, 7);
  assert.equal(cliOutput.activeReplaySha256, planA.replaySha256);
});

test("B51 negative cases reject unknown batches, disabled statutory batches, broken DAG dependency closure, and regional non-closure", async () => {
  const catalog = await loadBatchesCatalog();
  const base = await loadProfileDocument();

  // 1. Unknown batch ID (B999)
  assert.throws(
    () =>
      validateProjectProfileDocument(
        {
          ...base,
          optional_batches: ["B999"],
        },
        catalog,
      ),
    (error) => error instanceof ProfileValidationError && error.code === "PROFILE_UNKNOWN_BATCH",
  );

  // 2. Statutory batch disabled / excluded (B05 media deletion)
  assert.throws(
    () =>
      validateProjectProfileDocument(
        {
          ...base,
          required_batches: base.required_batches.filter((id) => id !== "B05"),
          excluded_batches: ["B05"],
        },
        catalog,
      ),
    (error) => error instanceof ProfileValidationError && error.code === "PROFILE_STATUTORY_BATCH_DISABLED",
  );

  // 3. Broken DAG closure (B03 depends on B01 and B02; removing B12 while B14 depends on B12 fails closed)
  assert.throws(
    () =>
      validateProjectProfileDocument(
        {
          ...base,
          seed_batches: ["B14"],
          required_batches: base.required_batches.filter((id) => id !== "B12"),
          optional_batches: ["B12"],
        },
        catalog,
      ),
    (error) => error instanceof ProfileValidationError && error.code === "PROFILE_DEPENDENCY_CLOSURE_INCOMPLETE",
  );

  // Automatic closure from B14 pulls B12, B02, B01, B00 and statutory batches
  const closed = closeBatchDependencies(["B14"], catalog);
  for (const expected of ["B00", "B01", "B02", "B03", "B04", "B05", "B10", "B12", "B14", "B51"]) {
    assert.equal(closed.includes(expected), true, `expected ${expected} in transitive DAG closure`);
  }

  // 4. Regional non-closure (wechat_mini_program enabled without China region)
  assert.throws(
    () =>
      validateProjectProfileDocument(
        {
          ...base,
          regions: ["EU"],
          feature_flags: {
            ...base.feature_flags,
            wechat_mini_program: true,
          },
        },
        catalog,
      ),
    (error) => error instanceof ProfileValidationError && error.code === "PROFILE_REGIONAL_CLOSURE_INVALID",
  );
});
