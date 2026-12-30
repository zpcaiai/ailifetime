import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { POSTGRES_DATA_TENANT_TABLES } from "../packages/core/dist/index.js";
import {
  buildDataContractArtifacts,
  verifyDataContractArtifacts,
  writeDataContractArtifacts,
} from "./data-dictionary.mjs";

const cliPath = fileURLToPath(new URL("./data-dictionary.mjs", import.meta.url));

test("B02-R05 data dictionary generator emits canonical 29-table, 14-aggregate, and event-contract artifacts and passes --check", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ltm-data-dict-"));
  try {
    const generated = await writeDataContractArtifacts(dir);
    assert.equal(generated.status, "GENERATED");
    assert.equal(generated.tableCount, POSTGRES_DATA_TENANT_TABLES.length + 1);
    assert.equal(generated.aggregateCount, 14);
    assert.ok(generated.eventContractCount >= 6);
    assert.match(generated.sha256, /^[a-f0-9]{64}$/);

    const verified = await verifyDataContractArtifacts(dir);
    assert.equal(verified.status, "VERIFIED");
    assert.equal(verified.sha256, generated.sha256);

    const parsed = JSON.parse(await readFile(join(dir, "data-dictionary.json"), "utf8"));
    assert.equal(parsed.schemaVersion, "ltm.data-dictionary.v1");
    assert.equal(parsed.runtimeSchemaVersion, 7);
    assert.equal(parsed.tables.length, POSTGRES_DATA_TENANT_TABLES.length + 1);
    assert.equal(parsed.aggregates.length, 14);

    const cliCheckRaw = execFileSync(process.execPath, [cliPath, `--output-dir=${dir}`, "--check"], {
      encoding: "utf8",
    });
    const cliCheck = JSON.parse(cliCheckRaw.trim());
    assert.equal(cliCheck.status, "VERIFIED");
    assert.equal(cliCheck.sha256, generated.sha256);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("B02-R05 data dictionary --check fails closed on missing or drifted contract artifacts", async () => {
  const dir = await mkdtemp(join(tmpdir(), "ltm-data-dict-drift-"));
  try {
    await assert.rejects(
      () => verifyDataContractArtifacts(dir),
      (error) => error?.code === "DATA_CONTRACT_MISSING",
    );

    const built = buildDataContractArtifacts();
    assert.match(built.markdownSha256, /^[a-f0-9]{64}$/);
    await writeDataContractArtifacts(dir);
    await writeFile(join(dir, "data-dictionary.md"), "# tampered\n", "utf8");

    await assert.rejects(
      () => verifyDataContractArtifacts(dir),
      (error) => error?.code === "DATA_CONTRACT_DRIFT",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
