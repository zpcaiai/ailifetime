#!/usr/bin/env node
import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  DATA_DICTIONARY,
  DOMAIN_AGGREGATE_CONTRACTS,
  EVENT_CONTRACT_CATALOG,
  validateDataDictionary,
  validateDomainAggregateContracts,
} from "../packages/core/dist/index.js";

const productRoot = fileURLToPath(new URL("../", import.meta.url));
const defaultOutputRoot = resolve(productRoot, ".artifacts/data-contracts");

export function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

async function atomicWrite(path, contents) {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.tmp-${process.pid}-${randomUUID()}`;
  await writeFile(temporary, contents, { encoding: "utf8", mode: 0o600, flag: "wx" });
  await rename(temporary, path);
}

export function buildDataContractArtifacts() {
  const dictionaryValidation = validateDataDictionary();
  const aggregateValidation = validateDomainAggregateContracts();
  const contract = Object.freeze({
    schemaVersion: "ltm.data-dictionary.v1",
    runtimeSchemaVersion: 7,
    tables: DATA_DICTIONARY,
    aggregates: DOMAIN_AGGREGATE_CONTRACTS,
    eventContracts: EVENT_CONTRACT_CATALOG,
  });
  const dictionaryJson = `${canonical(contract)}\n`;
  const sha256 = createHash("sha256").update(dictionaryJson).digest("hex");
  const markdown = [
    "# Generated data dictionary",
    "",
    `Schema: \`${contract.schemaVersion}\` · runtime schema: \`${contract.runtimeSchemaVersion}\` · SHA-256: \`${sha256}\``,
    "",
    "## Classified tables and fields",
    "",
    "| Table | Field | Classification | Retention policy | Encryption control | Allowed purposes |",
    "|---|---|---|---|---|---|",
    ...contract.tables.flatMap((table) =>
      table.fields.map(
        (field) =>
          `| ${table.table} | ${field.field} | ${field.classification} | ${field.retentionPolicy} | ${field.encryptionControl} | ${field.allowedPurposes.join(", ")} |`,
      ),
    ),
    "",
    "## Domain aggregate boundaries",
    "",
    "| Aggregate | Bounded context | Storage table | Global ID | Scope field | Actor field | State version | Concurrency | Deletion semantics |",
    "|---|---|---|---|---|---|---|---|---|",
    ...contract.aggregates.map(
      (aggregate) =>
        `| ${aggregate.aggregateType} | ${aggregate.boundedContext} | ${aggregate.storageTable} | ${aggregate.globalIdField} | ${aggregate.tenantScopeField} | ${aggregate.actorField} | ${aggregate.stateMachineVersionField} | ${aggregate.optimisticConcurrencyField ?? "immutable"} | ${aggregate.deletionSemantics} |`,
    ),
    "",
    "## Event contracts",
    "",
    "| Event family | Schema version | Producer context | Deduplication keys | Window (s) | Unknown version policy |",
    "|---|---|---|---|---|---|",
    ...contract.eventContracts.map(
      (eventContract) =>
        `| ${eventContract.eventFamily} | ${eventContract.schemaVersion} | ${eventContract.producerBoundedContext} | ${eventContract.deduplicationKeyFields.join(", ")} | ${eventContract.deduplicationWindowSeconds} | ${eventContract.unknownVersionPolicy} |`,
    ),
    "",
  ].join("\n");
  const markdownSha256 = createHash("sha256").update(markdown).digest("hex");
  const summary = Object.freeze({
    ...dictionaryValidation,
    ...aggregateValidation,
    eventContractCount: contract.eventContracts.length,
  });
  const manifestJson = `${canonical({
    schemaVersion: "ltm.data-contract-manifest.v1",
    dictionarySha256: sha256,
    markdownSha256,
    ...summary,
  })}\n`;
  return Object.freeze({
    sha256,
    markdownSha256,
    dictionaryJson,
    markdown,
    manifestJson,
    summary,
  });
}

export async function writeDataContractArtifacts(outputRoot = defaultOutputRoot) {
  const target = resolve(outputRoot);
  const built = buildDataContractArtifacts();
  await atomicWrite(resolve(target, "data-dictionary.json"), built.dictionaryJson);
  await atomicWrite(resolve(target, "data-dictionary.md"), built.markdown);
  await atomicWrite(resolve(target, "manifest.json"), built.manifestJson);
  return Object.freeze({
    status: "GENERATED",
    output: target,
    sha256: built.sha256,
    ...built.summary,
  });
}

export async function verifyDataContractArtifacts(outputRoot = defaultOutputRoot) {
  const target = resolve(outputRoot);
  const built = buildDataContractArtifacts();
  const expectedFiles = [
    ["data-dictionary.json", built.dictionaryJson],
    ["data-dictionary.md", built.markdown],
    ["manifest.json", built.manifestJson],
  ];
  for (const [name, expectedContent] of expectedFiles) {
    let actualContent;
    try {
      actualContent = await readFile(resolve(target, name), "utf8");
    } catch {
      const error = new Error(`Missing generated data contract artifact: ${name}`);
      error.code = "DATA_CONTRACT_MISSING";
      throw error;
    }
    if (actualContent !== expectedContent) {
      const error = new Error(`Generated data contract artifact drifted from canonical source: ${name}`);
      error.code = "DATA_CONTRACT_DRIFT";
      throw error;
    }
  }
  return Object.freeze({
    status: "VERIFIED",
    output: target,
    sha256: built.sha256,
    ...built.summary,
  });
}

function parseArgs(argv) {
  let outputRoot = defaultOutputRoot;
  let checkOnly = false;
  for (const arg of argv) {
    if (arg === "--check") {
      checkOnly = true;
    } else if (arg.startsWith("--output-dir=")) {
      const value = arg.slice("--output-dir=".length).trim();
      if (value === "") throw new Error("--output-dir requires a non-empty path");
      outputRoot = resolve(value);
    } else {
      throw new Error(`Unsupported argument: ${arg}`);
    }
  }
  return { outputRoot, checkOnly };
}

export async function main(argv = process.argv.slice(2)) {
  const { outputRoot, checkOnly } = parseArgs(argv);
  const report = checkOnly
    ? await verifyDataContractArtifacts(outputRoot)
    : await writeDataContractArtifacts(outputRoot);
  process.stdout.write(`${JSON.stringify(report)}\n`);
  return report;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => {
    process.stderr.write(
      `${JSON.stringify({
        status: "FAIL",
        code: typeof error?.code === "string" ? error.code : "DATA_DICTIONARY_FAILED",
        message: error instanceof Error ? error.message : "Unknown error",
      })}\n`,
    );
    process.exitCode = 1;
  });
}
