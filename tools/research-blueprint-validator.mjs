#!/usr/bin/env node
import { createHash, randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CANONICAL_RESEARCH_PROTOCOLS,
  createCanonicalResearchRepository,
} from "../packages/experience-governance/dist/index.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_OUTPUT_DIR = resolve(REPO_ROOT, "docs/research");
const ARTIFACT_FILENAME = "B52-RESEARCH-BLUEPRINT-CATALOG.md";

function sha256(content) {
  return createHash("sha256").update(content, "utf8").digest("hex");
}

export function renderB52ResearchBlueprintMarkdown() {
  const repository = createCanonicalResearchRepository();
  const snapshot = repository.exportSnapshot();
  const lines = [
    "# B52 Canonical Personas, Service Blueprints & Research Traceability Catalog",
    "",
    "- **Schema**: `ltm.b52-research-blueprint-catalog.v1`",
    `- **Snapshot SHA-256**: \`${snapshot.snapshotSha256}\``,
    "- **Governance Invariants**:",
    "  1. Illustrative AI simulation only; never predictive of real health, lifespan, wealth, or life outcomes.",
    "  2. Personas are strictly for UX/service design and forbidden from automated consequential decisioning.",
    "  3. Research materials prohibit unauthorized real human faces, require verified guardian consent for minor studies, reject internal-employee-only samples, and separate qualitative from statistical claims.",
    "",
    "## 1. Canonical Role Personas (`B52-R01`)",
    "",
    "| Persona ID | Kind | Primary Goals | Contexts | Accessibility Needs | Automated Decisioning |",
    "|---|---|---|---|---|---|",
  ];

  for (const persona of snapshot.personas) {
    lines.push(
      `| \`${persona.id}\` | \`${persona.kind}\` | ${persona.goals.join("; ")} | ${persona.contexts.join("; ")} | ${persona.accessibilityNeeds.join("; ")} | \`false\` |`,
    );
  }

  lines.push(
    "",
    "### Sensitive Inference Prohibitions",
    "",
  );
  for (const persona of snapshot.personas) {
    lines.push(`- **\`${persona.kind}\` (\`${persona.id}\`)**: ${persona.prohibitedInferences.join(" / ")}`);
  }

  lines.push(
    "",
    "## 2. End-to-End Service Blueprints & Risk-Node Mappings (`B52-R02`, `B52-R03`)",
    "",
    "| Journey | Step ID | Actor | Risk | Requirement | Telemetry Event | Support / System Remedy | SLO (min) | Owner |",
    "|---|---|---|---|---|---|---|---|---|",
  );

  for (const blueprint of snapshot.blueprints) {
    for (const step of blueprint.steps) {
      lines.push(
        `| \`${blueprint.journey}\` | \`${step.id}\` | \`${step.actor}\` | \`${step.risk}\` | \`${step.productRequirementId}\` | \`${step.eventId}\` | ${step.remedy} | ${step.sloMinutes} | \`${step.owner}\` |`,
      );
    }
  }

  lines.push(
    "",
    "## 3. Interview & Usability Test Protocols (`B52-R04`)",
    "",
  );
  for (const protocol of CANONICAL_RESEARCH_PROTOCOLS) {
    lines.push(
      `### \`${protocol.id}\` — ${protocol.title}`,
      `- **Method**: \`${protocol.method}\``,
      `- **Script SHA-256**: \`${protocol.scriptSha256}\``,
      `- **Recruitment Criteria**: ${protocol.recruitmentCriteria.join("; ")}`,
      `- **Exclusion Criteria**: ${protocol.exclusionCriteria.join("; ")}`,
      `- **Privacy & Anonymization**: ${protocol.privacyAndAnonymizationRules.join("; ")}`,
      `- **Evaluation Tasks**: ${protocol.tasks.join(" -> ")}`,
      "",
    );
  }

  lines.push(
    "## 4. Anonymized Study Records (`B52-R04`)",
    "",
    "| Study ID | Method | Claim Type | Sample Size | Internal Employees | Minor Guardian Consent | Anonymized Refs | Insights |",
    "|---|---|---|---|---|---|---|---|",
  );
  for (const study of snapshot.studies) {
    const guardianDisplay = study.includesMinorParticipants
      ? `\`${study.guardianConsentArtifactSha256}\``
      : "`not_applicable`";
    lines.push(
      `| \`${study.id}\` | \`${study.evidenceMethod ?? "unspecified"}\` | \`${study.claimType}\` | ${study.sampleSize} | ${study.internalEmployeeCount ?? 0} | ${guardianDisplay} | ${study.anonymizedRecordReferences.map((r) => `\`${r}\``).join(", ")} | ${study.insightIds.map((i) => `\`${i}\``).join(", ")} |`,
    );
  }

  lines.push(
    "",
    "## 5. Insight -> Requirement -> Batch -> Experiment Traceability (`B52-R05`)",
    "",
    "| Insight ID | Requirement ID | Batch ID | Experiment ID | Assumption Version | State |",
    "|---|---|---|---|---|---|",
  );
  for (const trace of snapshot.traces) {
    lines.push(
      `| \`${trace.insightId}\` | \`${trace.requirementId}\` | \`${trace.batchId}\` | \`${trace.experimentId}\` | ${trace.assumptionVersion} | \`${trace.state}\` |`,
    );
  }

  lines.push("");
  const markdown = lines.join("\n");
  return {
    markdown,
    snapshot,
    markdownSha256: sha256(markdown),
  };
}

async function atomicWrite(targetPath, content) {
  await mkdir(dirname(targetPath), { recursive: true });
  const tempPath = `${targetPath}.${process.pid}.${randomUUID()}.tmp`;
  try {
    await writeFile(tempPath, content, "utf8");
    await rename(tempPath, targetPath);
  } catch (error) {
    await rm(tempPath, { force: true }).catch(() => undefined);
    throw error;
  }
}

function parseArgs(argv) {
  let checkOnly = false;
  let outputDir = DEFAULT_OUTPUT_DIR;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--check") {
      checkOnly = true;
    } else if (arg === "--output-dir") {
      const next = argv[index + 1];
      if (!next) throw new Error("--output-dir requires a directory argument");
      outputDir = resolve(next);
      index += 1;
    } else if (arg?.startsWith("--output-dir=")) {
      outputDir = resolve(arg.slice("--output-dir=".length));
    } else {
      throw new Error(`Unsupported argument: ${arg}`);
    }
  }
  return { checkOnly, outputDir };
}

async function main() {
  const { checkOnly, outputDir } = parseArgs(process.argv.slice(2));
  const targetPath = resolve(outputDir, ARTIFACT_FILENAME);
  const { markdown, snapshot, markdownSha256 } = renderB52ResearchBlueprintMarkdown();

  if (checkOnly) {
    let existing;
    try {
      existing = await readFile(targetPath, "utf8");
    } catch {
      process.stderr.write(
        `${JSON.stringify({ status: "FAIL", code: "RESEARCH_CATALOG_MISSING", targetPath })}\n`,
      );
      process.exit(1);
    }
    const existingSha256 = sha256(existing);
    if (existing !== markdown) {
      process.stderr.write(
        `${JSON.stringify({
          status: "FAIL",
          code: "RESEARCH_CATALOG_DRIFT",
          targetPath,
          expectedSha256: markdownSha256,
          actualSha256: existingSha256,
        })}\n`,
      );
      process.exit(1);
    }
    process.stdout.write(
      `${JSON.stringify({
        status: "PASS",
        targetPath,
        snapshotSha256: snapshot.snapshotSha256,
        markdownSha256,
        personaCount: snapshot.personas.length,
        blueprintCount: snapshot.blueprints.length,
        protocolCount: CANONICAL_RESEARCH_PROTOCOLS.length,
        studyCount: snapshot.studies.length,
        traceCount: snapshot.traces.length,
      })}\n`,
    );
    return;
  }

  await atomicWrite(targetPath, markdown);
  process.stdout.write(
    `${JSON.stringify({
      status: "GENERATED",
      targetPath,
      snapshotSha256: snapshot.snapshotSha256,
      markdownSha256,
      personaCount: snapshot.personas.length,
      blueprintCount: snapshot.blueprints.length,
      protocolCount: CANONICAL_RESEARCH_PROTOCOLS.length,
      studyCount: snapshot.studies.length,
      traceCount: snapshot.traces.length,
    })}\n`,
  );
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((error) => {
    process.stderr.write(
      `${JSON.stringify({
        status: "FAIL",
        code: "RESEARCH_CATALOG_ERROR",
        message: error instanceof Error ? error.message : String(error),
      })}\n`,
    );
    process.exit(1);
  });
}
