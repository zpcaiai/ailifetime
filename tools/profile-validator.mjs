#!/usr/bin/env node
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  MANDATORY_STATUTORY_BATCHES,
  PROFILE_PRESETS,
  sha256,
  stableJson,
} from "../packages/experience-governance/dist/index.js";

const repoRoot = fileURLToPath(new URL("../", import.meta.url));
const defaultProfilePath = resolve(repoRoot, ".ai-life-time-machine/project-profile.json");
const defaultBatchesPath = resolve(repoRoot, ".ai-life-time-machine/skill-package/manifests/batches.json");
const defaultProfilesDir = resolve(repoRoot, ".ai-life-time-machine/skill-package/profiles");

const REQUIRED_PROFILE_KEYS = [
  "schema_version",
  "package",
  "package_version",
  "id",
  "title",
  "seed_batches",
  "required_batches",
  "optional_batches",
  "required_release_gate",
  "channels",
  "regions",
  "feature_flags",
  "stack_profile",
];

const ALLOWED_PROFILE_KEYS = new Set([
  ...REQUIRED_PROFILE_KEYS,
  "description",
  "mode",
  "excluded_batches",
  "invariants",
  "notes",
]);

const REQUIRED_INVARIANTS = [
  "consent",
  "privacy-by-default",
  "AI provenance",
  "no consequential biometric decisioning",
  "reproducible evidence",
];

export class ProfileValidationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "ProfileValidationError";
    this.code = code;
  }
}

export async function loadBatchesCatalog(batchesPath = defaultBatchesPath) {
  const raw = await readFile(resolve(batchesPath), "utf8");
  const parsed = JSON.parse(raw);
  const list = Array.isArray(parsed) ? parsed : parsed?.batches;
  if (!Array.isArray(list) || list.length === 0) {
    throw new ProfileValidationError("BATCH_CATALOG_INVALID", "batches.json must contain a non-empty batches list");
  }
  const batchesById = new Map();
  const ordered = [...list].sort(
    (left, right) => (left.topological_index ?? 0) - (right.topological_index ?? 0) || String(left.id).localeCompare(String(right.id)),
  );
  for (const batch of ordered) {
    if (typeof batch?.id !== "string" || !Array.isArray(batch?.depends_on)) {
      throw new ProfileValidationError("BATCH_CATALOG_INVALID", "Batch entry lacks id or depends_on array");
    }
    batchesById.set(batch.id, Object.freeze({
      id: batch.id,
      dependsOn: Object.freeze([...batch.depends_on]),
      topologicalIndex: Number(batch.topological_index ?? batchesById.size),
      phase: String(batch.phase ?? ""),
      skill: String(batch.skill ?? ""),
    }));
  }
  return Object.freeze({
    batchesById,
    orderedIds: Object.freeze(ordered.map((entry) => entry.id)),
    manifestSha256: sha256(stableJson(ordered.map((entry) => ({ id: entry.id, depends_on: entry.depends_on })))),
  });
}

export function closeBatchDependencies(seedBatchIds, batchesCatalog) {
  const closed = new Set();
  const queue = [...MANDATORY_STATUTORY_BATCHES, ...seedBatchIds];
  while (queue.length > 0) {
    const current = queue.shift();
    const record = batchesCatalog.batchesById.get(current);
    if (record === undefined) {
      throw new ProfileValidationError("PROFILE_UNKNOWN_BATCH", `Cannot close unknown batch ID: ${current}`);
    }
    if (!closed.has(current)) {
      closed.add(current);
      for (const dep of record.dependsOn) {
        if (!closed.has(dep)) queue.push(dep);
      }
    }
  }
  return Object.freeze(
    batchesCatalog.orderedIds.filter((batchId) => closed.has(batchId)),
  );
}

function assertUniqueBatchArray(value, fieldName, batchesCatalog) {
  if (!Array.isArray(value)) {
    throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", `${fieldName} must be an array`);
  }
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== "string" || !/^B(?:0[0-9]|[1-9][0-9]|1[01][0-9]|12[0-7])$/u.test(item)) {
      if (typeof item === "string" && /^B\d+$/u.test(item)) {
        throw new ProfileValidationError("PROFILE_UNKNOWN_BATCH", `${fieldName} references unknown batch: ${item}`);
      }
      throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", `${fieldName} contains invalid batch ID: ${String(item)}`);
    }
    if (!batchesCatalog.batchesById.has(item)) {
      throw new ProfileValidationError("PROFILE_UNKNOWN_BATCH", `${fieldName} references unknown batch: ${item}`);
    }
    if (!seen.add(item)) {
      throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", `${fieldName} contains duplicate batch: ${item}`);
    }
  }
  return value;
}

export function validateProjectProfileDocument(profileDoc, batchesCatalog) {
  if (profileDoc === null || typeof profileDoc !== "object" || Array.isArray(profileDoc)) {
    throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", "Project profile must be a JSON/YAML object");
  }
  for (const key of Object.keys(profileDoc)) {
    if (!ALLOWED_PROFILE_KEYS.has(key)) {
      throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", `Unsupported project profile property: ${key}`);
    }
  }
  for (const requiredKey of REQUIRED_PROFILE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(profileDoc, requiredKey)) {
      throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", `Missing required project profile field: ${requiredKey}`);
    }
  }
  if (
    profileDoc.schema_version !== "1.0" ||
    profileDoc.package !== "ai-life-time-machine-commercial-project-factory" ||
    profileDoc.package_version !== "2.0.0" ||
    typeof profileDoc.id !== "string" ||
    !/^[a-z0-9-]+$/u.test(profileDoc.id) ||
    typeof profileDoc.title !== "string" ||
    profileDoc.title.trim() === "" ||
    typeof profileDoc.stack_profile !== "string" ||
    profileDoc.stack_profile.trim() === "" ||
    typeof profileDoc.required_release_gate !== "string" ||
    profileDoc.required_release_gate.trim() === ""
  ) {
    throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", "Project profile header metadata is invalid");
  }
  if (
    profileDoc.mode !== undefined &&
    profileDoc.mode !== "new" &&
    profileDoc.mode !== "adapt" &&
    profileDoc.mode !== "new-or-adapt"
  ) {
    throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", `Invalid profile mode: ${String(profileDoc.mode)}`);
  }
  if (!Array.isArray(profileDoc.regions) || profileDoc.regions.length === 0 || profileDoc.regions.some((r) => typeof r !== "string" || r.trim() === "")) {
    throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", "regions must be a non-empty string array");
  }
  if (!Array.isArray(profileDoc.channels) || profileDoc.channels.length === 0 || profileDoc.channels.some((c) => typeof c !== "string" || c.trim() === "")) {
    throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", "channels must be a non-empty string array");
  }
  if (profileDoc.feature_flags === null || typeof profileDoc.feature_flags !== "object" || Array.isArray(profileDoc.feature_flags)) {
    throw new ProfileValidationError("PROFILE_SCHEMA_INVALID", "feature_flags must be an object");
  }

  const seedBatches = assertUniqueBatchArray(profileDoc.seed_batches, "seed_batches", batchesCatalog);
  const requiredBatches = assertUniqueBatchArray(profileDoc.required_batches, "required_batches", batchesCatalog);
  const optionalBatches = assertUniqueBatchArray(profileDoc.optional_batches, "optional_batches", batchesCatalog);
  const excludedBatches = assertUniqueBatchArray(profileDoc.excluded_batches ?? [], "excluded_batches", batchesCatalog);

  const requiredSet = new Set(requiredBatches);
  const optionalSet = new Set(optionalBatches);
  const excludedSet = new Set(excludedBatches);

  for (const statutory of MANDATORY_STATUTORY_BATCHES) {
    if (excludedSet.has(statutory) || !requiredSet.has(statutory)) {
      throw new ProfileValidationError(
        "PROFILE_STATUTORY_BATCH_DISABLED",
        `Mandatory statutory batch ${statutory} must remain in required_batches and cannot be excluded`,
      );
    }
  }

  for (const batchId of requiredSet) {
    if (optionalSet.has(batchId) || excludedSet.has(batchId)) {
      throw new ProfileValidationError("PROFILE_BATCH_OVERLAP", `Batch ${batchId} appears in multiple partition sets`);
    }
  }
  for (const batchId of optionalSet) {
    if (excludedSet.has(batchId)) {
      throw new ProfileValidationError("PROFILE_BATCH_OVERLAP", `Batch ${batchId} appears in both optional and excluded sets`);
    }
  }

  for (const seed of seedBatches) {
    if (!requiredSet.has(seed)) {
      throw new ProfileValidationError(
        "PROFILE_DEPENDENCY_CLOSURE_INCOMPLETE",
        `seed_batches entry ${seed} is missing from required_batches`,
      );
    }
  }
  for (const batchId of requiredBatches) {
    const record = batchesCatalog.batchesById.get(batchId);
    for (const dep of record.dependsOn) {
      if (!requiredSet.has(dep)) {
        throw new ProfileValidationError(
          "PROFILE_DEPENDENCY_CLOSURE_INCOMPLETE",
          `Required batch ${batchId} depends on ${dep}, which is missing from required_batches`,
        );
      }
    }
  }

  if (Array.isArray(profileDoc.invariants)) {
    for (const requiredInvariant of REQUIRED_INVARIANTS) {
      if (!profileDoc.invariants.includes(requiredInvariant)) {
        throw new ProfileValidationError(
          "PROFILE_MISSING_INVARIANT",
          `Project profile is missing mandatory global invariant: ${requiredInvariant}`,
        );
      }
    }
  } else {
    throw new ProfileValidationError("PROFILE_MISSING_INVARIANT", "Project profile must declare global invariants");
  }

  const hasChinaRegion = profileDoc.regions.some((region) => /^CN(?:-|$)/u.test(region));
  if (profileDoc.feature_flags.wechat_mini_program === true && !hasChinaRegion) {
    throw new ProfileValidationError(
      "PROFILE_REGIONAL_CLOSURE_INVALID",
      "wechat_mini_program feature flag requires a China region (CN or CN-mainland) in profile regions",
    );
  }

  return Object.freeze({
    valid: true,
    profileId: profileDoc.id,
    requiredCount: requiredBatches.length,
    optionalCount: optionalBatches.length,
    excludedCount: excludedBatches.length,
  });
}

export function buildReplayableExecutionPlan(profileDoc, batchesCatalog) {
  validateProjectProfileDocument(profileDoc, batchesCatalog);
  const requiredSet = new Set(profileDoc.required_batches);
  const optionalSet = new Set(profileDoc.optional_batches);
  const excludedSet = new Set(profileDoc.excluded_batches ?? []);

  const selectedBatches = batchesCatalog.orderedIds.filter((batchId) => requiredSet.has(batchId));
  const optionalBatches = batchesCatalog.orderedIds.filter((batchId) => optionalSet.has(batchId));
  const excluded = {};
  for (const batchId of batchesCatalog.orderedIds) {
    if (requiredSet.has(batchId)) continue;
    if (excludedSet.has(batchId)) {
      excluded[batchId] = "explicitly_excluded_by_profile";
    } else if (optionalSet.has(batchId)) {
      excluded[batchId] = "optional_not_promoted_by_rfc";
    } else {
      excluded[batchId] = "not_selected_by_profile";
    }
  }

  const enabledFlags = Object.entries(profileDoc.feature_flags)
    .filter(([, value]) => value === true || (typeof value === "string" && value.trim() !== "") || (typeof value === "number" && value > 0))
    .map(([key]) => key)
    .sort();

  const unsignedPlan = {
    schemaVersion: "ltm.profile-execution-plan.v1",
    profileId: profileDoc.id,
    mode: profileDoc.mode ?? "adapt",
    stackProfile: profileDoc.stack_profile,
    profileSha256: sha256(stableJson(profileDoc)),
    batchesManifestSha256: batchesCatalog.manifestSha256,
    selectedBatches,
    optionalBatches,
    excluded,
    certificationScope: {
      requiredReleaseGate: profileDoc.required_release_gate,
      regions: [...profileDoc.regions].sort(),
      channels: [...profileDoc.channels].sort(),
      enabledFlags,
      invariants: [...profileDoc.invariants].sort(),
    },
  };
  return Object.freeze({
    ...unsignedPlan,
    replaySha256: sha256(stableJson(unsignedPlan)),
  });
}

export async function loadProfileDocument(profilePath = defaultProfilePath) {
  const raw = await readFile(resolve(profilePath), "utf8");
  try {
    return JSON.parse(raw);
  } catch (error) {
    throw new ProfileValidationError(
      "PROFILE_PARSE_FAILED",
      `Failed to parse JSON/YAML-1.2 profile at ${profilePath}: ${error instanceof Error ? error.message : "parse error"}`,
    );
  }
}

export async function compilePresetExecutionPlan(
  presetName,
  options = {},
) {
  if (!Object.prototype.hasOwnProperty.call(PROFILE_PRESETS, presetName)) {
    throw new ProfileValidationError("PROFILE_PRESET_UNKNOWN", `Unknown B51 profile preset: ${presetName}`);
  }
  const profilesDir = resolve(options.profilesDir ?? defaultProfilesDir);
  const batchesCatalog = options.batchesCatalog ?? (await loadBatchesCatalog(options.batchesPath ?? defaultBatchesPath));
  const [jsonDoc, yamlDoc] = await Promise.all([
    loadProfileDocument(resolve(profilesDir, `${presetName}.json`)),
    loadProfileDocument(resolve(profilesDir, `${presetName}.yaml`)),
  ]);
  if (stableJson(jsonDoc) !== stableJson(yamlDoc)) {
    throw new ProfileValidationError("PROFILE_FORMAT_DRIFT", `Preset ${presetName}.json and ${presetName}.yaml drifted`);
  }
  const closedRequired = closeBatchDependencies(jsonDoc.seed_batches, batchesCatalog);
  const requiredSet = new Set(jsonDoc.required_batches);
  for (const batchId of closedRequired) {
    if (!requiredSet.has(batchId)) {
      throw new ProfileValidationError(
        "PROFILE_DEPENDENCY_CLOSURE_INCOMPLETE",
        `Preset ${presetName} is missing closed dependency batch ${batchId}`,
      );
    }
  }
  return buildReplayableExecutionPlan(jsonDoc, batchesCatalog);
}

function parseCliArgs(argv) {
  let profilePath = defaultProfilePath;
  let batchesPath = defaultBatchesPath;
  let preset;
  let allPresets = false;
  let check = false;
  for (const arg of argv) {
    if (arg === "--check") {
      check = true;
    } else if (arg === "--all-presets") {
      allPresets = true;
    } else if (arg.startsWith("--profile=")) {
      profilePath = resolve(arg.slice("--profile=".length));
    } else if (arg.startsWith("--batches=")) {
      batchesPath = resolve(arg.slice("--batches=".length));
    } else if (arg.startsWith("--preset=")) {
      preset = arg.slice("--preset=".length).trim();
    } else {
      throw new ProfileValidationError("PROFILE_CLI_ARGUMENT_INVALID", `Unsupported argument: ${arg}`);
    }
  }
  return { profilePath, batchesPath, preset, allPresets, check };
}

export async function main(argv = process.argv.slice(2)) {
  const args = parseCliArgs(argv);
  const batchesCatalog = await loadBatchesCatalog(args.batchesPath);
  if (args.allPresets) {
    const presetPlans = {};
    for (const presetName of Object.keys(PROFILE_PRESETS).sort()) {
      const plan = await compilePresetExecutionPlan(presetName, { batchesCatalog });
      presetPlans[presetName] = {
        selectedCount: plan.selectedBatches.length,
        optionalCount: plan.optionalBatches.length,
        replaySha256: plan.replaySha256,
      };
    }
    const activeDoc = await loadProfileDocument(args.profilePath);
    const activePlan = buildReplayableExecutionPlan(activeDoc, batchesCatalog);
    const summary = {
      status: args.check ? "VERIFIED" : "COMPILED",
      activeProfileId: activePlan.profileId,
      activeSelectedCount: activePlan.selectedBatches.length,
      activeReplaySha256: activePlan.replaySha256,
      presetsVerified: Object.keys(presetPlans).length,
      presets: presetPlans,
    };
    process.stdout.write(`${JSON.stringify(summary)}\n`);
    return summary;
  }
  const plan = args.preset !== undefined
    ? await compilePresetExecutionPlan(args.preset, { batchesCatalog })
    : buildReplayableExecutionPlan(await loadProfileDocument(args.profilePath), batchesCatalog);
  const output = args.check
    ? {
        status: "VERIFIED",
        profileId: plan.profileId,
        selectedCount: plan.selectedBatches.length,
        optionalCount: plan.optionalBatches.length,
        replaySha256: plan.replaySha256,
      }
    : plan;
  process.stdout.write(`${JSON.stringify(output)}\n`);
  return output;
}

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch((error) => {
    process.stderr.write(
      `${JSON.stringify({
        status: "FAIL",
        code: error instanceof ProfileValidationError ? error.code : "PROFILE_VALIDATION_FAILED",
        message: error instanceof Error ? error.message : "Unknown error",
      })}\n`,
    );
    process.exitCode = 1;
  });
}
