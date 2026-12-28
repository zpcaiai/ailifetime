#!/usr/bin/env node
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  DEFAULT_SPRING_FILM_PRICING,
  VertexSpringFilmAdapter,
  buildSpringFilmPlan,
  sanitizeSpringFilmSourceImage,
} from "../../services/api/dist/index.js";

const execFileAsync = promisify(execFile);

function redactCredentialSecrets(text) {
  return String(text || "")
    .replace(/Bearer\s+[A-Za-z0-9._\-~+/]+=*/gi, "Bearer [REDACTED]")
    .replace(/ya29\.[A-Za-z0-9._\-]+/g, "[REDACTED_OAUTH_TOKEN]")
    .replace(/AIza[0-9A-Za-z\-_]{20,}/g, "[REDACTED_API_KEY]");
}

async function resolveDefaultAdcAccessToken() {
  const adcFile = process.env.GOOGLE_APPLICATION_CREDENTIALS || join(process.env.HOME || "", ".config/gcloud/application_default_credentials.json");
  const { stdout } = await execFileAsync("gcloud", ["auth", "application-default", "print-access-token"], {
    timeout: 15_000,
    maxBuffer: 64 * 1024,
    env: { ...process.env, ...(existsSync(adcFile) ? { CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE: adcFile } : {}) },
  });
  const token = String(stdout || "").trim();
  if (!token) {
    throw new Error("ADC_TOKEN_UNAVAILABLE: Run gcloud auth application-default login first");
  }
  return token;
}

/**
 * Step 5 & S16 fail-closed single-step live verifier:
 * Executes strictly 1 Vertex gemini-2.5-flash-image call for Cast Sheet A after explicit
 * adult-single, provider, and cost confirmations, strips EXIF, purges temporary sanitized
 * portrait bytes immediately, and halts before B/C/D for human review.
 */
export async function runStepAVerification(options) {
  if (!options || options.confirmAdultSingle !== true) {
    throw new Error("ADULT_SINGLE_CONFIRMATION_REQUIRED: Pass --confirm-adult-single after verifying adult single portrait consent");
  }
  if (options.confirmProvider !== "google-vertex") {
    throw new Error("PROVIDER_CONFIRMATION_REQUIRED: Pass --confirm-provider google-vertex");
  }
  const maxCostCny = Number(options.maxCostCny);
  if (!Number.isFinite(maxCostCny) || maxCostCny <= 0) {
    throw new Error("COST_CAP_CONFIRMATION_REQUIRED: Pass positive --max-cost-cny budget ceiling");
  }
  const projectId = String(options.projectId || process.env.GOOGLE_CLOUD_PROJECT || "").trim();
  if (!/^[A-Za-z0-9_.-]{3,128}$/.test(projectId)) {
    throw new Error("GCP_PROJECT_REQUIRED: Provide a valid --project <gcp-project-id>");
  }
  const photoPath = resolve(String(options.photoPath || ""));
  if (!existsSync(photoPath)) {
    throw new Error("PHOTO_NOT_FOUND: Authorized portrait file does not exist");
  }
  const aspect = options.aspect === "9:16" ? "9:16" : "16:9";
  const motif = Number.isSafeInteger(Number(options.motif)) ? Number(options.motif) : 0;
  const imageModel = String(options.imageModel || "gemini-2.5-flash-image");
  const outDir = resolve(String(options.outDir || join(process.cwd(), ".ailifetime-step-a-review")));
  mkdirSync(outDir, { recursive: true, mode: 0o700 });
  chmodSync(outDir, 0o700);

  const rawBytes = readFileSync(photoPath);
  const sanitized = sanitizeSpringFilmSourceImage(rawBytes, { adultSingleConfirmed: true });
  const tempSanitizedPath = join(outDir, "sanitized-source.tmp");
  writeFileSync(tempSanitizedPath, sanitized.bytes, { mode: 0o600 });

  const plan = buildSpringFilmPlan({
    aspect,
    motif,
    greeting: "",
    includeOptionalTails: false,
    imageModel,
    videoModel: "veo-3.1-generate-001",
    pricing: DEFAULT_SPRING_FILM_PRICING,
  });
  const nodeA = plan.nodes.find((n) => n.nodeId === "A");
  if (!nodeA) throw new Error("PLAN_NODE_A_MISSING");

  const adapter = new VertexSpringFilmAdapter({
    project: projectId,
    imageModel,
    videoModel: "veo-3.1-generate-001",
    tokenProvider: options.getAccessToken ?? resolveDefaultAdcAccessToken,
    transport: options.fetchImpl ?? fetch,
  });

  let generatedBytes;
  try {
    generatedBytes = await adapter.generateImage({
      nodeId: "A",
      prompt: nodeA.prompt,
      aspect,
      references: [{ id: "source", mimeType: sanitized.mimeType, bytes: sanitized.bytes }],
    });
  } catch (error) {
    const safeMsg = redactCredentialSecrets(error instanceof Error ? error.message : String(error));
    throw new Error(`STEP_A_GENERATION_FAILED: ${safeMsg}`);
  } finally {
    if (existsSync(tempSanitizedPath)) {
      writeFileSync(tempSanitizedPath, Buffer.alloc(32, 0), { mode: 0o600 });
      rmSync(tempSanitizedPath, { force: true });
    }
    sanitized.bytes.fill(0);
  }

  const isPng = generatedBytes.length > 8 && generatedBytes[0] === 0x89 && generatedBytes[1] === 0x50;
  const ext = isPng ? "png" : "jpg";
  const outputImagePath = join(outDir, `cast-sheet-A.${ext}`);
  writeFileSync(outputImagePath, generatedBytes, { mode: 0o600 });

  const receipt = {
    schemaVersion: "ltm.spring-film.step-a-receipt.v1",
    nodeId: "A",
    provider: "google-vertex",
    projectId,
    location: "global",
    imageModel,
    aspect,
    motif,
    maxCostCny,
    imageCallsExecuted: 1,
    videoCallsExecuted: 0,
    sanitizedSourcePurged: !existsSync(tempSanitizedPath),
    haltedForHumanReviewBeforeBCD: true,
    sourceCleanSha256: sanitized.sha256,
    outputSha256: createHash("sha256").update(generatedBytes).digest("hex"),
    outputByteLength: generatedBytes.byteLength,
    outputImagePath,
    completedAt: new Date().toISOString(),
  };
  const receiptPath = join(outDir, "cast-sheet-A-receipt.json");
  writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  return { ...receipt, receiptPath };
}

function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--confirm-adult-single") out.confirmAdultSingle = true;
    else if (a === "--photo") out.photoPath = argv[++i];
    else if (a === "--project") out.projectId = argv[++i];
    else if (a === "--confirm-provider") out.confirmProvider = argv[++i];
    else if (a === "--max-cost-cny") out.maxCostCny = Number(argv[++i]);
    else if (a === "--aspect") out.aspect = argv[++i];
    else if (a === "--motif") out.motif = Number(argv[++i]);
    else if (a === "--out-dir") out.outDir = argv[++i];
  }
  return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runStepAVerification(parseCliArgs(process.argv.slice(2)))
    .then((res) => {
      process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    })
    .catch((err) => {
      process.stderr.write(redactCredentialSecrets(err instanceof Error ? err.message : String(err)) + "\n");
      process.exitCode = 1;
    });
}
