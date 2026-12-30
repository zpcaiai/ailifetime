#!/usr/bin/env node
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  DEFAULT_SPRING_FILM_PRICING,
  VertexSpringFilmAdapter,
  buildSpringFilmPlan,
} from "../../services/api/dist/index.js";

const execFileAsync = promisify(execFile);

function redactSecrets(text) {
  return String(text || "")
    .replace(/Bearer\s+[A-Za-z0-9._\-~+/]+=*/gi, "Bearer [REDACTED]")
    .replace(/ya29\.[A-Za-z0-9._\-]+/g, "[REDACTED_OAUTH_TOKEN]")
    .replace(/AIza[0-9A-Za-z\-_]{20,}/g, "[REDACTED_API_KEY]");
}

function detectMime(buf) {
  return buf.length > 8 && buf[0] === 0x89 && buf[1] === 0x50 ? "image/png" : "image/jpeg";
}
function extFor(buf) {
  return detectMime(buf) === "image/png" ? "png" : "jpg";
}
function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function createCachedAdcTokenProvider() {
  let cached = "";
  return async () => {
    if (cached) return cached;
    const adcFile = process.env.GOOGLE_APPLICATION_CREDENTIALS || join(process.env.HOME || "", ".config/gcloud/application_default_credentials.json");
    const { stdout } = await execFileAsync("gcloud", ["auth", "application-default", "print-access-token"], {
      timeout: 60_000,
      maxBuffer: 64 * 1024,
      env: { ...process.env, ...(existsSync(adcFile) ? { CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE: adcFile } : {}) },
    });
    cached = String(stdout || "").trim();
    if (!cached) throw new Error("ADC_TOKEN_UNAVAILABLE");
    return cached;
  };
}

export async function runCastPackBcdVerification(options) {
  if (!options || options.confirmStepAApproved !== true) {
    throw new Error("STEP_A_APPROVAL_REQUIRED: Pass --confirm-step-a-approved after reviewing Cast Sheet A");
  }
  if (options.confirmProvider !== "google-vertex") {
    throw new Error("PROVIDER_CONFIRMATION_REQUIRED: Pass --confirm-provider google-vertex");
  }
  const maxCostCny = Number(options.maxCostCny);
  if (!Number.isFinite(maxCostCny) || maxCostCny <= 0) {
    throw new Error("COST_CAP_CONFIRMATION_REQUIRED: Pass positive --max-cost-cny");
  }
  const project = String(options.projectId || "").trim();
  if (!/^[A-Za-z0-9_.-]{3,128}$/.test(project)) {
    throw new Error("GCP_PROJECT_REQUIRED");
  }
  const outDir = resolve(String(options.outDir || ""));
  const pathA = existsSync(join(outDir, "cast-sheet-A.png"))
    ? join(outDir, "cast-sheet-A.png")
    : join(outDir, "cast-sheet-A.jpg");
  if (!existsSync(pathA)) {
    throw new Error("CAST_SHEET_A_MISSING: Generate and approve Cast Sheet A first");
  }

  const aspect = options.aspect === "9:16" ? "9:16" : "16:9";
  const motif = Number.isSafeInteger(Number(options.motif)) ? Number(options.motif) : 0;
  const imageModel = String(options.imageModel || "gemini-2.5-flash-image");

  const plan = buildSpringFilmPlan({
    aspect,
    motif,
    greeting: "",
    includeOptionalTails: false,
    imageModel,
    videoModel: "veo-3.1-generate-001",
    pricing: DEFAULT_SPRING_FILM_PRICING,
  });

  const adapter = new VertexSpringFilmAdapter({
    project,
    imageModel,
    videoModel: "veo-3.1-generate-001",
    tokenProvider: options.getAccessToken ?? createCachedAdcTokenProvider(),
    transport: options.fetchImpl ?? fetch,
  });

  const bytesA = readFileSync(pathA);
  const sheets = { A: { path: pathA, bytes: bytesA, mimeType: detectMime(bytesA), sha256: sha256Hex(bytesA) } };
  const refOrder = { B: [], C: ["A", "B"], D: ["C"] };

  let imageCallsThisRun = 0;
  for (const nodeId of ["B", "C", "D"]) {
    const existingPng = join(outDir, `cast-sheet-${nodeId}.png`);
    const existingJpg = join(outDir, `cast-sheet-${nodeId}.jpg`);
    if (existsSync(existingPng) || existsSync(existingJpg)) {
      const p = existsSync(existingPng) ? existingPng : existingJpg;
      const b = readFileSync(p);
      sheets[nodeId] = { path: p, bytes: b, mimeType: detectMime(b), sha256: sha256Hex(b) };
      continue;
    }
    const node = plan.nodes.find((n) => n.nodeId === nodeId);
    if (!node) throw new Error(`PLAN_NODE_MISSING:${nodeId}`);
    const references = refOrder[nodeId].map((id) => ({
      mimeType: sheets[id].mimeType,
      bytes: sheets[id].bytes,
    }));
    const generated = Buffer.from(await adapter.generateImage({
      prompt: node.prompt,
      aspect,
      references,
    }));
    imageCallsThisRun += 1;
    const outPath = join(outDir, `cast-sheet-${nodeId}.${extFor(generated)}`);
    writeFileSync(outPath, generated, { mode: 0o600 });
    sheets[nodeId] = { path: outPath, bytes: generated, mimeType: detectMime(generated), sha256: sha256Hex(generated) };
  }

  const castDigest = createHash("sha256")
    .update(["A", "B", "C", "D"].map((id) => `${id}:${sheets[id].sha256}`).join("\n"))
    .digest("hex");

  const receipt = {
    schemaVersion: "ltm.spring-film.cast-pack-receipt.v1",
    provider: "google-vertex",
    projectId: project,
    location: "global",
    imageModel,
    aspect,
    motif,
    planDigest: plan.planDigest,
    castDigest,
    imageCallsThisRun,
    totalCastImagesReady: 4,
    videoCallsExecuted: 0,
    haltedAtCastReviewGate: true,
    sheets: Object.fromEntries(
      ["A", "B", "C", "D"].map((id) => [
        id,
        {
          path: sheets[id].path,
          mimeType: sheets[id].mimeType,
          byteLength: sheets[id].bytes.byteLength,
          sha256: sheets[id].sha256,
          referencesUsed: id === "A" ? ["sanitized_source_purged"] : refOrder[id],
        },
      ]),
    ),
    completedAt: new Date().toISOString(),
  };
  const receiptPath = join(outDir, "cast-pack-ABCD-receipt.json");
  writeFileSync(receiptPath, JSON.stringify(receipt, null, 2) + "\n", { encoding: "utf8", mode: 0o600 });
  return { ...receipt, receiptPath };
}

function parseCliArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--confirm-step-a-approved") out.confirmStepAApproved = true;
    else if (a === "--out-dir") out.outDir = argv[++i];
    else if (a === "--project") out.projectId = argv[++i];
    else if (a === "--confirm-provider") out.confirmProvider = argv[++i];
    else if (a === "--max-cost-cny") out.maxCostCny = Number(argv[++i]);
    else if (a === "--aspect") out.aspect = argv[++i];
    else if (a === "--motif") out.motif = Number(argv[++i]);
  }
  return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCastPackBcdVerification(parseCliArgs(process.argv.slice(2)))
    .then((res) => {
      process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    })
    .catch((err) => {
      process.stderr.write(redactSecrets(err instanceof Error ? err.message : String(err)) + "\n");
      process.exitCode = 1;
    });
}
