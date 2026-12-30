#!/usr/bin/env node
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  DEFAULT_SPRING_FILM_PRICING,
  VertexSpringFilmAdapter,
  buildSpringFilmPlan,
} from "../../services/api/dist/index.js";

const execFileAsync = promisify(execFile);
const HERE = dirname(fileURLToPath(import.meta.url));
const RENDER_PY = resolve(HERE, "render.py");
export const SHOT_PRIORITY_ORDER = Object.freeze([2, 5, 7, 1, 3, 4, 6]);
const SHOT_AUDIT_MIDPOINTS_SECONDS = Object.freeze([2, 6, 10, 14, 18, 22, 27]);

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

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function isExplicitHttp429(err) {
  const msg = err instanceof Error ? err.message : String(err);
  return msg.includes("failed with HTTP 429");
}

function isExplicitHttp4xxPreOperationRejection(err) {
  const msg = err instanceof Error ? err.message : String(err);
  return /failed with HTTP 4\d\d\b/.test(msg);
}

async function callWith429Backoff(label, fn, { log, baseDelayMs = 15_000, maxAttempts = 7 } = {}) {
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      if (!isExplicitHttp429(err) || attempt === maxAttempts) {
        throw err;
      }
      const waitMs = baseDelayMs * attempt;
      if (log) {
        log(`[RATE_LIMIT_429_BACKOFF] ${label} attempt=${attempt}/${maxAttempts} waiting=${waitMs}ms`);
      }
      if (waitMs > 0) {
        await sleep(waitMs);
      }
    }
  }
  throw new Error(`UNREACHABLE_BACKOFF:${label}`);
}

function buildToolEnv() {
  const homeBin = join(process.env.HOME || "", "bin");
  const extra = [homeBin, "/Users/stephen/.gemini/users/user1/bin", "/opt/homebrew/bin", "/usr/local/bin"].filter(Boolean);
  return {
    ...process.env,
    PATH: [...extra, process.env.PATH || ""].filter(Boolean).join(":"),
  };
}

function createRefreshingAdcTokenProvider(ttlMs = 900_000) {
  let cachedToken = "";
  let fetchedAtMs = 0;
  return async () => {
    if (cachedToken && Date.now() - fetchedAtMs < ttlMs) {
      return cachedToken;
    }
    const adcFile =
      process.env.GOOGLE_APPLICATION_CREDENTIALS ||
      join(process.env.HOME || "", ".config/gcloud/application_default_credentials.json");
    const { stdout } = await execFileAsync(
      "gcloud",
      ["auth", "application-default", "print-access-token"],
      {
        timeout: 60_000,
        maxBuffer: 64 * 1024,
        env: {
          ...buildToolEnv(),
          ...(existsSync(adcFile) ? { CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE: adcFile } : {}),
        },
      },
    );
    cachedToken = String(stdout || "").trim();
    if (!cachedToken) {
      throw new Error("ADC_TOKEN_UNAVAILABLE");
    }
    fetchedAtMs = Date.now();
    return cachedToken;
  };
}

function writeJsonAtomic(targetPath, value) {
  const tmpPath = `${targetPath}.tmp`;
  writeFileSync(tmpPath, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  renameSync(tmpPath, targetPath);
}

async function defaultProbeMedia(filePath) {
  const { stdout } = await execFileAsync(
    "ffprobe",
    ["-v", "error", "-show_streams", "-show_format", "-of", "json", filePath],
    { timeout: 30_000, env: buildToolEnv() },
  );
  const meta = JSON.parse(stdout);
  const streams = Array.isArray(meta.streams) ? meta.streams : [];
  const v = streams.find((s) => s.codec_type === "video");
  const a = streams.find((s) => s.codec_type === "audio") || null;
  if (!v) {
    throw new Error(`FFPROBE_NO_VIDEO_STREAM:${filePath}`);
  }
  return {
    codec: String(v.codec_name || ""),
    pixFmt: String(v.pix_fmt || ""),
    width: Number(v.width || 0),
    height: Number(v.height || 0),
    avgFrameRate: String(v.avg_frame_rate || ""),
    nbFrames: Number(v.nb_frames || 0),
    durationSeconds: Number(meta.format?.duration ?? v.duration ?? 0),
    audioCodec: a ? String(a.codec_name || "") : null,
    sampleRate: a ? Number(a.sample_rate || 0) : null,
    channels: a ? Number(a.channels || 0) : null,
  };
}

async function defaultComposeMaster({ clipsDir, srtPath, masterPath, aspect, pythonExecutable = "python3" }) {
  const env = buildToolEnv();
  if (existsSync(masterPath)) {
    rmSync(masterPath, { force: true });
  }
  const { stdout } = await execFileAsync(
    pythonExecutable,
    ["-B", RENDER_PY, clipsDir, masterPath, "--aspect", aspect, "--srt", srtPath],
    { timeout: 600_000, env },
  );
  const renderResult = JSON.parse(String(stdout || "{}").trim() || "{}");

  const auditDir = join(dirname(masterPath), "audit-frames");
  mkdirSync(auditDir, { recursive: true, mode: 0o700 });
  const shotFramePaths = [];
  for (let i = 0; i < 7; i += 1) {
    const tSec = SHOT_AUDIT_MIDPOINTS_SECONDS[i];
    const frameOut = join(auditDir, `shot-0${i + 1}-t${String(tSec).padStart(2, "0")}s.jpg`);
    await execFileAsync(
      "ffmpeg",
      ["-y", "-nostdin", "-v", "error", "-ss", String(tSec), "-i", masterPath, "-frames:v", "1", "-q:v", "2", frameOut],
      { timeout: 30_000, env },
    );
    shotFramePaths.push(frameOut);
  }

  const contactSheetPath = join(dirname(masterPath), "master-7shots-contact-sheet.jpg");
  const tileW = aspect === "9:16" ? 360 : 640;
  const tileH = aspect === "9:16" ? 640 : 360;
  const inputs = [];
  const scaleLabels = [];
  for (let i = 0; i < 7; i += 1) {
    inputs.push("-i", shotFramePaths[i]);
    scaleLabels.push(`[${i}:v]scale=${tileW}:${tileH}[s${i}]`);
  }
  inputs.push("-f", "lavfi", "-i", `color=c=0x111111:s=${tileW}x${tileH}:d=1`);
  scaleLabels.push(`[7:v]scale=${tileW}:${tileH}[s7]`);
  const filterGraph = `${scaleLabels.join(";")};[s0][s1][s2][s3][s4][s5][s6][s7]xstack=inputs=8:layout=0_0|w0_0|0_h0|w0_h0|0_h0+h0|w0_h0+h0|0_h0+h0+h0|w0_h0+h0+h0[grid]`;
  await execFileAsync(
    "ffmpeg",
    ["-y", "-nostdin", "-v", "error", ...inputs, "-filter_complex", filterGraph, "-map", "[grid]", "-frames:v", "1", "-q:v", "2", contactSheetPath],
    { timeout: 60_000, env },
  );

  return { renderResult, shotFramePaths, contactSheetPath };
}

export async function runLiveFullFilm(options) {
  if (!options || options.confirmCastApproved !== true) {
    throw new Error("CAST_APPROVAL_CONFIRMATION_REQUIRED");
  }
  if (options.confirmProvider !== "google-vertex") {
    throw new Error("PROVIDER_CONFIRMATION_REQUIRED");
  }
  if (options.confirmVideoBilling !== true) {
    throw new Error("VIDEO_BILLING_CONFIRMATION_REQUIRED");
  }
  const maxCostCny = Number(options.maxCostCny);
  if (!Number.isFinite(maxCostCny) || maxCostCny <= 0) {
    throw new Error("COST_CAP_CONFIRMATION_REQUIRED");
  }
  const project = String(options.projectId || "").trim();
  if (!/^[A-Za-z0-9_.-]{3,128}$/.test(project)) {
    throw new Error("GCP_PROJECT_REQUIRED");
  }
  const expectedCastDigest = String(options.expectedCastDigest || "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedCastDigest)) {
    throw new Error("EXPECTED_CAST_DIGEST_REQUIRED");
  }

  const outDir = resolve(String(options.outDir || ""));
  if (!existsSync(outDir)) {
    throw new Error("OUT_DIR_MISSING");
  }
  for (const forbidden of ["photo.jpg", "photo.png", "source.jpg", "source.png", "raw-source.jpg"]) {
    if (existsSync(join(outDir, forbidden))) {
      throw new Error(`UNPURGED_SOURCE_PORTRAIT_DETECTED:${forbidden}`);
    }
  }

  const framesDir = join(outDir, "frames");
  const clipsDir = join(outDir, "clips");
  mkdirSync(framesDir, { recursive: true, mode: 0o700 });
  mkdirSync(clipsDir, { recursive: true, mode: 0o700 });

  const logPath = join(outDir, "live-run.log");
  const statePath = join(outDir, "live-full-film-state.json");
  const log = (line) => {
    const entry = `[${new Date().toISOString()}] ${redactSecrets(line)}\n`;
    appendFileSync(logPath, entry, { encoding: "utf8", mode: 0o600 });
  };

  // Verify A..D cast sheets and frozen castDigest
  const sheets = {};
  for (const id of ["A", "B", "C", "D"]) {
    const pngPath = join(outDir, `cast-sheet-${id}.png`);
    const jpgPath = join(outDir, `cast-sheet-${id}.jpg`);
    const sheetPath = existsSync(pngPath) ? pngPath : jpgPath;
    if (!existsSync(sheetPath)) {
      throw new Error(`CAST_SHEET_MISSING:${id}`);
    }
    const bytes = readFileSync(sheetPath);
    sheets[id] = {
      path: sheetPath,
      bytes,
      mimeType: detectMime(bytes),
      sha256: sha256Hex(bytes),
    };
  }
  const actualCastDigest = createHash("sha256")
    .update(["A", "B", "C", "D"].map((id) => `${id}:${sheets[id].sha256}`).join("\n"))
    .digest("hex");
  if (actualCastDigest !== expectedCastDigest) {
    throw new Error(`CAST_DIGEST_MISMATCH:expected=${expectedCastDigest},actual=${actualCastDigest}`);
  }

  const aspect = options.aspect === "9:16" ? "9:16" : "16:9";
  const motif = Number.isSafeInteger(Number(options.motif)) ? Number(options.motif) : 0;
  const greeting = typeof options.greeting === "string" ? options.greeting : "";
  const imageModel = String(options.imageModel || "gemini-2.5-flash-image");
  const videoModel = String(options.videoModel || "veo-3.1-generate-001");
  const pollIntervalMs = Number.isFinite(Number(options.pollIntervalMs)) ? Math.max(0, Number(options.pollIntervalMs)) : 10_000;
  const backoffBaseMs = Number.isFinite(Number(options.backoffBaseMs)) ? Math.max(0, Number(options.backoffBaseMs)) : 15_000;
  const interImagePaceMs = Number.isFinite(Number(options.interImagePaceMs)) ? Math.max(0, Number(options.interImagePaceMs)) : 4_000;
  const interVideoPaceMs = Number.isFinite(Number(options.interVideoPaceMs)) ? Math.max(0, Number(options.interVideoPaceMs)) : 6_000;
  const maxPolls = Number.isFinite(Number(options.maxPolls)) ? Math.max(1, Number(options.maxPolls)) : 90;
  const retryShot = options.retryShot !== undefined && options.retryShot !== null ? Number(options.retryShot) : null;
  const probeMedia = options.probeMediaImpl ?? defaultProbeMedia;
  const composeMaster = options.composeMasterImpl ?? defaultComposeMaster;

  const plan = buildSpringFilmPlan({
    aspect,
    motif,
    greeting,
    includeOptionalTails: false,
    pricing: DEFAULT_SPRING_FILM_PRICING,
  });

  const adapter =
    options.adapter ??
    new VertexSpringFilmAdapter({
      project,
      imageModel,
      videoModel,
      tokenProvider: options.getAccessToken ?? createRefreshingAdcTokenProvider(),
      transport: options.fetchImpl ?? fetch,
    });

  const state = existsSync(statePath)
    ? JSON.parse(readFileSync(statePath, "utf8"))
    : {
        schemaVersion: "ltm.spring-film.live-full-film-state.v1",
        projectId: project,
        aspect,
        motif,
        planDigest: plan.planDigest,
        castDigest: actualCastDigest,
        frames: {},
        clips: {},
        startedAt: new Date().toISOString(),
      };
  const saveState = () => {
    state.updatedAt = new Date().toISOString();
    writeJsonAtomic(statePath, state);
  };

  log(`[START_FULL_FILM] project=${project} aspect=${aspect} motif=${motif} castDigest=${actualCastDigest} planDigest=${plan.planDigest}`);
  saveState();

  let imageCallsThisRun = 0;
  let videoSubmitCallsThisRun = 0;
  const loadedFrames = {};

  // Stage 1: 7 First Frames in priority order [2, 5, 7, 1, 3, 4, 6]
  for (const shotNo of SHOT_PRIORITY_ORDER) {
    const nodeId = `F${shotNo}`;
    const existingPng = join(framesDir, `${nodeId}.png`);
    const existingJpg = join(framesDir, `${nodeId}.jpg`);
    const existingPath = existsSync(existingPng) ? existingPng : existsSync(existingJpg) ? existingJpg : null;
    const refIds = shotNo === 7 ? ["D", "C"] : ["C", "A", "B"];

    if (existingPath) {
      const bytes = readFileSync(existingPath);
      const sha = sha256Hex(bytes);
      loadedFrames[nodeId] = {
        shotNumber: shotNo,
        nodeId,
        path: existingPath,
        bytes,
        mimeType: detectMime(bytes),
        sha256: sha,
        referencesUsed: refIds,
      };
      state.frames[nodeId] = {
        shotNumber: shotNo,
        nodeId,
        path: existingPath,
        mimeType: detectMime(bytes),
        byteLength: bytes.byteLength,
        sha256: sha,
        referencesUsed: refIds,
        status: "succeeded",
      };
      saveState();
      log(`[FRAME_REUSED] ${nodeId} sha256=${sha} bytes=${bytes.byteLength}`);
      continue;
    }

    const fNode = plan.nodes.find((n) => n.nodeId === nodeId);
    if (!fNode) {
      throw new Error(`PLAN_NODE_MISSING:${nodeId}`);
    }
    if (imageCallsThisRun > 0 && interImagePaceMs > 0) {
      await sleep(interImagePaceMs);
    }
    log(`[FRAME_START] ${nodeId} refs=${refIds.join(",")}`);
    const references = refIds.map((id) => ({ mimeType: sheets[id].mimeType, bytes: sheets[id].bytes }));
    const generated = Buffer.from(
      await callWith429Backoff(
        nodeId,
        () => adapter.generateImage({ prompt: fNode.prompt, aspect, references }),
        { log, baseDelayMs: backoffBaseMs },
      ),
    );
    imageCallsThisRun += 1;
    const outPath = join(framesDir, `${nodeId}.${extFor(generated)}`);
    writeFileSync(outPath, generated, { mode: 0o600 });
    const sha = sha256Hex(generated);
    loadedFrames[nodeId] = {
      shotNumber: shotNo,
      nodeId,
      path: outPath,
      bytes: generated,
      mimeType: detectMime(generated),
      sha256: sha,
      referencesUsed: refIds,
    };
    state.frames[nodeId] = {
      shotNumber: shotNo,
      nodeId,
      path: outPath,
      mimeType: detectMime(generated),
      byteLength: generated.byteLength,
      sha256: sha,
      referencesUsed: refIds,
      status: "succeeded",
      completedAt: new Date().toISOString(),
    };
    saveState();
    log(`[FRAME_DONE] ${nodeId} sha256=${sha} bytes=${generated.byteLength}`);
  }

  // Stage 2: 7 Veo 3.1 Video Clips in priority order [2, 5, 7, 1, 3, 4, 6]
  for (const shotNo of SHOT_PRIORITY_ORDER) {
    const clipKey = `0${shotNo}`;
    const vNodeId = `V${shotNo}`;
    const fNodeId = `F${shotNo}`;
    const clipPath = join(clipsDir, `${clipKey}.mp4`);
    const vNode = plan.nodes.find((n) => n.nodeId === vNodeId);
    if (!vNode) {
      throw new Error(`PLAN_NODE_MISSING:${vNodeId}`);
    }
    const logicalSeconds = vNode.logicalSeconds;
    const prevClip = state.clips[clipKey] || null;

    if (
      retryShot === shotNo &&
      prevClip &&
      (prevClip.status === "terminal_provider_error" || prevClip.status === "rejected_pre_operation")
    ) {
      log(`[VIDEO_SINGLE_SHOT_RETRY_AUTHORIZED] ${clipKey} clearing prior terminal state=${prevClip.status}`);
      delete state.clips[clipKey];
      if (existsSync(clipPath)) {
        rmSync(clipPath, { force: true });
      }
      saveState();
    }

    const currentClip = state.clips[clipKey] || null;

    // 1. Reuse already verified clip on disk if operation provenance is recorded
    if (existsSync(clipPath) && currentClip?.operationName && currentClip?.status === "succeeded") {
      const bytes = readFileSync(clipPath);
      const probed = await probeMedia(clipPath);
      if (probed.durationSeconds + 0.15 >= logicalSeconds) {
        state.clips[clipKey] = {
          ...currentClip,
          byteLength: bytes.byteLength,
          sha256: sha256Hex(bytes),
          probedDurationSeconds: probed.durationSeconds,
          width: probed.width,
          height: probed.height,
          nbFrames: probed.nbFrames,
        };
        saveState();
        log(`[VIDEO_REUSED] ${clipKey}.mp4 op=${currentClip.operationName} sha256=${state.clips[clipKey].sha256}`);
        continue;
      }
    }

    // 2. Crash-safety check: ambiguous submission without operationName -> NEVER auto-resubmit
    if (currentClip?.status === "submitting" && !currentClip?.operationName) {
      log(`[VIDEO_RECONCILE_LOCK] ${clipKey} ambiguous prior submission without operationName`);
      throw new Error(`AMBIGUOUS_VIDEO_SUBMISSION_RECONCILE_REQUIRED:${clipKey}`);
    }

    // 3. Previously terminal error without explicit --retry-shot -> fail closed without re-billing
    if (currentClip?.status === "terminal_provider_error") {
      throw new Error(`TERMINAL_PROVIDER_ERROR_LOCKED:${clipKey}:${currentClip.errorDetail || "failed"}`);
    }

    let operationName = currentClip?.operationName || "";
    if (!operationName) {
      if (videoSubmitCallsThisRun > 0 && interVideoPaceMs > 0) {
        await sleep(interVideoPaceMs);
      }
      state.clips[clipKey] = {
        shotNumber: shotNo,
        nodeId: vNodeId,
        logicalSeconds,
        status: "submitting",
        startedAt: new Date().toISOString(),
      };
      saveState();
      const promptText =
        typeof options.promptOverrides?.[shotNo] === "string" && options.promptOverrides[shotNo].trim()
          ? options.promptOverrides[shotNo].trim()
          : vNode.prompt;
      log(`[VIDEO_SUBMITTING] ${vNodeId} (${logicalSeconds}s) from ${fNodeId}`);
      const frame = loadedFrames[fNodeId];
      try {
        operationName = await callWith429Backoff(
          vNodeId,
          () =>
            adapter.startVideo({
              firstFrame: { mimeType: frame.mimeType, bytes: frame.bytes },
              prompt: promptText,
              durationSeconds: logicalSeconds,
              aspect,
            }),
          { log, baseDelayMs: backoffBaseMs },
        );
      } catch (err) {
        if (isExplicitHttp4xxPreOperationRejection(err)) {
          // Synchronous HTTP 4xx proves Vertex rejected before creating an LRO (not ambiguous)
          const msg = redactSecrets(err instanceof Error ? err.message : String(err));
          state.clips[clipKey] = {
            shotNumber: shotNo,
            nodeId: vNodeId,
            logicalSeconds,
            status: "rejected_pre_operation",
            errorDetail: msg,
            failedAt: new Date().toISOString(),
          };
          saveState();
          log(`[VIDEO_SUBMIT_REJECTED_4XX] ${vNodeId} err=${msg}`);
        }
        throw err;
      }
      videoSubmitCallsThisRun += 1;
      state.clips[clipKey] = {
        shotNumber: shotNo,
        nodeId: vNodeId,
        logicalSeconds,
        operationName,
        status: "polling",
        submittedAt: new Date().toISOString(),
      };
      saveState();
      log(`[VIDEO_SUBMITTED] ${vNodeId} op=${operationName}`);
    } else {
      log(`[VIDEO_RESUME_POLL] ${vNodeId} op=${operationName}`);
    }

    let videoBytes = null;
    let transientErrors = 0;
    for (let pollIdx = 1; pollIdx <= maxPolls; pollIdx += 1) {
      if (pollIdx > 1 && pollIntervalMs > 0) {
        await sleep(pollIntervalMs);
      } else if (pollIdx === 1 && !currentClip?.operationName && pollIntervalMs > 0) {
        await sleep(pollIntervalMs);
      }
      try {
        const polled = await callWith429Backoff(
          `poll:${vNodeId}`,
          () => adapter.pollVideo(operationName),
          { log, baseDelayMs: backoffBaseMs },
        );
        transientErrors = 0;
        if (polled !== null) {
          videoBytes = Buffer.from(polled);
          break;
        }
        if (pollIdx % 3 === 0 || pollIdx === 1) {
          log(`[VIDEO_POLLING] ${vNodeId} poll=${pollIdx}/${maxPolls} op=${operationName}`);
        }
      } catch (err) {
        const msg = redactSecrets(err instanceof Error ? err.message : String(err));
        const isTerminalOpFailure =
          msg.includes("Vertex video operation failed") ||
          msg.includes("Vertex completed operation missing video payload") ||
          msg.includes("not a valid MP4");
        if (isTerminalOpFailure) {
          state.clips[clipKey] = {
            ...state.clips[clipKey],
            status: "terminal_provider_error",
            errorDetail: msg,
            failedAt: new Date().toISOString(),
          };
          saveState();
          log(`[VIDEO_TERMINAL_ERROR] ${vNodeId} op=${operationName} err=${msg}`);
          throw new Error(`VIDEO_OPERATION_FAILED:${clipKey}:${msg}`);
        }
        transientErrors += 1;
        log(`[VIDEO_POLL_TRANSIENT] ${vNodeId} attempt=${transientErrors}/5 err=${msg}`);
        if (transientErrors >= 5) {
          state.clips[clipKey] = {
            ...state.clips[clipKey],
            status: "polling",
            lastTransientError: msg,
          };
          saveState();
          throw new Error(`VIDEO_POLL_TRANSPORT_EXHAUSTED:${clipKey}:${msg}`);
        }
      }
    }

    if (!videoBytes) {
      log(`[VIDEO_POLL_TIMEOUT] ${vNodeId} still running after ${maxPolls} polls op=${operationName}`);
      throw new Error(`VIDEO_POLL_TIMEOUT_KEEP_OPERATION:${clipKey}:${operationName}`);
    }

    writeFileSync(clipPath, videoBytes, { mode: 0o600 });
    const probed = await probeMedia(clipPath);
    if (probed.durationSeconds + 0.15 < logicalSeconds) {
      throw new Error(`CLIP_DURATION_TOO_SHORT:${clipKey}:got=${probed.durationSeconds},need=${logicalSeconds}`);
    }
    const clipSha = sha256Hex(videoBytes);
    state.clips[clipKey] = {
      shotNumber: shotNo,
      nodeId: vNodeId,
      path: clipPath,
      byteLength: videoBytes.byteLength,
      sha256: clipSha,
      logicalSeconds,
      probedDurationSeconds: probed.durationSeconds,
      width: probed.width,
      height: probed.height,
      nbFrames: probed.nbFrames,
      operationName,
      status: "succeeded",
      completedAt: new Date().toISOString(),
    };
    saveState();
    log(
      `[VIDEO_DONE] ${clipKey}.mp4 op=${operationName} sha256=${clipSha} bytes=${videoBytes.byteLength} dur=${probed.durationSeconds}s frames=${probed.nbFrames}`,
    );
  }

  // Provenance invariant: 7 distinct operations and 7 distinct clip SHA-256 hashes
  const orderedClips = [1, 2, 3, 4, 5, 6, 7].map((n) => state.clips[`0${n}`]);
  const uniqueOps = new Set(orderedClips.map((c) => c?.operationName).filter(Boolean));
  const uniqueClipHashes = new Set(orderedClips.map((c) => c?.sha256).filter(Boolean));
  if (uniqueOps.size !== 7) {
    throw new Error(`PROVENANCE_OPERATION_DUPLICATE:expected=7,got=${uniqueOps.size}`);
  }
  if (uniqueClipHashes.size !== 7) {
    throw new Error(`PROVENANCE_CLIP_HASH_DUPLICATE:expected=7,got=${uniqueClipHashes.size}`);
  }

  // Stage 3: Local FFmpeg 30s 720-frame Master MP4 Synthesis
  const srtPath = join(outDir, "spring.srt");
  writeFileSync(srtPath, plan.srt, { encoding: "utf8", mode: 0o600 });
  const masterName = aspect === "9:16" ? "spring30-master-9x16.mp4" : "spring30-master-16x9.mp4";
  const masterPath = join(outDir, masterName);
  log(`[RENDER_START] ${masterName} clips=7 srt=spring.srt`);

  const composed = await composeMaster({
    clipsDir,
    srtPath,
    masterPath,
    aspect,
  });
  const masterBytes = readFileSync(masterPath);
  const masterSha = sha256Hex(masterBytes);
  const masterProbe = await probeMedia(masterPath);
  if (
    masterProbe.codec !== "h264" ||
    masterProbe.pixFmt !== "yuv420p" ||
    masterProbe.avgFrameRate !== "24/1" ||
    masterProbe.nbFrames !== 720 ||
    masterProbe.audioCodec !== "aac" ||
    masterProbe.sampleRate !== 48000 ||
    masterProbe.channels !== 2 ||
    Math.abs(masterProbe.durationSeconds - 30) > 0.042
  ) {
    throw new Error(`MASTER_VERIFICATION_MISMATCH:${JSON.stringify(masterProbe)}`);
  }

  const receipt = {
    schemaVersion: "ltm.spring-film.live-full-film-receipt.v1",
    provider: "google-vertex",
    projectId: project,
    imageModel,
    videoModel,
    aspect,
    motif,
    greeting: plan.greeting,
    planDigest: plan.planDigest,
    castDigest: actualCastDigest,
    executionPriorityOrder: [...SHOT_PRIORITY_ORDER],
    imageCallsThisRun,
    videoSubmitCallsThisRun,
    totalCastSheets: 4,
    totalFirstFrames: 7,
    totalVideoClips: 7,
    provenanceCheck: {
      uniqueOperationNames: uniqueOps.size,
      uniqueClipSha256s: uniqueClipHashes.size,
      sourcePhotoPurgedVerified: true,
    },
    frames: Object.fromEntries([1, 2, 3, 4, 5, 6, 7].map((n) => [`F${n}`, state.frames[`F${n}`]])),
    clips: Object.fromEntries([1, 2, 3, 4, 5, 6, 7].map((n) => [`0${n}`, state.clips[`0${n}`]])),
    srt: {
      path: srtPath,
      sha256: sha256Hex(Buffer.from(plan.srt, "utf8")),
      cueCount: 7,
    },
    masterMp4: {
      path: masterPath,
      byteLength: masterBytes.byteLength,
      sha256: masterSha,
      ...masterProbe,
      contactSheetPath: composed.contactSheetPath || null,
      shotFramePaths: composed.shotFramePaths || [],
    },
    completedAt: new Date().toISOString(),
  };

  const receiptPath = join(outDir, "live-full-film-receipt.json");
  writeJsonAtomic(receiptPath, receipt);
  log(
    `[COMPLETED_MASTER] path=${masterPath} sha256=${masterSha} bytes=${masterBytes.byteLength} frames=${masterProbe.nbFrames} duration=${masterProbe.durationSeconds}s`,
  );
  return { ...receipt, receiptPath };
}

function parseCliArgs(argv) {
  const opts = {
    confirmCastApproved: false,
    confirmVideoBilling: false,
    confirmProvider: "",
    projectId: process.env.GOOGLE_CLOUD_PROJECT || "",
    expectedCastDigest: "",
    outDir: "",
    aspect: "16:9",
    motif: 0,
    greeting: "",
    maxCostCny: 0,
    retryShot: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--confirm-cast-approved") opts.confirmCastApproved = true;
    else if (a === "--confirm-video-billing") opts.confirmVideoBilling = true;
    else if (a === "--confirm-provider") opts.confirmProvider = argv[++i] || "";
    else if (a === "--project") opts.projectId = argv[++i] || "";
    else if (a === "--expected-cast-digest") opts.expectedCastDigest = argv[++i] || "";
    else if (a === "--out-dir") opts.outDir = argv[++i] || "";
    else if (a === "--aspect") opts.aspect = argv[++i] || "16:9";
    else if (a === "--motif") opts.motif = Number(argv[++i] || "0");
    else if (a === "--greeting") opts.greeting = argv[++i] || "";
    else if (a === "--max-cost-cny") opts.maxCostCny = Number(argv[++i] || "0");
    else if (a === "--retry-shot") opts.retryShot = Number(argv[++i] || "0");
  }
  return opts;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const cliOpts = parseCliArgs(process.argv.slice(2));
  runLiveFullFilm(cliOpts)
    .then((res) => {
      process.stdout.write(
        `${JSON.stringify(
          {
            status: "COMPLETED_MASTER",
            projectId: res.projectId,
            castDigest: res.castDigest,
            planDigest: res.planDigest,
            imageCallsThisRun: res.imageCallsThisRun,
            videoSubmitCallsThisRun: res.videoSubmitCallsThisRun,
            uniqueOperationNames: res.provenanceCheck.uniqueOperationNames,
            uniqueClipSha256s: res.provenanceCheck.uniqueClipSha256s,
            masterMp4: {
              path: res.masterMp4.path,
              sha256: res.masterMp4.sha256,
              byteLength: res.masterMp4.byteLength,
              nbFrames: res.masterMp4.nbFrames,
              durationSeconds: res.masterMp4.durationSeconds,
              contactSheetPath: res.masterMp4.contactSheetPath,
            },
            receiptPath: res.receiptPath,
          },
          null,
          2,
        )}\n`,
      );
    })
    .catch((err) => {
      const msg = redactSecrets(err instanceof Error ? err.message : String(err));
      if (cliOpts.outDir && existsSync(resolve(cliOpts.outDir))) {
        appendFileSync(
          join(resolve(cliOpts.outDir), "live-run.log"),
          `[${new Date().toISOString()}] [FATAL_ERROR] ${msg}\n`,
          { encoding: "utf8", mode: 0o600 },
        );
      }
      process.stderr.write(`${msg}\n`);
      process.exitCode = 1;
    });
}
