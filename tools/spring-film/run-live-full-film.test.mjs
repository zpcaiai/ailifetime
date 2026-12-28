import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { SHOT_PRIORITY_ORDER, runLiveFullFilm } from "./run-live-full-film.mjs";

function fakePng(seedByte) {
  return Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, seedByte, seedByte ^ 0x5a, seedByte + 1]);
}

function fakeMp4(seedByte) {
  return Buffer.concat([Buffer.from([0x00, 0x00, 0x00, 0x18]), Buffer.from("ftypmp42"), Buffer.alloc(24, seedByte)]);
}

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function seedCastSheets(dir) {
  const map = { A: fakePng(11), B: fakePng(22), C: fakePng(33), D: fakePng(44) };
  for (const [id, buf] of Object.entries(map)) {
    writeFileSync(join(dir, `cast-sheet-${id}.png`), buf);
  }
  const castDigest = createHash("sha256")
    .update(["A", "B", "C", "D"].map((id) => `${id}:${sha256Hex(map[id])}`).join("\n"))
    .digest("hex");
  return { map, castDigest };
}

const mockProbe = async (filePath) => {
  if (filePath.endsWith("spring30-master-16x9.mp4")) {
    return {
      codec: "h264",
      pixFmt: "yuv420p",
      width: 1280,
      height: 720,
      avgFrameRate: "24/1",
      nbFrames: 720,
      durationSeconds: 30.0,
      audioCodec: "aac",
      sampleRate: 48000,
      channels: 2,
    };
  }
  const isShot7 = filePath.endsWith("07.mp4");
  return {
    codec: "h264",
    pixFmt: "yuv420p",
    width: 1280,
    height: 720,
    avgFrameRate: "24/1",
    nbFrames: isShot7 ? 144 : 96,
    durationSeconds: isShot7 ? 6.0 : 4.0,
    audioCodec: null,
    sampleRate: null,
    channels: null,
  };
};

test("runLiveFullFilm enforces cast approval, castDigest binding, and purged source portrait guardrails", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-live-full-guard-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { castDigest } = seedCastSheets(dir);

  await assert.rejects(
    () => runLiveFullFilm({ confirmCastApproved: false }),
    /CAST_APPROVAL_CONFIRMATION_REQUIRED/,
  );

  await assert.rejects(
    () =>
      runLiveFullFilm({
        confirmCastApproved: true,
        confirmProvider: "google-vertex",
        confirmVideoBilling: true,
        maxCostCny: 100,
        projectId: "proj-1",
        expectedCastDigest: "a".repeat(64),
        outDir: dir,
      }),
    /CAST_DIGEST_MISMATCH/,
  );

  writeFileSync(join(dir, "photo.jpg"), Buffer.from("raw"));
  await assert.rejects(
    () =>
      runLiveFullFilm({
        confirmCastApproved: true,
        confirmProvider: "google-vertex",
        confirmVideoBilling: true,
        maxCostCny: 100,
        projectId: "proj-1",
        expectedCastDigest: castDigest,
        outDir: dir,
      }),
    /UNPURGED_SOURCE_PORTRAIT_DETECTED/,
  );
});

test("runLiveFullFilm executes [2,5,7,1,3,4,6] priority order, binds F7=[D,C] vs [C,A,B], backs off synchronous HTTP 429, and resumes saved operationName", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-live-full-run-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { map, castDigest } = seedCastSheets(dir);

  const imageLog = [];
  const startVideoLog = [];
  const pollCounts = {};
  let injectedImage429 = false;
  let injectedVideo429 = false;

  // Pre-seed state where shot 2 already has an in-flight operationName to prove zero re-submission
  writeFileSync(
    join(dir, "live-full-film-state.json"),
    JSON.stringify({
      schemaVersion: "ltm.spring-film.live-full-film-state.v1",
      projectId: "proj-1",
      aspect: "16:9",
      motif: 0,
      castDigest,
      frames: {},
      clips: {
        "02": {
          shotNumber: 2,
          nodeId: "V2",
          logicalSeconds: 4,
          operationName: "projects/proj-1/locations/us-central1/operations/preexisting-op-shot-2",
          status: "polling",
        },
      },
    }),
  );

  let imgSeed = 50;
  let vidSeed = 100;
  const adapter = {
    generateImage: async ({ prompt, references }) => {
      if (!injectedImage429 && imageLog.length === 3) {
        injectedImage429 = true;
        throw new Error("Vertex generateContent failed with HTTP 429: Resource exhausted");
      }
      imageLog.push({ promptHead: prompt.slice(0, 24), refShas: references.map((r) => sha256Hex(r.bytes)) });
      imgSeed += 1;
      return fakePng(imgSeed);
    },
    startVideo: async ({ durationSeconds }) => {
      if (!injectedVideo429 && startVideoLog.length === 1) {
        injectedVideo429 = true;
        throw new Error("Vertex predictLongRunning failed with HTTP 429: Resource exhausted");
      }
      vidSeed += 1;
      const op = `projects/proj-1/locations/us-central1/operations/op-${vidSeed}-d${durationSeconds}`;
      startVideoLog.push({ op, durationSeconds });
      return op;
    },
    pollVideo: async (op) => {
      pollCounts[op] = (pollCounts[op] || 0) + 1;
      if (pollCounts[op] === 1) return null;
      const seed = createHash("sha256").update(op).digest()[0];
      return fakeMp4(seed);
    },
  };

  const result = await runLiveFullFilm({
    confirmCastApproved: true,
    confirmProvider: "google-vertex",
    confirmVideoBilling: true,
    maxCostCny: 150,
    projectId: "proj-1",
    expectedCastDigest: castDigest,
    outDir: dir,
    aspect: "16:9",
    motif: 0,
    pollIntervalMs: 0,
    backoffBaseMs: 0,
    interImagePaceMs: 0,
    interVideoPaceMs: 0,
    adapter,
    probeMediaImpl: mockProbe,
    composeMasterImpl: async ({ masterPath }) => {
      writeFileSync(masterPath, fakeMp4(222));
      return { renderResult: { frames: 720 }, contactSheetPath: join(dir, "contact.jpg"), shotFramePaths: [] };
    },
  });

  assert.deepEqual(SHOT_PRIORITY_ORDER, [2, 5, 7, 1, 3, 4, 6]);
  assert.equal(injectedImage429, true);
  assert.equal(injectedVideo429, true);
  assert.equal(result.imageCallsThisRun, 7);
  assert.equal(result.videoSubmitCallsThisRun, 6);
  assert.equal(startVideoLog.length, 6);
  assert.equal(result.provenanceCheck.uniqueOperationNames, 7);
  assert.equal(result.provenanceCheck.uniqueClipSha256s, 7);
  assert.deepEqual(imageLog[0].refShas, [sha256Hex(map.C), sha256Hex(map.A), sha256Hex(map.B)]);
  assert.deepEqual(imageLog[2].refShas, [sha256Hex(map.D), sha256Hex(map.C)]);

  const savedReceipt = JSON.parse(readFileSync(result.receiptPath, "utf8"));
  assert.equal(savedReceipt.masterMp4.nbFrames, 720);
});

test("runLiveFullFilm locks fail-closed on ambiguous startVideo transport timeout without auto-resubmitting", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-live-full-ambig-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const { castDigest } = seedCastSheets(dir);
  let imgSeed = 10;
  let startVideoAttempts = 0;

  const adapter = {
    generateImage: async () => fakePng(++imgSeed),
    startVideo: async () => {
      startVideoAttempts += 1;
      throw new Error("Vertex predictLongRunning transport failed: socket hang up");
    },
    pollVideo: async () => null,
  };

  const baseOpts = {
    confirmCastApproved: true,
    confirmProvider: "google-vertex",
    confirmVideoBilling: true,
    maxCostCny: 150,
    projectId: "proj-1",
    expectedCastDigest: castDigest,
    outDir: dir,
    pollIntervalMs: 0,
    backoffBaseMs: 0,
    interImagePaceMs: 0,
    interVideoPaceMs: 0,
    adapter,
    probeMediaImpl: mockProbe,
  };

  await assert.rejects(() => runLiveFullFilm(baseOpts), /transport failed: socket hang up/);
  assert.equal(startVideoAttempts, 1);

  // Subsequent restart MUST NOT call startVideo again — locks on AMBIGUOUS_VIDEO_SUBMISSION_RECONCILE_REQUIRED
  await assert.rejects(() => runLiveFullFilm(baseOpts), /AMBIGUOUS_VIDEO_SUBMISSION_RECONCILE_REQUIRED:02/);
  assert.equal(startVideoAttempts, 1);
});
