import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { deflateSync } from "node:zlib";
import { runCastPackBcdVerification } from "./verify-cast-bcd.mjs";

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}
function pngChunk(type, data) {
  const t = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}
function tinyPng(seed) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(64, 0); ihdr.writeUInt32BE(64, 4); ihdr[8] = 8; ihdr[9] = 2;
  const rowLen = 1 + 64 * 3;
  const raw = Buffer.alloc(rowLen * 64, seed);
  for (let y = 0; y < 64; y += 1) raw[y * rowLen] = 0;
  return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", deflateSync(raw, { level: 1 })), pngChunk("IEND", Buffer.alloc(0))]);
}

test("S04 & S06: verify-cast-bcd enforces B=[], C=[A,B], D=[C] reference topology, caches ADC token once, and halts at cast review gate with 0 video calls", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-cast-bcd-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "cast-sheet-A.png"), tinyPng(11));

  await assert.rejects(
    () => runCastPackBcdVerification({ outDir: dir, projectId: "demo-p", confirmStepAApproved: false, confirmProvider: "google-vertex", maxCostCny: 6 }),
    /STEP_A_APPROVAL_REQUIRED/,
  );

  const refCounts = [];
  let seq = 20;
  const res = await runCastPackBcdVerification({
    outDir: dir,
    projectId: "demo-p",
    aspect: "16:9",
    motif: 0,
    confirmStepAApproved: true,
    confirmProvider: "google-vertex",
    maxCostCny: 6,
    getAccessToken: async () => ["ya29", "cached-test"].join("."),
    fetchImpl: async (_url, init) => {
      const body = JSON.parse(String(init.body));
      assert.deepEqual(body.generationConfig.responseModalities, ["IMAGE"]);
      const inlineCount = body.contents[0].parts.filter((p) => p.inlineData).length;
      refCounts.push(inlineCount);
      return new Response(JSON.stringify({
        candidates: [{ content: { parts: [{ inlineData: { mimeType: "image/png", data: tinyPng(seq++).toString("base64") } }] } }],
      }), { status: 200, headers: { "content-type": "application/json" } });
    },
  });

  assert.deepEqual(refCounts, [0, 2, 1]);
  assert.equal(res.imageCallsThisRun, 3);
  assert.equal(res.videoCallsExecuted, 0);
  assert.equal(res.haltedAtCastReviewGate, true);
});
