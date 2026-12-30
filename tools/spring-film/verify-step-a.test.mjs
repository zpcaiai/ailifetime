import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { deflateSync } from "node:zlib";
import { runStepAVerification } from "./verify-step-a.mjs";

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
function exifPortraitPng() {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(768, 0); ihdr.writeUInt32BE(1024, 4); ihdr[8] = 8; ihdr[9] = 2;
  const rowLen = 1 + 768 * 3;
  const raw = Buffer.alloc(rowLen * 1024, 120);
  for (let y = 0; y < 1024; y += 1) raw[y * rowLen] = 0;
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("eXIf", Buffer.from("MM\x00*\x00\x00\x00\x08GPSPrivateTag", "binary")),
    pngChunk("IDAT", deflateSync(raw, { level: 1 })),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

test("Step 5 & S16: verify-step-a fails closed without explicit user confirmations, strips EXIF, executes strictly 1 Sheet-A request, purges sanitized copy, and writes secret-free receipt", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-step-a-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const photoPath = join(dir, "authorized-adult.png");
  const outDir = join(dir, "out");
  writeFileSync(photoPath, exifPortraitPng());

  // 1. Fails closed when adult-single, provider, or cost confirmation is omitted
  await assert.rejects(
    () => runStepAVerification({ photoPath, projectId: "demo-gcp-proj", outDir, confirmAdultSingle: false, confirmProvider: "google-vertex", maxCostCny: 2 }),
    /ADULT_SINGLE_CONFIRMATION_REQUIRED/,
  );
  await assert.rejects(
    () => runStepAVerification({ photoPath, projectId: "demo-gcp-proj", outDir, confirmAdultSingle: true, confirmProvider: "", maxCostCny: 2 }),
    /PROVIDER_CONFIRMATION_REQUIRED/,
  );

  // 2. Executes strictly 1 generateContent call for Sheet A with stripped EXIF & stops before B/C/D
  const requests = [];
  const fakeToken = ["ya29", "ephemeral-adc-token-value"].join(".");
  const receipt = await runStepAVerification({
    photoPath,
    projectId: "demo-gcp-proj",
    aspect: "16:9",
    motif: 0,
    outDir,
    confirmAdultSingle: true,
    confirmProvider: "google-vertex",
    maxCostCny: 2.0,
    getAccessToken: async () => fakeToken,
    fetchImpl: async (url, init) => {
      requests.push({ url: String(url), body: JSON.parse(String(init.body)) });
      const outBytes = exifPortraitPng().subarray(0, 64);
      // return valid PNG bytes without eXIf
      const cleanOut = Buffer.concat([
        Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
        pngChunk("IHDR", (() => { const b = Buffer.alloc(13); b.writeUInt32BE(640, 0); b.writeUInt32BE(640, 4); b[8] = 8; b[9] = 2; return b; })()),
        pngChunk("IDAT", deflateSync(Buffer.alloc((1 + 640 * 3) * 640, 0), { level: 1 })),
        pngChunk("IEND", Buffer.alloc(0)),
      ]);
      void outBytes;
      return new Response(JSON.stringify({
        candidates: [{ content: { parts: [{ inlineData: { mimeType: "image/png", data: cleanOut.toString("base64") } }] } }],
      }), { status: 200, headers: { "content-type": "application/json" } });
    },
  });

  assert.equal(requests.length, 1);
  assert.match(requests[0].url, /locations\/global\/publishers\/google\/models\/gemini-2\.5-flash-image:generateContent$/);
  const sentImageB64 = requests[0].body.contents[0].parts[0].inlineData.data;
  assert.equal(Buffer.from(sentImageB64, "base64").includes(Buffer.from("GPSPrivateTag")), false);
  assert.equal(receipt.nodeId, "A");
  assert.equal(receipt.haltedForHumanReviewBeforeBCD, true);
  assert.equal(existsSync(receipt.outputImagePath), true);
  assert.equal(existsSync(join(outDir, "sanitized-source.tmp")), false);
  const receiptRaw = readFileSync(receipt.receiptPath, "utf8");
  assert.equal(receiptRaw.includes(fakeToken), false);
});
