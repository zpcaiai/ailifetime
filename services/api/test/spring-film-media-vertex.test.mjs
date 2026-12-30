import assert from "node:assert/strict";
import { deflateSync } from "node:zlib";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  DomainError,
} from "@ltm/core";
import {
  FileSpringFilmObjectStore,
  SpringFilmScopedMediaVault,
  VertexSpringFilmAdapter,
  sanitizeSpringFilmSourceImage,
} from "../dist/index.js";

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crc]);
}

function makeTestPng(width, height, { withExif = false, animated = false } = {}) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // 8-bit
  ihdr[9] = 2; // RGB
  const rowLen = 1 + width * 3;
  const raw = Buffer.alloc(rowLen * height, 0);
  for (let y = 0; y < height; y += 1) raw[y * rowLen] = 0; // filter 0
  const idat = deflateSync(raw, { level: 1 });
  const chunks = [pngChunk("IHDR", ihdr)];
  if (animated) {
    const actl = Buffer.alloc(8);
    actl.writeUInt32BE(2, 0);
    chunks.push(pngChunk("acTL", actl));
  }
  if (withExif) {
    chunks.push(pngChunk("eXIf", Buffer.from("MM\x00*\x00\x00\x00\x08PrivateGPSData", "binary")));
    chunks.push(pngChunk("tEXt", Buffer.from("Author\x00PrivateAuthorName", "utf8")));
  }
  chunks.push(pngChunk("IDAT", idat), pngChunk("IEND", Buffer.alloc(0)));
  return Buffer.concat([sig, ...chunks]);
}

function makeTestJpeg(width, height, { withExif = false } = {}) {
  const soi = Buffer.from([0xff, 0xd8]);
  const app0Payload = Buffer.from([0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
  const app0 = Buffer.concat([Buffer.from([0xff, 0xe0]), app0Payload]);
  const parts = [soi, app0];
  if (withExif) {
    const exifBody = Buffer.from("Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0\x01\0\0\0\0\0\0\0SecretExifLocation", "binary");
    const len = Buffer.alloc(2);
    len.writeUInt16BE(exifBody.length + 2, 0);
    parts.push(Buffer.from([0xff, 0xe1]), len, exifBody);
    const comBody = Buffer.from("PrivateCameraOwnerComment", "utf8");
    const clen = Buffer.alloc(2);
    clen.writeUInt16BE(comBody.length + 2, 0);
    parts.push(Buffer.from([0xff, 0xfe]), clen, comBody);
  }
  const sof0 = Buffer.alloc(19);
  sof0[0] = 0xff; sof0[1] = 0xc0;
  sof0.writeUInt16BE(17, 2);
  sof0[4] = 8;
  sof0.writeUInt16BE(height, 5);
  sof0.writeUInt16BE(width, 7);
  sof0[9] = 3;
  sof0[10] = 1; sof0[11] = 0x11; sof0[12] = 0;
  sof0[13] = 2; sof0[14] = 0x11; sof0[15] = 0;
  sof0[16] = 3; sof0[17] = 0x11; sof0[18] = 0;
  const sos = Buffer.from([0xff, 0xda, 0x00, 0x0c, 0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00, 0x7f, 0x00]);
  const eoi = Buffer.from([0xff, 0xd9]);
  return Buffer.concat([...parts, sof0, sos, eoi]);
}

test("S01 & S03: source sanitizer enforces adult-single declaration, 512px..25MP, <=10MiB, single-frame JPEG/PNG, and strips EXIF/comments", () => {
  const pngWithMeta = makeTestPng(640, 768, { withExif: true });
  assert.ok(pngWithMeta.includes(Buffer.from("PrivateGPSData")));
  assert.ok(pngWithMeta.includes(Buffer.from("PrivateAuthorName")));

  // Reject missing adultSingleConfirmed
  assert.throws(
    () => sanitizeSpringFilmSourceImage(pngWithMeta, { adultSingleConfirmed: false }),
    (e) => e instanceof DomainError && e.code === "VALIDATION_FAILED",
  );

  // Clean PNG strips eXIf and tEXt completely
  const cleanedPng = sanitizeSpringFilmSourceImage(pngWithMeta, { adultSingleConfirmed: true });
  assert.equal(cleanedPng.mimeType, "image/png");
  assert.equal(cleanedPng.width, 640);
  assert.equal(cleanedPng.height, 768);
  assert.equal(cleanedPng.metadataStripped, true);
  assert.equal(Buffer.from(cleanedPng.bytes).includes(Buffer.from("PrivateGPSData")), false);
  assert.equal(Buffer.from(cleanedPng.bytes).includes(Buffer.from("PrivateAuthorName")), false);

  // Clean JPEG strips APP1 Exif and COM comment completely
  const jpgWithMeta = makeTestJpeg(800, 600, { withExif: true });
  assert.ok(jpgWithMeta.includes(Buffer.from("SecretExifLocation")));
  const cleanedJpg = sanitizeSpringFilmSourceImage(jpgWithMeta, { adultSingleConfirmed: true });
  assert.equal(cleanedJpg.mimeType, "image/jpeg");
  assert.equal(cleanedJpg.width, 800);
  assert.equal(cleanedJpg.height, 600);
  assert.equal(cleanedJpg.metadataStripped, true);
  assert.equal(Buffer.from(cleanedJpg.bytes).includes(Buffer.from("SecretExifLocation")), false);
  assert.equal(Buffer.from(cleanedJpg.bytes).includes(Buffer.from("PrivateCameraOwnerComment")), false);

  // Reject < 512px, > 25MP, animated PNG, > 10MiB, and non-JPEG/PNG
  assert.throws(() => sanitizeSpringFilmSourceImage(makeTestPng(511, 600), { adultSingleConfirmed: true }), /512/);
  assert.throws(() => sanitizeSpringFilmSourceImage(makeTestJpeg(5100, 5000), { adultSingleConfirmed: true }), /25/);
  assert.throws(() => sanitizeSpringFilmSourceImage(makeTestPng(600, 600, { animated: true }), { adultSingleConfirmed: true }), /animated/i);
  assert.throws(() => sanitizeSpringFilmSourceImage(new Uint8Array(10 * 1024 * 1024 + 1), { adultSingleConfirmed: true }), /10 MiB/i);
  assert.throws(() => sanitizeSpringFilmSourceImage(Buffer.from("GIF89a..."), { adultSingleConfirmed: true }), /JPEG or PNG/i);
});

test("S03, S12, S14: private scoped media vault enforces A-only source access, immediate post-A cleanup, tenant/owner/purpose/TTL scoping, and video/SRT types", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-sf-vault-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  let currentMs = Date.parse("2026-12-28T05:00:00.000Z");
  const vault = new SpringFilmScopedMediaVault({
    objects: new FileSpringFilmObjectStore(join(dir, "objects")),
    signingSecret: "test-spring-film-hmac-secret-32bytes!",
    now: () => new Date(currentMs),
  });

  const owner = { tenantId: "tenant-a", actorId: "user-1", purpose: "spring_film" };
  const wrongPurpose = { tenantId: "tenant-a", actorId: "user-1", purpose: "age_transformation" };
  const crossTenant = { tenantId: "tenant-b", actorId: "user-1", purpose: "spring_film" };
  const otherUser = { tenantId: "tenant-a", actorId: "user-2", purpose: "spring_film" };

  const cleaned = sanitizeSpringFilmSourceImage(makeTestJpeg(768, 768, { withExif: true }), { adultSingleConfirmed: true });
  const sourceRec = await vault.putScoped({
    tenantId: owner.tenantId,
    ownerActorId: owner.actorId,
    jobId: "job-1",
    revision: 1,
    assetId: "src-1",
    nodeId: "source",
    classification: "source",
    mimeType: cleaned.mimeType,
    bytes: cleaned.bytes,
    width: cleaned.width,
    height: cleaned.height,
    ttlSeconds: 3600,
  });

  // B, C, D, F1, V1 MUST be blocked from reading raw/sanitized source photo (S03)
  await assert.rejects(() => vault.readSourceForNode(owner, "job-1", 1, "src-1", "B"), /only to step A/i);
  await assert.rejects(() => vault.readSourceForNode(owner, "job-1", 1, "src-1", "C"), /only to step A/i);
  await assert.rejects(() => vault.readSourceForNode(owner, "job-1", 1, "src-1", "F2"), /only to step A/i);

  // Step A reads source, then immediate purge deletes underlying bytes and blocks even A afterwards
  const bytesForA = await vault.readSourceForNode(owner, "job-1", 1, "src-1", "A");
  assert.equal(bytesForA.byteLength, cleaned.bytes.byteLength);
  const purgeReceipt = await vault.purgeAsset(owner.tenantId, owner.actorId, "src-1", "source_cleaned_after_step_A");
  assert.equal(purgeReceipt.state, "deleted");
  assert.equal(purgeReceipt.assetId, sourceRec.assetId);
  await assert.rejects(() => vault.readSourceForNode(owner, "job-1", 1, "src-1", "A"), /unavailable or expired|RESOURCE_NOT_FOUND|deleted/i);

  // Store private video/mp4 without fake age or timeline image placeholders
  const mp4Bytes = Buffer.concat([Buffer.from([0, 0, 0, 24]), Buffer.from("ftypmp42"), Buffer.alloc(64, 7)]);
  await vault.putScoped({
    tenantId: owner.tenantId,
    ownerActorId: owner.actorId,
    jobId: "job-1",
    revision: 1,
    assetId: "final-mp4-1",
    nodeId: "RENDER",
    classification: "rendered_mp4",
    mimeType: "video/mp4",
    bytes: mp4Bytes,
    durationMs: 30000,
    frameCount: 720,
    fps: 24,
    ttlSeconds: 3600,
  });

  // Cross-tenant, non-owner, and wrong-purpose reads MUST fail closed without leaking existence
  await assert.rejects(() => vault.readScoped(wrongPurpose, "job-1", 1, "final-mp4-1"), (e) => e instanceof DomainError && e.code === "PURPOSE_REQUIRED");
  await assert.rejects(() => vault.readScoped(crossTenant, "job-1", 1, "final-mp4-1"), (e) => e instanceof DomainError && e.code === "RESOURCE_NOT_FOUND");
  await assert.rejects(() => vault.readScoped(otherUser, "job-1", 1, "final-mp4-1"), (e) => e instanceof DomainError && e.code === "RESOURCE_NOT_FOUND");

  // Short-lived signed download token works for owner and fails once expired or deleted
  const token = vault.issueDownloadToken({
    tenantId: owner.tenantId,
    ownerActorId: owner.actorId,
    jobId: "job-1",
    revision: 1,
    assetId: "final-mp4-1",
    ttlSeconds: 120,
  });
  const readViaToken = await vault.readWithDownloadToken(owner, token.token);
  assert.equal(readViaToken.record.mimeType, "video/mp4");
  assert.equal(readViaToken.bytes.byteLength, mp4Bytes.byteLength);

  // Non-owner cannot use owner's token
  await assert.rejects(() => vault.readWithDownloadToken(otherUser, token.token), (e) => e instanceof DomainError && e.code === "RESOURCE_NOT_FOUND");

  // Advance clock past token expiry -> rejected (S14)
  currentMs += 121_000;
  await assert.rejects(() => vault.readWithDownloadToken(owner, token.token), /expired/i);
});

test("Step 5: VertexSpringFilmAdapter matches global image and us-central1 Veo LRO contracts without leaking credentials", async () => {
  const calls = [];
  const secretToken = ["ya29", "super-secret-vertex-server-token"].join(".");
  const imgBytes = makeTestJpeg(640, 640);
  const mp4Bytes = Buffer.concat([Buffer.from([0, 0, 0, 20]), Buffer.from("ftypisom"), Buffer.alloc(32, 1)]);

  const adapter = new VertexSpringFilmAdapter({
    project: "ailifetime-vertex-proj",
    imageModel: "gemini-2.5-flash-image",
    videoModel: "veo-3.1-generate-001",
    tokenProvider: async () => secretToken,
    transport: async (url, init) => {
      calls.push({ url: String(url), init });
      const u = String(url);
      if (u.endsWith(":generateContent")) {
        return new Response(JSON.stringify({
          candidates: [{ content: { parts: [{ inlineData: { mimeType: "image/jpeg", data: imgBytes.toString("base64") } }] } }],
        }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (u.endsWith(":predictLongRunning")) {
        return new Response(JSON.stringify({ name: "projects/ailifetime-vertex-proj/locations/us-central1/operations/op-veo-01" }), { status: 200 });
      }
      if (u.endsWith(":fetchPredictOperation")) {
        const pollCount = calls.filter((c) => c.url.endsWith(":fetchPredictOperation")).length;
        if (pollCount === 1) return new Response(JSON.stringify({ done: false }), { status: 200 });
        return new Response(JSON.stringify({
          done: true,
          response: { videos: [{ bytesBase64Encoded: mp4Bytes.toString("base64") }] },
        }), { status: 200 });
      }
      return new Response("not found", { status: 404 });
    },
  });

  const outImg = await adapter.generateImage({
    prompt: "A 人物定妆",
    references: [{ mimeType: "image/jpeg", bytes: imgBytes }],
    aspect: "16:9",
  });
  assert.equal(outImg.byteLength, imgBytes.byteLength);
  assert.match(calls[0].url, /aiplatform\.googleapis\.com\/v1\/projects\/ailifetime-vertex-proj\/locations\/global\/publishers\/google\/models\/gemini-2\.5-flash-image:generateContent$/);
  assert.equal(calls[0].init.redirect, "error");

  const opName = await adapter.startVideo({
    firstFrame: { mimeType: "image/jpeg", bytes: imgBytes },
    prompt: "固定低机位动作",
    durationSeconds: 6,
    aspect: "9:16",
  });
  assert.equal(opName, "projects/ailifetime-vertex-proj/locations/us-central1/operations/op-veo-01");
  assert.match(calls[1].url, /us-central1-aiplatform\.googleapis\.com\/v1\/projects\/ailifetime-vertex-proj\/locations\/us-central1\/publishers\/google\/models\/veo-3\.1-generate-001:predictLongRunning$/);
  const startBody = JSON.parse(String(calls[1].init.body));
  assert.equal(startBody.parameters.durationSeconds, 6);
  assert.equal(startBody.parameters.generateAudio, false);
  assert.equal(startBody.parameters.personGeneration, "allow_adult");

  assert.equal(await adapter.pollVideo(opName), null);
  const clip = await adapter.pollVideo(opName);
  assert.ok(clip && Buffer.from(clip).subarray(4, 8).toString("ascii") === "ftyp");

  // Failing transport NEVER leaks secretToken in error message
  const failing = new VertexSpringFilmAdapter({
    project: "ailifetime-vertex-proj",
    tokenProvider: async () => secretToken,
    transport: async () => new Response(`upstream error with ${secretToken}`, { status: 503 }),
  });
  await assert.rejects(
    () => failing.generateImage({ prompt: "B 小羊", references: [], aspect: "16:9" }),
    (err) => err instanceof Error && !err.message.includes(secretToken),
  );
});
