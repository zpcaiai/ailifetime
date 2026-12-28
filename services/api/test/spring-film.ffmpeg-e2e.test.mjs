import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
const hasFfmpeg = spawnSync("ffmpeg", ["-version"], { stdio: "ignore" }).status === 0 &&
  spawnSync("ffprobe", ["-version"], { stdio: "ignore" }).status === 0;
import { deflateSync } from "node:zlib";
import { LifeTimeMachineRuntime, SPRING_FILM_POLICY_VERSION, SPRING_FILM_PURPOSE } from "@ltm/core";
import {
  FfmpegSpringFilmComposer,
  FileSpringFilmObjectStore,
  SpringFilmScopedMediaVault,
  SpringFilmService,
  SqliteSpringFilmStore,
  StaticTokenAuthenticator,
  createApiServer,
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
  const t = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4); len.writeUInt32BE(data.length, 0);
  const crc = Buffer.alloc(4); crc.writeUInt32BE(crc32(Buffer.concat([t, data])), 0);
  return Buffer.concat([len, t, data, crc]);
}
function syntheticPng(seed = 80) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(640, 0); ihdr.writeUInt32BE(640, 4); ihdr[8] = 8; ihdr[9] = 2;
  const rowLen = 1 + 640 * 3;
  const raw = Buffer.alloc(rowLen * 640, seed);
  for (let y = 0; y < 640; y += 1) raw[y * rowLen] = 0;
  return Buffer.concat([sig, pngChunk("IHDR", ihdr), pngChunk("IDAT", deflateSync(raw, { level: 1 })), pngChunk("IEND", Buffer.alloc(0))]);
}

function makeRealTestMp4Clip(shotNo) {
  const dur = shotNo === 7 ? 7 : 5;
  const hexColor = `${(shotNo * 31).toString(16).padStart(2, "0")}6040`;
  return execFileSync("ffmpeg", [
    "-v", "error", "-f", "lavfi",
    "-i", `color=c=0x${hexColor}:s=640x360:d=${dur}:r=24`,
    "-c:v", "libx264", "-pix_fmt", "yuv420p", "-threads", "2",
    "-movflags", "frag_keyframe+empty_moov", "-f", "mp4", "pipe:1",
  ]);
}

function unixRequest(socketPath, method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body), "utf8");
    const req = http.request(
      {
        socketPath,
        method,
        path,
        headers: {
          ...(payload ? { "content-type": "application/json", "content-length": String(payload.byteLength) } : {}),
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const buf = Buffer.concat(chunks);
          const ct = String(res.headers["content-type"] ?? "");
          resolve({
            status: res.statusCode,
            headers: res.headers,
            raw: buf,
            json: ct.includes("application/json") && buf.length > 0 ? JSON.parse(buf.toString("utf8")) : null,
          });
        });
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

test("Real FfmpegSpringFilmComposer E2E: HTTP API synthesizes and delivers a verified 720-frame 24fps H.264+AAC 30s MP4", { skip: !hasFfmpeg ? "ffmpeg/ffprobe not installed on host PATH" : false }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-sf-real-ffmpeg-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const now = new Date("2026-12-28T05:00:00.000Z");
  const runtime = new LifeTimeMachineRuntime({ databasePath: join(dir, "rt.sqlite") });
  const owner = { tenantId: "tenant-ff", actorId: "actor-ff", roles: ["consumer"], purpose: SPRING_FILM_PURPOSE, requestId: "ff0" };
  runtime.grantConsent(owner, {
    id: "consent-ff-1",
    participantId: "actor-ff",
    grantorCapacity: "self",
    purpose: SPRING_FILM_PURPOSE,
    scope: { resource: "media.asset:src-ff-1", actions: ["ingest", "spring_film", "delete"] },
    policyVersion: SPRING_FILM_POLICY_VERSION,
    idempotencyKey: "g-ff-1",
  });

  const store = new SqliteSpringFilmStore(join(dir, "sf.sqlite"));
  const vault = new SpringFilmScopedMediaVault({
    objects: new FileSpringFilmObjectStore(join(dir, "vault")),
    signingSecret: "real-ffmpeg-spring-film-hmac-secret!",
    now: () => now,
  });

  let imgIdx = 1;
  let vidIdx = 0;
  const service = new SpringFilmService({
    store,
    runtime,
    vault,
    provider: {
      providerName: "google-vertex",
      imageModel: "gemini-2.5-flash-image",
      videoModel: "veo-3.1-generate-001",
      generateImage: async () => syntheticPng((imgIdx++ * 23) % 230 + 10),
      startVideo: async () => { vidIdx += 1; return `op-real-ff-${vidIdx}`; },
      pollVideo: async (op) => makeRealTestMp4Clip(Number(op.split("-").at(-1))),
    },
    composer: new FfmpegSpringFilmComposer("python3"),
    rawUploads: { readUploadedBytes: async () => syntheticPng(91) },
    now: () => now,
  });

  const token = "real-ffmpeg-owner-bearer-token-12345";
  const server = createApiServer({
    springFilm: { service, vault },
    authenticator: new StaticTokenAuthenticator([
      { token, actorId: "actor-ff", tenantId: "tenant-ff", roles: ["consumer"], allowedPurposes: ["spring_film"] },
    ]),
  });
  const sock = join(dir, "ff.sock");
  await new Promise((r) => server.listen(sock, r));
  t.after(async () => { await new Promise((r) => server.close(r)); store.close(); });

  const hdr = { authorization: `Bearer ${token}`, "x-purpose": "spring_film" };
  const q = (await unixRequest(sock, "POST", "/v1/spring-films/quote", {
    headers: hdr, body: { aspect: "16:9", motif: 0, includeOptionalTails: false },
  })).json.data;

  const jobId = (await unixRequest(sock, "POST", "/v1/spring-films", {
    headers: { ...hdr, "idempotency-key": "idem-ff-create" },
    body: {
      sourceAssetId: "src-ff-1", consentId: "consent-ff-1", quoteId: q.quoteId,
      maxCostMinor: q.maxCostMinor, greeting: "阖家团圆年年好", planDigest: q.planDigest, adultSingleConfirmed: true,
    },
  })).json.data.jobId;

  for (let i = 0; i < 4; i += 1) await service.advanceOneStep("tenant-ff", "actor-ff", jobId);
  const st = (await unixRequest(sock, "GET", `/v1/spring-films/${jobId}`, { headers: hdr })).json.data;
  await unixRequest(sock, "POST", `/v1/spring-films/${jobId}/approve`, {
    headers: { ...hdr, "idempotency-key": "idem-ff-ap", "if-match": '"1"' },
    body: { castDigest: st.castDigest, checklistConfirmed: true },
  });

  for (let i = 0; i < 30; i += 1) {
    const s = await service.advanceOneStep("tenant-ff", "actor-ff", jobId);
    if (s.stage === "REVIEW") break;
  }
  await unixRequest(sock, "POST", `/v1/spring-films/${jobId}/review`, {
    headers: { ...hdr, "idempotency-key": "idem-ff-rev" },
    body: { decision: "approve" },
  });

  const deliv = (await unixRequest(sock, "GET", `/v1/spring-films/${jobId}/delivery`, { headers: hdr })).json.data;
  const mp4Res = await unixRequest(sock, "GET", deliv.video.downloadPath, { headers: hdr });
  assert.equal(mp4Res.status, 200);

  const savedMp4 = join(dir, "delivered.mp4");
  writeFileSync(savedMp4, mp4Res.raw);
  const probe = JSON.parse(execFileSync("ffprobe", [
    "-v", "error", "-show_streams", "-show_format", "-of", "json", savedMp4,
  ], { encoding: "utf8" }));
  const v = probe.streams.find((s) => s.codec_type === "video");
  const a = probe.streams.find((s) => s.codec_type === "audio");
  assert.equal(v.codec_name, "h264");
  assert.equal(v.pix_fmt, "yuv420p");
  assert.equal(v.width, 1280);
  assert.equal(v.height, 720);
  assert.equal(v.avg_frame_rate, "24/1");
  assert.equal(Number(v.nb_frames), 720);
  assert.equal(a.codec_name, "aac");
  assert.equal(a.sample_rate, "48000");
  assert.equal(a.channels, 2);
  assert.ok(Math.abs(Number(probe.format.duration) - 30) <= 0.042);
});
