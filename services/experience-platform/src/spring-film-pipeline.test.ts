import assert from "node:assert/strict";
import test from "node:test";
import {
  SPRING_FILM_CUT_FRAMES,
  SPRING_FILM_SHOT_DURATIONS,
  VideoPipelineService,
  type VideoRenderGraph,
} from "./index.js";

function makeShotClips() {
  const durations = [4, 4, 4, 4, 4, 4, 6];
  let startFrame = 0;
  return durations.map((durationSeconds, index) => {
    const frameCount = durationSeconds * 24;
    const clip = {
      shotNumber: index + 1,
      firstFrameAssetId: `frame-F${index + 1}`,
      clipAssetId: `clip-0${index + 1}`,
      clipSha256: String(index + 1).repeat(64),
      providerOperationId: `vertex-op-${index + 1}`,
      durationSeconds,
      startFrame,
      frameCount,
    };
    startFrame += frameCount;
    return clip;
  });
}

function makeHardCutGraph(overrides: Partial<VideoRenderGraph> = {}): VideoRenderGraph {
  const shotClips = makeShotClips();
  return {
    id: "spring-film-graph-1",
    keyframeIds: shotClips.map((s) => s.firstFrameAssetId),
    shotClips,
    transition: "hard_cut",
    cameraMotion: "none",
    durationSeconds: 30,
    coverAssetId: "cast-C",
    endingCard: "愿我们年年都在一起",
    brandId: "ailifetime",
    aiLabel: "AI 生成",
    captionTrackIds: ["captions-spring-srt"],
    locales: ["zh-CN"],
    outputs: ["hd_download"],
    masterAssetId: "final-spring-mp4",
    licenses: [{ assetId: "silence-track", licenseId: "builtin-silence", regions: ["CN", "GLOBAL"] }],
    ...overrides,
  };
}

test("Spring30 hard_cut pipeline enforces 7 ordered unique shot clips, 720-frame timeline, AI label, and zero fabricated quality scores", async () => {
  assert.deepEqual(SPRING_FILM_SHOT_DURATIONS, [4, 4, 4, 4, 4, 4, 6]);
  assert.deepEqual(SPRING_FILM_CUT_FRAMES, [0, 96, 192, 288, 384, 480, 576, 720]);

  const records = new Map<string, { fingerprint: string; artifactId: string; transition: "interpolate" | "fade" | "hard_cut"; masterAssetId: string; visualReviewStatus?: "NOT_RUN" | "APPROVED" }>();
  let renderCalls = 0;
  const service = new VideoPipelineService(
    {
      render: async (graph) => {
        renderCalls += 1;
        assert.equal(graph.transition, "hard_cut");
        return {
          artifactId: "rendered-mp4-1",
          mediaVerification: {
            codec: "h264",
            pixelFormat: "yuv420p",
            audioCodec: "aac",
            sampleRateHz: 48000,
            audioChannels: 2,
            fps: 24,
            totalFrames: 720,
            durationSeconds: 30.008,
            cutFrames: [0, 96, 192, 288, 384, 480, 576, 720],
            decodedCleanly: true,
            captionsVerified: true,
            aiLabelBurned: true,
            visualReviewStatus: "NOT_RUN",
          },
        };
      },
    },
    {
      get: async (k) => records.get(k),
      set: async (k, v) => { records.set(k, v); },
    },
  );

  const graph = makeHardCutGraph();
  const res = await service.render(graph, "idem-hc-1", "CN");
  assert.equal(res.artifactId, "rendered-mp4-1");
  assert.equal(res.transition, "hard_cut");
  assert.equal(res.visualReviewStatus, "NOT_RUN");
  assert.equal(renderCalls, 1);

  // Idempotent replay via external durable store
  const replayed = await service.render(graph, "idem-hc-1", "CN");
  assert.deepEqual(replayed, res);
  assert.equal(renderCalls, 1);

  // Reject missing AI label
  await assert.rejects(() => service.render(makeHardCutGraph({ aiLabel: "春节短片" }), "idem-no-ai", "CN"), /AI label/);

  // Reject duplicate clip bytes / clipAssetId / out-of-order shot numbers / wrong duration
  const dupClips = makeShotClips();
  dupClips[6] = { ...dupClips[6]!, clipSha256: dupClips[0]!.clipSha256 };
  await assert.rejects(() => service.render(makeHardCutGraph({ shotClips: dupClips }), "idem-dup-sha", "CN"), /unique/);

  const shortClips = makeShotClips();
  shortClips[6] = { ...shortClips[6]!, durationSeconds: 4, frameCount: 96 };
  await assert.rejects(() => service.render(makeHardCutGraph({ shotClips: shortClips }), "idem-short-7", "CN"), /timeline|duration|frame/i);

  // Reject media verification with duration drift > 42ms
  const badDurationService = new VideoPipelineService({
    render: async () => ({
      artifactId: "rendered-bad",
      mediaVerification: {
        codec: "h264",
        pixelFormat: "yuv420p",
        audioCodec: "aac",
        sampleRateHz: 48000,
        audioChannels: 2,
        fps: 24,
        totalFrames: 720,
        durationSeconds: 30.06,
        cutFrames: [0, 96, 192, 288, 384, 480, 576, 720],
        decodedCleanly: true,
        captionsVerified: true,
        aiLabelBurned: true,
        visualReviewStatus: "NOT_RUN",
      },
    }),
  });
  await assert.rejects(() => badDurationService.render(graph, "idem-drift", "CN"), /42ms|duration/i);
});
