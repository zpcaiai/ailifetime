import assert from "node:assert/strict";
import test from "node:test";
import { DomainError } from "@ltm/core";
import {
  B16_DERIVATIVE_PROFILE_SPECS,
  B16_EMBEDDED_C2PA_GENERATOR,
  B16_VISIBLE_AI_DISCLOSURE,
  b16Sha256,
  compileB16AudioAndCaptionManifest,
  compileB16RenderGraph,
  parseB16LicensedAssetInput,
} from "../dist/b16-video-render-graph.js";

function expectDomainCode(fn, expectedCode) {
  assert.throws(fn, (err) => err instanceof DomainError && err.code === expectedCode);
}

const SAMPLE_KEYFRAMES = [
  {
    nodeId: "age-30",
    targetAge: 30,
    outputAssetId: "asset-age-30",
    outputSha256: b16Sha256("img-30"),
    durationMs: 2500,
    cameraMotion: "gentle_zoom",
  },
  {
    nodeId: "age-8",
    targetAge: 8,
    outputAssetId: "asset-age-8",
    outputSha256: b16Sha256("img-8"),
    durationMs: 2400,
    cameraMotion: "ken_burns_pan",
  },
  {
    nodeId: "age-65",
    targetAge: 65,
    outputAssetId: "asset-age-65",
    outputSha256: b16Sha256("img-65"),
    durationMs: 2600,
    cameraMotion: "static",
  },
];

test("B16 render graph, continuity safe-fade, audio/caption manifest, minor/sensitive guards & license expiry", async (t) => {
  const now = new Date("2026-08-20T12:00:00.000Z");

  await t.test("B16-R01 & Constraint 3: Configurable ordering, camera motion, cover/outro/brand & non-disableable AI labels", () => {
    const chrono = compileB16RenderGraph({
      keyframes: SAMPLE_KEYFRAMES,
      ordering: "chronological",
      transitionMode: "interpolated",
      transitionDurationMs: 500,
      cover: { coverNodeId: "age-8", titleText: "岁月相册", subtitleText: "示意性 AI 年龄纪念", durationMs: 1000 },
      outro: { headlineText: "家庭时光珍藏", durationMs: 1500 },
      brand: { brandId: "studio-partner-1", watermarkText: "时光影楼 · AI示意", watermarkPosition: "top_right" },
      continuityProbes: [
        {
          fromNodeId: "age-8",
          toNodeId: "age-30",
          identitySimilarity: 0.91,
          flickerScore: 0.07,
          opticalFlowDiscontinuity: 0.11,
          shotJumpScore: 0.09,
        },
        {
          fromNodeId: "age-30",
          toNodeId: "age-65",
          identitySimilarity: 0.89,
          flickerScore: 0.09,
          opticalFlowDiscontinuity: 0.14,
          shotJumpScore: 0.12,
        },
      ],
    });

    assert.deepEqual(
      chrono.segments.map((s) => s.targetAge),
      [8, 30, 65],
    );
    assert.equal(chrono.continuitySummary.overallState, "passed");
    assert.equal(chrono.continuitySummary.degradedTransitionCount, 0);
    assert.equal(chrono.transitions[0].effectiveMode, "interpolated");
    assert.equal(chrono.aiLabel.visibleLabelEnabled, true);
    assert.equal(chrono.aiLabel.visibleLabelText, B16_VISIBLE_AI_DISCLOSURE);
    assert.equal(chrono.aiLabel.embeddedGeneratorUrn, B16_EMBEDDED_C2PA_GENERATOR);
    // Total duration: cover(1000) + seg1(2400) + seg2(2500) + seg3(2600) - 2*overlap(500) + outro(1500) = 9000
    assert.equal(chrono.totalDurationMs, 9000);

    const reverse = compileB16RenderGraph({
      keyframes: SAMPLE_KEYFRAMES,
      ordering: "reverse",
      transitionMode: "safe_fade",
    });
    assert.deepEqual(
      reverse.segments.map((s) => s.targetAge),
      [65, 30, 8],
    );

    const storyArc = compileB16RenderGraph({
      keyframes: SAMPLE_KEYFRAMES,
      ordering: "story_arc",
      transitionMode: "safe_fade",
    });
    assert.deepEqual(
      storyArc.segments.map((s) => s.targetAge),
      [30, 8, 65],
    );

    // Attempting to disable visible or embedded AI label fails closed
    expectDomainCode(
      () =>
        compileB16RenderGraph({
          keyframes: SAMPLE_KEYFRAMES,
          aiLabel: { visibleLabelEnabled: false },
        }),
      "PROCESSING_RESTRICTED",
    );
    expectDomainCode(
      () =>
        compileB16RenderGraph({
          keyframes: SAMPLE_KEYFRAMES,
          aiLabel: { embeddedProvenanceEnabled: false },
        }),
      "PROCESSING_RESTRICTED",
    );
  });

  await t.test("B16-R02 & Negative Case 1: Identity flicker, optical-flow spike, shot jump, or missing probe auto-degrades to safe_fade", () => {
    const degraded = compileB16RenderGraph({
      keyframes: SAMPLE_KEYFRAMES,
      ordering: "chronological",
      transitionMode: "interpolated",
      transitionDurationMs: 600,
      continuityProbes: [
        {
          fromNodeId: "age-8",
          toNodeId: "age-30",
          identitySimilarity: 0.62, // breaches 0.84 floor!
          flickerScore: 0.35, // breaches 0.18 ceiling!
          opticalFlowDiscontinuity: 0.41,
          shotJumpScore: 0.39,
        },
        // second pair probe omitted -> unknown probe MUST also degrade to safe_fade!
      ],
    });

    assert.equal(degraded.continuitySummary.overallState, "degraded_safe_fade");
    assert.equal(degraded.continuitySummary.degradedTransitionCount, 2);
    assert.equal(degraded.transitions[0].effectiveMode, "safe_fade");
    assert.equal(degraded.transitions[1].effectiveMode, "safe_fade");
    assert.ok(degraded.transitions[0].failureReasons.some((r) => r.startsWith("identity_flicker_below_threshold")));
    assert.ok(degraded.transitions[1].failureReasons.includes("continuity_probe_missing_or_unknown"));
  });

  await t.test("B16-R03, B16-R05, Constraint 1 & 2, Negative Case 2: Multi-language VTT/SRT, default no voice-clone, sensitive statement block, minor guards & license expiry", () => {
    const activeMusic = parseB16LicensedAssetInput({
      licenseId: "lic-music-family-01",
      assetType: "music",
      assetRefId: "track-gentle-acoustic-01",
      assetSha256: b16Sha256("mp3-gentle-01"),
      copyrightHolder: "LTM Studio Music Publishing",
      licenseKind: "royalty_free_platform",
      allowedTerritories: ["CN", "SG"],
      validFrom: "2026-01-01T00:00:00Z",
      expiresAt: "2027-01-01T00:00:00Z",
      ageRating: "all_ages",
    });
    const expiredMusic = parseB16LicensedAssetInput({
      licenseId: "lic-music-expired-99",
      assetType: "music",
      assetRefId: "track-expired-99",
      assetSha256: b16Sha256("mp3-expired-99"),
      copyrightHolder: "Legacy Rights Holder",
      licenseKind: "partner_commercial",
      allowedTerritories: ["GLOBAL"],
      validFrom: "2025-01-01T00:00:00Z",
      expiresAt: "2026-07-01T00:00:00Z",
      ageRating: "all_ages",
    });
    const adultOnlyMusic = parseB16LicensedAssetInput({
      licenseId: "lic-music-adult-01",
      assetType: "music",
      assetRefId: "track-adult-01",
      assetSha256: b16Sha256("mp3-adult-01"),
      copyrightHolder: "Late Night Music Ltd",
      licenseKind: "partner_commercial",
      allowedTerritories: ["GLOBAL"],
      validFrom: "2026-01-01T00:00:00Z",
      expiresAt: "2027-01-01T00:00:00Z",
      ageRating: "adult_only",
    });
    const licenses = new Map([
      [activeMusic.licenseId, activeMusic],
      [expiredMusic.licenseId, expiredMusic],
      [adultOnlyMusic.licenseId, adultOnlyMusic],
    ]);

    const manifest = compileB16AudioAndCaptionManifest({
      totalVideoDurationMs: 9000,
      containsMinor: false,
      registeredLicenses: licenses,
      now,
      rawAudioCaptionConfig: {
        deliveryTerritory: "CN",
        narration: {
          enabled: true,
          narratorProfile: "family_warm",
          scriptText: "从童年到银发，每一帧都是AI艺术化示意的温暖纪念。",
        },
        music: {
          enabled: true,
          musicLicenseId: "lic-music-family-01",
          templateCategory: "gentle_acoustic",
        },
        captionTracks: [
          {
            locale: "zh-CN",
            label: "简体中文",
            isDefault: true,
            cues: [
              { startMs: 0, endMs: 4000, text: "从童年到银发，记录岁月故事（AI示意合成）" },
              { startMs: 4200, endMs: 8800, text: "每一段时光都值得珍藏" },
            ],
          },
          {
            locale: "en-US",
            label: "English",
            isDefault: false,
            cues: [
              { startMs: 0, endMs: 4000, text: "From childhood to silver years (Illustrative AI simulation)" },
              { startMs: 4200, endMs: 8800, text: "Every chapter of life is worth cherishing" },
            ],
          },
        ],
      },
    });

    assert.equal(manifest.narration.voiceCloning, false);
    assert.equal(manifest.narration.mode, "platform_synthetic_narrator");
    assert.equal(manifest.narration.rawVoiceprintExportAllowed, false);
    assert.equal(manifest.captionTracks.length, 2);
    assert.match(manifest.captionTracks[0].webVtt, /^WEBVTT\nKind: captions\nLanguage: zh-CN/u);
    assert.match(manifest.captionTracks[0].srt, /00:00:00,000 --> 00:00:04,000/u);
    assert.equal(manifest.rightsManifest.length, 1);

    // Negative Case 2: Expired copyrighted music license fails closed!
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            deliveryTerritory: "CN",
            music: { enabled: true, musicLicenseId: "lic-music-expired-99" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "AI示意纪念" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );

    // Territory restriction fails closed (US not in ["CN", "SG"])
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            deliveryTerritory: "US",
            music: { enabled: true, musicLicenseId: "lic-music-family-01" },
            captionTracks: [{ locale: "en-US", cues: [{ startMs: 0, endMs: 2000, text: "AI simulation" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );

    // Voice cloning without separate voiceConsentId fails closed with CONSENT_REQUIRED
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            narration: { enabled: true, voiceCloning: true, scriptText: "温暖回忆" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "温暖回忆" }] }],
          },
        }),
      "CONSENT_REQUIRED",
    );

    // Exporting raw voiceprint fails closed
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            narration: {
              enabled: true,
              voiceCloning: true,
              voiceConsentId: "consent-voice-1",
              exportRawVoiceprint: true,
              scriptText: "温暖回忆",
            },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "温暖回忆" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );

    // Constraint 1: Sensitive unuttered statement in narration or caption fails closed
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            narration: {
              enabled: true,
              scriptText: "我正式立下遗嘱并转让全部财产给某某机构",
            },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "纪念短片" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );

    // Constraint 2: Minor safeguards block adult narration, inappropriate music template, adult_only license, and voice cloning
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: true,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            narration: { enabled: true, narratorProfile: "adult_romance", scriptText: "童年故事" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "童年故事" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: true,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            music: { enabled: true, musicLicenseId: "lic-music-family-01", templateCategory: "club_explicit" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "童年故事" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: true,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            music: { enabled: true, musicLicenseId: "lic-music-adult-01", templateCategory: "child_lullaby" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "童年故事" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: true,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            narration: { enabled: true, voiceCloning: true, voiceConsentId: "consent-v-minor", scriptText: "童年故事" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "童年故事" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );

    assert.equal(Object.keys(B16_DERIVATIVE_PROFILE_SPECS).length, 4);
    assert.equal(B16_DERIVATIVE_PROFILE_SPECS.print_qr_card.includesQrLandingToken, true);

    // Audit regressions B16-P1-02, B16-P1-03, B16-P2-01, B16-P2-02:
    // 1. Weakening continuityThresholds fails closed with PROCESSING_RESTRICTED; tightening is allowed
    expectDomainCode(
      () =>
        compileB16RenderGraph({
          keyframes: SAMPLE_KEYFRAMES,
          continuityThresholds: { minIdentitySimilarity: 0.1, maxFlickerScore: 0.9 },
        }),
      "PROCESSING_RESTRICTED",
    );
    const tightened = compileB16RenderGraph({
      keyframes: SAMPLE_KEYFRAMES.slice(0, 2),
      continuityThresholds: { minIdentitySimilarity: 0.9 },
    });
    assert.equal(tightened.continuitySummary.overallState, "degraded_safe_fade");

    // 2. Duplicate targetAge keyframes fail closed
    expectDomainCode(
      () =>
        compileB16RenderGraph({
          keyframes: [
            SAMPLE_KEYFRAMES[0],
            { ...SAMPLE_KEYFRAMES[1], nodeId: "age-30-dup", targetAge: 30 },
          ],
        }),
      "VALIDATION_FAILED",
    );

    // 3. brand.watermarkText, captionTracks[].label, and sworn first-person testimony (even without voiceCloning) fail closed
    expectDomainCode(
      () =>
        compileB16RenderGraph({
          keyframes: SAMPLE_KEYFRAMES,
          brand: { watermarkText: "本人立下遗嘱将名下房产转让" },
        }),
      "PROCESSING_RESTRICTED",
    );
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            narration: { enabled: true, scriptText: "本人亲口承诺承担一切债务。" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "纪念片段" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            captionTracks: [
              {
                locale: "zh-CN",
                label: "预测你将在80岁去世",
                cues: [{ startMs: 0, endMs: 2000, text: "纪念片段" }],
              },
            ],
          },
        }),
      "PROCESSING_RESTRICTED",
    );

    // 4. WebVTT / SRT cue-block injection (blank lines or '-->') fails closed
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            captionTracks: [
              {
                locale: "zh-CN",
                cues: [{ startMs: 0, endMs: 2000, text: "正常字幕\n\n99\n00:00:04.000 --> 00:00:08.000\n伪造字幕" }],
              },
            ],
          },
        }),
      "VALIDATION_FAILED",
    );

    // 5. music.enabled = true without musicLicenseId fails closed (and still enforces minor template guard first)
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: true,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            music: { enabled: true, templateCategory: "club_explicit" },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "童年故事" }] }],
          },
        }),
      "PROCESSING_RESTRICTED",
    );
    expectDomainCode(
      () =>
        compileB16AudioAndCaptionManifest({
          totalVideoDurationMs: 9000,
          containsMinor: false,
          registeredLicenses: licenses,
          now,
          rawAudioCaptionConfig: {
            music: { enabled: true },
            captionTracks: [{ locale: "zh-CN", cues: [{ startMs: 0, endMs: 2000, text: "纪念故事" }] }],
          },
        }),
      "VALIDATION_FAILED",
    );
  });
});
