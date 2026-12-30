import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { validateMiniProgram } from "./validate-miniprogram.mjs";

const program = new URL("../miniprogram/", import.meta.url);
const read = (path) => readFileSync(new URL(path, program), "utf8");

function loadCommonJs(relPath, customRequire = () => ({})) {
  const mod = { exports: {} };
  runInNewContext(read(relPath), {
    module: mod,
    exports: mod.exports,
    require: customRequire,
  }, { filename: relPath });
  return mod.exports;
}

const storyboard = loadCommonJs("pages/spring-film/storyboard.js");

function mountStudioPage(overrides = {}) {
  let pageConfig = null;
  const calls = [];
  const privacy = overrides.privacy ?? {
    requireAuthorization: async () => { calls.push(["privacy.requireAuthorization"]); },
  };
  const service = overrides.service ?? {
    PURPOSE: "spring_film",
    preflightSource: async (path) => {
      calls.push(["service.preflightSource", path]);
      return { path, width: 1024, height: 1280, size: 245760, contentType: "image/jpeg", digest: "a".repeat(64), digestAlgorithm: "sha256" };
    },
    quote: async (input) => {
      calls.push(["service.quote", input]);
      return { data: { quoteId: "q-100", maxCostMinor: 3880, currency: "CNY", expiresAt: "2026-12-28T09:00:00Z", planDigest: "p".repeat(64), scope: { billedVideoSeconds: 32, logicalVideoSeconds: 30 } } };
    },
    uploadPrivateSource: async (file) => {
      calls.push(["service.uploadPrivateSource", file.path]);
      return { assetId: "asset-sf-1" };
    },
    grantConsent: async (assetId, consentId) => {
      calls.push(["service.grantConsent", assetId, consentId]);
      return { data: { id: consentId, purpose: "spring_film", status: "active" } };
    },
    create: async (input) => {
      calls.push(["service.create", input]);
      return { data: { jobId: "job-sf-1", revision: 1, stage: "CAST" } };
    },
    get: async (jobId) => {
      calls.push(["service.get", jobId]);
      return {
        data: overrides.jobSnapshot ?? {
          jobId,
          revision: 2,
          stage: "WAIT_CAST_REVIEW",
          castDigest: "c".repeat(64),
          castSheets: [
            { nodeId: "A", label: "角色 A" },
            { nodeId: "B", label: "小羊 B" },
            { nodeId: "C", label: "双角比例 C" },
            { nodeId: "D", label: "双角背影 D" },
          ],
          shots: [{ shotNumber: 3, status: "FAILED" }],
        },
      };
    },
    approveCast: async (jobId, input) => {
      calls.push(["service.approveCast", jobId, input]);
      return { data: { jobId, revision: 3, stage: "FRAMES" } };
    },
    retryShot: async (jobId, shotNumber) => {
      calls.push(["service.retryShot", jobId, shotNumber]);
      return { data: { jobId, revision: 4, retriedShot: shotNumber, stage: "CLIPS" } };
    },
    cancel: async (jobId) => {
      calls.push(["service.cancel", jobId]);
      return { data: { jobId, revision: 5, stage: "CANCELLED" } };
    },
    delivery: async (jobId) => {
      calls.push(["service.delivery", jobId]);
      const origin = overrides.deliveryOrigin ?? ["https:", "", "media.ailifetime.cn"].join("/");
      return {
        data: {
          jobId,
          aiGeneratedLabel: "AI 生成",
          video: { downloadUrl: `${origin}/v1/spring-films/${jobId}/media/final?token=tok1`, sha256: "b".repeat(64) },
          subtitles: { srt: storyboard.subtitles("阖家安康") },
        },
      };
    },
    remove: async (jobId) => {
      calls.push(["service.remove", jobId]);
      return { data: { jobId, stage: "DELETED", deleted: true } };
    },
  };

  const wxMock = {
    chooseMedia: ({ success }) => {
      calls.push(["wx.chooseMedia"]);
      success({ tempFiles: [{ tempFilePath: "wxfile://tmp_adult_portrait.jpg", size: 245760 }] });
    },
    downloadFile: ({ url, success, fail }) => {
      calls.push(["wx.downloadFile", url]);
      if (overrides.failDownload) fail({ errMsg: "downloadFile:fail" });
      else success({ statusCode: 200, tempFilePath: "wxfile://tmp_spring30.mp4" });
    },
    saveVideoToPhotosAlbum: ({ filePath, success }) => {
      calls.push(["wx.saveVideoToPhotosAlbum", filePath]);
      success({});
    },
    showToast: ({ title }) => { calls.push(["wx.showToast", title]); },
    clearInterval: () => {},
  };

  runInNewContext(read("pages/spring-film-studio/index.js"), {
    require(spec) {
      if (spec === "../spring-film/storyboard") return storyboard;
      if (spec === "../spring-film/service") return service;
      if (spec === "../spring-film/policy") return { version: "spring-film-consent-v1", text: "春节30秒羊毛毡短片独立用途授权" };
      if (spec === "../../services/privacy") return privacy;
      throw new Error(`Unexpected require: ${spec}`);
    },
    Page(cfg) { pageConfig = cfg; },
    wx: wxMock,
    setTimeout: () => 1,
    clearTimeout: () => {},
  }, { filename: "pages/spring-film-studio/index.js" });

  pageConfig.setData = function setData(patch, cb) {
    Object.assign(this.data, patch);
    if (cb) cb();
  };
  pageConfig.onLoad();
  return { page: pageConfig, calls };
}

test("S08: independent spring-film-studio subpackage keeps main < 2MB, preserves AI & privacy gates, and links from guide page", () => {
  const result = validateMiniProgram();
  assert.ok(result.packages.main < 2_000_000, `main package size ${result.packages.main}`);
  assert.ok(result.packages["pages/spring-film-studio"] > 0 && result.packages["pages/spring-film-studio"] <= 2_000_000);
  const wxml = read("pages/spring-film-studio/index.wxml");
  assert.ok(wxml.includes("AI 生成"), "studio WXML must display explicit AI 生成 disclosure");
  assert.ok(wxml.includes("单人成年人") && wxml.includes("授权"), "studio WXML must display standalone adult consent disclosure");
  assert.ok(read("pages/spring-film/index.wxml").includes('url="/pages/spring-film-studio/index"'));
  for (const [, handler] of wxml.matchAll(/bind\w+="(\w+)"/g)) {
    const { page } = mountStudioPage();
    assert.equal(typeof page[handler], "function", `missing handler ${handler}`);
  }
});

test("S08 & S15: spring-film-studio drives privacy precheck, standalone spring_film consent, quote, cast If-Match approval, single-shot retry, HTTPS-only download, cancel, and delete", async () => {
  const { page, calls } = mountStudioPage();

  // 1. Cannot pick or start before adult-single consent toggle
  await page.startFilm();
  assert.match(page.data.errorMessage, /单人成年|授权/);

  page.toggleAdultConsent();
  assert.equal(page.data.adultSingleConfirmed, true);

  // 2. Privacy precheck runs strictly before wx.chooseMedia
  await page.pickPhoto();
  assert.equal(calls[0][0], "privacy.requireAuthorization");
  assert.equal(calls[1][0], "wx.chooseMedia");
  assert.equal(calls[2][0], "service.preflightSource");

  // 3. Server quote + transactional create
  await page.fetchQuote();
  assert.equal(page.data.quote.maxCostMinor, 3880);
  assert.equal(page.data.quote.billedVideoSeconds, 32);

  await page.startFilm();
  assert.equal(page.data.jobId, "job-sf-1");
  await page.refreshStatus();
  assert.equal(page.data.stage, "WAIT_CAST_REVIEW");
  assert.equal(page.data.revision, 2);

  // 4. Cast review requires checklist confirmation before If-Match approve
  await page.approveCast();
  assert.match(page.data.errorMessage, /核对.*定妆|四张/);
  page.toggleCastChecklist();
  await page.approveCast();
  const approveCall = calls.find((c) => c[0] === "service.approveCast");
  assert.equal(approveCall[1], "job-sf-1");
  assert.equal(approveCall[2].expectedRevision, 2);
  assert.equal(approveCall[2].castDigest, "c".repeat(64));

  // 5. Single-shot retry without rebuilding cast
  await page.retryFailedShot({ currentTarget: { dataset: { shot: "3" } } });
  const retryCall = calls.find((c) => c[0] === "service.retryShot");
  assert.deepEqual(retryCall, ["service.retryShot", "job-sf-1", 3]);

  // 6. Verified HTTPS delivery download & S15 localhost rejection
  await page.loadDelivery();
  assert.equal(page.data.delivery.aiGeneratedLabel, "AI 生成");
  await page.downloadMaster();
  assert.ok(calls.some((c) => c[0] === "wx.downloadFile"));

  const { page: loopbackPage } = mountStudioPage({ deliveryOrigin: "http://127.0.0.1:8765" });
  loopbackPage.setData({ jobId: "job-sf-1" });
  await loopbackPage.loadDelivery();
  await loopbackPage.downloadMaster();
  assert.match(loopbackPage.data.errorMessage, /HTTPS|禁止.*本地|回环/i);

  // 7. Cancel & cascade delete reset memory state cleanly
  await page.cancelJob();
  assert.equal(page.data.stage, "CANCELLED");
  await page.deleteJob();
  assert.equal(page.data.jobId, "");
  assert.equal(page.data.sourceFile, null);
});
