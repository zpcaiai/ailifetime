const { formats, motifs, defaultGreeting } = require("../spring-film/storyboard");
const service = require("../spring-film/service");
const policy = require("../spring-film/policy");
const privacy = require("../../services/privacy");

function aspectForFormat(formatIdx) {
  return Number(formatIdx) === 1 ? "9:16" : "16:9";
}

function isSafeRemoteHttpsUrl(urlText) {
  if (typeof urlText !== "string" || !urlText.startsWith("https://")) return false;
  const rest = urlText.slice("https://".length).split("/")[0].toLowerCase();
  const host = rest.split(":")[0];
  if (!host || host === "localhost" || host === "127.0.0.1" || host.endsWith(".local")) return false;
  return true;
}

Page({
  data: {
    formats,
    motifs,
    format: 0,
    motif: 0,
    greeting: "",
    defaultGreeting,
    policyVersion: policy.version,
    policyText: policy.text,
    adultSingleConfirmed: false,
    castChecklistConfirmed: false,
    sourceFile: null,
    quote: null,
    jobId: "",
    revision: 0,
    stage: "",
    castDigest: "",
    castSheets: [],
    shots: [],
    delivery: null,
    downloadedTempPath: "",
    busy: false,
    errorMessage: "",
  },
  onLoad() {
    this.seq = 0;
  },
  nextConsentId() {
    this.seq = (this.seq || 0) + 1;
    return `consent-spring-film-${Date.now()}-${this.seq}`;
  },
  toggleAdultConsent() {
    this.setData({ adultSingleConfirmed: !this.data.adultSingleConfirmed, errorMessage: "" });
  },
  toggleCastChecklist() {
    this.setData({ castChecklistConfirmed: !this.data.castChecklistConfirmed, errorMessage: "" });
  },
  chooseOption(event) {
    const field = event.currentTarget.dataset.field;
    const value = Number(event.detail.value);
    if (field === "format" && formats[value]) {
      this.setData({ format: value, quote: null, errorMessage: "" });
    } else if (field === "motif" && motifs[value]) {
      this.setData({ motif: value, quote: null, errorMessage: "" });
    }
  },
  editGreeting(event) {
    this.setData({ greeting: String(event.detail.value || "").slice(0, 20) });
  },
  async pickPhoto() {
    if (!this.data.adultSingleConfirmed) {
      this.setData({ errorMessage: "请先确认单人成年人照片及独立用途授权。" });
      return;
    }
    try {
      await privacy.requireAuthorization();
      const chosen = await new Promise((resolve, reject) => {
        wx.chooseMedia({
          count: 1,
          mediaType: ["image"],
          sourceType: ["album", "camera"],
          success: resolve,
          fail: (err) => reject(new Error((err && err.errMsg) || "CHOOSE_MEDIA_FAILED")),
        });
      });
      const first = chosen && Array.isArray(chosen.tempFiles) ? chosen.tempFiles[0] : null;
      if (!first || !first.tempFilePath) throw new Error("SPRING_FILM_NO_PHOTO_SELECTED");
      const sourceFile = await service.preflightSource(first.tempFilePath);
      this.setData({ sourceFile, errorMessage: "" });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async fetchQuote() {
    try {
      const response = await service.quote({
        aspect: aspectForFormat(this.data.format),
        motif: this.data.motif,
        includeOptionalTails: false,
      });
      const q = response && response.data ? response.data : null;
      if (!q || !q.quoteId) throw new Error("SPRING_FILM_QUOTE_INVALID");
      this.setData({
        quote: {
          quoteId: q.quoteId,
          maxCostMinor: q.maxCostMinor,
          currency: q.currency || "CNY",
          planDigest: q.planDigest,
          billedVideoSeconds: q.scope && q.scope.billedVideoSeconds ? q.scope.billedVideoSeconds : 30,
        },
        errorMessage: "",
      });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async startFilm() {
    if (!this.data.adultSingleConfirmed) {
      this.setData({ errorMessage: "请先确认单人成年人照片及独立用途授权。" });
      return;
    }
    if (!this.data.sourceFile) {
      this.setData({ errorMessage: "请先选择通过预检的单人成年人照片。" });
      return;
    }
    try {
      if (!this.data.quote) await this.fetchQuote();
      if (!this.data.quote) return;
      const uploaded = await service.uploadPrivateSource(this.data.sourceFile);
      const sourceAssetId = uploaded && uploaded.assetId ? uploaded.assetId : "";
      if (!sourceAssetId) throw new Error("SPRING_FILM_UPLOAD_ASSET_MISSING");
      const consentId = this.nextConsentId();
      await service.grantConsent(sourceAssetId, consentId);
      const created = await service.create({
        sourceAssetId,
        consentId,
        quoteId: this.data.quote.quoteId,
        maxCostMinor: this.data.quote.maxCostMinor,
        greeting: this.data.greeting,
        planDigest: this.data.quote.planDigest,
        adultSingleConfirmed: true,
      });
      const job = created && created.data ? created.data : null;
      if (!job || !job.jobId) throw new Error("SPRING_FILM_CREATE_FAILED");
      this.setData({
        jobId: job.jobId,
        revision: job.revision || 1,
        stage: job.stage || "RECEIVED",
        castChecklistConfirmed: false,
        delivery: null,
        errorMessage: "",
      });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async refreshStatus() {
    if (!this.data.jobId) return;
    try {
      const response = await service.get(this.data.jobId);
      const snap = response && response.data ? response.data : null;
      if (!snap) return;
      this.setData({
        revision: snap.revision || this.data.revision,
        stage: snap.stage || this.data.stage,
        castDigest: snap.castDigest || "",
        castSheets: Array.isArray(snap.castSheets) ? snap.castSheets : [],
        shots: Array.isArray(snap.shots) ? snap.shots : [],
        errorMessage: "",
      });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async approveCast() {
    if (!this.data.jobId) return;
    if (!this.data.castChecklistConfirmed) {
      this.setData({ errorMessage: "请先核对四张定妆图的角色特征与站位后再继续。" });
      return;
    }
    try {
      const response = await service.approveCast(this.data.jobId, {
        expectedRevision: this.data.revision,
        castDigest: this.data.castDigest,
      });
      const snap = response && response.data ? response.data : {};
      this.setData({
        revision: snap.revision || this.data.revision + 1,
        stage: snap.stage || "FRAMES",
        errorMessage: "",
      });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async retryFailedShot(event) {
    const shotNumber = Number(event && event.currentTarget && event.currentTarget.dataset && event.currentTarget.dataset.shot);
    if (!this.data.jobId || !Number.isSafeInteger(shotNumber) || shotNumber < 1 || shotNumber > 7) return;
    try {
      const response = await service.retryShot(this.data.jobId, shotNumber);
      const snap = response && response.data ? response.data : {};
      this.setData({
        revision: snap.revision || this.data.revision,
        stage: snap.stage || this.data.stage,
        errorMessage: "",
      });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async cancelJob() {
    if (!this.data.jobId) return;
    try {
      const response = await service.cancel(this.data.jobId);
      const snap = response && response.data ? response.data : {};
      this.setData({ stage: snap.stage || "CANCELLED", errorMessage: "" });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async loadDelivery() {
    if (!this.data.jobId) return;
    try {
      const response = await service.delivery(this.data.jobId);
      const deliv = response && response.data ? response.data : null;
      if (!deliv) throw new Error("SPRING_FILM_DELIVERY_UNAVAILABLE");
      this.setData({ delivery: deliv, errorMessage: "" });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async downloadMaster() {
    const urlText = this.data.delivery && this.data.delivery.video && this.data.delivery.video.downloadUrl;
    if (!isSafeRemoteHttpsUrl(urlText)) {
      this.setData({ errorMessage: "仅允许受控公网 HTTPS 地址下载，禁止访问本地或回环地址。" });
      return;
    }
    try {
      const downloaded = await new Promise((resolve, reject) => {
        wx.downloadFile({
          url: urlText,
          success: (res) => (res && res.statusCode === 200 ? resolve(res) : reject(new Error("DOWNLOAD_STATUS_INVALID"))),
          fail: (err) => reject(new Error((err && err.errMsg) || "DOWNLOAD_FAILED")),
        });
      });
      this.setData({ downloadedTempPath: downloaded.tempFilePath || "", errorMessage: "" });
      wx.showToast({ title: "成片已下载", icon: "none" });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
  async deleteJob() {
    if (!this.data.jobId) return;
    try {
      await service.remove(this.data.jobId);
      this.setData({
        jobId: "",
        revision: 0,
        stage: "",
        castDigest: "",
        castSheets: [],
        shots: [],
        delivery: null,
        downloadedTempPath: "",
        sourceFile: null,
        quote: null,
        castChecklistConfirmed: false,
        errorMessage: "",
      });
    } catch (error) {
      this.setData({ errorMessage: error instanceof Error ? error.message : String(error) });
    }
  },
});
