const session = require("../../services/session");
const upload = require("../../services/upload");
const privacy = require("../../services/privacy");

Page({
  data: { accepted: false, preview: "", details: "", busy: false, choosing: false, uploaded: false, progress: 0, error: "" },
  epoch: 0, active: false,
  file: null,
  completedUpload: null,
  cancellation: null,
  onShow() {
    this.active = true;
    if (!session.get()) wx.navigateTo({ url: "/pages/auth/index" });
  },
  onHide() { this.active = false; this.epoch++; this.cancel(); this.clearLocal(); this.setData({ accepted: false, busy: false, choosing: false }); },
  onUnload() { this.onHide(); },
  consentChanged(event) { const accepted = event.detail.value.includes("accepted"); if (!accepted) { this.epoch++; this.cancel(); this.clearLocal(); this.setData({busy: false, choosing: false}); } this.setData({ accepted }); },
  async choose() {
    if (this.data.busy || this.data.choosing || !this.active) return;
    if (!this.data.accepted) { this.setData({error: "请先确认照片使用授权。"}); return; }
    const epoch = ++this.epoch; let sanitizedPath = "";
    this.setData({choosing: true, error: ""});
    try {
      await privacy.requireAuthorization();
      if (!this.active || epoch !== this.epoch || !this.data.accepted) return;
      const result = await new Promise((resolve, reject) => wx.chooseMedia({ count: 1, mediaType: ["image"], sourceType: ["album", "camera"], sizeType: ["original"], success: resolve, fail: reject }));
      const original = result.tempFiles && result.tempFiles[0] && result.tempFiles[0].tempFilePath;
      if (!original) throw new Error("MEDIA_SELECTION_EMPTY");
      if (!this.active || epoch !== this.epoch) return;
      const candidate = await upload.sanitize(original);
      if (!candidate || candidate === original) throw new Error("MEDIA_SANITIZATION_INVALID");
      sanitizedPath = candidate;
      if (!this.active || epoch !== this.epoch) return;
      const file = await upload.preflight(sanitizedPath);
      if (!this.active || epoch !== this.epoch || !this.data.accepted) return;
      if (this.file && this.file.path !== sanitizedPath) this.remove(this.file.path);
      this.file = file;
      this.completedUpload = null;
      this.setData({ preview: sanitizedPath, details: `${this.file.width}×${this.file.height} · ${Math.ceil(this.file.size / 1024)} KB`, uploaded: false, progress: 0, error: "" });
    } catch (error) {
      if (this.active && epoch === this.epoch) {
        if (/PRIVACY/.test(error.message || "")) this.clearLocal();
        this.setData({ error: "未能选取清晰照片，请重新选择并确认使用授权。" });
      }
    } finally {
      if (sanitizedPath && this.file?.path !== sanitizedPath) this.remove(sanitizedPath);
      if (this.active && epoch === this.epoch) this.setData({choosing: false});
    }
  },
  async upload() {
    if (!this.file || this.data.busy || this.data.choosing || !this.active) return;
    if (!this.data.accepted) { this.setData({error: "请先确认照片使用授权。"}); return; }
    const owner = session.get();
    if (!owner || (this.completedUpload && this.completedUpload.owner !== owner)) {
      this.clearLocal();
      this.setData({ accepted: false, error: "登录状态已变化，请重新选择照片。" });
      return;
    }
    const epoch = ++this.epoch, cancellation = { cancelled: false };
    const current = () => this.active && epoch === this.epoch;
    this.cancellation = cancellation;
    this.setData({ busy: true, progress: this.completedUpload ? 100 : 0, error: "" });
    try {
      if (!this.completedUpload) {
        const result = await upload.resumableUpload(this.file, (progress) => {
          if (current() && !cancellation.cancelled) this.setData({ progress });
        }, cancellation);
        if (!current() || cancellation.cancelled) return;
        if (session.get() !== owner) {
          this.clearLocal();
          this.setData({ accepted: false, error: "登录状态已变化，请重新选择照片。" });
          return;
        }
        if (!result || typeof result.assetId !== "string" || !result.assetId) throw new Error("UPLOAD_COMPLETION_INVALID");
        this.completedUpload = { assetId: result.assetId, owner };
        this.setData({ uploaded: true, progress: 100 });
      }
      const url = `/pages/editor/index?assetId=${encodeURIComponent(this.completedUpload.assetId)}`;
      await new Promise((resolve, reject) => wx.navigateTo({ url, success: resolve, fail: reject }));
      if (current()) this.clearLocal();
    } catch (error) {
      if (current()) {
        const message = this.completedUpload ? "照片已上传，未能打开编辑页，请重试。"
          : cancellation.cancelled ? "上传已取消，可以重新上传。" : "上传未完成，请重试；不会开始生成照片。";
        this.setData({ error: message });
      }
    } finally {
      if (this.cancellation === cancellation) this.cancellation = null;
      if (current()) this.setData({ busy: false });
    }
  },
  cancel() { if (this.cancellation) this.cancellation.cancelled = true; },
  clearLocal() {
    const path = this.file && this.file.path;
    this.file = null;
    this.completedUpload = null;
    this.setData({ preview: "", details: "", uploaded: false, progress: 0 });
    if (path) this.remove(path);
  },
  remove(path) { wx.getFileSystemManager().unlink({filePath: path, fail() {}}); },
});
