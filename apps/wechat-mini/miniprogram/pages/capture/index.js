const session = require("../../services/session");
const upload = require("../../services/upload");
const privacy = require("../../services/privacy");
const MEDIA_MESSAGES = Object.freeze({
  MEDIA_SIZE_INVALID: "照片压缩后仍过大，请选择较小的照片后重试。",
  MEDIA_RESOLUTION_TOO_LOW: "照片清晰度不足，请选择宽高均不少于512像素的照片。",
  MEDIA_DIMENSIONS_INVALID: "无法读取照片尺寸，请重新选择有效照片。",
  SANITIZED_MEDIA_MUST_BE_JPEG: "暂不支持此照片格式，请选择JPEG照片。",
});

Page({
  data: { accepted: false, preview: "", details: "", busy: false, choosing: false, progress: 0, error: "" },
  epoch: 0, active: false,
  file: null,
  fileOwner: null,
  cancellation: null,
  onShow() {
    this.active = true;
    if (this.file && !this.context(this.fileOwner)) this.finish(this.epoch, this.fileOwner, {});
    if (!session.get()) wx.navigateTo({ url: "/pages/auth/index" });
  },
  onHide() { this.active = false; this.epoch++; this.cancel(); this.clearLocal(); this.setData({ accepted: false, busy: false, choosing: false }); },
  onUnload() { this.onHide(); },
  consentChanged(event) { const accepted = event.detail.value.includes("accepted"); if (!accepted) { this.epoch++; this.cancel(); this.clearLocal(); this.setData({busy: false, choosing: false}); } this.setData({ accepted }); },
  async choose() {
    if (this.data.busy || this.data.choosing || !this.active) return;
    if (!this.data.accepted) { this.setData({error: "请先确认照片使用授权。"}); return; }
    const current = session.get();
    if (!current) { this.clearLocal(); this.setData({accepted: false, error: "请先登录后再选择照片。"}); return; }
    const owner = { actorId: current.actorId, tenantId: current.tenantId, accessToken: current.accessToken, isCurrent: session.captureContinuity() };
    const epoch = ++this.epoch; let sanitizedPath = "";
    this.setData({choosing: true, error: ""});
    try {
      await privacy.requireAuthorization();
      if (!this.current(epoch, owner)) return;
      const result = await new Promise((resolve, reject) => wx.chooseMedia({ count: 1, mediaType: ["image"], sourceType: ["album", "camera"], sizeType: ["original"], success: resolve, fail: reject }));
      const original = result.tempFiles && result.tempFiles[0] && result.tempFiles[0].tempFilePath;
      if (!original) throw new Error("MEDIA_SELECTION_EMPTY");
      if (!this.current(epoch, owner)) return;
      const candidate = await upload.sanitize(original, () => this.current(epoch, owner));
      if (!candidate || candidate === original) throw new Error("MEDIA_SANITIZATION_INVALID");
      sanitizedPath = candidate;
      if (!this.current(epoch, owner)) return;
      const file = await upload.preflight(sanitizedPath);
      if (!this.current(epoch, owner)) return;
      if (this.file && this.file.path !== sanitizedPath) this.remove(this.file.path);
      this.file = file;
      this.fileOwner = owner;
      this.setData({ preview: sanitizedPath, details: `${this.file.width}×${this.file.height} · ${Math.ceil(this.file.size / 1024)} KB`, error: "" });
    } catch (error) {
      if (this.current(epoch, owner)) {
        const code = error && typeof error.message === "string" ? error.message : "";
        if (/PRIVACY/.test(code)) this.clearLocal();
        this.setData({ error: Object.prototype.hasOwnProperty.call(MEDIA_MESSAGES, code)
          ? MEDIA_MESSAGES[code] : "未能选取清晰照片，请重新选择并确认使用授权。" });
      }
    } finally {
      if (sanitizedPath && this.file?.path !== sanitizedPath) this.remove(sanitizedPath);
      this.finish(epoch, owner, {choosing: false});
    }
  },
  async upload() {
    if (!this.file || this.data.busy || this.data.choosing || !this.active) return;
    if (!this.data.accepted) { this.setData({error: "请先确认照片使用授权。"}); return; }
    const owner = this.fileOwner;
    if (!this.context(owner)) { this.finish(this.epoch, owner, {}); return; }
    const epoch = ++this.epoch, cancellation = { cancelled: false };
    this.cancellation = cancellation;
    this.setData({ busy: true, progress: 0, error: "" });
    try {
      const result = await upload.resumableUpload(this.file, (progress) => { if (this.current(epoch, owner) && !cancellation.cancelled) this.setData({ progress }); }, cancellation);
      if (!this.current(epoch, owner) || cancellation.cancelled) return;
      if (!result || typeof result.assetId !== "string") throw new Error("UPLOAD_COMPLETION_INVALID");
      const assetId = result.assetId;
      this.clearLocal();
      wx.navigateTo({ url: `/pages/editor/index?assetId=${encodeURIComponent(assetId)}` });
    } catch (error) {
      if (this.current(epoch, owner)) this.setData({ error: cancellation.cancelled ? "上传已取消，可以重新上传。" : "上传未完成，请重试；不会开始生成照片。" });
    } finally {
      if (this.cancellation === cancellation) this.cancellation = null;
      this.finish(epoch, owner, {busy: false});
    }
  },
  cancel() { if (this.cancellation) this.cancellation.cancelled = true; },
  context(owner) {
    const current = session.get();
    return current && owner && owner.isCurrent() && current.actorId === owner.actorId && current.tenantId === owner.tenantId && current.accessToken === owner.accessToken;
  },
  current(epoch, owner) { return this.active && epoch === this.epoch && this.data.accepted && this.context(owner); },
  finish(epoch, owner, state) {
    if (!this.active || epoch !== this.epoch) return;
    if (!this.context(owner)) { this.clearLocal(); state = {...state, accepted: false, error: "登录状态已变化，请重新选择照片。"}; }
    this.setData(state);
  },
  clearLocal() {
    const path = this.file && this.file.path;
    this.file = null;
    this.fileOwner = null;
    this.setData({ preview: "", details: "", progress: 0 });
    if (path) this.remove(path);
  },
  remove(path) { wx.getFileSystemManager().unlink({filePath: path, fail() {}}); },
});
