const session = require("../../services/session");
const upload = require("../../services/upload");
const privacy = require("../../services/privacy");
const CLEANUP_MESSAGE = "临时照片尚未清理完成，请重试；完成清理前不能继续选择或上传。";
const UPLOAD_PENDING_MESSAGE = "上传状态尚未确认，请先核对作品或联系客服，暂勿重复上传。";
const EDITOR_RETRY_MESSAGE = "照片已上传。未能打开编辑页，请重试打开。";
const PRIVACY_RESELECT_MESSAGE = "隐私授权已确认，请确认照片使用授权后再次选择照片。";
// These references cover this script runtime only, not crash recovery.
const ownedCopies = new Set();
const pendingCleanup = new Set();
function discardCopy(path) {
  if (!ownedCopies.has(path)) return true;
  try {
    if (wx.getFileSystemManager().unlinkSync(path) === false) {
      pendingCleanup.add(path);
      return false;
    }
    ownedCopies.delete(path);
    pendingCleanup.delete(path);
    return true;
  } catch {
    pendingCleanup.add(path);
    return false;
  }
}
function retryCleanup() {
  let ready = true;
  for (const path of pendingCleanup) if (!discardCopy(path)) ready = false;
  return ready;
}
const MEDIA_MESSAGES = Object.freeze({
  MEDIA_CLEANUP_FAILED: CLEANUP_MESSAGE,
  MEDIA_SIZE_INVALID: "照片压缩后仍过大，请选择较小的照片后重试。",
  MEDIA_RESOLUTION_TOO_LOW: "照片清晰度不足，请选择宽高均不少于512像素的照片。",
  MEDIA_DIMENSIONS_INVALID: "无法读取照片尺寸，请重新选择有效照片。",
  SANITIZED_MEDIA_MUST_BE_JPEG: "暂不支持此照片格式，请选择JPEG照片。",
});

Page({
  data: { accepted: false, preview: "", details: "", busy: false, choosing: false, progress: 0, error: "",
    openingEditor: false, editorReady: false },
  epoch: 0, active: false,
  file: null,
  fileOwner: null,
  completedUpload: null,
  editorReceipt: null,
  cancellation: null,
  selection: null,
  onShow() {
    this.active = true;
    if (this.data.error === PRIVACY_RESELECT_MESSAGE) this.setData({error: ""});
    const owner = this.fileOwner || this.editorReceipt?.owner;
    if (owner && !this.context(owner)) this.finish(this.epoch, owner, {});
    if (!session.get()) wx.navigateTo({ url: "/pages/auth/index" });
    this.showPrivacyResult();
  },
  onHide() { if (this.selection?.awaitingPrivacy) this.selection.interrupted = true; this.active = false; this.epoch++; this.cancel(); this.clearLocal(); this.setData({ accepted: false, busy: false, choosing: false }); },
  onUnload() { this.onHide(); this.selection = null; },
  consentChanged(event) { const accepted = event.detail.value.includes("accepted"); if (!accepted) { this.selection = null; this.epoch++; this.cancel(); this.clearLocal(); this.setData({busy: false, choosing: false}); } this.setData({ accepted }); },
  showPrivacyResult() {
    const run = this.selection;
    if (!this.active || !run?.privacyAuthorized || !run.interrupted) return;
    if (!this.context(run.owner) || privacy.isAuthorized?.() !== true || pendingCleanup.size > 0 || this.file) {
      this.selection = null; return;
    }
    if (this.data.busy || this.data.choosing || run.epoch === this.epoch) return;
    this.selection = null;
    this.setData({error: PRIVACY_RESELECT_MESSAGE});
  },
  async choose() {
    if (this.data.busy || this.data.choosing || this.data.openingEditor || !this.active) return;
    if (!this.data.accepted) { this.setData({error: "请先确认照片使用授权。"}); return; }
    const current = session.get();
    if (!current) { this.clearLocal(); this.setData({accepted: false, error: "请先登录后再选择照片。"}); return; }
    if (!this.cleanupReady()) return;
    const owner = { actorId: current.actorId, tenantId: current.tenantId, accessToken: current.accessToken, isCurrent: session.captureContinuity() };
    const epoch = ++this.epoch; let sanitizedPath = "";
    const run = { owner, epoch, awaitingPrivacy: true, privacyAuthorized: false, interrupted: false };
    this.selection = run;
    this.setData({choosing: true, error: ""});
    try {
      await privacy.requireAuthorization();
      run.awaitingPrivacy = false;
      run.privacyAuthorized = true;
      if (!this.current(epoch, owner)) { if (this.selection === run) this.showPrivacyResult(); return; }
      const result = await new Promise((resolve, reject) => wx.chooseMedia({ count: 1, mediaType: ["image"], sourceType: ["album", "camera"], sizeType: ["original"], success: resolve, fail: reject }));
      const original = result.tempFiles && result.tempFiles[0] && result.tempFiles[0].tempFilePath;
      if (!original) throw new Error("MEDIA_SELECTION_EMPTY");
      if (!this.current(epoch, owner)) return;
      const candidate = await upload.sanitize(original, () => this.current(epoch, owner));
      if (typeof candidate !== "string" || !candidate || candidate === original) throw new Error("MEDIA_SANITIZATION_INVALID");
      ownedCopies.add(candidate);
      sanitizedPath = candidate;
      if (!this.current(epoch, owner)) return;
      const file = await upload.preflight(sanitizedPath);
      if (!this.current(epoch, owner)) return;
      if (this.file && this.file.path !== sanitizedPath && !this.clearLocal()) throw new Error("MEDIA_CLEANUP_FAILED");
      this.completedUpload = null;
      this.editorReceipt = null;
      this.file = file;
      this.fileOwner = owner;
      this.setData({ preview: sanitizedPath, details: `${this.file.width}×${this.file.height} · ${Math.ceil(this.file.size / 1024)} KB`, error: "", editorReady: false });
    } catch (error) {
      if (this.current(epoch, owner)) {
        const code = error && typeof error.message === "string" ? error.message : "";
        if (/PRIVACY/.test(code)) this.clearLocal();
        this.setData({ error: Object.prototype.hasOwnProperty.call(MEDIA_MESSAGES, code)
          ? MEDIA_MESSAGES[code] : "未能选取清晰照片，请重新选择并确认使用授权。" });
      }
    } finally {
      if (sanitizedPath && this.file?.path !== sanitizedPath && !this.remove(sanitizedPath) && this.current(epoch, owner)) {
        this.setData({error: CLEANUP_MESSAGE});
      }
      this.finish(epoch, owner, {choosing: false});
      if (this.selection === run && (!run.privacyAuthorized || !run.interrupted || epoch === this.epoch || !this.context(owner))) this.selection = null;
    }
  },
  async upload() {
    if (!this.file || this.data.busy || this.data.choosing || !this.active) return;
    if (!this.data.accepted) { this.setData({error: "请先确认照片使用授权。"}); return; }
    const owner = this.fileOwner;
    if (!this.context(owner)) { this.finish(this.epoch, owner, {}); return; }
    if (this.completedUpload && this.completedUpload.owner !== owner) {
      this.clearLocal();
      this.setData({accepted: false, error: "登录状态已变化，请重新选择照片。"});
      return;
    }
    if (!this.cleanupReady()) return;
    const file = this.file, pendingDigests = session.pendingPhotoUploadDigests();
    if (!pendingDigests) { this.finish(this.epoch, owner, {}); return; }
    if (!this.completedUpload && pendingDigests.has(file.digest)) { this.setData({error: UPLOAD_PENDING_MESSAGE}); return; }
    const epoch = ++this.epoch, cancellation = { cancelled: false };
    this.cancellation = cancellation;
    this.setData({ busy: true, progress: 0, error: "" });
    let receivedCompletion = Boolean(this.completedUpload);
    try {
      pendingDigests.add(file.digest);
      const result = this.completedUpload || await upload.resumableUpload(file, (progress) => { if (this.current(epoch, owner) && !cancellation.cancelled) this.setData({ progress }); }, cancellation);
      receivedCompletion = true;
      if (!this.current(epoch, owner) || cancellation.cancelled) return;
      if (!result || typeof result.assetId !== "string") throw new Error("UPLOAD_COMPLETION_INVALID");
      const assetId = result.assetId;
      this.completedUpload = { assetId, owner };
      if (!this.remove(file.path)) throw new Error("MEDIA_CLEANUP_FAILED");
      this.clearLocal();
      this.editorReceipt = { assetId, owner, digest: file.digest, pendingDigests };
      this.openEditor();
    } catch (error) {
      if (!receivedCompletion && error?.requiresReconciliation !== true) pendingDigests.delete(file.digest);
      if (this.current(epoch, owner)) {
        this.setData({ error: error?.message === "MEDIA_CLEANUP_FAILED" ? CLEANUP_MESSAGE
          : pendingDigests.has(file.digest) ? UPLOAD_PENDING_MESSAGE
          : cancellation.cancelled ? "上传已取消，可以重新上传。" : "上传未完成，请重试；不会开始生成照片。" });
      }
    } finally {
      if (this.cancellation === cancellation) this.cancellation = null;
      this.finish(epoch, owner, {busy: false});
    }
  },
  openEditor() {
    const receipt = this.editorReceipt;
    if (!receipt || this.data.openingEditor || this.data.choosing) return;
    const epoch = this.epoch;
    if (!this.current(epoch, receipt.owner)) { this.finish(epoch, receipt.owner, {}); return; }
    this.setData({ openingEditor: true, editorReady: false, error: "" });
    let settled = false;
    const settle = (opened) => {
      if (settled) return;
      settled = true;
      // A successful native transition can hide this page before acknowledging the route.
      if (opened) receipt.pendingDigests.delete(receipt.digest);
      if (this.editorReceipt !== receipt) return;
      if (!this.current(epoch, receipt.owner)) { this.finish(epoch, receipt.owner, {}); return; }
      if (opened) this.editorReceipt = null;
      this.setData({ openingEditor: false, editorReady: !opened, error: opened ? "" : EDITOR_RETRY_MESSAGE });
    };
    try {
      wx.navigateTo({
        url: `/pages/editor/index?assetId=${encodeURIComponent(receipt.assetId)}`,
        success: () => settle(true),
        fail: () => settle(false),
      });
    } catch {
      settle(false);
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
    this.completedUpload = null;
    this.editorReceipt = null;
    this.setData({ preview: "", details: "", progress: 0, editorReady: false, openingEditor: false });
    const cleaned = !path || this.remove(path);
    if (!cleaned) this.setData({error: CLEANUP_MESSAGE});
    return cleaned;
  },
  cleanupReady() {
    if (retryCleanup()) return true;
    this.setData({error: CLEANUP_MESSAGE});
    return false;
  },
  remove(path) { return discardCopy(path); },
});
