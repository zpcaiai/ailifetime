const privacy = require("../../services/privacy");

Page({
  data: { referrer: "选择照片", invitation: false, inviteKind: "age", inviteValid: false, assetId: "", participantId: "", busy: false, error: "", agreed: false },
  active: true, epoch: 0, consentRun: null,
  onShow() { this.active = true; if (this._consentOwner && !this.ownerCurrent(this._consentOwner)) this.setData({agreed: false}); },
  onHide() { this.active = false; this.epoch++; this.consentRun = null; this.setData({busy: false, agreed: false, error: ""}); },
  ownerCurrent(owner) {
    const now = require("../../services/session").get();
    return Boolean(now && now === owner && now.actorId === owner.actorId && now.tenantId === owner.tenantId && now.accessToken === owner.accessToken);
  },
  onLoad(options = {}) {
    this.epoch++; this.consentRun = null; this.setData({busy: false, agreed: false});
    this._privacyRequestId = null;
    if (options.assetId !== undefined || options.participantId !== undefined) {
      const valid = value => typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value);
      const kindValid = options.action === undefined || options.action === "age" || options.action === "wardrobe";
      this.setData({ invitation: true, inviteKind: options.action === "wardrobe" ? "wardrobe" : "age", inviteValid: kindValid && valid(options.assetId) && valid(options.participantId), assetId: valid(options.assetId) ? options.assetId : "", participantId: valid(options.participantId) ? options.participantId : "" });
      if (!this.data.inviteValid) this.setData({ error: "邀请信息无效，请重新发送" });
      return;
    }
    const request = getApp().globalData.privacyRequest;
    this._privacyRequestId = Number.isSafeInteger(request?.requestId) ? request.requestId : null;
    this.setData({ referrer: request && request.referrer ? request.referrer : "选择照片" });
  },
  async agree(event) {
    if (!this.active) return;
    if (!this.data.invitation) {
      if (event?.type !== "agreeprivacyauthorization" || event.currentTarget?.id !== "privacy-agree" ||
          !Number.isSafeInteger(this._privacyRequestId)) {
        this.setData({error: "请点击隐私授权按钮确认。"}); return;
      }
      try { privacy.decide(true, event.currentTarget.id, this._privacyRequestId); }
      catch { this.setData({error: "授权请求已变化，请返回后重试。"}); return; }
      this._privacyRequestId = null;
      wx.navigateBack({ delta: 1 }); return;
    }
    if (this._consentOwner && !this.ownerCurrent(this._consentOwner)) this.setData({agreed: false});
    if (this.data.busy || this.data.agreed || !this.data.inviteValid) return;
    const session = require("../../services/session");
    const active = session.get();
    if (!active) { wx.navigateTo({ url: "/pages/auth/index" }); return; }
    if (active.actorId !== this.data.participantId) { this.setData({ error: "请使用受邀者本人的账号确认，不能代替他人授权" }); return; }
    const api = require("../../services/api");
    const wardrobe = this.data.inviteKind === "wardrobe";
    const consentPolicy = wardrobe ? require("../../policies/wardrobe") : require("../../policies/age-transformation");
    const owner = active;
    const assetId = this.data.assetId, participantId = this.data.participantId, kind = this.data.inviteKind;
    const fingerprint = JSON.stringify([owner.tenantId, owner.actorId, assetId, participantId, kind]);
    if (this._consentFingerprint !== fingerprint) { this.consentId = null; this._consentFingerprint = fingerprint; }
    this._consentOwner = owner;
    const epoch = this.epoch, run = {}; this.consentRun = run;
    const current = () => this.active && this.epoch === epoch && this.consentRun === run && this.ownerCurrent(owner) &&
      this.data.assetId === assetId && this.data.participantId === participantId && this.data.inviteKind === kind;
    this.setData({ busy: true, error: "" });
    try {
      const consentId = this.consentId || await api.idempotencyKey("pair-consent", { native: true });
      if (!current()) return;
      this.consentId = consentId;
      await api.requestForPurpose("/v1/commands", "age_transformation", { data: { command: "consent.grant", input: {
        id: this.consentId, participantId: active.actorId, grantorCapacity: "self", purpose: "age_transformation",
        scope: { resource: `media.asset:${assetId}`, actions: wardrobe ? ["wardrobe"] : ["ingest", "transform"] }, policyVersion: consentPolicy.version,
      } }, headers: { "Idempotency-Key": this.consentId } });
      if (current()) this.setData({ agreed: true });
    } catch (error) { if (current()) this.setData({ error: error instanceof Error ? error.message : "授权未成功，请重试" }); }
    finally { if (this.consentRun === run) { this.consentRun = null; this.setData({busy: false}); } }
  },
  disagree() {
    if (!this.active) return;
    if (!this.data.invitation) {
      if (this.ownsPrivacyRequest()) privacy.decide(false, undefined, this._privacyRequestId);
      this._privacyRequestId = null;
      wx.navigateBack({ delta: 1 }); return;
    }
    wx.navigateBack({ delta: 1, fail() { wx.switchTab({ url: "/pages/home/index" }); } });
  },
  ownsPrivacyRequest() {
    const request = getApp().globalData.privacyRequest;
    return Number.isSafeInteger(this._privacyRequestId) && request?.requestId === this._privacyRequestId;
  },
  onUnload() { this.onHide(); if (!this.data.invitation && this.ownsPrivacyRequest()) privacy.decide(false, undefined, this._privacyRequestId); },
});
