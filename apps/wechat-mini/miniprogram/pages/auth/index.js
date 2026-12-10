const api = require("../../services/api");
const session = require("../../services/session");

const LOGIN_MESSAGES = Object.freeze({
  BACKEND_NOT_CONFIGURED: "登录服务尚未就绪，请稍后再试。",
  EXTERNAL_ADAPTER_UNAVAILABLE: "登录服务尚未就绪，请稍后再试。",
  DEPENDENCY_UNAVAILABLE: "登录服务暂时不可用，请稍后再试。",
  DEVELOPMENT_API_CONFIGURATION_INVALID: "当前版本暂时无法连接服务，请稍后再试。",
  PRODUCTION_API_CONFIGURATION_REQUIRED: "当前版本暂时无法连接服务，请稍后再试。",
  PRODUCTION_API_CONFIGURATION_INVALID: "当前版本暂时无法连接服务，请稍后再试。",
  PRODUCTION_API_ORIGIN_NOT_ENROLLED: "当前版本暂时无法连接服务，请稍后再试。",
  NETWORK_DOMAIN_NOT_ENROLLED: "暂时无法连接服务，请稍后再试。",
  NETWORK_TLS_FAILED: "暂时无法连接服务，请稍后再试。",
  NETWORK_TIMEOUT: "连接超时，请检查网络后重试。",
  NETWORK_UNAVAILABLE: "暂时无法连接服务，请检查网络后重试。",
  WECHAT_LOGIN_CODE_MISSING: "未能取得微信登录凭证，请重试。",
  LOGIN_FAILED: "登录暂未成功，请稍后重试。",
});

Page({
  data: { accepted: false, busy: false, error: "", errorCode: "" },
  _visible: true,
  _loginEpoch: 0,
  _loginAttempt: null,
  onShow() { this._visible = true; },
  onHide() { this._visible = false; this.invalidateLogin(); },
  onUnload() { this._visible = false; this.invalidateLogin(); },
  consentChanged(event) {
    const accepted = event.detail.value.includes("accepted");
    this.setData({ accepted });
    if (!accepted) this.invalidateLogin();
  },
  invalidateLogin() {
    this._loginEpoch++;
    const attempt = this._loginAttempt, current = session.get();
    if (attempt && attempt.owned && current === attempt.owned) {
      session.clear(); getApp().globalData.policy = null;
    }
    this._loginAttempt = null;
    this.setData({ busy: false });
  },
  loginCurrent(attempt, allowCleared = false) {
    const current = session.get();
    return this._visible && this.data.accepted && this._loginAttempt === attempt &&
      attempt.epoch === this._loginEpoch && (attempt.sameSession() ||
        (allowCleared && attempt.owned !== null && current === null));
  },
  async login() {
    if (!this._visible || !this.data.accepted || this.data.busy) return;
    const attempt = { epoch: this._loginEpoch, baseline: session.get(), owned: null, sameSession: session.captureContinuity() };
    this._loginAttempt = attempt;
    this.setData({ busy: true, error: "", errorCode: "" });
    try {
      const login = await new Promise((resolve, reject) => wx.login({ timeout: 10000, success: resolve, fail: reject }));
      if (!this.loginCurrent(attempt)) return;
      if (!login.code) throw new Error("WECHAT_LOGIN_CODE_MISSING");
      const clientRequestId = await api.idempotencyKey("wechat-login", { native: true });
      if (!this.loginCurrent(attempt)) return;
      const idempotencyKey = await api.idempotencyKey("wechat-session", { native: true });
      if (!this.loginCurrent(attempt)) return;
      const result = await api.publicRequest("/v1/auth/wechat/session", {
        data: { code: login.code, consentVersion: "wechat-privacy-v1", clientRequestId },
        headers: { "Idempotency-Key": idempotencyKey },
      });
      if (!this.loginCurrent(attempt)) return;
      session.set(result.session);
      attempt.owned = session.get();
      attempt.sameSession = session.captureContinuity();
      getApp().globalData.policy = null;
      const verifiedSession = await api.request("/v1/session", { method: "GET" });
      if (!this.loginCurrent(attempt)) return;
      session.bindServerProjection(result.session, verifiedSession);
      attempt.owned = session.get();
      attempt.sameSession = session.captureContinuity();
      const manifest = await api.request("/v1/capabilities/visible", { method: "GET" });
      if (!this.loginCurrent(attempt)) return;
      if (!manifest || manifest.schemaVersion !== "ltm.visible-capability-manifest.v1") throw new Error("VISIBLE_MANIFEST_UNSUPPORTED");
      getApp().globalData.policy = manifest;
      this.setData({ busy: false });
      this._loginAttempt = null;
      wx.navigateBack({ delta: 1 });
    } catch (error) {
      const active = this.loginCurrent(attempt, true), current = session.get();
      if ((attempt.owned && current === attempt.owned) ||
          (!attempt.owned && attempt.baseline === null && current === null && attempt.sameSession())) {
        session.clear(); getApp().globalData.policy = null;
      }
      if (!active) return;
      const candidate = error instanceof Error ? error.message : "LOGIN_FAILED";
      const errorCode = Object.prototype.hasOwnProperty.call(LOGIN_MESSAGES, candidate) ? candidate : "LOGIN_FAILED";
      this.setData({ error: LOGIN_MESSAGES[errorCode], errorCode });
    } finally {
      if (this._loginAttempt === attempt) {
        this._loginAttempt = null;
        this.setData({ busy: false });
      }
    }
  },
});
