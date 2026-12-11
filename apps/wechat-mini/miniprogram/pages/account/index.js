const api = require("../../services/api");
const session = require("../../services/session");
const policy = require("../../services/policy");
const rights = require("../../services/rights");

Page({
  data: { authenticated: false, actorId: "", tenantId: "", roles: "", error: "", privacyCases: [], privacyBusy: false, privacyMessage: "" },
  onShow() { this._visible = true; this._privacyEpoch = this._privacyEpoch || 0; this.project(); },
  onHide() { this.clearPrivacy(); },
  onUnload() { this.clearPrivacy(); this._privacyIntent = null; },
  clearPrivacy() {
    this._visible = false; this._privacyEpoch = (this._privacyEpoch || 0) + 1;
    this._privacySession = null;
    this.setData({ privacyCases: [], privacyMessage: "" });
    session.clearPrivateUrls();
  },
  project() {
    const value = session.get();
    const owner = value ? JSON.stringify([value.tenantId, value.actorId]) : '';
    if (this._privacyOwner !== owner || this._privacySession !== value) {
      this._privacyEpoch = (this._privacyEpoch || 0) + 1;
      if (this._privacyOwner !== owner) this._privacyIntent = null;
      this._privacyOwner = owner; this._privacySession = value;
      this.setData({ privacyCases: [], privacyMessage: "" });
    }
    this.setData({ authenticated: value !== null, actorId: value ? value.actorId : "", tenantId: value ? value.tenantId : "", roles: value ? value.roles.join("、") : "" });
  },
  login() { wx.navigateTo({ url: "/pages/auth/index" }); },
  async refresh() {
    if (!this._visible || this._authRun) return;
    const run = {}; this._authRun = run;
    let snapshot, installed = false;
    const epoch = this._privacyEpoch;
    const current = () => snapshot && this._authRun === run && this.privacyCurrent(snapshot, epoch);
    const check = () => { if (!current()) throw new Error("SESSION_OPERATION_CANCELLED"); };
    try {
      snapshot = session.requireSession();
      const key = await api.idempotencyKey("refresh", { native: true });
      check();
      const result = await api.request("/v1/auth/session/refresh", { data: {}, headers: { "Idempotency-Key": key } });
      check();
      if (!result?.session || result.session.actorId !== snapshot.actorId || result.session.tenantId !== snapshot.tenantId) throw new Error("SESSION_REFRESH_SCOPE_CHANGED");
      session.set(result.session); snapshot = session.requireSession(); installed = true;
      getApp().globalData.policy = null;
      const verifiedSession = await api.request("/v1/session", { method: "GET" });
      check();
      session.bindServerProjection(result.session, verifiedSession);
      snapshot = session.requireSession();
      const manifest = await api.request("/v1/capabilities/visible", { method: "GET" });
      check(); getApp().globalData.policy = manifest; this.project();
    } catch (error) {
      const visible = current(), value = session.get();
      if (installed && value && value === snapshot) {
        session.clear(); getApp().globalData.policy = null;
        if (this._visible) this.project();
      }
      if (visible) this.setData({ error: error instanceof Error ? error.message : "SESSION_REFRESH_FAILED" });
    } finally { if (this._authRun === run) this._authRun = null; }
  },
  async logout() {
    if (this._logoutRun) return;
    const run = {}; this._logoutRun = run;
    const snapshot = session.get();
    const wasVisible = this._visible;
    this.clearPrivacy(); this._privacyIntent = null;
    const logoutEpoch = this._privacyEpoch;
    try {
      if (!snapshot) { getApp().globalData.policy = null; this.project(); return; }
      const key = await api.idempotencyKey("logout", { native: true });
      if (this._logoutRun !== run || this._privacyEpoch !== logoutEpoch || session.get() !== snapshot) return;
      await api.request("/v1/auth/session/logout", { data: {}, headers: { "Idempotency-Key": key } });
      const now = session.get();
      if (this._logoutRun !== run || this._privacyEpoch !== logoutEpoch || now !== snapshot) return;
      session.clear(); getApp().globalData.policy = null; this.project();
    } catch (error) {
      const now = session.get();
      if (this._logoutRun !== run || this._privacyEpoch !== logoutEpoch || now !== snapshot) return;
      if (this._privacyEpoch === logoutEpoch) this._visible = wasVisible;
      if (session.get()) this.setData({ error: error instanceof Error ? error.message : "SESSION_LOGOUT_FAILED" });
      else { getApp().globalData.policy = null; this.project(); }
    } finally { if (this._logoutRun === run) this._logoutRun = null; }
  },
  withdrawPrivacy() { return this.submitPrivacy('withdraw'); },
  deletePrivacy() { return this.submitPrivacy('delete'); },
  privacyCurrent(snapshot, epoch) {
    const value = session.get();
    return this._visible === true && this._privacyEpoch === epoch && value !== null && value === snapshot &&
      value.actorId === snapshot.actorId && value.tenantId === snapshot.tenantId && value.accessToken === snapshot.accessToken;
  },
  async submitPrivacy(action) {
    if (this.data.privacyBusy || !this._visible) return;
    this.project();
    this.setData({ privacyBusy: true, privacyCases: [], privacyMessage: '' });
    let snapshot; const epoch = this._privacyEpoch;
    try {
      snapshot = session.requireSession();
      if (!['delete', 'withdraw'].includes(action)) throw new Error('PRIVACY_ACTION_INVALID');
      if (this._privacyIntent && this._privacyIntent.action !== action) throw new Error('PRIVACY_PREVIOUS_REQUEST_UNRESOLVED');
      const confirmed = await new Promise((resolve, reject) => wx.showModal({ title: '确认隐私权利请求',
        content: action === 'delete' ? '提交将撤回你当前的同意并申请删除本人数据。下游清理和双人复核仍需处理，是否继续？'
          : '提交将撤回你当前的同意并停止后续照片处理。请在工单中查看传播和复核状态，是否继续？',
        success: value => resolve(value.confirm === true), fail: reject }));
      if (!confirmed || !this.privacyCurrent(snapshot, epoch)) return;
      if (!this._privacyIntent) {
        const key = await api.idempotencyKey('rights', { native: true });
        if (!this.privacyCurrent(snapshot, epoch)) return;
        this._privacyIntent = { action, key };
      }
      const result = await rights.submit({ participantId: snapshot.actorId, requestType: action,
        requestedProcessingPurpose: 'all', requestId: this._privacyIntent.key });
      if (!this.privacyCurrent(snapshot, epoch)) return;
      this._privacyIntent = null; session.clearPrivateUrls();
      this.setData({ privacyCases: [privacyRow(result)], privacyMessage: result.status === 'completed'
        ? '工单已完成，请查看回执。' : '请求已提交，下游传播和复核尚未完成。' });
    } catch (error) {
      if (this._visible && (!snapshot || this.privacyCurrent(snapshot, epoch))) this.setData({ privacyCases: [], privacyMessage:
        error instanceof Error && error.message === 'PRIVACY_PREVIOUS_REQUEST_UNRESOLVED'
          ? '上一请求结果待确认，请刷新工单或重试原请求。' : '暂未确认处理结果，请确认已登录，刷新工单或重试同一请求。' });
    } finally { this.setData({ privacyBusy: false }); }
  },
  async queryPrivacy() {
    if (this.data.privacyBusy || !this._visible) return;
    this.setData({ privacyBusy: true, privacyCases: [], privacyMessage: '' });
    let snapshot; const epoch = this._privacyEpoch;
    try {
      snapshot = session.requireSession();
      const rows = await rights.list(50);
      if (!this.privacyCurrent(snapshot, epoch)) return;
      if (this._privacyIntent && rows.some(row => row.requestId === this._privacyIntent.key && row.requestType === this._privacyIntent.action)) this._privacyIntent = null;
      this.setData({ privacyCases: rows.map(privacyRow), privacyMessage: rows.length
        ? '已读取服务端工单；未完成工单仍需传播或复核。' : '本次未返回工单；不代表未确认的请求已撤销。' });
    } catch {
      if (this._visible && (!snapshot || this.privacyCurrent(snapshot, epoch))) this.setData({ privacyCases: [], privacyMessage: '暂时无法查询，请确认已登录后重试。' });
    } finally { this.setData({ privacyBusy: false }); }
  },
  async support() {
    if (!this._visible || this._supportRun) return;
    const run = {}; this._supportRun = run;
    const epoch = this._privacyEpoch;
    let snapshot;
    const current = () => snapshot && this._supportRun === run && this.privacyCurrent(snapshot, epoch);
    try {
      snapshot = session.requireSession();
      policy.requireCapabilities(["B80"], snapshot.roles);
      const owner = JSON.stringify([snapshot.tenantId, snapshot.actorId]);
      if (!this._supportIntent || this._supportIntent.owner !== owner) {
        const ticketId = await api.idempotencyKey("support", { native: true });
        if (!current()) return;
        policy.requireCapabilities(["B80"], snapshot.roles);
        this._supportIntent = { owner, ticketId, dueAt: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString() };
      }
      const intent = this._supportIntent, {ticketId, dueAt} = intent;
      const result = await api.request("/v1/capabilities/B80", {
        data: {
          ticketId,
          channel: "in_app",
          severity: "P2",
          queue: "consumer-support",
          dueAt,
          privacySensitive: false,
          dedupeKey: ticketId,
          assignedRole: "support_agent",
        },
        headers: { "Idempotency-Key": ticketId },
      });
      const ticket = result && result.data;
      if (!ticket || typeof ticket.recordId !== "string" || ticket.batchId !== "B80") throw new Error("SUPPORT_TICKET_INVALID");
      if (this._supportIntent === intent) this._supportIntent = null;
      if (!current()) return;
      wx.showModal({ title: "客服工单已创建", content: `客户请求号：${ticketId}\n服务端记录：${ticket.recordId}`, showCancel: false });
    } catch (error) { if (current()) this.setData({ error: error instanceof Error ? error.message : "SUPPORT_UNAVAILABLE" }); }
    finally { if (this._supportRun === run) this._supportRun = null; }
  },
});

function privacyRow(row) {
  const labels = { propagation_pending: '传播处理中', review_pending: '待复核', awaiting_second_review: '待第二人复核', escalated: '已升级处理', completed: '已完成', denied: '已拒绝' };
  return { requestId: row.requestId, requestType: row.requestType, status: row.status, statusText: labels[row.status],
    dueAt: row.dueAt, progress: row.progress, review: row.review };
}
