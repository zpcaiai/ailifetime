const messaging = require("../../services/messaging");
const session = require("../../services/session");

Page({
  data: { offer: null, stateText: "", busy: false, error: "" },
  active: false, epoch: 0, owner: null, operationRun: null,
  onShow() {
    const value = session.get();
    if (!value) { this.clear(); wx.navigateTo({ url: "/pages/auth/index" }); return; }
    if (this.owner && !this.sameOwner(this.owner)) this.clear();
    this.owner = {actorId: value.actorId, tenantId: value.tenantId, accessToken: value.accessToken}; this.active = true;
  },
  onHide() { this.clear(); },
  onUnload() { this.clear(); },
  clear() { this.active = false; this.epoch++; this.operationRun = null; this.owner = null; this.setData({offer: null, stateText: "", busy: false, error: ""}); },
  sameOwner(owner) {
    const now = session.get();
    return Boolean(now && owner && now.actorId === owner.actorId && now.tenantId === owner.tenantId && now.accessToken === owner.accessToken);
  },
  async run(operation, failure) {
    if (!this.active || this.data.busy) return;
    if (!this.sameOwner(this.owner)) { this.clear(); return; }
    const owner = this.owner, epoch = ++this.epoch, run = {};
    this.operationRun = run; this.setData({busy: true, error: ""});
    const isCurrent = () => this.active && this.epoch === epoch && this.operationRun === run && this.sameOwner(owner);
    try { const result = await operation({isCurrent}); if (isCurrent()) this.setData(result); }
    catch (error) { if (isCurrent()) this.setData({error: error instanceof Error ? error.message : failure}); }
    finally {
      if (this.operationRun === run) {
        this.operationRun = null;
        if (!this.sameOwner(owner)) this.clear(); else this.setData({busy: false});
      }
    }
  },
  async loadOffer() {
    return this.run(async options => ({offer: await messaging.loadSubscriptionOffer(options), stateText: "可选择一次性订阅通知"}), "SUBSCRIPTION_OFFER_FAILED");
  },
  async subscribe() {
    if (!this.data.offer || this.data.busy) return;
    const offer = this.data.offer;
    return this.run(async options => { const result = await messaging.requestSubscriptions(offer, options);
      return {stateText: result.state === "server_recorded" ? "订阅选择已由服务端记录" : "未授权订阅消息"}; }, "SUBSCRIPTION_FAILED");
  },
  async customerService() {
    return this.run(async options => { const result = await messaging.openCustomerService(options);
      return {stateText: `微信客服已打开，工单 ${result.ticketId}`}; }, "CUSTOMER_SERVICE_FAILED");
  },
});
