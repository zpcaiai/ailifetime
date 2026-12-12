let pendingResolver = null;
let authorized = false;
let activeAuthorization = null;
let pendingRequestId = null;
let requestSequence = 0;

function install() {
  if (typeof wx.onNeedPrivacyAuthorization !== "function") throw new Error("PRIVACY_API_UNAVAILABLE");
  wx.onNeedPrivacyAuthorization((resolve, eventInfo) => {
    const previous = pendingResolver;
    pendingResolver = resolve;
    pendingRequestId = ++requestSequence;
    const requestId = pendingRequestId, attempt = activeAuthorization;
    if (attempt) attempt.requestId = requestId;
    const ownsRequest = () => pendingResolver === resolve && pendingRequestId === requestId;
    authorized = false;
    const application = getApp();
    application.globalData.privacyRequest = { requestId: pendingRequestId, referrer: eventInfo && typeof eventInfo.referrer === "string" ? eventInfo.referrer : "private-api" };
    if (previous) previous({ event: "disagree" });
    if (!ownsRequest()) return;
    resolve({ event: "exposureAuthorization" });
    if (!ownsRequest()) return;
    let navigationSettled = false;
    const navigationFailed = () => {
      if (navigationSettled) return;
      navigationSettled = true;
      if (!ownsRequest()) return;
      pendingResolver = null; pendingRequestId = null;
      application.globalData.privacyRequest = null;
      if (activeAuthorization === attempt) {
        authorized = false;
        if (attempt) attempt.cancel("PRIVACY_AUTHORIZATION_FAILED");
      }
      resolve({ event: "disagree" });
    };
    try {
      wx.navigateTo({ url: "/pages/privacy/index", success: () => { navigationSettled = true; }, fail: navigationFailed });
    } catch { navigationFailed(); }
  });
}

function requireAuthorization() {
  if (typeof wx.requirePrivacyAuthorize !== "function") return Promise.reject(new Error("PRIVACY_API_UNAVAILABLE"));
  return new Promise((resolve, reject) => {
    let settled = false;
    const settle = error => {
      if (settled) return;
      settled = true;
      if (activeAuthorization === attempt) { activeAuthorization = null; authorized = error === undefined; }
      const resolver = error !== undefined && pendingRequestId === attempt.requestId ? pendingResolver : null;
      if (resolver) {
        pendingResolver = null; pendingRequestId = null;
        getApp().globalData.privacyRequest = null;
      }
      if (error === undefined) resolve(); else reject(error);
      if (resolver) {
        try { resolver({ event: "disagree" }); }
        catch (cause) { error.cause = { authorization: error.cause, resolver: cause }; }
      }
    };
    const attempt = { requestId: null, cancel: code => settle(new Error(code)) };
    const previous = activeAuthorization;
    activeAuthorization = attempt;
    authorized = false;
    if (previous) previous.cancel("PRIVACY_AUTHORIZATION_CANCELLED");
    if (activeAuthorization !== attempt) { attempt.cancel("PRIVACY_AUTHORIZATION_CANCELLED"); return; }
    try {
      wx.requirePrivacyAuthorize({
        success: () => {
          if (activeAuthorization !== attempt) { attempt.cancel("PRIVACY_AUTHORIZATION_CANCELLED"); return; }
          settle();
        },
        fail: () => settle(new Error("PRIVACY_AUTHORIZATION_DENIED")),
      });
    } catch (cause) { settle(new Error("PRIVACY_AUTHORIZATION_FAILED", { cause })); }
  });
}

function decide(agree, buttonId, requestId) {
  if (typeof agree !== "boolean" || pendingResolver === null ||
      (requestId !== undefined && requestId !== pendingRequestId)) throw new Error("PRIVACY_DECISION_NOT_PENDING");
  if (agree && buttonId !== undefined && (typeof buttonId !== "string" || !/^[A-Za-z][A-Za-z0-9_-]{0,127}$/.test(buttonId))) {
    throw new Error("PRIVACY_BUTTON_ID_INVALID");
  }
  const resolver = pendingResolver;
  pendingResolver = null;
  pendingRequestId = null;
  authorized = agree;
  getApp().globalData.privacyRequest = null;
  if (!agree && activeAuthorization) activeAuthorization.cancel("PRIVACY_AUTHORIZATION_DENIED");
  resolver(agree && buttonId !== undefined ? { event: "agree", buttonId } : { event: agree ? "agree" : "disagree" });
}
function clear() {
  const resolver = pendingResolver, attempt = activeAuthorization;
  pendingResolver = null; pendingRequestId = null; activeAuthorization = null; authorized = false;
  try { getApp().globalData.privacyRequest = null; } catch {}
  if (attempt) attempt.cancel("PRIVACY_AUTHORIZATION_CANCELLED");
  if (resolver) resolver({ event: "disagree" });
}
function isAuthorized() { return authorized; }

module.exports = { install, requireAuthorization, decide, clear, isAuthorized };
