const session = require("./services/session");
const commerce = require("./services/commerce");
const privacy = require("./services/privacy");
const media = require("./services/timeline-media");

App({
  globalData: { session: null, policy: null, privacyRequest: null },

  onLaunch() {
    session.clear();
    commerce.clear();
    privacy.install();
    this.globalData.policy = null;
    this.reconcilePrivateMedia();
  },

  onHide() {
    session.clearPrivateUrls();
    commerce.clear();
    privacy.clear();
    this.reconcilePrivateMedia();
  },

  reconcilePrivateMedia() {
    const cleanup = media.clearAll();
    this._privateCleanupTask = cleanup;
    const reportFailure = () => console.error(JSON.stringify({ event: "client.private_cleanup_failed", name: "TIMELINE_PRIVATE_CLEANUP_FAILED" }));
    cleanup.then(clean => { if (!clean) reportFailure(); }, reportFailure);
  },

  onError(error) {
    const name = typeof error === "string" ? error.split(":", 1)[0] : "MiniProgramError";
    console.error(JSON.stringify({ event: "client.error", name }));
  },
});
