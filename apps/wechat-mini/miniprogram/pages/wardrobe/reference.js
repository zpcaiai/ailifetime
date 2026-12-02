const api = require("../../services/api");
const session = require("../../services/session");
const privacy = require("../../services/privacy");
const upload = require("../../services/upload");
const consentPolicy = require("../../policies/wardrobe");
const { createSha256 } = require("../../services/sha256");
const templateLimit = 8 * 1024 * 1024;
const validId = value => typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value);
const codeOf = error => error && typeof error.message === "string" ? error.message : "";

function canCompose(actor) {
  return actor?.roles?.some(role => ["platform_admin", "service_account", "studio_operator"].includes(role)) === true;
}

function localTemplatePath(actor) {
  if (!actor?.tenantId || !actor.actorId || !wx.env?.USER_DATA_PATH) return "";
  const owner = JSON.stringify([actor.tenantId, actor.actorId]);
  const hash = createSha256();
  hash.update(Uint8Array.from(owner, character => character.charCodeAt(0)));
  return `${wx.env.USER_DATA_PATH}/wardrobe-template-${hash.digestHex()}.image`;
}

function selectTemplatePhoto() {
  return new Promise((resolve, reject) => wx.chooseMedia({
    count: 1, mediaType: ["image"], sourceType: ["album"], sizeType: ["compressed"],
    success: result => resolve(result.tempFiles?.[0]),
    fail: error => /\bcancel\b/i.test(error?.errMsg || "") ? resolve(null) : reject(error),
  }));
}

module.exports = {
  templateSelection: null,
  customIntent: null,
  restoreCustomTemplate(actor) {
    const custom = this.customIntent;
    if (custom?.owner === localTemplatePath(actor) && custom.commandId && !this.data.commandId) {
      this.setData({ commandId: custom.commandId });
    }
  },
  clearCustomTemplate() {
    this.templateSelection = null;
    this.setData({ customTemplatePath: "", choosingTemplate: false, customOperator: false, templateError: "" });
  },
  loadCustomTemplate(actor) {
    const path = localTemplatePath(actor);
    this.setData({ customOperator: canCompose(actor),
      customPending: Boolean(this.customIntent?.uncertain && this.customIntent.owner === path) });
    if (path) {
      try {
        wx.getFileSystemManager().accessSync(path);
        this.setData({ customTemplatePath: path });
        return;
      } catch {}
    }
    this.setData({ customTemplatePath: "" });
  },
  async chooseCustomTemplate() {
    if (!this.active || !this.data.context || this.data.busy || this.templateSelection || this.data.customPending) return;
    const destination = localTemplatePath(session.get());
    if (!destination) return;
    const selection = {};
    this.templateSelection = selection;
    const isCurrent = () => this.active && this.templateSelection === selection && localTemplatePath(session.get()) === destination;
    this.setData({ choosingTemplate: true, templateError: "" });
    try {
      await privacy.requireAuthorization();
      if (!isCurrent()) return;
      const file = await selectTemplatePhoto();
      if (!file || !isCurrent()) return;
      if (typeof file.tempFilePath !== "string" || !file.tempFilePath ||
          !Number.isSafeInteger(file.size) || file.size < 1 || file.size > templateLimit) throw new Error("WARDROBE_TEMPLATE_INVALID");
      const info = await new Promise((resolve, reject) => wx.getImageInfo({ src: file.tempFilePath, success: resolve, fail: reject }));
      if (!isCurrent()) return;
      if (!["jpeg", "jpg", "png"].includes(String(info.type).toLowerCase()) ||
          !Number.isSafeInteger(info.width) || info.width < 1 || !Number.isSafeInteger(info.height) || info.height < 1) throw new Error("WARDROBE_TEMPLATE_INVALID");

      // Stage a complete copy before replacing the prior reference.
      const fs = wx.getFileSystemManager();
      const staged = `${destination}.${api.idempotencyKey("preview")}.tmp`;
      try {
        fs.copyFileSync(file.tempFilePath, staged);
        fs.renameSync(staged, destination);
      } catch (error) {
        try { fs.unlinkSync(staged); } catch {}
        throw error;
      }
      this.setData({ customTemplatePath: "" }, () => {
        if (this.active && localTemplatePath(session.get()) === destination) this.loadCustomTemplate(session.get());
      });
    } catch (error) {
      if (isCurrent()) this.setData({ templateError: error?.message === "WARDROBE_TEMPLATE_INVALID" ? "请选择 8 MiB 以内的 JPEG 或 PNG 图片。" : "未能保存参考图，请确认相册授权或设备存储空间后重试。" });
    } finally {
      if (this.templateSelection === selection) {
        this.templateSelection = null;
        this.setData({ choosingTemplate: false });
      }
    }
  },
  async submitCustomTemplate() {
    const actor = session.get(), owner = localTemplatePath(actor);
    const { rootId, targetAge, context, sourcePath, customTemplatePath, people, accepted, commandId, purchaseId } = this.data;
    if (!this.active || this.data.busy || this.templateSelection || !canCompose(actor) ||
        !context || !sourcePath || !owner || owner !== customTemplatePath || commandId || purchaseId) return;
    const self = people.find(person => person.participantId === actor.actorId);
    if (!accepted || !self || people.some(person => !person.authorized && person.participantId !== actor.actorId)) {
      this.setData({ templateError: "请先确认换装授权，并等待其他出镜人确认。" });
      return;
    }
    this.stop();
    const epoch = ++this.epoch;
    const isCurrent = () => this.active && epoch === this.epoch && localTemplatePath(session.get()) === owner;
    this.setData({ busy: true, templateError: "", error: "", message: "" });
    let intent, alreadyUncertain = false;
    try {
      const file = await upload.preflight(customTemplatePath, "wardrobe-template");
      if (!isCurrent()) return;
      const fingerprint = JSON.stringify([rootId, targetAge, context.sourceNode.asset.sha256, file.digest]);
      const prior = this.customIntent?.owner === owner ? this.customIntent : null;
      if (prior?.uncertain && prior.fingerprint !== fingerprint) throw new Error("WARDROBE_CUSTOM_RECONCILE");
      intent = prior?.fingerprint === fingerprint ? prior : {
        owner, fingerprint, key: api.idempotencyKey("wardrobe-custom"),
        consentKey: api.idempotencyKey("wardrobe-consent"), uploadKey: api.idempotencyKey("wardrobe-upload"),
      };
      this.customIntent = intent;
      alreadyUncertain = Boolean(intent.uncertain);
      if (!self.authorized) await api.requestForPurpose("/v1/commands", "age_transformation", {
        data: { command: "consent.grant", input: { id: intent.consentKey, participantId: actor.actorId,
          grantorCapacity: "self", purpose: "age_transformation", scope: { resource: `media.asset:${context.sourceAssetId}`, actions: ["wardrobe"] },
          policyVersion: consentPolicy.version } },
        headers: { "Idempotency-Key": intent.consentKey },
      });
      if (!isCurrent()) return;
      if (!intent.assetId) {
        intent.uploadKey ||= api.idempotencyKey("wardrobe-upload");
        const asset = await upload.resumableUpload(file, () => {}, { get cancelled() { return !isCurrent(); } }, intent.uploadKey);
        if (asset?.state !== "available" || !validId(asset.assetId)) throw new Error("WARDROBE_TEMPLATE_UPLOAD_INVALID");
        intent.assetId = asset.assetId;
      }
      if (!isCurrent()) return;
      intent.uncertain = true;
      this.setData({ customPending: true });
      const response = await api.requestForPurpose(`/v1/timelines/${encodeURIComponent(rootId)}/nodes/${targetAge}/wardrobe`, "age_transformation", {
        data: { templateAssetId: intent.assetId }, headers: { "Idempotency-Key": intent.key },
      });
      if (!validId(response?.data?.commandId)) throw new Error("WARDROBE_COMMAND_INVALID");
      intent.commandId = response.data.commandId;
      intent.uncertain = false;
      if (!isCurrent()) return;
      this.setData({ commandId: intent.commandId, customPending: false, busy: false, message: "合成已提交，可在相册中查看进度。" });
      await this.refresh();
    } catch (error) {
      const code = codeOf(error);
      if (intent && code === "UPLOAD_CANCELLED") intent.uploadKey = "";
      if (intent && !alreadyUncertain && ["CONSENT_REQUIRED", "VALIDATION_FAILED", "AUTH_FORBIDDEN", "RESOURCE_NOT_FOUND"].includes(code)) {
        intent.uncertain = false;
        if (code === "RESOURCE_NOT_FOUND") { intent.assetId = ""; intent.uploadKey = ""; }
      }
      if (isCurrent()) this.setData({ customPending: Boolean(this.customIntent?.uncertain), templateError:
        /MEDIA_SIZE|MEDIA_RESOLUTION|JPEG/.test(code) ? "合成模板需为不超过 4 MiB、宽高至少 512 像素的 JPEG。" :
          code === "SAFETY_REJECTED" ? "请使用无可识别人脸的服装图片。" :
          this.customIntent?.uncertain ? "提交结果待核对，请用同一模板重试。" :
          code === "CONSENT_REQUIRED" ? "请等待所有出镜人确认换装授权。" : "暂时无法提交自定义合成，请稍后重试。" });
    } finally {
      if (isCurrent()) this.setData({ busy: false });
    }
  },
  deleteCustomTemplate() {
    if (!this.active || this.data.busy || this.templateSelection || this.data.customPending) return;
    const path = localTemplatePath(session.get());
    if (!path || this.data.customTemplatePath !== path) return;
    try {
      wx.getFileSystemManager().unlinkSync(path);
      this.setData({ customTemplatePath: "", templateError: "" });
    } catch {
      this.setData({ templateError: "未能删除参考图，请重试。" });
    }
  },
};
