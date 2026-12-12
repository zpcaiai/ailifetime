const api = require("../../services/api");
const session = require("../../services/session");
const policy = require("../../services/policy");
const consentPolicy = require("../../policies/age-transformation");
const purchases = require("../../services/photo-purchases");
const LIFESPAN_AGES = Array.from({ length: 21 }, (_, index) => index * 5);

Page({
  data: { subjectMode: "single", playMode: "lifespan", albumCount:21,imageQuality:"hd",ageStep:5,imageSize:2048,targetAge: "30", partnerParticipantId: "", partnerCurrentAge: "", assetId: "", participantId: "", currentAge: "", ages: LIFESPAN_AGES.join(","), templateId: "timeline-classic-v1", consentAccepted: false, busy: false, error: "", priceLifespan: purchases.money(purchases.PRICES["lifespan-21"]), priceAge: purchases.money(purchases.PRICES["selected-age"]) },
  active: true,
  epoch: 0,
  assetOwner: null,
  generationRun: null,
  submission: null,
  onShow() { this.active = true; if (this.assetOwner && !this.ownerCurrent(this.assetOwner)) this.clearOwner(); },
  onHide() { this.active = false; this.epoch++; },
  onUnload() { this.onHide(); this.clearOwner(); },
  ownerCurrent(owner) {
    const now = session.get();
    return Boolean(now && owner && now === owner && now.actorId === owner.actorId && now.tenantId === owner.tenantId && now.accessToken === owner.accessToken);
  },
  clearOwner() {
    this.epoch++; this.assetOwner = null; this.submission = null; this.generationRun = null;
    this.setData({ assetId: "", participantId: "", partnerParticipantId: "", currentAge: "", partnerCurrentAge: "", consentAccepted: false, busy: false, error: "登录状态已变化，请重新选择照片并确认授权。" });
  },
  onLoad(options) {
    if (!session.get()) { wx.navigateTo({ url: "/pages/auth/index" }); return; }
    if (typeof options.assetId !== "string" || !/^[A-Za-z0-9._:-]{1,128}$/.test(options.assetId)) { this.setData({ error: "ASSET_ID_INVALID" }); return; }
    const current = session.get();
    this.assetOwner = current;
    this.setData({ assetId: options.assetId, participantId: current ? current.actorId : "" });
  },
  subjectChanged(event) { this.setData({ subjectMode: event.currentTarget.dataset.value, consentAccepted: false }); },
  playChanged(event) { this.setData({ playMode: event.currentTarget.dataset.value }); },
  setAlbum(count,quality) {
    if (this.data.busy || !this.active) return;
    if (this.assetOwner && !this.ownerCurrent(this.assetOwner)) { this.clearOwner(); return; }
    try {
      const tier=purchases.album(count,quality),ageStep=count===11?10:5;
      this.setData({albumCount:tier.count,imageQuality:tier.quality,imageSize:tier.size,ageStep,ages:Array.from({length:count},(_,i)=>i*ageStep).join(","),priceLifespan:purchases.money(tier.amountMinor),error:""});
    } catch { this.setData({error:"PHOTO_PURCHASE_INVALID"}); }
  },
  albumCountChanged(event) { this.setAlbum(Number(event.currentTarget.dataset.value),this.data.imageQuality); },
  imageQualityChanged(event) { this.setAlbum(this.data.albumCount,event.currentTarget.dataset.value); },
  targetAgeChanged(event) { this.setData({ targetAge: event.detail.value }); },
  partnerChanged(event) { this.setData({ partnerParticipantId: event.detail.value.trim() }); },
  partnerAgeChanged(event) { this.setData({ partnerCurrentAge: event.detail.value }); },
  onShareAppMessage() {
    if (this.assetOwner && !this.ownerCurrent(this.assetOwner)) { this.clearOwner(); return { title: "人生时光机", path: "/pages/home/index" }; }
    const valid = value => typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value);
    if (this.data.subjectMode !== "couple" || !valid(this.data.assetId) || !valid(this.data.partnerParticipantId) || this.data.partnerParticipantId === this.data.participantId) return { title: "人生时光机", path: "/pages/home/index" };
    return { title: "邀请你确认这张合照的年龄创作授权", path: `/pages/privacy/index?assetId=${encodeURIComponent(this.data.assetId)}&participantId=${encodeURIComponent(this.data.partnerParticipantId)}` };
  },
  participantChanged(event) { this.setData({ participantId: event.detail.value.trim() }); },
  agesChanged(event) { this.setData({ ages: event.detail.value }); },
  currentAgeChanged(event) { this.setData({ currentAge: event.detail.value }); },
  templateChanged(event) { this.setData({ templateId: event.detail.value.trim() }); },
  consentChanged(event) { this.setData({ consentAccepted: event.detail.value.includes("accepted") }); },
  async generate() {
    if (this.data.busy || !this.active) return;
    if (this.assetOwner && !this.ownerCurrent(this.assetOwner)) { this.clearOwner(); return; }
    const participantId = this.data.participantId;
    const assetId = this.data.assetId;
    const templateId = this.data.templateId;
    const couple = this.data.subjectMode === "couple";
    const singleAge = this.data.playMode === "age";
    const albumCount = this.data.albumCount, imageQuality = this.data.imageQuality;
    const participantIds = couple ? [participantId, this.data.partnerParticipantId] : [participantId];
    const partnerAgeText = String(this.data.partnerCurrentAge).trim();
    const participantAges = couple ? [Number(this.data.currentAge), Number(partnerAgeText)] : undefined;
    const ageTokens = (singleAge ? String(this.data.targetAge) : this.data.ages).split(",").map((value) => value.trim());
    const targetAges = ageTokens.map(Number);
    const currentAgeText = String(this.data.currentAge).trim();
    const currentAge = Number(currentAgeText);
    if (!this.data.consentAccepted || !/^[A-Za-z0-9._:-]{1,128}$/.test(assetId) || !/^[A-Za-z0-9._:-]{1,128}$/.test(participantId) ||
        currentAgeText === "" || !Number.isInteger(currentAge) || currentAge < 0 || currentAge > 100 ||
        !["single", "couple"].includes(this.data.subjectMode) || !["lifespan", "age"].includes(this.data.playMode) ||
        (couple && (!/^[A-Za-z0-9._:-]{1,128}$/.test(participantIds[1]) || participantIds[1] === participantId || partnerAgeText === "" || !Number.isInteger(participantAges[1]) || participantAges[1] < 0 || participantAges[1] > 100)) ||
        (singleAge && targetAges.length !== 1) || ageTokens.some((value) => value === "") || targetAges.length < 1 || targetAges.some((age) => !Number.isInteger(age) || age < 0 || age > 100) || new Set(targetAges).size !== targetAges.length) {
      this.setData({ error: "PARTICIPANT_OR_AGES_INVALID" }); return;
    }
    if (!singleAge && (![11,21].includes(albumCount) || !["standard","hd"].includes(imageQuality) || targetAges.length !== albumCount || targetAges.some((age,i) => age !== i*(albumCount===11?10:5)))) { this.setData({error: "PARTICIPANT_OR_AGES_INVALID"}); return; }
    const fingerprint = JSON.stringify({ assetId, participantIds, templateId, targetAges, currentAge, participantAges, subjectMode: this.data.subjectMode, playMode: this.data.playMode,albumCount:singleAge?undefined:albumCount,imageQuality:singleAge?undefined:imageQuality });
    if (this.submission && this.submission.fingerprint !== fingerprint && this.submission.effectUncertain) {
      this.setData({ error: "GENERATION_RECONCILIATION_REQUIRED" }); return;
    }
    let submission = this.submission;
    const initial = session.get();
    if (!initial) { this.clearOwner(); return; }
    const owner = this.assetOwner || initial;
    this.assetOwner = owner;
    const epoch = ++this.epoch, run = {};
    const isCurrent = () => this.active && epoch === this.epoch && this.ownerCurrent(owner) && this.data.consentAccepted;
    const check = () => { if (!isCurrent()) throw new Error("GENERATION_OPERATION_CANCELLED"); };
    if (submission?.fingerprint === fingerprint && submission.commandId) { wx.redirectTo({ url: `/pages/job/index?commandId=${encodeURIComponent(submission.commandId)}` }); return; }
    this.generationRun = run;
    this.setData({ busy: true, error: "" });
    try {
      const activeSession = session.requireSession();
      policy.requireCapabilities(["B07", "B08", "B14"], activeSession.roles);
      const grantorCapacity = participantId === activeSession.actorId ? "self" : "guardian";
      if (grantorCapacity === "guardian" && !activeSession.roles.includes("guardian")) {
        throw new Error("DURABLE_GUARDIAN_AUTHORITY_REQUIRED");
      }
      if (!submission || submission.fingerprint !== fingerprint) {
        const [consentId, intakeId, draftId, jobId, seed] = await Promise.all(
          ["age-consent", "wechat-intake", "wechat-draft", "wechat-job", "seed"].map(prefix => api.idempotencyKey(prefix, { native: true })));
        check();
        submission = { fingerprint, consentId, intakeId, draftId, jobId, seed, effectUncertain: false, commandId: "" };
        this.submission = submission;
      }
      const { consentId, intakeId, draftId, jobId } = submission;
      await api.requestForPurpose("/v1/commands", "age_transformation", {
        data: {
          command: "consent.grant",
          input: {
            id: consentId,
            participantId,
            grantorCapacity,
            purpose: "age_transformation",
            scope: { resource: `media.asset:${assetId}`, actions: ["ingest", "transform"] },
            policyVersion: consentPolicy.version,
          },
        },
        headers: { "Idempotency-Key": consentId },
      });
      check();
      const intake = await api.requestForPurpose("/v1/capabilities/B07", "age_transformation", {
        data: { assetId, participantIds },
        headers: { "Idempotency-Key": intakeId },
      });
      check();
      if (!intake || !intake.data || intake.data.state !== "persisted") throw new Error("MEDIA_INTAKE_NOT_ACCEPTED");
      await api.requestForPurpose("/v1/capabilities/B08", "age_transformation", {
        data: { draftId, sourceAssetId: assetId, templateId, participantIds, targetAges, composition: { sourceAssetIds: [assetId], layout: "timeline" }, illustrativeLabel: true },
        headers: { "Idempotency-Key": draftId },
      });
      check();
      submission.effectUncertain = true;
      const generation = { sourceAssetId: assetId, templateId, participantIds, targetAges, currentAge,
          ...(participantAges ? { participantAges } : {}),
          timelineProfile: singleAge ? couple ? "single-age-couple-v1" : "single-age-v1" : `lifespan-${albumCount}${couple?"-couple":""}-v1`,
          ...(singleAge?{}:{imageQuality}),
          seed: submission.seed, promptPolicyVersion: "age-policy-v1", illustrativeLabel: true };
      const quote = submission.purchaseId ? await purchases.get(submission.purchaseId) : await purchases.create({ sku: singleAge ? "selected-age" : purchases.album(albumCount,imageQuality).sku, generation }, jobId);
      submission.purchaseId = quote.purchaseId;
      check();
      const result = await purchases.execute(quote, { isCurrent });
      const commandId = result && result.commandId;
      if (typeof commandId !== "string") throw new Error("GENERATION_COMMAND_INVALID");
      submission.commandId = commandId;
      submission.effectUncertain = false;
      check();
      wx.redirectTo({ url: `/pages/job/index?commandId=${encodeURIComponent(commandId)}` });
    } catch (error) {
      if (error.message === "PAYMENT_USER_CANCELLED") submission.effectUncertain = false;
      if (isCurrent()) this.setData({ error: /^SECURE_RANDOM_(UNAVAILABLE|FAILED|INVALID|TIMEOUT)$/.test(error.message || "")
        ? "无法安全准备创作请求，请稍后重试。"
        : /^(PHOTO_|PAYMENT_|EXTERNAL_ADAPTER_UNAVAILABLE|DEPENDENCY_UNAVAILABLE)/.test(error.message || "") ? purchases.errorText(error) : error instanceof Error ? error.message : "GENERATION_SUBMIT_FAILED" });
    } finally {
      if (this.generationRun === run) {
        this.generationRun = null;
        if (!this.ownerCurrent(owner)) this.clearOwner();
        else this.setData({ busy: false });
      }
    }
  },
});
