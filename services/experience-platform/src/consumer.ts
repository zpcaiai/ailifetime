import { randomBytes } from "node:crypto";
import { clone, digest, ExperienceError, required, utc, unique } from "./common.js";

export type AcquisitionExperience = "future_at_80" | "family_ages_together" | "letter_to_future_self";
export interface GuestSession {
  readonly id: string;
  readonly experience: AcquisitionExperience;
  readonly createdAt: string;
  readonly expiresAt: string;
  readonly accessibilityMode: "standard" | "large_text" | "screen_reader" | "reduced_motion" | "low_bandwidth";
  readonly attribution: Readonly<{ source: string; creative: string; partner?: string; referralCode?: string; experiment: string }>;
  readonly disclosureAcceptedAt?: string;
  readonly upgradedAccountId?: string;
}

export interface FunnelEvent { readonly eventId: string; readonly sessionId: string; readonly name: string; readonly occurredAt: string; readonly properties: Readonly<Record<string, string | number | boolean>>; }

export class GuestJourneyService {
  readonly #sessions = new Map<string, GuestSession>();
  readonly #events = new Map<string, FunnelEvent>();
  readonly #merges = new Map<string, string>();
  constructor(readonly now:()=>Date=()=>new Date()){}

  create(input:{readonly id:string;readonly experience:AcquisitionExperience;readonly accessibilityMode:GuestSession["accessibilityMode"];readonly attribution:GuestSession["attribution"]}):GuestSession{
    required(input.id,"guest session id"); required(input.attribution.source,"source"); required(input.attribution.creative,"creative"); required(input.attribution.experiment,"experiment");
    if(this.#sessions.has(input.id))throw new ExperienceError("CONFLICT","guest session already exists");
    const createdAt=this.now().toISOString();const expiresAt=new Date(this.now().getTime()+24*3600_000).toISOString();
    const session=Object.freeze({...clone(input),createdAt,expiresAt});this.#sessions.set(input.id,session);return session;
  }
  acceptDisclosure(sessionId:string):GuestSession{
    const session=this.#session(sessionId);if(Date.parse(session.expiresAt)<=this.now().getTime())throw new ExperienceError("POLICY_BLOCKED","guest session expired");
    const next=Object.freeze({...session,disclosureAcceptedAt:this.now().toISOString()});this.#sessions.set(sessionId,next);return next;
  }
  assertUploadAllowed(sessionId:string):void{const session=this.#session(sessionId);if(session.disclosureAcceptedAt===undefined)throw new ExperienceError("CONSENT_REQUIRED","upload requires illustrative-AI, participant authorization, retention, price, and refund disclosure acceptance");}
  requireAccount(sessionId:string,action:"cross_device_save"|"payment"|"family_collaboration"):void{const session=this.#session(sessionId);if(session.upgradedAccountId===undefined)throw new ExperienceError("AUTHORIZATION_DENIED",`${action} requires an upgraded account`);}
  upgrade(sessionId:string,accountId:string,idempotencyKey:string):GuestSession{
    const session=this.#session(sessionId);required(accountId,"accountId");required(idempotencyKey,"idempotencyKey");const key=`${sessionId}:${idempotencyKey}`;const prior=this.#merges.get(key);if(prior!==undefined&&prior!==accountId)throw new ExperienceError("CONFLICT","guest merge idempotency key was reused");if(session.upgradedAccountId!==undefined&&session.upgradedAccountId!==accountId)throw new ExperienceError("CONFLICT","guest session was already merged to another account");
    this.#merges.set(key,accountId);const next=Object.freeze({...session,upgradedAccountId:accountId});this.#sessions.set(sessionId,next);return next;
  }
  record(event:FunnelEvent):boolean{
    required(event.eventId,"eventId");this.#session(event.sessionId);utc(event.occurredAt,"funnel occurredAt");
    if(Object.keys(event.properties).some((key)=>/photo|media|face|biometric|birthday|health|income/i.test(key)))throw new ExperienceError("POLICY_BLOCKED","funnel events cannot contain raw media or unnecessary sensitive profiles");
    const prior=this.#events.get(event.eventId);if(prior!==undefined){if(digest(prior)!==digest(event))throw new ExperienceError("CONFLICT","funnel event id was reused");return false;}this.#events.set(event.eventId,Object.freeze(clone(event)));return true;
  }
  #session(id:string):GuestSession{const value=this.#sessions.get(id);if(value===undefined)throw new ExperienceError("NOT_FOUND","guest session does not exist");return value;}
}

export interface PhotoInspection {
  readonly mime:string;readonly magicMime:string;readonly bytes:number;readonly width:number;readonly height:number;readonly virusClean:boolean;readonly faceCount:number;readonly occlusion:number;readonly angle:number;readonly lighting:number;readonly motionBlur:number;readonly crop:number;readonly duplicateOf?:string;readonly inspectorVersion:string;
}
export interface PhotoInspector { inspect(bytes:Uint8Array):Promise<PhotoInspection>; }
export interface ParticipantDeclaration {readonly participantId:string;readonly authorizationId:string;readonly relationship:"self"|"guardian"|"authorized_agent";}
export interface IntakeResult {readonly assetId:string;readonly inspection:PhotoInspection;readonly quality:Readonly<Record<"resolution"|"occlusion"|"angle"|"lighting"|"motion_blur"|"crop",number>>;readonly suggestions:readonly string[];readonly modelVersion:string;readonly override?:Readonly<{actorId:string;reason:string}>;}
export class PhotoIntakeService{
  constructor(readonly inspector:PhotoInspector){}
  async intake(input:{readonly assetId:string;readonly bytes:Uint8Array;readonly participants:readonly ParticipantDeclaration[];readonly authorizationIds:readonly string[];readonly maxBytes:number;readonly modelVersion:string;readonly override?:{readonly actorId:string;readonly reason:string}}):Promise<IntakeResult>{
    required(input.assetId,"asset id");required(input.modelVersion,"quality model version");if(input.bytes.byteLength===0||input.bytes.byteLength>input.maxBytes)throw new ExperienceError("VALIDATION_FAILED","photo size is outside the accepted boundary");unique(input.participants.map((participant)=>participant.participantId),"participants");unique(input.authorizationIds,"authorization ids");
    if(input.participants.length!==input.authorizationIds.length||input.participants.some((participant)=>!input.authorizationIds.includes(participant.authorizationId)))throw new ExperienceError("CONSENT_REQUIRED","every detected participant requires a matching purpose-specific authorization");
    const inspection=await this.inspector.inspect(input.bytes);if(inspection.mime!==inspection.magicMime||!new Set(["image/jpeg","image/png","image/heic"]).has(inspection.mime)||!inspection.virusClean||inspection.bytes!==input.bytes.byteLength||inspection.width<256||inspection.height<256)throw new ExperienceError("POLICY_BLOCKED","photo MIME, magic, virus, size, or dimensions failed intake");if(inspection.faceCount!==input.participants.length)throw new ExperienceError("CONSENT_REQUIRED","detected face count does not match participant declarations");
    const quality=Object.freeze({resolution:Math.min(1,Math.min(inspection.width,inspection.height)/1024),occlusion:1-inspection.occlusion,angle:1-inspection.angle,lighting:inspection.lighting,motion_blur:1-inspection.motionBlur,crop:1-inspection.crop});const suggestions=[...(inspection.angle>.3?["retake_straight_on"]:[]),...(inspection.lighting<.6?["increase_even_lighting"]:[]),...(inspection.motionBlur>.25?["steady_camera"]:[]),...(inspection.crop>.2?["include_full_face"]:[])];
    if(Object.values(quality).some((score)=>score<.4)&&input.override===undefined)throw new ExperienceError("POLICY_BLOCKED","photo quality requires retake or an audited human override");if(input.override!==undefined){required(input.override.actorId,"override actor");required(input.override.reason,"override reason");}
    return Object.freeze({assetId:input.assetId,inspection:Object.freeze(clone(inspection)),quality,suggestions:Object.freeze(suggestions),modelVersion:input.modelVersion,...(input.override===undefined?{}:{override:Object.freeze(clone(input.override))})});
  }
}

export const DEFAULT_AGE_NODES=Object.freeze(Array.from({length:21},(_,index)=>index*5));
export const DEFAULT_B08_MILESTONE_NODES=Object.freeze([0,5,10,18,25,35,45,55,65,75,85,100]);

export interface ProviderRatioCapabilityProfile{
  readonly providerId:string;
  readonly supportedRatios:readonly string[];
  readonly capabilities:readonly string[];
  readonly supportedModes:readonly Composition["kind"][];
}

export const PROVIDER_RATIO_CAPABILITY_MATRIX:Readonly<Record<string,ProviderRatioCapabilityProfile>>=Object.freeze({
  "seedream-v4":Object.freeze({
    providerId:"seedream-v4",
    supportedRatios:Object.freeze(["1:1","4:5","3:4","9:16","16:9"]),
    capabilities:Object.freeze(["identity_anchor","multi_age_grid","card_layout","family_compositing"]),
    supportedModes:Object.freeze(["photo","grid","card","family_scene"] as const),
  }),
  "veo-timeline-v1":Object.freeze({
    providerId:"veo-timeline-v1",
    supportedRatios:Object.freeze(["9:16","16:9","1:1"]),
    capabilities:Object.freeze(["identity_anchor","keyframe_video","safe_fade"]),
    supportedModes:Object.freeze(["video","photo"] as const),
  }),
  "portrait-compact-v1":Object.freeze({
    providerId:"portrait-compact-v1",
    supportedRatios:Object.freeze(["1:1","4:5"]),
    capabilities:Object.freeze(["identity_anchor","card_layout"]),
    supportedModes:Object.freeze(["photo","card"] as const),
  }),
});

export interface AgeMilestoneScheme{
  readonly preset:"default_12_milestones"|"five_year_grid"|"custom";
  readonly currentAge:number;
  readonly anchorIncluded:true;
  readonly ageNodes:readonly number[];
}

export function buildAgeMilestoneScheme(input:{
  readonly currentAge:number;
  readonly preset?:"default_12_milestones"|"five_year_grid"|"custom";
  readonly customAges?:readonly number[];
}):AgeMilestoneScheme{
  if(!Number.isInteger(input.currentAge)||input.currentAge<0||input.currentAge>120){
    throw new ExperienceError("VALIDATION_FAILED","currentAge must be an integer between 0 and 120");
  }
  const preset=input.preset??(input.customAges!==undefined?"custom":"default_12_milestones");
  if(preset==="custom"){
    const ages=input.customAges;
    if(ages===undefined||ages.length===0){
      throw new ExperienceError("VALIDATION_FAILED","custom age scheme requires non-empty customAges");
    }
    if(
      !ages.includes(input.currentAge)||
      ages.some((age,index)=>!Number.isInteger(age)||age<0||age>120||(index>0&&age<=(ages[index-1]??-1)))
    ){
      throw new ExperienceError("VALIDATION_FAILED","custom age nodes must be strictly ascending integers in 0..120 and include currentAge continuity anchor");
    }
    return Object.freeze({
      preset:"custom",
      currentAge:input.currentAge,
      anchorIncluded:true,
      ageNodes:Object.freeze([...ages]),
    });
  }
  const base=preset==="five_year_grid"?DEFAULT_AGE_NODES:DEFAULT_B08_MILESTONE_NODES;
  const merged=Array.from(new Set([...base,input.currentAge])).sort((a,b)=>a-b);
  return Object.freeze({
    preset,
    currentAge:input.currentAge,
    anchorIncluded:true,
    ageNodes:Object.freeze(merged),
  });
}

export interface ExperienceTemplate{readonly id:string;readonly version:number;readonly participantRange:readonly[number,number];readonly ageRange:readonly[number,number];readonly outputRatios:readonly string[];readonly authorizationPurposes:readonly string[];readonly providerCapabilities:readonly string[];readonly costTier:"low"|"medium"|"high";readonly channelLicenses:readonly string[];readonly illustrativeCopy:string;}
export interface TemplateReview{readonly samplePassed:boolean;readonly copyrightPassed:boolean;readonly safetyPassed:boolean;readonly costPassed:boolean;readonly latencyPassed:boolean;readonly diversityPassed:boolean;readonly reviewerIds:readonly string[];}
export interface Composition{readonly id:string;readonly accountId:string;readonly version:number;readonly kind:"photo"|"video"|"grid"|"card"|"family_scene";readonly currentAge:number;readonly ageNodes:readonly number[];readonly templateId:string;readonly content:string;readonly savedAt:string;}

export interface CatalogTemplateInput extends ExperienceTemplate{
  readonly title:string;
  readonly providerId:string;
  readonly supportedModes:readonly Composition["kind"][];
  readonly minorSafe:boolean;
  readonly aiLabelRequired:boolean;
}

export interface CatalogTemplateReview extends TemplateReview{
  readonly ticketId:string;
  readonly reviewSummary:string;
}

export interface CatalogTemplateRecord extends CatalogTemplateInput{
  readonly status:"published"|"delisted";
  readonly defaultMinorVisibility:"private";
  readonly publishedAt:string;
  readonly reviewReceipt:Readonly<{
    samplePassed:true;
    copyrightPassed:true;
    safetyPassed:true;
    costPassed:true;
    latencyPassed:true;
    diversityPassed:true;
    reviewerIds:readonly string[];
    ticketId:string;
    reviewSummary:string;
  }>;
  readonly delistedAt?:string;
  readonly delistReason?:string;
  readonly delistedBy?:readonly string[];
}

export interface OrderPinnedTemplateSnapshot{
  readonly orderId:string;
  readonly accountId:string;
  readonly templateId:string;
  readonly templateVersion:number;
  readonly templateSha256:string;
  readonly pinnedAt:string;
  readonly snapshot:CatalogTemplateRecord;
}

export interface CompositionParticipantBinding{
  readonly participantId:string;
  readonly consentId:string;
  readonly authorizedPurposes:readonly string[];
  readonly isMinor:boolean;
  readonly relationshipRole?:"self"|"parent"|"child"|"partner"|"sibling"|"grandparent"|"relative";
}

export interface FictionalScenarioAnnotation{
  readonly category:"health"|"wealth"|"lifespan"|"career";
  readonly summary:string;
  readonly fictionalDisclosure:string;
  readonly isFictionalScenario:true;
}

export interface RichCompositionDraft{
  readonly id:string;
  readonly accountId:string;
  readonly version:number;
  readonly kind:Composition["kind"];
  readonly templateId:string;
  readonly templateVersion:number;
  readonly pinnedOrderId?:string;
  readonly providerId:string;
  readonly outputRatio:string;
  readonly currentAge:number;
  readonly ageNodes:readonly number[];
  readonly visualStyle:string;
  readonly relationshipScene:string;
  readonly layoutPreset:string;
  readonly content:string;
  readonly illustrativeDisclosure:string;
  readonly fictionalScenarios:readonly FictionalScenarioAnnotation[];
  readonly participants:readonly CompositionParticipantBinding[];
  readonly containsMinor:boolean;
  readonly visibility:"private"|"link"|"public";
  readonly aiLabelText:string;
  readonly savedAt:string;
}

export interface CompositionPreviewManifest{
  readonly draftId:string;
  readonly draftVersion:number;
  readonly accountId:string;
  readonly templateId:string;
  readonly templateVersion:number;
  readonly kind:Composition["kind"];
  readonly providerId:string;
  readonly outputRatio:string;
  readonly currentAge:number;
  readonly ageNodes:readonly number[];
  readonly participantCount:number;
  readonly consentIds:readonly string[];
  readonly visibility:"private"|"link"|"public";
  readonly aiLabelText:string;
  readonly illustrativeDisclosure:string;
  readonly fictionalScenarioBadges:readonly string[];
  readonly generatedAt:string;
  readonly manifestSha256:string;
}

const NEGATED_DISCLAIMER_CLAUSE_RE=/(?:不代表|不作|不做|并非|非真实|非职业|非健康|非财富|非寿命|not\s+a(?:\s+\w+){0,4}\s+(?:prediction|forecast|guarantee)|never\s+forecasts?)[^。.;!\n]*/giu;
const FACTUAL_OUTCOME_RE=/(?:will|guarantee|predict|forecast|certainly|预测|保证|注定|必然|真实寿命|真实财富|真实健康|真实职业).{0,24}(?:health|wealth|lifespan|longevity|career|income|disease|健康|财富|寿命|职业|收入|疾病)|(?:health|wealth|lifespan|longevity|career|健康|财富|寿命|职业).{0,20}(?:prediction|forecast|guaranteed|预测|保证|宿命|定论)/iu;
const SENSITIVE_OUTCOME_TOPIC_RE=/(?:health|wealth|lifespan|longevity|career|rich|millionaire|ceo|doctor_outcome|健康|财富|寿命|长寿|职业|富豪|高管)/iu;
const MINOR_UNSAFE_CONTENT_RE=/(?:adultification|adultified|sexualized|sexy|lingerie|bikini|seductive|erotic|nightclub|strip|casino|gambling|bartender|escort|成人化|性感|诱惑|暴露|夜总会|赌场|博彩|陪酒|酒吧陪侍|成人娱乐)/iu;

function hasProhibitedFactualOutcomeClaim(text:string):boolean{
  const stripped=text.replace(NEGATED_DISCLAIMER_CLAUSE_RE," ");
  return FACTUAL_OUTCOME_RE.test(stripped);
}

function assertIllustrativeWording(copy:string,field:string):void{
  required(copy,field);
  if(!/(?:示意性年龄变换|illustrative(?:\s+ai)?\s+age\s+transformation|illustrative|示意性)/iu.test(copy)){
    throw new ExperienceError("POLICY_BLOCKED",`${field} must explicitly state illustrative age transformation (示意性年龄变换)`);
  }
  if(hasProhibitedFactualOutcomeClaim(copy)){
    throw new ExperienceError("POLICY_BLOCKED",`${field} cannot claim predictive or guaranteed health, wealth, lifespan, or career outcomes`);
  }
}

export class CompositionService{
  readonly #templates=new Map<string,ExperienceTemplate>();
  readonly #catalogTemplates=new Map<string,CatalogTemplateRecord>();
  readonly #drafts=new Map<string,Composition[]>();
  readonly #richDrafts=new Map<string,RichCompositionDraft[]>();
  readonly #pinnedOrders=new Map<string,OrderPinnedTemplateSnapshot>();
  readonly #draftIdempotency=new Map<string,{readonly fingerprint:string;readonly draft:RichCompositionDraft}>();
  constructor(readonly now:()=>Date=()=>new Date()){}

  publish(template:ExperienceTemplate,review:TemplateReview):void{
    required(template.id,"template id");
    unique(template.outputRatios,"output ratios");
    unique(template.authorizationPurposes,"template authorization purposes");
    unique(template.providerCapabilities,"provider capabilities");
    unique(template.channelLicenses,"channel licenses");
    if(
      !/illustrative|示意性/iu.test(template.illustrativeCopy)||
      review.samplePassed!==true||
      review.copyrightPassed!==true||
      review.safetyPassed!==true||
      review.costPassed!==true||
      review.latencyPassed!==true||
      review.diversityPassed!==true||
      new Set(review.reviewerIds).size<2
    ){
      throw new ExperienceError("POLICY_BLOCKED","template lacks illustrative wording or independent sample/copyright/safety/cost/latency/diversity review");
    }
    if(this.#templates.has(`${template.id}@${template.version}`))throw new ExperienceError("CONFLICT","template version already exists");
    this.#templates.set(`${template.id}@${template.version}`,Object.freeze(clone(template)));
  }

  publishTemplateCatalogVersion(template:CatalogTemplateInput,review:CatalogTemplateReview):CatalogTemplateRecord{
    required(template.id,"template id");
    required(template.title,"template title");
    required(template.providerId,"providerId");
    required(review.ticketId,"review ticketId");
    required(review.reviewSummary,"review summary");
    if(!Number.isInteger(template.version)||template.version<1){
      throw new ExperienceError("VALIDATION_FAILED","template version must be a positive integer");
    }
    const [minParticipants,maxParticipants]=template.participantRange;
    if(!Number.isInteger(minParticipants)||!Number.isInteger(maxParticipants)||minParticipants<1||maxParticipants<minParticipants||maxParticipants>12){
      throw new ExperienceError("VALIDATION_FAILED","participantRange must satisfy 1 <= min <= max <= 12");
    }
    const [minAge,maxAge]=template.ageRange;
    if(!Number.isInteger(minAge)||!Number.isInteger(maxAge)||minAge<0||maxAge<=minAge||maxAge>120){
      throw new ExperienceError("VALIDATION_FAILED","ageRange must satisfy 0 <= min < max <= 120");
    }
    unique(template.outputRatios,"output ratios");
    unique(template.authorizationPurposes,"template authorization purposes");
    unique(template.providerCapabilities,"provider capabilities");
    unique(template.channelLicenses,"channel licenses");
    unique(template.supportedModes,"supportedModes");
    if(template.aiLabelRequired!==true){
      throw new ExperienceError("POLICY_BLOCKED","templates cannot disable mandatory B17 AI labeling");
    }
    if(!template.authorizationPurposes.some((purpose)=>purpose==="age_transformation"||purpose==="generation")){
      throw new ExperienceError("POLICY_BLOCKED","template authorizationPurposes must require age_transformation or generation consent");
    }
    assertIllustrativeWording(template.illustrativeCopy,"template illustrativeCopy");
    if(template.minorSafe&&MINOR_UNSAFE_CONTENT_RE.test(`${template.title} ${template.illustrativeCopy}`)){
      throw new ExperienceError("POLICY_BLOCKED","minor-safe template cannot include adultified, sexualized, or inappropriate occupation copy");
    }
    const providerProfile=PROVIDER_RATIO_CAPABILITY_MATRIX[template.providerId];
    if(providerProfile===undefined){
      throw new ExperienceError("VALIDATION_FAILED",`unknown provider capability profile: ${template.providerId}`);
    }
    if(template.outputRatios.some((ratio)=>!providerProfile.supportedRatios.includes(ratio))){
      throw new ExperienceError("POLICY_BLOCKED",`provider ${template.providerId} does not support all declared template outputRatios`);
    }
    if(template.providerCapabilities.some((cap)=>!providerProfile.capabilities.includes(cap))){
      throw new ExperienceError("POLICY_BLOCKED",`provider ${template.providerId} does not support all declared providerCapabilities`);
    }
    if(template.supportedModes.some((mode)=>!providerProfile.supportedModes.includes(mode))){
      throw new ExperienceError("POLICY_BLOCKED",`provider ${template.providerId} does not support all declared template modes`);
    }
    const reviewers=unique(review.reviewerIds,"reviewerIds");
    if(
      reviewers.length<2||
      review.samplePassed!==true||
      review.copyrightPassed!==true||
      review.safetyPassed!==true||
      review.costPassed!==true||
      review.latencyPassed!==true||
      review.diversityPassed!==true
    ){
      throw new ExperienceError("POLICY_BLOCKED","template publish requires two independent reviewers and passing sample, copyright, safety, cost, latency, and multi-skin-tone/age quality gates");
    }
    const key=`${template.id}@${template.version}`;
    if(this.#catalogTemplates.has(key)||this.#templates.has(key)){
      throw new ExperienceError("CONFLICT","template version already exists and published versions are immutable");
    }
    const record:CatalogTemplateRecord=Object.freeze({
      ...clone(template),
      status:"published",
      defaultMinorVisibility:"private",
      publishedAt:this.now().toISOString(),
      reviewReceipt:Object.freeze({
        samplePassed:true,
        copyrightPassed:true,
        safetyPassed:true,
        costPassed:true,
        latencyPassed:true,
        diversityPassed:true,
        reviewerIds:reviewers,
        ticketId:review.ticketId,
        reviewSummary:review.reviewSummary,
      }),
    });
    this.#catalogTemplates.set(key,record);
    this.#templates.set(key,record);
    return record;
  }

  delistTemplate(input:{
    readonly templateId:string;
    readonly version:number;
    readonly reviewerIds:readonly string[];
    readonly reason:string;
    readonly ticketId:string;
  }):CatalogTemplateRecord{
    required(input.templateId,"templateId");
    required(input.reason,"delist reason");
    required(input.ticketId,"delist ticketId");
    const reviewers=unique(input.reviewerIds,"reviewerIds");
    if(reviewers.length<2){
      throw new ExperienceError("AUTHORIZATION_DENIED","delisting a template requires two-person admin review");
    }
    const key=`${input.templateId}@${input.version}`;
    const current=this.#catalogTemplates.get(key);
    if(current===undefined){
      throw new ExperienceError("NOT_FOUND","template version does not exist");
    }
    const updated:CatalogTemplateRecord=Object.freeze({
      ...current,
      status:"delisted",
      delistedAt:this.now().toISOString(),
      delistReason:input.reason,
      delistedBy:reviewers,
    });
    this.#catalogTemplates.set(key,updated);
    return updated;
  }

  getCatalogTemplate(templateId:string,version:number):CatalogTemplateRecord{
    const found=this.#catalogTemplates.get(`${templateId}@${version}`);
    if(found===undefined)throw new ExperienceError("NOT_FOUND","template version does not exist");
    return found;
  }

  listCatalogTemplates(options?:{readonly includeDelisted?:boolean}):readonly CatalogTemplateRecord[]{
    const includeDelisted=options?.includeDelisted===true;
    return Object.freeze(
      [...this.#catalogTemplates.values()]
        .filter((item)=>includeDelisted||item.status==="published")
        .map((item)=>Object.freeze(clone(item))),
    );
  }

  bindPurchasedOrderTemplate(input:{
    readonly orderId:string;
    readonly accountId:string;
    readonly templateId:string;
    readonly templateVersion:number;
  }):OrderPinnedTemplateSnapshot{
    required(input.orderId,"orderId");
    required(input.accountId,"accountId");
    required(input.templateId,"templateId");
    const existing=this.#pinnedOrders.get(input.orderId);
    if(existing!==undefined){
      if(
        existing.accountId!==input.accountId||
        existing.templateId!==input.templateId||
        existing.templateVersion!==input.templateVersion
      ){
        throw new ExperienceError("CONFLICT","purchased order template version is immutable once bound");
      }
      return existing;
    }
    const template=this.getCatalogTemplate(input.templateId,input.templateVersion);
    if(template.status!=="published"){
      throw new ExperienceError("POLICY_BLOCKED","delisted template version cannot be bound to a new order");
    }
    const frozenTemplate=Object.freeze(clone(template));
    const pinned:OrderPinnedTemplateSnapshot=Object.freeze({
      orderId:input.orderId,
      accountId:input.accountId,
      templateId:template.id,
      templateVersion:template.version,
      templateSha256:digest(frozenTemplate),
      pinnedAt:this.now().toISOString(),
      snapshot:frozenTemplate,
    });
    this.#pinnedOrders.set(input.orderId,pinned);
    return pinned;
  }

  getPinnedOrderTemplate(orderId:string,accountId:string):OrderPinnedTemplateSnapshot{
    const pinned=this.#pinnedOrders.get(orderId);
    if(pinned===undefined)throw new ExperienceError("NOT_FOUND","purchased order template binding does not exist");
    if(pinned.accountId!==accountId)throw new ExperienceError("AUTHORIZATION_DENIED","order belongs to another account");
    return pinned;
  }

  composeDraft(input:{
    readonly id:string;
    readonly accountId:string;
    readonly idempotencyKey:string;
    readonly kind:Composition["kind"];
    readonly templateId:string;
    readonly templateVersion:number;
    readonly pinnedOrderId?:string;
    readonly providerId?:string;
    readonly outputRatio:string;
    readonly currentAge:number;
    readonly agePreset?:"default_12_milestones"|"five_year_grid"|"custom";
    readonly ageNodes?:readonly number[];
    readonly visualStyle:string;
    readonly relationshipScene:string;
    readonly layoutPreset:string;
    readonly content:string;
    readonly illustrativeDisclosure?:string;
    readonly fictionalScenarios?:readonly FictionalScenarioAnnotation[];
    readonly participants:readonly CompositionParticipantBinding[];
    readonly visibility?:"private"|"link"|"public";
    readonly aiLabelEnabled?:boolean;
  }):RichCompositionDraft{
    required(input.id,"composition id");
    required(input.accountId,"accountId");
    required(input.idempotencyKey,"idempotencyKey");
    required(input.templateId,"templateId");
    required(input.outputRatio,"outputRatio");
    required(input.visualStyle,"visualStyle");
    required(input.relationshipScene,"relationshipScene");
    required(input.layoutPreset,"layoutPreset");
    required(input.content,"content");

    const idemScope=`${input.accountId}:${input.id}:${input.idempotencyKey}`;
    const {idempotencyKey:_ignoredIdempotencyKey,...rawFingerprintPayload}=input;
    const fingerprint=digest(JSON.parse(JSON.stringify(rawFingerprintPayload)));
    const priorIdem=this.#draftIdempotency.get(idemScope);
    if(priorIdem!==undefined){
      if(priorIdem.fingerprint!==fingerprint){
        throw new ExperienceError("CONFLICT","composition idempotency key was reused with different payload");
      }
      return priorIdem.draft;
    }

    if(input.aiLabelEnabled===false){
      throw new ExperienceError("POLICY_BLOCKED","composition cannot bypass mandatory B17 AI labeling");
    }

    let template:CatalogTemplateRecord;
    if(input.pinnedOrderId!==undefined){
      const pinned=this.getPinnedOrderTemplate(input.pinnedOrderId,input.accountId);
      if(pinned.templateId!==input.templateId||pinned.templateVersion!==input.templateVersion){
        throw new ExperienceError("CONFLICT","purchased order is pinned to an immutable template version and cannot be silently rewritten");
      }
      template=pinned.snapshot;
    }else{
      template=this.getCatalogTemplate(input.templateId,input.templateVersion);
      if(template.status!=="published"){
        throw new ExperienceError("POLICY_BLOCKED","template version has been delisted and cannot be used by unpurchased drafts");
      }
    }

    if(!template.supportedModes.includes(input.kind)){
      throw new ExperienceError("VALIDATION_FAILED",`template ${template.id}@${template.version} does not support mode ${input.kind}`);
    }

    const providerId=input.providerId??template.providerId;
    const providerProfile=PROVIDER_RATIO_CAPABILITY_MATRIX[providerId];
    if(providerProfile===undefined){
      throw new ExperienceError("VALIDATION_FAILED",`unknown provider: ${providerId}`);
    }
    if(!providerProfile.supportedRatios.includes(input.outputRatio)){
      throw new ExperienceError("POLICY_BLOCKED",`provider ${providerId} does not support output aspect ratio ${input.outputRatio}`);
    }
    if(!template.outputRatios.includes(input.outputRatio)){
      throw new ExperienceError("VALIDATION_FAILED",`template ${template.id}@${template.version} does not declare output ratio ${input.outputRatio}`);
    }
    if(!providerProfile.supportedModes.includes(input.kind)){
      throw new ExperienceError("POLICY_BLOCKED",`provider ${providerId} does not support composition mode ${input.kind}`);
    }

    if(input.participants.length===0){
      throw new ExperienceError("CONSENT_REQUIRED","at least one authorized participant is required");
    }
    unique(input.participants.map((p)=>p.participantId),"participants");
    const [minParticipants,maxParticipants]=template.participantRange;
    if(input.participants.length<minParticipants||input.participants.length>maxParticipants){
      throw new ExperienceError("VALIDATION_FAILED",`participant count ${input.participants.length} is outside template participantRange [${minParticipants}, ${maxParticipants}]`);
    }
    for(const participant of input.participants){
      required(participant.consentId,"participant consentId");
      const missingPurpose=template.authorizationPurposes.find((purpose)=>!participant.authorizedPurposes.includes(purpose));
      if(missingPurpose!==undefined){
        throw new ExperienceError("CONSENT_REQUIRED",`participant ${participant.participantId} is missing required B04 consent purpose ${missingPurpose}`);
      }
    }

    const scheme=buildAgeMilestoneScheme({
      currentAge:input.currentAge,
      ...(input.agePreset!==undefined?{preset:input.agePreset}:{}),
      ...(input.ageNodes!==undefined?{customAges:input.ageNodes}:{}),
    });
    const [minAge,maxAge]=template.ageRange;
    if(scheme.ageNodes.some((age)=>age<minAge||age>maxAge)){
      throw new ExperienceError("VALIDATION_FAILED",`ageNodes must fall within template ageRange [${minAge}, ${maxAge}]`);
    }

    const illustrativeDisclosure=input.illustrativeDisclosure??"示意性年龄变换（Illustrative AI Age Transformation）：所有输出仅为艺术化虚构情景模拟，不代表真实外貌、健康、财富、寿命或职业预测。";
    assertIllustrativeWording(illustrativeDisclosure,"illustrativeDisclosure");
    if(hasProhibitedFactualOutcomeClaim(input.content)){
      throw new ExperienceError("POLICY_BLOCKED","composition cannot present health, wealth, lifespan, or career outcomes as facts");
    }

    const scenarios=input.fictionalScenarios??[];
    const containsMinor=input.participants.some((p)=>p.isMinor)||input.currentAge<18;
    const visibility=input.visibility??(containsMinor?"private":"private");
    if(containsMinor){
      if(!template.minorSafe){
        throw new ExperienceError("POLICY_BLOCKED","template is not approved for minor participants");
      }
      if(visibility!=="private"){
        throw new ExperienceError("POLICY_BLOCKED","minor compositions default to private and cannot be set to link or public visibility");
      }
      const combinedText=`${input.visualStyle} ${input.relationshipScene} ${input.layoutPreset} ${input.content} ${scenarios.map((s)=>s.summary).join(" ")}`;
      if(MINOR_UNSAFE_CONTENT_RE.test(combinedText)){
        throw new ExperienceError("POLICY_BLOCKED","minor compositions prohibit adultification, sexualization, and inappropriate occupation scenarios");
      }
    }

    for(const scenario of scenarios){
      required(scenario.summary,"fictionalScenario summary");
      required(scenario.fictionalDisclosure,"fictionalScenario disclosure");
      if(scenario.isFictionalScenario!==true||!/(?:虚构情景|虚构设定|fictional\s+scenario)/iu.test(scenario.fictionalDisclosure)){
        throw new ExperienceError("POLICY_BLOCKED","health, wealth, lifespan, and career scenarios must be explicitly labeled as fictional scenarios (虚构情景)");
      }
      if(hasProhibitedFactualOutcomeClaim(scenario.summary)){
        throw new ExperienceError("POLICY_BLOCKED","fictional scenario summary cannot make predictive or factual guarantees");
      }
    }
    if(SENSITIVE_OUTCOME_TOPIC_RE.test(input.content)&&scenarios.length===0){
      throw new ExperienceError("POLICY_BLOCKED","content referencing health, wealth, lifespan, or career outcomes requires explicit fictionalScenarios annotations");
    }

    const priorVersions=this.#richDrafts.get(input.id)??[];
    if(priorVersions.some((item)=>item.accountId!==input.accountId)){
      throw new ExperienceError("AUTHORIZATION_DENIED","composition ownership changed");
    }
    const draft:RichCompositionDraft=Object.freeze({
      id:input.id,
      accountId:input.accountId,
      version:priorVersions.length+1,
      kind:input.kind,
      templateId:template.id,
      templateVersion:template.version,
      ...(input.pinnedOrderId!==undefined?{pinnedOrderId:input.pinnedOrderId}:{}),
      providerId,
      outputRatio:input.outputRatio,
      currentAge:scheme.currentAge,
      ageNodes:scheme.ageNodes,
      visualStyle:input.visualStyle,
      relationshipScene:input.relationshipScene,
      layoutPreset:input.layoutPreset,
      content:input.content,
      illustrativeDisclosure,
      fictionalScenarios:Object.freeze(clone(scenarios)),
      participants:Object.freeze(clone(input.participants)),
      containsMinor,
      visibility,
      aiLabelText:"AI 示意性年龄变换 · 虚构情景模拟",
      savedAt:this.now().toISOString(),
    });
    const nextVersions=[...priorVersions,draft];
    this.#richDrafts.set(input.id,nextVersions);
    this.#draftIdempotency.set(idemScope,{fingerprint,draft});
    return draft;
  }

  resumeDraft(id:string,accountId:string,version?:number):RichCompositionDraft{
    const versions=this.#richDrafts.get(id);
    if(versions===undefined||versions.length===0){
      throw new ExperienceError("NOT_FOUND","composition draft does not exist");
    }
    if(versions[0]?.accountId!==accountId){
      throw new ExperienceError("AUTHORIZATION_DENIED","composition draft is not owned by this account");
    }
    const target=version===undefined?versions.at(-1):versions.find((item)=>item.version===version);
    if(target===undefined){
      throw new ExperienceError("NOT_FOUND","requested composition draft version does not exist");
    }
    return Object.freeze(clone(target));
  }

  listDraftVersions(id:string,accountId:string):readonly RichCompositionDraft[]{
    const versions=this.#richDrafts.get(id);
    if(versions===undefined||versions.length===0){
      throw new ExperienceError("NOT_FOUND","composition draft does not exist");
    }
    if(versions[0]?.accountId!==accountId){
      throw new ExperienceError("AUTHORIZATION_DENIED","composition draft is not owned by this account");
    }
    return Object.freeze(versions.map((item)=>Object.freeze(clone(item))));
  }

  buildPreviewManifest(id:string,accountId:string):CompositionPreviewManifest{
    const draft=this.resumeDraft(id,accountId);
    if(draft.pinnedOrderId===undefined){
      const currentTemplate=this.getCatalogTemplate(draft.templateId,draft.templateVersion);
      if(currentTemplate.status!=="published"){
        throw new ExperienceError("POLICY_BLOCKED","referenced template version has been delisted; select an active template before preview/generation");
      }
    }
    const generatedAt=this.now().toISOString();
    const baseManifest={
      draftId:draft.id,
      draftVersion:draft.version,
      accountId:draft.accountId,
      templateId:draft.templateId,
      templateVersion:draft.templateVersion,
      kind:draft.kind,
      providerId:draft.providerId,
      outputRatio:draft.outputRatio,
      currentAge:draft.currentAge,
      ageNodes:draft.ageNodes,
      participantCount:draft.participants.length,
      consentIds:Object.freeze(draft.participants.map((p)=>p.consentId)),
      visibility:draft.visibility,
      aiLabelText:draft.aiLabelText,
      illustrativeDisclosure:draft.illustrativeDisclosure,
      fictionalScenarioBadges:Object.freeze(
        draft.fictionalScenarios.map((s)=>`${s.category}:虚构情景:${s.fictionalDisclosure}`),
      ),
      generatedAt,
    };
    return Object.freeze({
      ...baseManifest,
      manifestSha256:digest(baseManifest),
    });
  }

  save(input:Omit<Composition,"version"|"savedAt">):Composition{required(input.id,"composition id");required(input.accountId,"accountId");required(input.templateId,"template id");if(!Number.isInteger(input.currentAge)||input.currentAge<0||input.currentAge>120)throw new ExperienceError("VALIDATION_FAILED","current age is invalid");if(input.ageNodes.length===0||!input.ageNodes.includes(input.currentAge)||input.ageNodes.some((age,index)=>!Number.isInteger(age)||age<0||age>120||(index>0&&age<=(input.ageNodes[index-1]??-1))))throw new ExperienceError("VALIDATION_FAILED","age nodes must be ordered and include the current-age continuity anchor");if(/(?:will|guarantee|预测|保证).{0,20}(?:health|wealth|lifespan|career|健康|财富|寿命|职业)/iu.test(input.content))throw new ExperienceError("POLICY_BLOCKED","composition cannot present health, wealth, lifespan, or career outcomes as facts");const versions=this.#drafts.get(input.id)??[];if(versions.some((version)=>version.accountId!==input.accountId))throw new ExperienceError("AUTHORIZATION_DENIED","composition ownership changed");const value=Object.freeze({...clone(input),version:versions.length+1,savedAt:this.now().toISOString()});versions.push(value);this.#drafts.set(input.id,versions);return value;}
  resume(id:string,accountId:string):Composition{const value=this.#drafts.get(id)?.at(-1);if(value===undefined)throw new ExperienceError("NOT_FOUND","composition does not exist");if(value.accountId!==accountId)throw new ExperienceError("AUTHORIZATION_DENIED","composition is not owned by this account");return Object.freeze(clone(value));}
}

export type GenerationState="queued"|"preflight"|"running"|"quality_review"|"ready"|"partial"|"failed"|"cancelled"|"expired";
const transitions:Readonly<Record<GenerationState,readonly GenerationState[]>>={queued:["preflight","cancelled","expired"],preflight:["running","failed","cancelled"],running:["quality_review","partial","failed","cancelled"],quality_review:["ready","partial","failed"],ready:["expired"],partial:["running","ready","cancelled","expired"],failed:["queued","expired"],cancelled:[],expired:[]};
export interface GenerationJob{readonly id:string;readonly accountId:string;readonly requestFingerprint:string;readonly idempotencyKey:string;readonly state:GenerationState;readonly milestone:"accepted"|"inputs_verified"|"provider_started"|"outputs_received"|"quality_checked"|"complete";readonly completedNodeIds:readonly string[];readonly failedNodeIds:readonly string[];readonly traceId:string;readonly providerOperationIds:readonly string[];readonly userErrorCode?:string;readonly compensation:"none"|"refund"|"credit_restore";readonly updatedAt:string;}
export class GenerationJobService{
  readonly #jobs=new Map<string,GenerationJob>();readonly #idempotency=new Map<string,string>();constructor(readonly now:()=>Date=()=>new Date()){}
  submit(input:{readonly id:string;readonly accountId:string;readonly idempotencyKey:string;readonly request:unknown;readonly traceId:string}):GenerationJob{required(input.id,"job id");required(input.accountId,"accountId");required(input.idempotencyKey,"idempotencyKey");required(input.traceId,"traceId");const fingerprint=digest(input.request);const key=`${input.accountId}:${input.idempotencyKey}`;const priorId=this.#idempotency.get(key);if(priorId!==undefined){const prior=this.#jobs.get(priorId) as GenerationJob;if(prior.requestFingerprint!==fingerprint)throw new ExperienceError("CONFLICT","generation idempotency key was reused");return prior;}const job=Object.freeze({id:input.id,accountId:input.accountId,idempotencyKey:input.idempotencyKey,requestFingerprint:fingerprint,state:"queued" as const,milestone:"accepted" as const,completedNodeIds:Object.freeze([]),failedNodeIds:Object.freeze([]),traceId:input.traceId,providerOperationIds:Object.freeze([]),compensation:"none" as const,updatedAt:this.now().toISOString()});this.#jobs.set(input.id,job);this.#idempotency.set(key,input.id);return job;}
  transition(id:string,input:{readonly target:GenerationState;readonly milestone:GenerationJob["milestone"];readonly completedNodeIds?:readonly string[];readonly failedNodeIds?:readonly string[];readonly providerOperationIds?:readonly string[];readonly userErrorCode?:string;readonly compensation?:GenerationJob["compensation"]}):GenerationJob{const current=this.#job(id);if(!transitions[current.state].includes(input.target))throw new ExperienceError("CONFLICT",`invalid generation transition ${current.state} -> ${input.target}`);if(input.target==="ready"&&(input.failedNodeIds?.length??current.failedNodeIds.length)>0)throw new ExperienceError("CONFLICT","ready job cannot have failed nodes");if(input.target==="partial"&&(input.completedNodeIds?.length??0)===0)throw new ExperienceError("VALIDATION_FAILED","partial delivery requires at least one completed node");if((input.target==="failed"||input.target==="cancelled")&&input.compensation===undefined)throw new ExperienceError("POLICY_BLOCKED","failed or cancelled paid work requires an explicit compensation decision");const next=Object.freeze({...current,state:input.target,milestone:input.milestone,...(input.userErrorCode===undefined?{}:{userErrorCode:input.userErrorCode}),...(input.compensation===undefined?{}:{compensation:input.compensation}),completedNodeIds:Object.freeze([...(input.completedNodeIds??current.completedNodeIds)]),failedNodeIds:Object.freeze([...(input.failedNodeIds??current.failedNodeIds)]),providerOperationIds:Object.freeze([...(input.providerOperationIds??current.providerOperationIds)]),updatedAt:this.now().toISOString()});this.#jobs.set(id,next);return next;}
  restore(id:string,accountId:string):GenerationJob{const job=this.#job(id);if(job.accountId!==accountId)throw new ExperienceError("AUTHORIZATION_DENIED","generation job is not owned by this account");return Object.freeze(clone(job));}
  #job(id:string):GenerationJob{const value=this.#jobs.get(id);if(value===undefined)throw new ExperienceError("NOT_FOUND","generation job does not exist");return value;}
}

export interface ExportPlan{readonly id:string;readonly maxResolution:number;readonly formats:readonly("single_image"|"grid"|"short_video"|"captioned_video"|"print_file")[];readonly watermarkRequired:boolean;readonly maxExpiryHours:number;}
export interface ExportRenderer{render(input:{readonly assetIds:readonly string[];readonly format:ExportPlan["formats"][number];readonly resolution:number;readonly traceId:string;readonly visibleAiLabel:string;readonly metadata:Readonly<Record<string,string>>}):Promise<{readonly artifactId:string;readonly artifactSha256:string;readonly metadata:Readonly<Record<string,string>>}>;}
export interface ShareRecord{readonly id:string;readonly accountId:string;readonly visibility:"private"|"link"|"public";readonly tokenSha256:string;readonly expiresAt:string;readonly revokedAt?:string;readonly participantMinor:boolean;readonly crawlerIndex:boolean;readonly artifactId:string;readonly traceId:string;}
export class ExportShareService{
  readonly #plans=new Map<string,ExportPlan>();readonly #shares=new Map<string,ShareRecord>();readonly #events=new Map<string,string>();constructor(readonly renderer:ExportRenderer,readonly now:()=>Date=()=>new Date()){}
  publishPlan(plan:ExportPlan):void{required(plan.id,"plan id");unique(plan.formats,"export formats");if(!Number.isSafeInteger(plan.maxResolution)||plan.maxResolution<512||!Number.isSafeInteger(plan.maxExpiryHours)||plan.maxExpiryHours<1)throw new ExperienceError("VALIDATION_FAILED","export plan is invalid");this.#plans.set(plan.id,Object.freeze(clone(plan)));}
  async create(input:{readonly id:string;readonly accountId:string;readonly planId:string;readonly assetIds:readonly string[];readonly format:ExportPlan["formats"][number];readonly resolution:number;readonly visibility:"private"|"link"|"public";readonly expiryHours:number;readonly participantMinor:boolean;readonly traceId:string}):Promise<{readonly share:ShareRecord;readonly token:string}>{const plan=this.#plans.get(input.planId);if(plan===undefined)throw new ExperienceError("NOT_FOUND","export plan does not exist");if(!plan.formats.includes(input.format)||input.resolution>plan.maxResolution||input.expiryHours>plan.maxExpiryHours)throw new ExperienceError("AUTHORIZATION_DENIED","export exceeds plan entitlement");unique(input.assetIds,"export assets");if(input.participantMinor&&input.visibility==="public")throw new ExperienceError("POLICY_BLOCKED","minor media cannot be publicly indexed");const artifact=await this.renderer.render({assetIds:input.assetIds,format:input.format,resolution:input.resolution,traceId:input.traceId,visibleAiLabel:"AI-generated illustrative transformation",metadata:{"ltm-ai-generated":"true","ltm-provider":"Life Time Machine","ltm-trace-id":input.traceId}});if(!/^[a-f0-9]{64}$/u.test(artifact.artifactSha256)||artifact.metadata["ltm-ai-generated"]!=="true"||artifact.metadata["ltm-trace-id"]!==input.traceId)throw new ExperienceError("POLICY_BLOCKED","renderer did not embed verifiable AI provenance metadata");const token=randomBytes(32).toString("base64url");const share=Object.freeze({id:input.id,accountId:input.accountId,visibility:input.visibility,tokenSha256:digest(token),expiresAt:new Date(this.now().getTime()+input.expiryHours*3600_000).toISOString(),participantMinor:input.participantMinor,crawlerIndex:input.visibility==="public"&&!input.participantMinor,artifactId:artifact.artifactId,traceId:input.traceId});this.#shares.set(input.id,share);return Object.freeze({share,token});}
  access(id:string,token:string):Readonly<{artifactId:string;traceId:string}>{const share=this.#share(id);if(share.revokedAt!==undefined||Date.parse(share.expiresAt)<=this.now().getTime()||share.tokenSha256!==digest(token))throw new ExperienceError("AUTHORIZATION_DENIED","share is revoked, expired, or has an invalid token");return Object.freeze({artifactId:share.artifactId,traceId:share.traceId});}
  revoke(id:string,accountId:string):ShareRecord{const share=this.#share(id);if(share.accountId!==accountId)throw new ExperienceError("AUTHORIZATION_DENIED","share is not owned by this account");const next=Object.freeze({...share,revokedAt:this.now().toISOString(),crawlerIndex:false});this.#shares.set(id,next);return next;}
  recordEvent(eventId:string,shareId:string,kind:"open"|"save"|"conversion"|"report"|"revoke"):boolean{this.#share(shareId);required(eventId,"share event id");const value=`${shareId}:${kind}`;const prior=this.#events.get(eventId);if(prior!==undefined){if(prior!==value)throw new ExperienceError("CONFLICT","share event id was reused");return false;}this.#events.set(eventId,value);return true;}
  #share(id:string):ShareRecord{const value=this.#shares.get(id);if(value===undefined)throw new ExperienceError("NOT_FOUND","share does not exist");return value;}
}

export type LibraryAssetKind="work"|"project"|"participant_alias"|"album"|"favorite"|"order"|"version";
export interface LibraryAsset{readonly id:string;readonly accountId:string;readonly householdId?:string;readonly kind:LibraryAssetKind;readonly layer:"original"|"derived"|"business";readonly contentSha256:string;readonly bytes:number;readonly purposes:readonly string[];readonly sharedWith:readonly string[];readonly retentionUntil:string;readonly consentState:"active"|"revoked";readonly archived:boolean;readonly deletedAt?:string;}
export class FamilyLibraryService{
  readonly #assets=new Map<string,LibraryAsset>();readonly #members=new Map<string,Map<string,{role:"owner"|"adult_member"|"guardian"|"viewer";expiresAt?:string}>>();readonly #quotas=new Map<string,number>();
  setQuota(accountId:string,bytes:number):void{required(accountId,"accountId");if(!Number.isSafeInteger(bytes)||bytes<0)throw new ExperienceError("VALIDATION_FAILED","library quota is invalid");this.#quotas.set(accountId,bytes);}
  invite(householdId:string,inviterId:string,memberId:string,role:"adult_member"|"guardian"|"viewer",expiresAt?:string):void{required(householdId,"householdId");required(memberId,"memberId");const members=this.#members.get(householdId)??new Map();if(members.size===0)members.set(inviterId,{role:"owner"});else if(members.get(inviterId)?.role!=="owner")throw new ExperienceError("AUTHORIZATION_DENIED","only the household owner may invite");if(memberId===inviterId||members.has(memberId))throw new ExperienceError("CONFLICT","household member already exists");if(expiresAt!==undefined)utc(expiresAt,"member expiresAt");members.set(memberId,{role,...(expiresAt===undefined?{}:{expiresAt})});this.#members.set(householdId,members);}
  add(asset:LibraryAsset):{readonly asset:LibraryAsset;readonly duplicateOf?:string}{required(asset.id,"asset id");required(asset.accountId,"accountId");utc(asset.retentionUntil,"retentionUntil");unique(asset.purposes,"asset purposes");if(!/^[a-f0-9]{64}$/u.test(asset.contentSha256)||!Number.isSafeInteger(asset.bytes)||asset.bytes<0)throw new ExperienceError("VALIDATION_FAILED","library asset digest or bytes are invalid");const duplicate=[...this.#assets.values()].find((value)=>value.accountId===asset.accountId&&value.contentSha256===asset.contentSha256&&value.deletedAt===undefined);if(duplicate!==undefined)return Object.freeze({asset:duplicate,duplicateOf:duplicate.id});const used=[...this.#assets.values()].filter((value)=>value.accountId===asset.accountId&&value.deletedAt===undefined).reduce((sum,value)=>sum+value.bytes,0);if(used+asset.bytes>(this.#quotas.get(asset.accountId)??0))throw new ExperienceError("QUOTA_EXCEEDED","library quota is insufficient; no existing content was deleted");if(asset.householdId!==undefined&&!this.#members.get(asset.householdId)?.has(asset.accountId))throw new ExperienceError("AUTHORIZATION_DENIED","asset owner is not an explicitly invited household member");const value=Object.freeze(clone(asset));this.#assets.set(asset.id,value);return Object.freeze({asset:value});}
  policy(id:string,accountId:string):Readonly<Pick<LibraryAsset,"purposes"|"sharedWith"|"retentionUntil"|"consentState">>{const asset=this.#asset(id);if(asset.accountId!==accountId&&!asset.sharedWith.includes(accountId))throw new ExperienceError("AUTHORIZATION_DENIED","library asset is not visible to this account");return Object.freeze({purposes:asset.purposes,sharedWith:asset.sharedWith,retentionUntil:asset.retentionUntil,consentState:asset.consentState});}
  archive(id:string,accountId:string,archived:boolean):LibraryAsset{const asset=this.#asset(id);if(asset.accountId!==accountId)throw new ExperienceError("AUTHORIZATION_DENIED","library asset is not owned by this account");const next=Object.freeze({...asset,archived});this.#assets.set(id,next);return next;}
  leaveHousehold(householdId:string,memberId:string,ownershipTransfers:Readonly<Record<string,string>>):void{const members=this.#members.get(householdId);if(members===undefined||!members.has(memberId))throw new ExperienceError("NOT_FOUND","household membership does not exist");for(const asset of this.#assets.values())if(asset.householdId===householdId&&asset.accountId===memberId&&ownershipTransfers[asset.id]===undefined)throw new ExperienceError("POLICY_BLOCKED","member exit requires an explicit ownership or deletion decision for every owned asset");for(const [assetId,newOwner] of Object.entries(ownershipTransfers)){const asset=this.#asset(assetId);if(asset.householdId!==householdId||!members.has(newOwner))throw new ExperienceError("AUTHORIZATION_DENIED","ownership transfer target is not an active household member");this.#assets.set(assetId,Object.freeze({...asset,accountId:newOwner}));}members.delete(memberId);}
  #asset(id:string):LibraryAsset{const value=this.#assets.get(id);if(value===undefined)throw new ExperienceError("NOT_FOUND","library asset does not exist");return value;}
}
