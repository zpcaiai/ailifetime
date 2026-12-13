import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import test from "node:test";
import {
  AgeTimelineService, AnnualRitualService, ChildSafetyService, CompositionService, DEFAULT_AGE_NODES,
  ExportShareService, FamilyGraphService, FamilyLibraryService, FamilySceneService, FutureDialogueService,
  FutureNarrativeService, GenerationEconomicsService, GenerationJobService, GuestJourneyService, PhotoIntakeService,
  QualityGateService, SafetyProvenanceService, VideoPipelineService,
  type QualityScores,
} from "./index.js";

const NOW = new Date("2026-08-28T04:00:00.000Z"); const now=()=>new Date(NOW);

test("B06 guest journeys are accessible, short-lived, disclosure-gated, safely merged and privacy-minimized",()=>{
  const service=new GuestJourneyService(now);const session=service.create({id:"guest-1",experience:"future_at_80",accessibilityMode:"low_bandwidth",attribution:{source:"campaign",creative:"future-80-a",experiment:"landing-a"}});
  assert.equal(Date.parse(session.expiresAt)-Date.parse(session.createdAt),24*3600_000);assert.throws(()=>service.assertUploadAllowed("guest-1"),/disclosure/);service.acceptDisclosure("guest-1");service.assertUploadAllowed("guest-1");assert.throws(()=>service.requireAccount("guest-1","payment"),/upgraded/);service.upgrade("guest-1","account-1","merge-1");service.requireAccount("guest-1","payment");
  assert.equal(service.record({eventId:"event-1",sessionId:"guest-1",name:"disclosure.accepted",occurredAt:NOW.toISOString(),properties:{step:"upload"}}),true);assert.equal(service.record({eventId:"event-1",sessionId:"guest-1",name:"disclosure.accepted",occurredAt:NOW.toISOString(),properties:{step:"upload"}}),false);assert.throws(()=>service.record({eventId:"event-2",sessionId:"guest-1",name:"photo",occurredAt:NOW.toISOString(),properties:{raw_photo:"bytes"}}),/raw media/);
});

test("B07 photo intake uses authoritative inspection and exact per-person authorization",async()=>{
  const bytes=Buffer.from("synthetic-image-bytes");const service=new PhotoIntakeService({inspect:async(input)=>({mime:"image/jpeg",magicMime:"image/jpeg",bytes:input.byteLength,width:2048,height:2048,virusClean:true,faceCount:2,occlusion:.1,angle:.1,lighting:.9,motionBlur:.1,crop:.1,inspectorVersion:"quality-v1"})});
  const result=await service.intake({assetId:"asset-1",bytes,participants:[{participantId:"p1",authorizationId:"c1",relationship:"self"},{participantId:"p2",authorizationId:"c2",relationship:"guardian"}],authorizationIds:["c1","c2"],maxBytes:1000,modelVersion:"quality-v1"});assert.equal(result.quality.resolution,1);
  await assert.rejects(()=>service.intake({assetId:"asset-2",bytes,participants:[{participantId:"p1",authorizationId:"c1",relationship:"self"}],authorizationIds:["c1"],maxBytes:1000,modelVersion:"quality-v1"}),/face count/);
});

test("B08 templates and resumable compositions enforce review, ordered age anchors and illustrative content",()=>{
  const service=new CompositionService(now);assert.deepEqual(DEFAULT_AGE_NODES,[0,5,10,15,20,25,30,35,40,45,50,55,60,65,70,75,80,85,90,95,100]);
  service.publish({id:"timeline",version:1,participantRange:[1,4],ageRange:[0,100],outputRatios:["1:1","9:16"],authorizationPurposes:["generation"],providerCapabilities:["identity_anchor"],costTier:"medium",channelLicenses:["consumer"],illustrativeCopy:"Illustrative AI age transformation, not a prediction."},{samplePassed:true,copyrightPassed:true,safetyPassed:true,costPassed:true,latencyPassed:true,diversityPassed:true,reviewerIds:["reviewer-1","reviewer-2"]});
  const first=service.save({id:"draft-1",accountId:"account-1",kind:"grid",currentAge:35,ageNodes:[18,35,55,75],templateId:"timeline@1",content:"An illustrative fictional scenario."});const second=service.save({id:"draft-1",accountId:"account-1",kind:"grid",currentAge:35,ageNodes:[18,35,65,85],templateId:"timeline@1",content:"A revised illustrative fictional scenario."});assert.equal(first.version,1);assert.equal(second.version,2);assert.equal(service.resume("draft-1","account-1").version,2);
});

test("B09 jobs are idempotent, milestone-based, resumable, partially deliverable and compensation-bound",()=>{
  const jobs=new GenerationJobService(now);const first=jobs.submit({id:"job-1",accountId:"account-1",idempotencyKey:"generate-1",request:{nodes:[35,55]},traceId:"trace-1"});assert.equal(jobs.submit({id:"different-id",accountId:"account-1",idempotencyKey:"generate-1",request:{nodes:[35,55]},traceId:"trace-2"}).id,first.id);
  jobs.transition("job-1",{target:"preflight",milestone:"inputs_verified"});jobs.transition("job-1",{target:"running",milestone:"provider_started",providerOperationIds:["provider-op-1"]});const partial=jobs.transition("job-1",{target:"partial",milestone:"outputs_received",completedNodeIds:["node-35"],failedNodeIds:["node-55"]});assert.equal(partial.state,"partial");assert.equal(jobs.restore("job-1","account-1").traceId,"trace-1");const cancelled=jobs.transition("job-1",{target:"cancelled",milestone:"outputs_received",compensation:"credit_restore"});assert.equal(cancelled.compensation,"credit_restore");
});

test("B10 exports embed AI provenance, default privacy, revocable tokens and minor crawler controls",async()=>{
  const service=new ExportShareService({render:async(input)=>({artifactId:"artifact-1",artifactSha256:"a".repeat(64),metadata:input.metadata})},now);service.publishPlan({id:"paid",maxResolution:4096,formats:["single_image","grid","short_video","captioned_video","print_file"],watermarkRequired:true,maxExpiryHours:72});
  const created=await service.create({id:"share-1",accountId:"account-1",planId:"paid",assetIds:["asset-1"],format:"single_image",resolution:2048,visibility:"private",expiryHours:24,participantMinor:true,traceId:"trace-share-1"});assert.equal(created.share.crawlerIndex,false);assert.equal(service.access("share-1",created.token).artifactId,"artifact-1");service.revoke("share-1","account-1");assert.throws(()=>service.access("share-1",created.token),/revoked/);
});

test("B11 unified library deduplicates, preserves quota failures and requires explicit household roles/transfers",()=>{
  const library=new FamilyLibraryService();library.setQuota("owner",1000);library.setQuota("member",1000);library.invite("house-1","owner","member","adult_member");const asset={id:"asset-1",accountId:"owner",householdId:"house-1",kind:"work" as const,layer:"original" as const,contentSha256:"a".repeat(64),bytes:600,purposes:["generation"],sharedWith:["member"],retentionUntil:"2027-08-28T04:00:00.000Z",consentState:"active" as const,archived:false};library.add(asset);assert.equal(library.add({...asset,id:"asset-duplicate"}).duplicateOf,"asset-1");assert.throws(()=>library.add({...asset,id:"asset-2",contentSha256:"b".repeat(64),bytes:500}),/quota/);assert.equal(library.policy("asset-1","member").consentState,"active");assert.throws(()=>library.leaveHousehold("house-1","owner",{}),/ownership/);library.leaveHousehold("house-1","owner",{"asset-1":"member"});assert.equal(library.policy("asset-1","member").purposes[0],"generation");
});

test("B14 timeline plans are replayable and partial delivery reports exact retry/refund remedies",()=>{
  const timeline=new AgeTimelineService();timeline.create({id:"plan-1",version:1,projectId:"project-1",participantId:"p1",currentAge:35,sourceAssetId:"source-1",consentId:"consent-1",nodes:[{id:"n55",targetAge:55,qualityTier:"premium",templateVariant:"classic"},{id:"n75",targetAge:75,qualityTier:"premium",templateVariant:"classic"}],identityPolicyVersion:"identity-v1",posePolicyVersion:"pose-v1",backgroundPolicyVersion:"bg-v1",wardrobePolicyVersion:"wardrobe-v1",lightingPolicyVersion:"light-v1",negativePolicyVersion:"negative-v1",compositionStrategy:"fixed-framing-v1",creativeBackcastDisclosure:false});timeline.recordOutput({id:"out-55",planId:"plan-1",nodeId:"n55",sourceAssetId:"source-1",consentId:"consent-1",modelVersion:"model-v1",seed:"seed-1",replayParametersSha256:"a".repeat(64),promptPolicyVersion:"prompt-v1",costMinor:100,qualityResultId:"quality-1",traceId:"trace-1",state:"publishable"});timeline.recordOutput({id:"out-75",planId:"plan-1",nodeId:"n75",sourceAssetId:"source-1",consentId:"consent-1",modelVersion:"model-v1",seed:"seed-2",replayParametersSha256:"b".repeat(64),promptPolicyVersion:"prompt-v1",costMinor:100,qualityResultId:"quality-2",traceId:"trace-2",state:"blocked",blockReason:"quality"});const delivery=timeline.delivery("plan-1");assert.equal(delivery.state,"partial");assert.deepEqual(delivery.missing,[{nodeId:"n75",remedy:"refund"}]);
});

const scores=(value:number):QualityScores=>({identity_similarity:value,target_age:value,feature_drift:value,pose_consistency:value,background_consistency:value,artifact:value,hands_teeth_eyes:value,sharpness:value,aesthetic_usability:value,photorealism:value});
test("shared lifespan defaults include exactly ages zero through 100 every five years",()=>{
  assert.deepEqual(DEFAULT_AGE_NODES,Array.from({length:21},(_,index)=>index*5));
  assert.equal(Object.isFrozen(DEFAULT_AGE_NODES),true);
});
test("B15 quality thresholds are contextual, route bounded recovery, reject critical overrides and trip regressions",async()=>{
  let current=scores(.5);const gate=new QualityGateService({evaluate:async()=>({scores:current,modelVersion:"quality-v1"})});const context={participantMode:"single" as const,ageSpan:"long" as const,provider:"provider-1",template:"classic",channel:"mobile"};gate.calibrate({context,minimums:scores(.8),maxRetries:2,retryCostCapMinor:100});const reference={referenceArtifact:Buffer.from("original"),targetAge:75};const first=await gate.evaluate({...reference,id:"q1",artifact:Buffer.from("artifact"),context,attempt:0,spentMinor:0});assert.equal(first.route,"retry");await assert.rejects(gate.evaluate({...reference,id:"q2",artifact:Buffer.from("artifact"),context,attempt:3,spentMinor:200,override:{actorId:"reviewer",reason:"looks okay"}}),/cannot be overridden/);current=scores(.95);assert.equal((await gate.evaluate({...reference,id:"q3",artifact:Buffer.from("artifact"),context,attempt:0,spentMinor:0})).route,"publish");
});

test("B16 video graph falls back to safe fade, requires voice consent and enforces regional licenses",async()=>{
  let calls=0;const service=new VideoPipelineService({render:async(_graph)=>{calls+=1;return calls===1?{artifactId:"bad",identityScore:.8,flicker:.4,opticalFlow:.4,cutShock:.4}:{artifactId:"safe",identityScore:.9,flicker:.1,opticalFlow:.1,cutShock:.1};}});const graph={id:"video-1",keyframeIds:["k1","k2"],transition:"interpolate" as const,cameraMotion:"pan" as const,durationSeconds:10,coverAssetId:"cover",endingCard:"AI generated",brandId:"brand",aiLabel:"AI-generated illustrative media",narration:{voiceId:"voice",voiceClone:true,consentId:"voice-consent"},captionTrackIds:["captions-en"],locales:["en"],outputs:["mobile_share" as const,"hd_download" as const],masterAssetId:"master-1",licenses:[{assetId:"music-1",licenseId:"license-1",regions:["CN"]}]};const result=await service.render(graph,"render-1","CN");assert.equal(result.transition,"fade");assert.equal(result.artifactId,"safe");assert.equal((await service.render(graph,"render-1","CN")).artifactId,"safe");
});

test("B16 blocks fade output with unsafe motion metrics", async (t) => {
  const graph = {
    id: "video-motion", keyframeIds: ["k1", "k2"], transition: "interpolate", cameraMotion: "pan",
    durationSeconds: 10, coverAssetId: "cover", endingCard: "AI generated", brandId: "brand",
    aiLabel: "AI-generated illustrative media", captionTrackIds: ["captions-en"], locales: ["en"],
    outputs: ["mobile_share"], masterAssetId: "master", licenses: [],
  } as const;
  for (const [name, metrics] of [
    ["optical flow", { opticalFlow: .31 }],
    ["cut shock", { cutShock: .31 }],
    ["unavailable motion score", { opticalFlow: NaN }],
  ] as const) {
    await t.test(name, async () => {
      const transitions: string[] = [];
      const pipeline = new VideoPipelineService({
        async render(candidate) {
          transitions.push(candidate.transition);
          const quality = { artifactId: "synthetic", identityScore: .9, flicker: .1, opticalFlow: .1, cutShock: .1 };
          return candidate.transition === "interpolate" ? { ...quality, flicker: .4 } : { ...quality, ...metrics };
        },
      });
      await assert.rejects(pipeline.render(graph, "render-motion", "CN"), /safe fade rendering still failed/);
      assert.deepEqual(transitions, ["interpolate", "fade"]);
    });
  }
});

test("B17 moderation, enhanced authorization, signed provenance and irreversible takedown are enforced",async()=>{
  const {privateKey,publicKey}=generateKeyPairSync("ed25519");const service=new SafetyProvenanceService({moderate:async()=>({blocked:[],riskScore:.1,modelVersion:"moderator-v1"})},privateKey.export({type:"pkcs8",format:"pem"}).toString(),publicKey.export({type:"spki",format:"pem"}).toString(),now);const manifest=await service.certify({artifactId:"artifact-1",input:Buffer.from("synthetic-input"),output:Buffer.from("synthetic-output"),traceId:"trace-1",policyVersion:"safety-v1",model:"model-v1",template:"classic",channel:"web",sourceKind:"self_photo",enhancedAuthorization:false});assert.equal(service.verify(manifest),true);await assert.rejects(()=>service.certify({artifactId:"artifact-2",input:Buffer.from("x"),output:Buffer.from("y"),traceId:"trace-2",policyVersion:"safety-v1",model:"model-v1",template:"classic",channel:"web",sourceKind:"public_figure",enhancedAuthorization:false}),/enhanced/);service.takedown("artifact-1",{action:"delete",policyVersion:"safety-v1",reason:"rights dispute confirmed",reviewerId:"reviewer-1"});assert.throws(()=>service.takedown("artifact-1",{action:"restore",policyVersion:"safety-v1",reason:"request",reviewerId:"reviewer-2"}),/cannot be restored/);
});

test("B18 economics reserves exact multi-level tuples, isolates cache subjects and measures percentile latency",()=>{
  const service=new GenerationEconomicsService(now);const key={tenantId:"tenant-1",userId:"user-1",campaignId:"campaign-1",provider:"provider-1",model:"model-1"};const estimate=service.estimate({nodes:3,megapixels:4,videoSeconds:10,provider:"provider-1",retryBudget:1,revenueShareBasisPoints:1000});service.configure(key,estimate*2,1);assert.equal(service.reserve(key,estimate),"reserved");assert.equal(service.reserve(key,estimate),"queued");service.complete(key,"operation-1",{tokens:1,images:2,video:3,storage:4,bandwidth:5,human_review:6},1000);const cacheA=service.cacheKey({participantId:"p1",consentId:"c1",policySha256:"a".repeat(64),parameters:{age:55}});const cacheB=service.cacheKey({participantId:"p2",consentId:"c1",policySha256:"a".repeat(64),parameters:{age:55}});assert.notEqual(cacheA,cacheB);assert.deepEqual(service.latency("provider-1"),{p50:1000,p95:1000,p99:1000});
});

const consent=()=>({generation:"accepted",public_share:"pending",marketing:"declined",printing:"accepted",partner_delivery:"pending"} as const);
const familyAuthority={verifyConsentDecision:(input:{actorId:string;participantId:string;evidenceId:string})=>input.actorId===input.participantId&&input.evidenceId==="consent-evidence-1",verifyDisplayConsent:(input:{participantId:string;consentId:string})=>input.consentId===`display-${input.participantId}`,verifyGuardian:(input:{participantId:string;guardianId:string;evidenceId:string})=>input.participantId==="child-1"&&input.guardianId==="guardian-1"&&input.evidenceId==="guardian-evidence-1"};
test("B19 family graph uses declared invitations, authority-resolved consent, expiring roles and dispute freezes",()=>{const service=new FamilyGraphService(now,familyAuthority);service.create("family-1","owner");service.invite("family-1","owner",{participantId:"adult-1",invitationId:"invite-1",declaredRelationship:"parent",role:"adult_participant",registered:true,consent:consent()});service.authorize("family-1","generation",["adult-1"]);assert.throws(()=>service.authorize("family-1","public_share",["adult-1"]),/not authorized/);assert.throws(()=>service.decideConsent({graphId:"family-1",actorId:"owner",participantId:"adult-1",purpose:"public_share",state:"accepted",authorityEvidenceId:"caller-claim"}),/authority/);service.decideConsent({graphId:"family-1",actorId:"adult-1",participantId:"adult-1",purpose:"public_share",state:"accepted",authorityEvidenceId:"consent-evidence-1"});service.authorize("family-1","public_share",["adult-1"]);service.dispute("family-1","case-1");assert.throws(()=>service.authorize("family-1","generation",["adult-1"]),/frozen/);service.resolve("family-1","case-1",["reviewer-1","reviewer-2"]);service.authorize("family-1","generation",["adult-1"]);});

test("B20-B21 scenes preserve identity slots and child policy defaults private with authority-bound guardian audit",()=>{const scenes=new FamilySceneService(familyAuthority,now);scenes.create({id:"scene-1",kind:"three_generation_timeline",illustrativeLabel:"Illustrative family age scene",compositionPolicy:"locked-v1",slots:[{slotId:"slot-1",participantId:"p1",identityAnchorId:"anchor-1",consentId:"c1",ageNodes:[35,55],outputAssetId:"a1"},{slotId:"slot-2",participantId:"p2",identityAnchorId:"anchor-2",consentId:"c2",ageNodes:[10,18],outputAssetId:"a2"}],version:1,displayConsentIds:[]},{faceCountMatched:true,identitySlotsMatched:true,handInteraction:.9,heightRatio:.9,occlusion:.9,relationshipPose:.9});assert.throws(()=>scenes.redoSlot("scene-1","slot-1","bad",{faceCountMatched:true,identitySlotsMatched:true,handInteraction:.1,heightRatio:1,occlusion:1,relationshipPose:1}),/quality gates/);const redone=scenes.redoSlot("scene-1","slot-1","a1-redone",{faceCountMatched:true,identitySlotsMatched:true,handInteraction:.9,heightRatio:.9,occlusion:.9,relationshipPose:.9});assert.equal(redone.slots[1]?.outputAssetId,"a2");assert.throws(()=>scenes.assertPublicSample("scene-1"),/display consent/);const child=new ChildSafetyService(now,familyAuthority);assert.throws(()=>child.policy({uploaderAge:"adult",depictedAge:"unknown",guardianState:"unverified"}),/guardian/);assert.equal(child.policy({uploaderAge:"adult",depictedAge:"minor",guardianState:"verified"}).retentionDays,30);child.audit("child-1","guardian-1","share_revoke");assert.throws(()=>child.guardianCenter("child-1","guardian-2","caller-claim"),/guardian authority/);assert.equal(child.guardianCenter("child-1","guardian-1","guardian-evidence-1").length,1);});

test("B22-B23 narratives separate truth classes and dialogue stops crisis/dependency while memory stays opt-in",()=>{const narratives=new FutureNarrativeService(now);const item=narratives.create({id:"narrative-1",userId:"user-1",topics:["health","learning"],skippedTopics:["career"],facts:["The user chose a learning goal."],wishes:["Learn a language."],systemAssumptions:["A fictional annual practice may help."],fiction:["A future letter imagines progress without guarantees."],format:"future_to_present_letter",professionalResources:["licensed-health-professional-directory"],memoryEnabled:false});assert.equal(item.facts.length,1);assert.equal(narratives.delete("narrative-1","user-1").facts.length,0);const dialogue=new FutureDialogueService({locale:"en-CN",quietStartHour:1,quietEndHour:2,maxMinutes:30,maxSessionsPerDay:2,crisisResources:["local-emergency-services","trusted-human-support"]},now);const session=dialogue.start({id:"session-1",userId:"user-1",isMinor:false,guardianVerified:false,strictTemplate:false});assert.equal(session.memoryEnabled,false);assert.throws(()=>dialogue.saveMemory("session-1","m1","private",true),/off by default/);dialogue.setMemory("session-1",true);dialogue.saveMemory("session-1","m1","user-selected goal",false);assert.equal(dialogue.listMemories("user-1").length,1);assert.equal(dialogue.respond("session-1","I may self harm").action,"crisis_stop");assert.equal(dialogue.respond("session-1","You are the only one I need").action,"switch_to_ordinary");});

test("B24 annual rituals require explicit dates, humane preferences and open-format archive closure",()=>{const rituals=new AnnualRitualService();rituals.create({id:"ritual-1",ownerId:"owner",date:"2027-01-01",theme:"Family year review",memberIds:["p1","p2"],channels:["email","push"],authorizationVersion:"consent-v1",archiveVersion:"archive-v1",products:["family_yearbook","physical_reorder"]});rituals.setPreferences("owner",{paused:false,maxPerYear:2,quietStartHour:22,quietEndHour:6,suppressedMemberIds:["p2"],unsubscribedChannels:["email"]});assert.deepEqual(rituals.eligible("ritual-1",10),["push"]);assert.throws(()=>rituals.compareReality("This difference is a medical diagnosis"),/medical/);rituals.planArchive("owner",{formats:["json","original_media_manifest","jpeg"],inheritanceContactId:"contact-1",closureAction:"export_then_delete"});});
