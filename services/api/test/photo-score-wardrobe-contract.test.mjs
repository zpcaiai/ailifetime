import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import test from 'node:test';
import {CUSTOM_WARDROBE_STYLE_ID} from '@ltm/capabilities';
import {makePhotoScoreRequest,validatePhotoPolicy,digest,assessPhotoResponse} from '../dist/photo-score-contract.js';
import {policy,request,response,withPhotoFixture} from './photo-score-fixtures.mjs';
import {TimelinePhotoQualityService,photoQualityId} from '../dist/timeline-photo-quality.js';
import {HttpPhotoScorer} from '../dist/photo-score-client.js';
test('wardrobe scoring requires separate unchanged-age edit pixels and selected per-person clothes',()=>{
 const p=policy();p.context.operation='wardrobe';p.thresholds.garmentMatch=.8;p.thresholds.regionPreservation=.8;validatePhotoPolicy(p);
 const old=request(),source=Buffer.from('synthetic-age-photo-to-dress');
 const input={...old,context:p.context,referenceAsset:old.reference.asset,referenceBytes:Buffer.from(old.reference.base64,'base64'),outputAsset:old.output.asset,outputBytes:Buffer.from(old.output.base64,'base64')};
 assert.throws(()=>makePhotoScoreRequest(input,p),/separate edit reference/);
 const wardrobe={asset:{...old.output.asset,id:'edit-source',sha256:digest(source),byteLength:source.length},bytes:source,selections:[{participantId:'user',styleId:'style',instruction:'Synthetic contract garment selection'}]};
 const r=makePhotoScoreRequest({...input,wardrobe},p);assert.equal(digest(Buffer.from(r.wardrobe.base64,'base64')),wardrobe.asset.sha256);
 const value=response(r,p);value.imageScores.garmentMatch=.9;value.imageScores.regionPreservation=.9;value.participants[0].garmentMatch=.9;
 assert.equal(assessPhotoResponse(value,r,p).decision,'pass');value.participants[0].garmentMatch=.1;assert.equal(assessPhotoResponse(value,r,p).decision,'retry');
 value.participants[0].garmentMatch=.95;value.imageScores.garmentMatch=.1;
 const imageRejected=assessPhotoResponse(value,r,p);
 assert.equal(imageRejected.scores.garmentMatch,.1);
 assert.equal(imageRejected.decision,'retry');assert.ok(imageRejected.failedDimensions.includes('garmentMatch'));
 assert.throws(()=>makePhotoScoreRequest({...input,wardrobe:{...wardrobe,asset:old.output.asset}},p),/binding changed/);
});
for(const couple of [false,true])test(`actual wardrobe scoring reads original identity plus edit image and selected clothes ${couple?'couple':'single'}`,()=>withPhotoFixture(async f=>{
 const age=37,source=await f.asset('age-source',1),node=await f.readyNode(source,age),editBytes=await f.store.read(source);
 f.runtime.applyExternalBusinessEvent(f.service,f.callback('root','succeeded',{schemaVersion:'ltm.timeline-results.v1',sourceAssetId:'source',planVersion:'age-portrait-plan.v1',aiLabel:true,nodes:[node]}));
 const selections=f.participantIds.map((participantId,i)=>({participantId,styleId:i?'traditional':'formal'}));
 for(const participantId of f.participantIds)f.runtime.grantConsent({...f.actor,actorId:participantId},{participantId,grantorCapacity:'self',purpose:'age_transformation',scope:{resource:'media.asset:source',actions:['wardrobe']},policyVersion:'wardrobe-edit-consent-v1',idempotencyKey:'wardrobe-'+participantId});
 await f.registry.execute(f.runtime,'B14',{actor:f.actor,idempotencyKey:'wardrobe',input:{jobId:'wardrobe',sourceAssetId:'source',participantIds:f.participantIds,targetAges:[age],seed:'wardrobe',promptPolicyVersion:'wardrobe-only.v1',timelineProfile:'wardrobe-edit-v1',illustrativeLabel:true,wardrobeEdit:{schemaVersion:'ltm.wardrobe-edit.v1',sourceRootCommandId:'root',sourceCommandId:'root',targetAge:age,sourceImage:source,selections}}});
 const p=structuredClone(f.policy);p.id+=':wardrobe';p.context.operation='wardrobe';p.context.templateId='wardrobe:'+digest(JSON.stringify(selections.map(s=>s.styleId)));p.thresholds.garmentMatch=.8;p.thresholds.regionPreservation=.8;
 const scorer=new TimelinePhotoQualityService(f.runtime,f.registry,f.store,new HttpPhotoScorer(f.scorerOptions),[p],'wechat');
 for(const [index,low] of [false,'region','image-garment','person-garment'].entries()){
  const output=await f.asset('clothes-'+low,index+2),id=photoQualityId('tenant','wardrobe',age,output.sha256,f.sourceAsset.sha256,p);await f.grantQuality(id);
  f.setBehavior(r=>{
   assert.equal(r.wardrobe.asset.sha256,source.sha256);
   assert.deepEqual(Buffer.from(r.wardrobe.base64,'base64'),Buffer.from(editBytes));
   assert.deepEqual(r.wardrobe.selections.map(s=>s.styleId),selections.map(s=>s.styleId));
   assert.ok(r.wardrobe.selections.every(s=>s.instruction.trim().length>0));
   const value=response(r,p);value.imageScores.garmentMatch=low==='image-garment'?.1:.95;value.imageScores.regionPreservation=low==='region'?.1:.95;
   for(const [i,person] of value.participants.entries())person.garmentMatch=low==='person-garment'&&i===value.participants.length-1?.1:.95;
   return value;
  });
  const result=await scorer.evaluate(f.service,'wardrobe',age,output);assert.equal(result.decision,low?'retry':'pass');
  const report=f.runtime.getRecord(f.service,'media.quality-decisions',id);
  if(low==='image-garment'||low==='person-garment') {assert.equal(report.data.scores.garmentMatch,.1);assert.ok(report.data.failedDimensions.includes('garmentMatch'));}
  assert.equal(f.runtime.getRecord(f.service,'media.quality-decisions',id).data.artifactBinding.wardrobeBinding.sourceImageSha256,source.sha256);
 }
},{couple}));

test('custom wardrobe scoring transmits the exact garment bytes and rejects an uncalibrated or copied result',()=>withPhotoFixture(async f=>{
 const age=37,portrait=await f.asset('approved-portrait',5),node=await f.readyNode(portrait,age);
 f.runtime.applyExternalBusinessEvent(f.service,f.callback('root','succeeded',{schemaVersion:'ltm.timeline-results.v1',sourceAssetId:'source',planVersion:'age-portrait-plan.v1',aiLabel:true,nodes:[node]}));
 const jpeg=createRequire(new URL('../../client-integration-broker/package.json',import.meta.url))('jpeg-js');
 const garment=jpeg.encode({data:Buffer.alloc(64*48*4,197),width:64,height:48},90).data;
 const template=await f.store.put('garment-template',garment,'image/jpeg');
 const selections=[{participantId:'user',styleId:CUSTOM_WARDROBE_STYLE_ID}];
 await f.runtime.grantConsent(f.actor,{participantId:'user',grantorCapacity:'self',purpose:'age_transformation',scope:{resource:'media.asset:source',actions:['wardrobe']},policyVersion:'wardrobe-edit-consent-v1',idempotencyKey:'wardrobe-owner'});
 await f.registry.execute(f.runtime,'B14',{actor:f.actor,idempotencyKey:'custom-wardrobe',input:{jobId:'custom-wardrobe',sourceAssetId:'source',
  participantIds:['user'],targetAges:[age],seed:'custom-wardrobe',promptPolicyVersion:'wardrobe-only.v1',timelineProfile:'wardrobe-edit-v1',illustrativeLabel:true,
  wardrobeEdit:{schemaVersion:'ltm.wardrobe-edit.v2',sourceRootCommandId:'root',sourceCommandId:'root',targetAge:age,sourceImage:portrait,templateImage:template,selections}}});
 const old=structuredClone(f.policy);
 old.context.operation='wardrobe';old.context.templateId='wardrobe:'+digest(JSON.stringify([CUSTOM_WARDROBE_STYLE_ID]));
 Object.assign(old.thresholds,{garmentMatch:.8,regionPreservation:.8});
 const calibrated={...old,id:'custom-v2-calibration',protocolVersion:2,regression:{windowSize:4,minimumSamples:2,maximumFailureRate:.5},thresholds:{...old.thresholds,aestheticUsability:.8}};
 const scorer=new HttpPhotoScorer(f.scorerOptions);
 const candidate=await f.asset('candidate',7);
 const service=new TimelinePhotoQualityService(f.runtime,f.registry,f.store,scorer,[calibrated],'wechat');
 for (const asset of [template,candidate]) await f.grantQuality(photoQualityId('tenant','custom-wardrobe',age,asset.sha256,f.sourceAsset.sha256,calibrated));
 await assert.rejects(new TimelinePhotoQualityService(f.runtime,f.registry,f.store,scorer,[old],'wechat').evaluate(f.service,'custom-wardrobe',age,candidate),/no unique calibration/);
 await assert.rejects(service.evaluate(f.service,'custom-wardrobe',age,template),/separate template/);
 assert.equal(f.seen.length,0);
 f.setBehavior(r=>{
  assert.deepEqual(r.wardrobe.template.asset,template);
  assert.deepEqual(Buffer.from(r.wardrobe.template.base64,'base64'),garment);
  assert.equal(r.wardrobe.asset.sha256,portrait.sha256);
  const value=response(r,calibrated);
  value.schemaVersion='ltm.photo-score.response.v2';
  Object.assign(value.imageScores,{garmentMatch:.95,regionPreservation:.95,aestheticUsability:.95});
  value.participants[0].garmentMatch=.95;
  return value;
 });
 const report=await service.evaluate(f.service,'custom-wardrobe',age,candidate);
 assert.equal(report.decision,'pass');
 const stored=f.runtime.getRecord(f.service,'media.quality-decisions',report.qualityResultId);
 assert.equal(stored.data.artifactBinding.wardrobeBinding.templateImageSha256,template.sha256);
 assert.equal(stored.data.photoScoreEvidence.requestSha256,f.seen[0].requestSha256);
}));
