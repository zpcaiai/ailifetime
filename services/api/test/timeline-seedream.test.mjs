import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {readFile} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {Pool} from 'pg';
import {CUSTOM_WARDROBE_STYLE_ID} from '@ltm/capabilities';
import {SeedreamImageGenerator,SEEDREAM_MODEL} from '../dist/seedream.js';
import {TimelineSeedreamService} from '../dist/timeline-seedream.js';
import {response,withPhotoFixture} from './photo-score-fixtures.mjs';
import {digest} from '../dist/photo-score-contract.js';
import {HttpPhotoScorer} from '../dist/photo-score-client.js';
import {TimelinePhotoQualityService,photoQualityId} from '../dist/timeline-photo-quality.js';
import {createApiServer,StaticTokenAuthenticator} from '../dist/index.js';
import {syntheticPng} from './timeline-fixtures.mjs';

// Real application/consent/SQLite + PostgreSQL + HTTP + file bytes. Only Ark is a synthetic remote boundary.
export async function withSeedreamFixture(run,options={}) {
 assert.ok(process.env.LTM_PHOTO_TEST_POSTGRES_URL,'disposable PostgreSQL required');
 return withPhotoFixture(async f=>{
  const pool=new Pool({connectionString:process.env.LTM_PHOTO_TEST_POSTGRES_URL,max:2});
  await pool.query(await readFile(new URL('../../../infra/photo-service/001_media.sql',import.meta.url),'utf8'));
  const ownRows="tenant_id='tenant' AND actor_id='user' AND (idempotency_key LIKE 'timeline:root:age:%' OR idempotency_key LIKE 'timeline:wardrobe:age:%')";
  await pool.query('DELETE FROM photo_service.generations WHERE '+ownRows);
  const seen=[],errors=[];let behavior;
  const server=createServer(async(req,res)=>{try{
   const parts=[];for await(const p of req)parts.push(p);const body=JSON.parse(Buffer.concat(parts));seen.push(body);
   assert.equal(req.headers.authorization,'Bearer synthetic-seedream-test-key');assert.equal(body.model,SEEDREAM_MODEL);
   if(behavior){await behavior(req,res,body);return;}
   const dim=Number(body.size.split('x')[0]);res.setHeader('content-type','application/json');res.end(JSON.stringify({model:SEEDREAM_MODEL,data:[{size:body.size,b64_json:syntheticPng(42,dim,dim).toString('base64')}]}));
  }catch(e){errors.push(e);res.writeHead(500).end();}});
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const generator=new SeedreamImageGenerator(pool,{put:i=>f.store.put(i.id,i.bytes,'image/png')},'synthetic-seedream-test-key',{environment:'test',url:'http://127.0.0.1:'+server.address().port+'/images'});
  const service=new TimelineSeedreamService(f.runtime,f.store,f.store,generator);
  try{await run({...f,pool,generator,generation:service,providerRequests:seen,setProviderBehavior:v=>behavior=v});assert.deepEqual(errors,[]);}
  finally{await new Promise(r=>server.close(r));await pool.query('DELETE FROM photo_service.generations WHERE '+ownRows);await pool.end();}
 },options);
}

for(const couple of [false,true])test(`stored ${couple?'couple':'single'} plan→original JPEG→Pro→SQL replay→private PNG; no fabricated quality`,()=>withSeedreamFixture(async f=>{
 const result=await f.generation.generate(f.service,'root',37);assert.equal(result.status,'candidate');assert.equal(result.publishable,false);assert.equal(result.seedMode,'plan-provenance-only');
 assert.deepEqual(Buffer.from(f.providerRequests[0].image.split(',')[1],'base64'),f.sourceBytes);
 const policy=JSON.parse(f.providerRequests[0].prompt);assert.equal(policy.targetAge,37);assert.match(policy.identity.instruction,couple?/BOTH/:/distinctive/);
 assert.deepEqual(await f.generation.generate({...f.service,actorId:'another-service'},'root',37),result);assert.equal(f.providerRequests.length,1);
 assert.equal(f.runtime.getRecord(f.service,'generation.timeline-commands','root').data.resultManifest,undefined);
 assert.equal((await f.pool.query("SELECT state FROM photo_service.generations WHERE tenant_id=$1 AND idempotency_key='timeline:root:age:37'",['tenant'])).rows[0].state,'succeeded');
 await assert.rejects(f.generation.generate(f.actor,'root',37),/service account/);await assert.rejects(f.generation.generate(f.service,'root',100),/stored B14 plan/);
 assert.equal(f.providerRequests.length,1);
},{couple}));

for (const changedBeforeSubmit of [false, true]) {
 test(`custom wardrobe ${changedBeforeSubmit ? 'refuses changed template before outbound request' : 'sends the approved portrait and distinct garment bytes exactly once'}`,()=>withSeedreamFixture(async f=>{
  const age=37, portrait=await f.asset('approved-portrait',6), portraitBytes=await f.store.read(portrait);
  const reviewed=await f.readyNode(portrait,age);
  f.runtime.applyExternalBusinessEvent(f.service,f.callback('root','succeeded',{schemaVersion:'ltm.timeline-results.v1',sourceAssetId:'source',planVersion:'age-portrait-plan.v1',aiLabel:true,nodes:[reviewed]}));
  const jpeg = createRequire(new URL('../../client-integration-broker/package.json',import.meta.url))('jpeg-js');
  const templateBytes=jpeg.encode({data:Buffer.alloc(64*48*4,211),width:64,height:48},90).data;
  const template=await f.store.put('garment-template',templateBytes,'image/jpeg');
  f.runtime.grantConsent(f.actor,{participantId:'user',grantorCapacity:'self',purpose:'age_transformation',scope:{resource:'media.asset:source',actions:['wardrobe']},policyVersion:'wardrobe-edit-consent-v1',idempotencyKey:'granted-wardrobe'});
  await f.registry.execute(f.runtime,'B14',{actor:f.actor,idempotencyKey:'wardrobe',input:{
   jobId:'wardrobe',sourceAssetId:'source',participantIds:['user'],targetAges:[age],seed:'wardrobe',promptPolicyVersion:'wardrobe-only.v1',timelineProfile:'wardrobe-edit-v1',illustrativeLabel:true,
   wardrobeEdit:{schemaVersion:'ltm.wardrobe-edit.v2',sourceRootCommandId:'root',sourceCommandId:'root',targetAge:age,sourceImage:portrait,templateImage:template,
    selections:[{participantId:'user',styleId:CUSTOM_WARDROBE_STYLE_ID}]},
  }});
  let reads=0;
  const originals={read:async(asset,actor,purpose)=>{
   assert.equal(actor.actorId,'user');
   const bytes=await f.store.read(asset);
   if (asset.id===template.id) {
    assert.equal(purpose,'wardrobe-template');
    if (++reads===2 && changedBeforeSubmit) bytes[bytes.length-1]^=1;
   }
   return bytes;
  }};
  const service=new TimelineSeedreamService(f.runtime,originals,f.store,f.generator);
  if (changedBeforeSubmit) {
   await assert.rejects(service.generate(f.service,'wardrobe',age),/RECONCILIATION_REQUIRED/);
   assert.equal(f.providerRequests.length,0);
   assert.equal(reads,2);
   return;
  }
  const candidate=await service.generate(f.service,'wardrobe',age);
  assert.equal(candidate.publishable,false);
  const [body]=f.providerRequests;
  assert.equal(body.image.length,2);
  assert.deepEqual(Buffer.from(body.image[0].split(',')[1],'base64'),Buffer.from(portraitBytes));
  assert.deepEqual(Buffer.from(body.image[1].split(',')[1],'base64'),Buffer.from(templateBytes));
  assert.match(JSON.parse(body.prompt).instruction,/Image 2 is a garment reference/);
  assert.deepEqual(await service.generate(f.service,'wardrobe',age),candidate);
  assert.equal(f.providerRequests.length,1);
  const calibrated=structuredClone(f.policy);
  Object.assign(calibrated,{id:'custom-garment-v2',protocolVersion:2,regression:{windowSize:4,minimumSamples:2,maximumFailureRate:.5}});
  Object.assign(calibrated.context,{operation:'wardrobe',templateId:'wardrobe:'+digest(JSON.stringify([CUSTOM_WARDROBE_STYLE_ID]))});
  Object.assign(calibrated.thresholds,{aestheticUsability:.8,garmentMatch:.8,regionPreservation:.8});
  const qualityId=photoQualityId('tenant','wardrobe',age,candidate.asset.sha256,f.sourceAsset.sha256,calibrated);
  await f.grantQuality(qualityId);
  f.setBehavior(request=>{
   assert.deepEqual(Buffer.from(request.wardrobe.template.base64,'base64'),Buffer.from(templateBytes));
   const scored=response(request,calibrated);
   scored.schemaVersion='ltm.photo-score.response.v2';
   Object.assign(scored.imageScores,{aestheticUsability:.95,garmentMatch:.95,regionPreservation:.95});
   scored.participants[0].garmentMatch=.95;
   return scored;
  });
  const qualityMedia={read:(asset,actor,purpose)=>asset.id===template.id?originals.read(asset,actor,purpose):f.store.read(asset)};
  const quality=await new TimelinePhotoQualityService(f.runtime,f.registry,qualityMedia,new HttpPhotoScorer(f.scorerOptions),[calibrated],'wechat').evaluate(f.service,'wardrobe',age,candidate.asset);
  assert.equal(quality.decision,'pass');
  const safetyId='custom-wardrobe-safety';
  await f.runtime.grantConsent(f.actor,{participantId:'user',grantorCapacity:'self',purpose:'age_transformation',scope:{resource:'media.safety-certificates:'+safetyId,actions:['process']},policyVersion:'age-transformation-consent-v1',idempotencyKey:'custom-safety-consent'});
  const qualityRecord=f.runtime.getRecord(f.service,'media.quality-decisions',qualityId);
  await f.registry.execute(f.runtime,'B17',{actor:f.service,idempotencyKey:safetyId,input:{...f.fixtures.B17,workId:safetyId,participantIds:['user'],artifactBinding:qualityRecord.data.artifactBinding}});
  const token='test-custom-wardrobe-owner-12345';
  const api=createApiServer({runtime:f.runtime,capabilityRegistry:f.registry,timelineArtifacts:f.store,staticDirectory:null,appEnvironment:'test',
   authenticator:new StaticTokenAuthenticator([{token,actorId:'user',tenantId:'tenant',roles:['consumer'],allowedPurposes:['age_transformation']}])});
  api.listen(0,'127.0.0.1');await once(api,'listening');
  try {
   const url='http://127.0.0.1:'+api.address().port+'/v1/timelines/wardrobe/nodes/37/image';
   const request={headers:{authorization:'Bearer '+token,'x-purpose':'age_transformation'}};
   assert.equal((await fetch(url,request)).status,404);
   const output={nodeId:'age-37',targetAge:age,status:'ready',asset:candidate.asset,qualityResultId:qualityId,safetyResultId:safetyId,qualityControlKey:quality.qualityControlKey};
   f.runtime.applyExternalBusinessEvent(f.service,f.callback('wardrobe','succeeded',{schemaVersion:'ltm.timeline-results.v1',sourceAssetId:'source',planVersion:'age-portrait-plan.v1',aiLabel:true,nodes:[output]}));
   const ready=await fetch(url,request);
   assert.equal(ready.status,200);
   assert.equal(ready.headers.get('x-ltm-ai-generated'),'true');
   assert.deepEqual(Buffer.from(await ready.arrayBuffer()),await f.store.read(candidate.asset));
  } finally { api.closeAllConnections();await new Promise(resolve=>api.close(resolve)); }
 }));
}

test('all 21 nodes anchor the original rather than a previously generated face',()=>withSeedreamFixture(async f=>{
 for(let age=0;age<=100;age+=5){const r=await f.generation.generate(f.service,'root',age);assert.equal(r.targetAge,age);}
 assert.equal(f.providerRequests.length,21);assert.equal(new Set(f.providerRequests.map(r=>r.image)).size,1);
 assert.deepEqual(f.providerRequests.map(r=>JSON.parse(r.prompt).targetAge),Array.from({length:21},(_,i)=>i*5));
},{targetAges:Array.from({length:21},(_,i)=>i*5)}));

for(const phase of ['read','pre-submit','response'])test(`revocation or cancellation at ${phase} blocks egress or candidate return`,()=>withSeedreamFixture(async f=>{
 let changed=false;
 const cancel=()=>{if(!changed){changed=true;f.runtime.applyExternalBusinessEvent(f.service,f.callback('root','cancelled'));}};
 const reader={read:async(...a)=>{const bytes=await f.store.read(...a);if(phase==='read')cancel();return bytes;}};
 if(phase==='pre-submit'){
  // Real SQL intent is visible before cancellation; no network POST has occurred.
  const original=f.generator.generate.bind(f.generator);
  f.generator.generate=async input=>original({...input,beforeSubmit:async()=>{cancel();await input.beforeSubmit();}});
 }
 if(phase==='response')f.setProviderBehavior((req,res,body)=>{cancel();res.end(JSON.stringify({model:SEEDREAM_MODEL,data:[{size:body.size,b64_json:syntheticPng(9,2048,2048).toString('base64')}]}));});
 const service=new TimelineSeedreamService(f.runtime,reader,f.store,f.generator);
 await assert.rejects(service.generate(f.service,'root',37));assert.equal(f.providerRequests.length,phase==='response'?1:0);
 assert.equal(f.runtime.getRecord(f.service,'generation.timeline-commands','root').data.resultManifest,undefined);
}));

test('withdrawn transform consent prevents generation, including after source read',()=>withSeedreamFixture(async f=>{
 const reader={read:async(...a)=>{
  const bytes=await f.store.read(...a);
  const consent=f.runtime.listConsents(f.service).find(c=>c.participantId==='user'&&c.purpose==='age_transformation'&&c.scope.actions.includes('transform'));assert.ok(consent);
  f.runtime.withdrawConsent(f.actor,{consentId:consent.id,expectedVersion:consent.version,reason:'withdraw before model egress',idempotencyKey:'withdraw-transform'});
  return bytes;
 }};
 await assert.rejects(new TimelineSeedreamService(f.runtime,reader,f.store,f.generator).generate(f.service,'root',37),/consent/i);
 assert.equal(f.providerRequests.length,0);
}));

test('uncertain remote response remains journaled and never re-posts on another HTTP attempt',()=>withSeedreamFixture(async f=>{
 f.setProviderBehavior(req=>req.socket.destroy());
 await assert.rejects(f.generation.generate(f.service,'root',37),/RECONCILIATION_REQUIRED/);
 await assert.rejects(f.generation.generate(f.service,'root',37),/RECONCILIATION_REQUIRED/);
 assert.equal(f.providerRequests.length,1);
 const rows=(await f.pool.query("SELECT state FROM photo_service.generations WHERE tenant_id='tenant' AND idempotency_key='timeline:root:age:37'")).rows;
 assert.deepEqual(rows.map(r=>r.state),['reconciliation_required']);
}));

for(const couple of [false,true])test(`wardrobe preserves original identity and a separate accepted edit reference ${couple?'couple':'single'}`,()=>withSeedreamFixture(async f=>{
 const age=37,source=await f.asset('age-source',1),node=await f.readyNode(source,age),editBytes=await f.store.read(source);
 f.runtime.applyExternalBusinessEvent(f.service,f.callback('root','succeeded',{schemaVersion:'ltm.timeline-results.v1',sourceAssetId:'source',planVersion:'age-portrait-plan.v1',aiLabel:true,nodes:[node]}));
 const selections=f.participantIds.map((participantId,i)=>({participantId,styleId:i?'traditional':'formal'}));
 for(const participantId of f.participantIds)f.runtime.grantConsent({...f.actor,actorId:participantId},{participantId,grantorCapacity:'self',purpose:'age_transformation',scope:{resource:'media.asset:source',actions:['wardrobe']},policyVersion:'wardrobe-edit-consent-v1',idempotencyKey:'wardrobe-'+participantId});
 await f.registry.execute(f.runtime,'B14',{actor:f.actor,idempotencyKey:'wardrobe',input:{jobId:'wardrobe',sourceAssetId:'source',participantIds:f.participantIds,targetAges:[age],seed:'wardrobe',promptPolicyVersion:'wardrobe-only.v1',timelineProfile:'wardrobe-edit-v1',illustrativeLabel:true,wardrobeEdit:{schemaVersion:'ltm.wardrobe-edit.v1',sourceRootCommandId:'root',sourceCommandId:'root',targetAge:age,sourceImage:source,selections}}});
 const result=await f.generation.generate(f.service,'wardrobe',age);assert.equal(result.publishable,false);
 const body=f.providerRequests[0];assert.equal(body.image.length,2);
 assert.deepEqual(Buffer.from(body.image[0].split(',')[1],'base64'),f.sourceBytes);assert.deepEqual(Buffer.from(body.image[1].split(',')[1],'base64'),Buffer.from(editBytes));
 assert.match(JSON.parse(body.prompt).instruction,/Change clothing only/);
},{couple}));
