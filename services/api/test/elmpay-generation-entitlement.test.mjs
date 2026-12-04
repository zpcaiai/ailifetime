import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {readFile} from 'node:fs/promises';
import {Pool} from 'pg';
import {SeedreamImageGenerator,SEEDREAM_MODEL} from '../dist/seedream.js';
import {TimelineSeedreamService} from '../dist/timeline-seedream.js';
import {PhotoPurchaseService,PHOTO_PURCHASE_COLLECTION,PHOTO_COMMAND_BINDING_COLLECTION} from '../dist/photo-purchases.js';
import {withPhotoFixture} from './photo-score-fixtures.mjs';
import {syntheticPng} from './timeline-fixtures.mjs';

// Real stored purchase/command bindings, SQLite, PostgreSQL intent and HTTP.
// Only the external model endpoint is synthetic; no customer media or paid calls.
async function fixture(run) {
 assert.ok(process.env.LTM_PHOTO_TEST_POSTGRES_URL,'disposable PostgreSQL required');
 await withPhotoFixture(async f=>{
  const pool=new Pool({connectionString:process.env.LTM_PHOTO_TEST_POSTGRES_URL,max:2});
  await pool.query(await readFile(new URL('../../../infra/photo-service/001_media.sql',import.meta.url),'utf8'));
  const purchase=await new PhotoPurchaseService(f.runtime,f.registry,f.store).create(f.actor,{sku:'selected-age',generation:{sourceAssetId:'source',participantIds:['user'],targetAges:[37],currentAge:35,timelineProfile:'single-age-v1',seed:'paid-generation-test',promptPolicyVersion:'age-policy-v1',illustrativeLabel:true}},'paid-generation-test');
  const id=purchase.purchaseId,commandId=id+':age',orderId='11111111-1111-4111-8111-111111111111';
  async function change(fields){const r=await f.runtime.getRecord(f.actor,PHOTO_PURCHASE_COLLECTION,id);return (await f.runtime.updateRecord(f.actor,{collection:PHOTO_PURCHASE_COLLECTION,id,expectedVersion:r.version,data:{...r.data,...fields},idempotencyKey:'paid-state-'+r.version})).value;}
  const initial=await f.runtime.getRecord(f.actor,PHOTO_PURCHASE_COLLECTION,id);
  await change({paymentState:'paid',elmPayPaymentVersion:3,paymentProof:{orderId,reference:orderId,updatedAt:new Date().toISOString()},checkout:{schemaVersion:'ltm.photo-checkout.v1',provider:'elmpay',checkoutId:id,orderId,amountMinor:initial.data.scope.amountMinor,currency:'CNY',scopeSha256:initial.data.scopeSha256}});
  await f.registry.execute(f.runtime,'B14',{actor:f.actor,idempotencyKey:commandId,input:{...initial.data.request,jobId:commandId,...(initial.data.scope.imageQuality?{imageQuality:initial.data.scope.imageQuality}:{})}});
  const prefix='timeline:'+id+':';
  await pool.query("DELETE FROM photo_service.generations WHERE tenant_id=$1 AND idempotency_key LIKE $2",['tenant',prefix+'%']);
  const requests=[];
  const server=createServer(async(req,res)=>{
   const chunks=[];for await(const part of req)chunks.push(part);
   const body=JSON.parse(Buffer.concat(chunks));requests.push(body);
   const dimension=Number(body.size.split('x')[0]);res.setHeader('content-type','application/json');res.end(JSON.stringify({model:SEEDREAM_MODEL,data:[{size:body.size,b64_json:syntheticPng(7,dimension,dimension).toString('base64')}]}));
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const generator=new SeedreamImageGenerator(pool,{put:i=>f.store.put(i.id,i.bytes,'image/png')},'synthetic-paid-generation-key',{environment:'test',url:'http://127.0.0.1:'+server.address().port+'/images'});
  const service=new TimelineSeedreamService(f.runtime,f.store,f.store,generator);
  try{await run({...f,pool,id,commandId,change,requests,generator,generation:service});}
  finally{
   server.closeAllConnections();await new Promise(resolve=>server.close(resolve));
   const rows=(await pool.query('SELECT idempotency_key,state FROM photo_service.generations WHERE tenant_id=$1 AND idempotency_key LIKE $2 ORDER BY idempotency_key',['tenant',prefix+'%'])).rows;
   console.log(JSON.stringify({subject:'paid-generation-journal',rows:rows.length,post_image_sha256:createHash('sha256').update(JSON.stringify(rows)).digest('hex')}));
   await pool.query('DELETE FROM photo_service.generations WHERE tenant_id=$1 AND idempotency_key LIKE $2',['tenant',prefix+'%']);await pool.end();
  }
 });
}

test('paid command generates once with a real SQL replay and private output',()=>fixture(async f=>{
 const first=await f.generation.generate(f.service,f.commandId,37);
 const replay=await f.generation.generate(f.service,f.commandId,37);
 assert.deepEqual(replay,first);assert.equal(first.publishable,false);assert.equal(f.requests.length,1);
}));

for(const state of ['pending','refunded','closed','failed'])test(`stored ${state} purchase blocks model submission`,()=>fixture(async f=>{
 // Retain the old proof to exercise the payment-state guard independently.
 await f.change({paymentState:state});
 await assert.rejects(f.generation.generate(f.service,f.commandId,37),{code:'VERSION_CONFLICT'});
 assert.equal(f.requests.length,0);
 assert.equal((await f.pool.query('SELECT 1 FROM photo_service.generations WHERE tenant_id=$1 AND idempotency_key=$2',['tenant','timeline:'+f.commandId+':age:37'])).rowCount,0);
}));

test('paid state without stored payment proof cannot call the model',()=>fixture(async f=>{
 await f.change({paymentProof:null});
 await assert.rejects(f.generation.generate(f.service,f.commandId,37),{code:'VERSION_CONFLICT'});
 assert.equal(f.requests.length,0);
}));

test('refund after source read is rechecked before the model POST',()=>fixture(async f=>{
 const reader={read:async(...args)=>{const bytes=await f.store.read(...args);await f.change({paymentState:'refunded',paymentProof:null});return bytes;}};
 const service=new TimelineSeedreamService(f.runtime,reader,f.store,f.generator);
 await assert.rejects(service.generate(f.service,f.commandId,37),{code:'VERSION_CONFLICT'});
 assert.equal(f.requests.length,0);
}));

test('a durable candidate is not returned after the purchase has been refunded',()=>fixture(async f=>{
 await f.generation.generate(f.service,f.commandId,37);assert.equal(f.requests.length,1);
 await f.change({paymentState:'refunded',paymentProof:null});
 await assert.rejects(f.generation.generate(f.service,f.commandId,37),{code:'VERSION_CONFLICT'});
 assert.equal(f.requests.length,1);
}));

test('purchase command binding tampering is rejected before model submission',()=>fixture(async f=>{
 const binding=await f.runtime.getRecord(f.actor,PHOTO_COMMAND_BINDING_COLLECTION,f.commandId);
 await f.runtime.updateRecord(f.actor,{collection:PHOTO_COMMAND_BINDING_COLLECTION,id:binding.id,expectedVersion:binding.version,data:{...binding.data,commandId:'unrelated-command'},idempotencyKey:'tampered-binding'});
 await assert.rejects(f.generation.generate(f.service,f.commandId,37),{code:'AUTH_FORBIDDEN'});
 assert.equal(f.requests.length,0);
}));

for(const field of ['owner','kind','purchase','item'])test(`invalid ${field} purchase binding cannot authorize generation`,()=>fixture(async f=>{
 const binding=await f.runtime.getRecord(f.actor,PHOTO_COMMAND_BINDING_COLLECTION,f.commandId);
 if(field==='owner'){
  const purchase=await f.runtime.getRecord(f.actor,PHOTO_PURCHASE_COLLECTION,f.id);
  await f.runtime.createRecord({...f.actor,actorId:'other'},{collection:PHOTO_PURCHASE_COLLECTION,id:'foreign-purchase',ownerActorId:'other',data:purchase.data,idempotencyKey:'foreign-purchase'});
 }
 await f.runtime.updateRecord(f.actor,{collection:PHOTO_COMMAND_BINDING_COLLECTION,id:binding.id,expectedVersion:binding.version,
  data:{...binding.data,...(field==='kind'?{kind:'other'}:field==='purchase'?{purchaseId:42}:field==='item'?{itemId:'other'}:{purchaseId:'foreign-purchase'})},idempotencyKey:'bad-'+field});
 await assert.rejects(f.generation.generate(f.service,f.commandId,37),{code:'AUTH_FORBIDDEN'});assert.equal(f.requests.length,0);
}));

for(const field of ['orderId','reference','scopeSha256','amountMinor','currency','request','purchaseKind'])test(`changed ${field} payment scope is rejected`,()=>fixture(async f=>{
 const purchase=await f.runtime.getRecord(f.actor,PHOTO_PURCHASE_COLLECTION,f.id);
 const checkout={...purchase.data.checkout},proof={...purchase.data.paymentProof};let fields;
 if(field==='orderId'||field==='reference'){proof[field]='different';fields={paymentProof:proof};}
 else if(field==='request')fields={request:{...purchase.data.request,seed:'changed'}};
 else if(field==='purchaseKind')fields={kind:'other'};
 else {checkout[field]=field==='amountMinor'?1:field==='currency'?'USD':'different';fields={checkout};}
 await f.change(fields);
 await assert.rejects(f.generation.generate(f.service,f.commandId,37),{code:'AUTH_FORBIDDEN'});assert.equal(f.requests.length,0);
}));

test('retry reads the original purchased command entitlement',()=>fixture(async f=>{
 const root=await f.runtime.getRecord(f.actor,'generation.timeline-commands',f.commandId);
 const retry=f.commandId+':retry';
 await f.runtime.createRecord(f.actor,{collection:'generation.timeline-commands',id:retry,ownerActorId:'user',participantIds:root.participantIds,
  data:{...root.data,retryOfCommandId:f.commandId},idempotencyKey:retry});
 await f.generation.generate(f.service,retry,37);assert.equal(f.requests.length,1);
 await f.change({paymentState:'refunded',paymentProof:null});
 await assert.rejects(f.generation.generate(f.service,retry,37),{code:'VERSION_CONFLICT'});assert.equal(f.requests.length,1);
}));

test('reserved purchase command without its binding is denied',()=>fixture(async f=>{
 const root=await f.runtime.getRecord(f.actor,'generation.timeline-commands',f.commandId),id='photo-'+ 'a'.repeat(64)+':age';
 await f.runtime.createRecord(f.actor,{collection:'generation.timeline-commands',id,ownerActorId:'user',participantIds:root.participantIds,data:root.data,idempotencyKey:id});
 await assert.rejects(f.generation.generate(f.service,id,37),{code:'AUTH_FORBIDDEN'});assert.equal(f.requests.length,0);
}));
