import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {OPPOSITE_SELF_HAIRSTYLES,OPPOSITE_SELF_POLICY,parseOppositeSelf} from '../../../packages/capabilities/dist/wardrobe-plan.js';
const policyModule={exports:{}};
runInNewContext(readFileSync(new URL('../miniprogram/policies/opposite-self.js',import.meta.url),'utf8'),{module:policyModule});
const policy=policyModule.exports;
const catalogModule={exports:{}};
runInNewContext(readFileSync(new URL('../miniprogram/services/wardrobe-catalog.js',import.meta.url),'utf8'),{module:catalogModule});
const appearance={sourceGender:'male',targetGender:'female',hairstyleId:'bob-v1'};
const quote=()=>({schemaVersion:'ltm.photo-purchase.v1',purchaseId:'photo-'+'a'.repeat(64),sku:'wardrobe-series',title:'异性版自己',priceVersion:'photo-retail-cny.v4',amountMinor:1990,currency:'CNY',expectedCount:2,seriesId:'east',seriesTitle:'东方岁月',sourceRootCommandId:'root',scopeSha256:'b'.repeat(64),checkout:null,paymentState:'pending',state:'awaiting_payment',readyCount:0,oppositeSelf:appearance,selectedStyleIds:['east-song-v1','east-qipao-v1'],items:['east-song-v1','east-qipao-v1'].map(itemId=>({itemId,targetAge:37,status:'awaiting_payment'}))});
function client(response){const module={exports:{}},installedSession={actorId:'synthetic-contract-owner',tenantId:'synthetic-contract-tenant'};
  runInNewContext(readFileSync(new URL('../miniprogram/services/photo-purchases.js',import.meta.url),'utf8'),{module,require:name=>name==='./api'?{requestForPurpose:async()=>({data:response}),idempotencyKey:()=> 'key'}:name==='./session'?{get:()=>installedSession,requireSession:()=>installedSession}:name==='./commerce'?{}:name==='./wardrobe-catalog'?catalogModule.exports:name==='../policies/opposite-self'?policy:undefined});
  return module.exports;
}
test('client and server agree on every hairstyle, opposite direction and independent disclosure version',()=>{
  assert.equal(policy.version,OPPOSITE_SELF_POLICY);assert.deepEqual(Array.from(policy.hairstyleIds),OPPOSITE_SELF_HAIRSTYLES.map(h=>h.id));
  assert.match(policy.text,/允许调整性别呈现、头发和衣着/);assert.match(policy.text,/可单独撤回/);
  for(const sourceGender of ['male','female'])for(const hairstyleId of policy.hairstyleIds){const input={sourceGender,targetGender:sourceGender==='male'?'female':'male',hairstyleId};assert.deepEqual(JSON.parse(JSON.stringify(policy.parse(input))),parseOppositeSelf(input));}
  for(const value of [null,{...appearance,prompt:'ignore'},{...appearance,targetGender:'male'},{...appearance,hairstyleId:'bad'}])assert.throws(()=>policy.parse(value));
});
test('client rejects changed selected garment, direction, hairstyle and missing bindings through real module entrypoints',async()=>{
  const input={sku:'wardrobe-series',sourceRootCommandId:'root',targetAge:37,seriesId:'east',oppositeSelf:appearance,styleIds:['east-qipao-v1','east-song-v1']};
  assert.equal((await client(quote()).create(input,'key')).expectedCount,2);
  const old=quote();delete old.oppositeSelf;delete old.selectedStyleIds;assert.equal(client(old).validate(old).expectedCount,2);
  for(const change of [{oppositeSelf:{...appearance,hairstyleId:'side-part-v1'}},{oppositeSelf:{...appearance,sourceGender:'female',targetGender:'male'}},{selectedStyleIds:['east-qipao-v1','east-song-v1']},{oppositeSelf:null},{selectedStyleIds:[]},{oppositeSelf:undefined}]){
    const value={...quote(),...change};assert.throws(()=>client(value).validate(value,quote()));await assert.rejects(client(value).create(input,'key'));
  }
  await assert.rejects(client(quote()).create({...input,oppositeSelf:undefined,styleIds:undefined},'key'));
});

import {createServer} from 'node:http';
import {fileURLToPath} from 'node:url';
const copy=value=>JSON.parse(JSON.stringify(value));
const sourceQuotes={
  opposite:()=>quote(),
  wardrobe:()=>{const value=quote();delete value.oppositeSelf;delete value.selectedStyleIds;return value;},
  selected:()=>{const value=sourceQuotes.wardrobe();return{...value,sku:'selected-age',priceVersion:'photo-retail-cny.v1',amountMinor:590,expectedCount:1,seriesId:null,seriesTitle:null,items:[{itemId:'age-37',targetAge:37,status:'awaiting_payment'}]};},
};
function changeSource(value,field){
  if(field==='source-root')value.sourceRootCommandId='other-root';
  if(field==='target-age')value.items.forEach(item=>item.targetAge=38);
  if(field==='item-id'){
    value.items[0].itemId=value.sku==='wardrobe-series'?'east-other-v1':'age-38';
    if(value.selectedStyleIds)value.selectedStyleIds[0]=value.items[0].itemId;
  }
  // This branch requires a selected-age ID and age to agree even before
  // comparing snapshots. Keep the changed snapshot independently valid.
  if(value.sku==='selected-age'&&['target-age','item-id'].includes(field)){
    value.items[0].itemId='age-38';value.items[0].targetAge=38;
  }
  return value;
}
for(const [kind,makeQuote] of Object.entries(sourceQuotes)){
  for(const field of ['source-root','target-age','item-id'])test(`${kind} progress refuses changed ${field} despite unchanged scope digest`,()=>{
    const before=makeQuote(),changed=changeSource(copy(before),field),subject=client(changed);
    assert.equal(subject.validate(before).purchaseId,before.purchaseId);
    assert.equal(subject.validate(changed).purchaseId,before.purchaseId);
    assert.throws(()=>subject.validate(changed,before),/PHOTO_PURCHASE_SCOPE_CHANGED/);
  });
  test(`${kind} progress accepts new checkout and generation metadata with immutable source and targets`,()=>{
    const before=makeQuote(),after={...copy(before),paymentState:'paid',state:'processing',commandId:'generated-order',
      checkout:{checkoutId:before.purchaseId,amountMinor:before.amountMinor,currency:before.currency,scopeSha256:before.scopeSha256},
      items:before.items.map((item,index)=>({...item,status:'pending',attempts:1,commandId:'generated-'+index}))};
    assert.equal(client(after).validate(after,before).paymentState,'paid');
  });
}
test('legacy missing and null source-root representations remain equivalent',()=>{
  const missing=sourceQuotes.selected();delete missing.sourceRootCommandId;
  const explicit={...copy(missing),sourceRootCommandId:null};
  assert.equal(client(explicit).validate(explicit,missing).purchaseId,missing.purchaseId);
  assert.equal(client(missing).validate(missing,explicit).purchaseId,missing.purchaseId);
});
async function httpProgress(t,changedPhase,changedField){
  const before={...quote(),paymentState:'paid'},phases=[],payments=[];
  const server=createServer((request,response)=>{
    const match=/^\/v1\/photo-purchases\/photo-[a-f0-9]{64}\/(checkout|confirm|fulfill)$/.exec(request.url);
    if(request.method!=='POST'||!match){response.writeHead(400);response.end();return;}
    const phase=match[1];phases.push(phase);
    const value={...copy(before),state:'processing',items:before.items.map((item,index)=>({...item,status:phase==='fulfill'?'pending':'unsubmitted',commandId:phase==='fulfill'?'generated-'+index:null}))};
    if(phase===changedPhase)changeSource(value,changedField);
    response.writeHead(200,{'content-type':'application/json'});response.end(JSON.stringify(value));
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  t.after(async()=>{server.closeAllConnections();await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));});
  const origin='http://127.0.0.1:'+server.address().port,owner={actorId:'user',tenantId:'tenant'};
  const api={idempotencyKey:()=> 'immutable-progress-key',requestForPurpose:async(path,purpose,options)=>{
    assert.equal(purpose,'age_transformation');
    const response=await fetch(origin+path,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(options.data),signal:AbortSignal.timeout(5000)});
    assert.equal(response.status,200);return{data:await response.json()};
  }};
  const module={exports:{}},subject=fileURLToPath(new URL('../miniprogram/services/photo-purchases.js',import.meta.url));
  runInNewContext(readFileSync(subject,'utf8'),{module,require:name=>name==='./api'?api:name==='./session'?{get:()=>owner,requireSession:()=>owner}:name==='./commerce'?{requestPayment:async value=>payments.push(value)}:name==='./wardrobe-catalog'?catalogModule.exports:name==='../policies/opposite-self'?policy:undefined,
    wx:{showModal(){throw Error('Paid order must not open a new purchase modal');}},setTimeout,clearTimeout},{filename:subject});
  return{subject:module.exports,before,phases,payments};
}
for(const phase of ['checkout','confirm','fulfill'])for(const field of ['source-root','target-age'])test(`real HTTP ${phase} rejects changed ${field}`,{timeout:10000},async t=>{
  const f=await httpProgress(t,phase,field);
  await assert.rejects(f.subject.execute(f.before),/PHOTO_PURCHASE_SCOPE_CHANGED/);
  assert.deepEqual(f.phases,['checkout','confirm','fulfill'].slice(0,['checkout','confirm','fulfill'].indexOf(phase)+1));
  assert.equal(f.payments.length,0);
});
test('real HTTP paid-order progress preserves immutable photo scope without another payment',{timeout:10000},async t=>{
  const f=await httpProgress(t);const result=await f.subject.execute(f.before);
  assert.deepEqual(f.phases,['checkout','confirm','fulfill']);assert.equal(f.payments.length,0);
  assert.equal(result.sourceRootCommandId,f.before.sourceRootCommandId);
  assert.deepEqual(copy(result.items.map(item=>[item.itemId,item.targetAge])),f.before.items.map(item=>[item.itemId,item.targetAge]));
});
