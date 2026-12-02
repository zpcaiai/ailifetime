import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {LifeTimeMachineRuntime} from '@ltm/core';
import {createApiServer,StaticTokenAuthenticator} from '../dist/index.js';
import {PhotoPurchaseService,PHOTO_PURCHASE_COLLECTION} from '../dist/photo-purchases.js';
import {withOppositeFixture,appearance} from './opposite-self.test.mjs';

const input=(extra={})=>({sku:'wardrobe-series',sourceRootCommandId:'root',targetAge:37,seriesId:'east',oppositeSelf:appearance,styleIds:['east-qipao-v1','east-song-v1'],...extra});
function payments(){let checkout;return {
  async preparePhotoCheckout(actor,i){checkout={schemaVersion:'ltm.photo-checkout.v1',checkoutId:i.purchaseId,orderId:'synthetic-order-'+i.purchaseId,amountMinor:i.amountMinor,currency:'CNY',scopeSha256:i.scopeSha256};return checkout;},
  async getPayment(){return{...checkout,schemaVersion:'ltm.wechat.payment-projection.v1',state:'paid',version:1,updatedAt:new Date().toISOString(),providerTransactionReference:'test-payment-boundary-only'};}
};}
test('opposite series orders bind selected outfits and hairstyle through real paid fulfillment and durable SQL reopen',()=>withOppositeFixture(async f=>{
  await f.grant('wardrobe');await f.grant('opposite_self');const pay=payments();
  const service=new PhotoPurchaseService(f.runtime,f.registry,f.store,pay);
  const purchase=await service.create(f.actor,input(),'selected-variant');assert.equal(purchase.amountMinor,1990);assert.equal(purchase.expectedCount,2);assert.deepEqual(purchase.oppositeSelf,appearance);assert.deepEqual(purchase.selectedStyleIds,['east-song-v1','east-qipao-v1']);
  assert.equal((await service.create(f.actor,input({styleIds:['east-song-v1','east-qipao-v1']}),'selected-variant')).purchaseId,purchase.purchaseId);
  for(const extra of [{oppositeSelf:{...appearance,hairstyleId:'side-part-v1'}},{styleIds:['east-qipao-v1']},{oppositeSelf:{...appearance,sourceGender:'female',targetGender:'male'}}])await assert.rejects(service.create(f.actor,input(extra),'selected-variant'),/idempotency|conflict/i);
  await assert.rejects(service.fulfill(f.actor,purchase.purchaseId),/checkout/);
  await service.checkout(f.actor,purchase.purchaseId);const fulfilled=await service.fulfill(f.actor,purchase.purchaseId);assert.equal(fulfilled.items.length,2);
  for(const item of fulfilled.items){const command=f.runtime.getRecord(f.actor,'generation.timeline-commands',item.commandId);assert.deepEqual(command.data.wardrobeEdit.selections,[{participantId:'user',styleId:item.itemId,oppositeSelf:appearance}]);assert.equal(command.data.generationPlan.wardrobePolicy.version,'opposite-self.v1');}
  const before=f.runtime.getRecord(f.actor,PHOTO_PURCHASE_COLLECTION,purchase.purchaseId),sha=createHash('sha256').update(JSON.stringify(before)).digest('hex');
  f.runtime.close();const reopened=new LifeTimeMachineRuntime(f.runtimeOptions);
  try {const row=reopened.getRecord(f.actor,PHOTO_PURCHASE_COLLECTION,purchase.purchaseId);assert.equal(createHash('sha256').update(JSON.stringify(row)).digest('hex'),sha);
    const restored=new PhotoPurchaseService(reopened,f.registry,f.store,pay);const result=await restored.fulfill(f.actor,purchase.purchaseId);assert.deepEqual(result.items.map(i=>i.commandId),fulfilled.items.map(i=>i.commandId));assert.deepEqual(result.oppositeSelf,appearance);
    console.log(JSON.stringify({proof:'OPPOSITE_PURCHASE_SQL_REOPEN',rowSha256:sha}));
  } finally {reopened.close();}
}));
test('opposite orders reject missing consent and invalid/cross-series outfit subsets before payment',()=>withOppositeFixture(async f=>{
  await f.grant('wardrobe');const service=new PhotoPurchaseService(f.runtime,f.registry,f.store);
  await assert.rejects(service.create(f.actor,input(),'no-extra-consent'),{code:'CONSENT_REQUIRED'});const consent=await f.grant('opposite_self');
  for(const extra of [{styleIds:[]},{styleIds:['east-qipao-v1','east-qipao-v1']},{styleIds:['winter-wool-v1']},{styleIds:['unknown']},{oppositeSelf:null},{amountMinor:1},{oppositeSelf:{...appearance,targetGender:'male'}},{oppositeSelf:{...appearance,prompt:'arbitrary'}}])await assert.rejects(service.create(f.actor,input(extra),'bad-'+JSON.stringify(extra).length));
  f.runtime.withdrawConsent(f.actor,{consentId:consent.id,expectedVersion:consent.version,reason:'withdraw before purchase',idempotencyKey:'purchase-withdraw'});
  await assert.rejects(service.create(f.actor,input(),'after-withdraw'),{code:'CONSENT_REQUIRED'});
}));
test('public consumer HTTP creates, pays and fulfills an opposite outfit selection, preserving scope and denying another account',()=>withOppositeFixture(async f=>{
  await f.grant('wardrobe');await f.grant('opposite_self');
  let checkout,state='pending',sequence=0;
  const platform={async preparePhotoCheckout(actor,i){checkout={schemaVersion:'ltm.photo-checkout.v1',checkoutId:i.purchaseId,orderId:'opposite-http-'+i.purchaseId,amountMinor:i.amountMinor,currency:'CNY',scopeSha256:i.scopeSha256};return checkout;},
    async getPayment(){return{...checkout,schemaVersion:'ltm.wechat.payment-projection.v1',state,version:1,updatedAt:new Date().toISOString(),providerTransactionReference:state==='paid'?'synthetic-http-merchant-proof':null};}};
  const server=createApiServer({runtime:f.runtime,capabilityRegistry:f.registry,timelineArtifacts:f.store,appEnvironment:'test',staticDirectory:null,clientIntegrations:{wechatPlatform:platform},authenticator:new StaticTokenAuthenticator(['user','other'].map(actorId=>({actorId,tenantId:'tenant',roles:['consumer'],token:'opposite-http-token-'+actorId,allowedPurposes:['age_transformation']})))});
  server.listen(0,'127.0.0.1');await once(server,'listening');const base='http://127.0.0.1:'+server.address().port;
  async function request(path,body,actor='user'){const r=await fetch(base+path,{method:body===undefined?'GET':'POST',headers:{authorization:'Bearer opposite-http-token-'+actor,'x-purpose':'age_transformation','content-type':'application/json','idempotency-key':'opposite-http-'+(++sequence)},...(body===undefined?{}:{body:JSON.stringify(body)})});return{status:r.status,body:await r.json()};}
  try {
    const created=await request('/v1/photo-purchases',input());assert.equal(created.status,201,JSON.stringify(created.body));const purchase=created.body.data,prefix='/v1/photo-purchases/'+purchase.purchaseId;
    assert.deepEqual(purchase.oppositeSelf,appearance);assert.equal(purchase.expectedCount,2);assert.equal((await request(prefix,undefined,'other')).status,403);
    assert.equal((await request(prefix+'/checkout',{})).status,200);assert.equal((await request(prefix+'/fulfill',{})).status,409);
    state='paid';const fulfilled=await request(prefix+'/fulfill',{});assert.equal(fulfilled.status,200,JSON.stringify(fulfilled.body));assert.deepEqual(fulfilled.body.data.oppositeSelf,appearance);
    const ids=fulfilled.body.data.items.map(i=>i.commandId);assert.deepEqual((await request(prefix+'/fulfill',{})).body.data.items.map(i=>i.commandId),ids);
    for(const id of ids){const row=f.runtime.getRecord(f.actor,'generation.timeline-commands',id);assert.deepEqual(row.data.wardrobeEdit.selections[0].oppositeSelf,appearance);}
    assert.equal((await request('/v1/timelines/root/nodes/37/wardrobe',{selections:f.selections})).status,403);
  } finally {await new Promise(r=>server.close(r));}
}));
