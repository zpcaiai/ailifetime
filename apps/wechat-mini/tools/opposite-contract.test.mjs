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
function client(response){const module={exports:{}};
  runInNewContext(readFileSync(new URL('../miniprogram/services/photo-purchases.js',import.meta.url),'utf8'),{module,require:name=>name==='./api'?{requestForPurpose:async()=>({data:response}),idempotencyKey:()=> 'key'}:name==='./session'?{}:name==='./commerce'?{}:name==='./wardrobe-catalog'?catalogModule.exports:name==='../policies/opposite-self'?policy:undefined});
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
