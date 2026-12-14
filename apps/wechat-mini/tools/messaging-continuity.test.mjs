import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
const offer=()=>({schemaVersion:'ltm.wechat.subscription-offer.v1',offerId:'synthetic-offer',revision:1,templateIds:['synthetic_template_0000001'],expiresAt:new Date(Date.now()+60000).toISOString()});
const grant=()=>({schemaVersion:'ltm.wechat.customer-service-grant.v1',corpId:'ww0123456789abcdef',extInfoUrl:'https://support.product.cn/chat',ticketId:'synthetic-ticket',expiresAt:new Date(Date.now()+60000).toISOString()});
function fixture(){
 let actor={actorId:'self',tenantId:'tenant',accessToken:'synthetic-token'},release,subscribe,chat,current=true,wait=false,enter;const entered=new Promise(resolve=>enter=resolve),module={exports:{}},calls=[],opened=[];
 const api={idempotencyKey:()=> 'synthetic-key',async requestForPurpose(path){calls.push(path);if(wait){enter();await new Promise(resolve=>release=resolve);}
  return {data:path.endsWith('subscription-offer')?offer():path.endsWith('customer-service-grants')?grant():{schemaVersion:'ltm.wechat.subscription-authorization.v1',offerId:'synthetic-offer',revision:1,state:'server_recorded',authorizationReferences:['synthetic-reference']}};}};
 const session={get:()=>actor,requireSession:()=>{if(!actor)throw Error('AUTHENTICATION_REQUIRED');return actor;}};
 runInNewContext(readFileSync(new URL('../miniprogram/services/messaging.js',import.meta.url),'utf8'),{module,require:n=>n==='./api'?api:session,Error,URL,
  wx:{requestSubscribeMessage:input=>subscribe=input,openCustomerServiceChat:input=>{opened.push(input);chat=input;}}});
 return {api:module.exports,calls,opened,options:{isCurrent:()=>current},subscribe:()=>subscribe,chat:()=>chat,release:()=>release(),wait:()=>wait=true,entered:()=>entered,
  change(mode){if(mode==='hide')current=false;else actor=mode==='logout'?null:{...actor,[mode]:'other'};}};
}
for(const mode of ['actorId','tenantId','accessToken','logout','hide'])test(`notification result cannot be written under ${mode}`,async()=>{
 const f=fixture(),pending=f.api.requestSubscriptions(offer(),f.options);f.change(mode);f.subscribe().success({synthetic_template_0000001:'accept'});
 await assert.rejects(pending);assert.equal(f.calls.length,0);
});
for(const mode of ['actorId','accessToken','hide'])test(`customer-service grant cannot open native chat after ${mode}`,async()=>{
 const f=fixture();f.wait();const pending=f.api.openCustomerService(f.options),rejected=assert.rejects(pending);await f.entered();assert.equal(f.calls.length,1);f.change(mode);f.release();
 await new Promise(resolve=>setImmediate(resolve));f.chat()?.success({});await rejected;assert.equal(f.opened.length,0);
});
test('messaging retains the same-owner native subscribe and chat path and rejects invalid expiry dates',async()=>{
 const f=fixture();await f.api.loadSubscriptionOffer();const pending=f.api.requestSubscriptions(offer(),f.options);f.subscribe().success({synthetic_template_0000001:'accept'});
 assert.equal((await pending).state,'server_recorded');const chat=f.api.openCustomerService(f.options);await new Promise(resolve=>setImmediate(resolve));f.chat().success({});assert.equal((await chat).ticketId,'synthetic-ticket');
 assert.throws(()=>f.api.validateOffer({...offer(),expiresAt:'not-a-date'}),/SUBSCRIPTION_OFFER_INVALID/);
 assert.throws(()=>f.api.validateCustomerServiceGrant({...grant(),expiresAt:'not-a-date'}),/CUSTOMER_SERVICE_GRANT_INVALID/);
});
