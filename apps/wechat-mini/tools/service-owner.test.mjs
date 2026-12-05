import assert from 'node:assert/strict';
import test from 'node:test';
import { sessionFixture } from './session-continuity-harness.mjs';

async function finishNative(f,pending) {
  let settled=false;pending.then(()=>{settled=true;},()=>{settled=true;});
  while(!settled&&!f.native.subscribe.length&&!f.native.chat.length)await f.settle();
  f.native.subscribe[0]?.success({synthetic_template_0000001:'accept'});
  f.native.chat[0]?.success({});await pending;
}
function cleared(page) {
  assert.equal(page.data.offer,null);assert.equal(page.data.stateText,'');
  assert.equal(page.data.error,'');assert.equal(page.data.busy,false);
}

for(const clear of [false,true])for(const action of ['loadOffer','subscribe','customerService'])test(`service blocks ${action} before native/API dispatch after reinstall clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('service');await page.loadOffer();
  const count=f.calls.length;f.reinstall(clear);await finishNative(f,page[action]());
  assert.equal(f.calls.length,count);assert.equal(f.native.subscribe.length,0);assert.equal(f.native.chat.length,0);cleared(page);
});

for(const clear of [false,true])for(const [action,method]of [['loadOffer','loadSubscriptionOffer'],['subscribe','requestSubscriptions'],['customerService','openCustomerService']])test(`service rejects ${action} result between service and page continuation clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('service');await page.loadOffer();
  const service=f.load('services/messaging.js'),original=service[method];
  service[method]=(...args)=>original(...args).then(value=>{f.reinstall(clear);return value;});
  await finishNative(f,page[action]());cleared(page);
});

for(const clear of [false,true])test(`service onShow clears the old offer after reinstall clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('service');await page.loadOffer();
  f.reinstall(clear);page.onShow();cleared(page);await page.loadOffer();assert.equal(page.data.offer.offerId,'synthetic-offer');
});

test('service same-session offer, native choice and chat remain connected to actual HTTP',{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('service');await page.loadOffer();
  await finishNative(f,page.subscribe());assert.match(page.data.stateText,/服务端记录/);
  // The first synthetic callback has been consumed; finish the new chat only.
  f.native.subscribe.length=0;await finishNative(f,page.customerService());
  assert.match(page.data.stateText,/synthetic-ticket/);assert.equal(page.data.busy,false);
  assert.deepEqual(f.calls.map(c=>c.stage),['offer','record','grant']);
});
