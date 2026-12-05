import assert from 'node:assert/strict';
import test from 'node:test';
import { sessionFixture } from './session-continuity-harness.mjs';

async function finishChat(f,pending) {
  let settled=false;pending.then(()=>{settled=true;},()=>{settled=true;});
  while(!settled&&!f.native.chat.length)await f.settle();
  f.native.chat[0]?.success({});
}

for(const clear of [false,true])for(const action of ['subscribe','chat'])test(`messaging discards old ${action} callback after reinstall clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),messaging=f.load('services/messaging.js');
  const pending=action==='subscribe'?messaging.requestSubscriptions(f.offer()):messaging.openCustomerService();
  if(action==='chat')while(!f.native.chat.length)await f.settle();
  const replacement=f.reinstall(clear),rejected=assert.rejects(pending,/MESSAGING_SESSION_CHANGED/);
  (action==='subscribe'?f.native.subscribe[0]:f.native.chat[0]).success({synthetic_template_0000001:'accept'});
  await rejected;assert.equal(f.session.get(),replacement);
  assert.equal(f.calls.filter(c=>c.stage==='record').length,0);
});

for(const stage of ['offer','record','grant'])test(`messaging fences ${stage} HTTP result after callback but before continuation`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),messaging=f.load('services/messaging.js');
  // Change in the same native-success stack, after the API's own check.
  const api=f.load('services/api.js'),method=api.requestForPurpose;
  api.requestForPurpose=(...args)=>method(...args).then(value=>{f.reinstall();return value;});
  const pending=stage==='offer'?messaging.loadSubscriptionOffer():stage==='grant'?messaging.openCustomerService():messaging.requestSubscriptions(f.offer());
  if(stage==='record')f.native.subscribe[0].success({synthetic_template_0000001:'accept'});
  await Promise.all([assert.rejects(pending,/MESSAGING_SESSION_CHANGED/),finishChat(f,pending)]);
  assert.equal(f.native.chat.length,0);
  assert.deepEqual(f.calls.map(c=>c.stage),[stage]);
});

test('actual HTTP same-session subscription, support and chat stay functional',{timeout:15000},async t=>{
  const f=await sessionFixture(t),messaging=f.load('services/messaging.js'),offer=await messaging.loadSubscriptionOffer();
  const pending=messaging.requestSubscriptions(offer);f.native.subscribe[0].success({synthetic_template_0000001:'accept'});
  assert.equal((await pending).state,'server_recorded');
  const chat=messaging.openCustomerService();while(!f.native.chat.length)await f.settle();f.native.chat[0].success({});
  assert.equal((await chat).ticketId,'synthetic-ticket');
  assert.equal((await messaging.submitMinimalTicket({category:'account',message:'Please help with my account'})).state,'queued');
});
