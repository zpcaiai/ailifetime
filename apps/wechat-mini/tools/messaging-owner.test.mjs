import assert from 'node:assert/strict';
import test from 'node:test';
import { sessionFixture } from './session-continuity-harness.mjs';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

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

const ticketInput = () => ({ category: 'account', message: 'Please help with my account' });
function releaseMessageEntropy(f, index = 0) {
  const input = f.native.entropy[index]; assert.equal(input?.length, 16); assert.equal(typeof input.success, 'function');
  const bytes = randomBytes(16); input.success({ randomValues: Uint8Array.from(bytes).buffer }); return bytes.toString('hex');
}
test('native message entropy supplies the support key before HTTP dispatch', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), pending = f.load('services/messaging.js').submitMinimalTicket(ticketInput()); pending.catch(() => {});
  assert.equal(f.native.entropy.length, 1); assert.equal(f.calls.length, 0);
  const suffix = releaseMessageEntropy(f); assert.equal((await pending).state, 'queued');
  assert.ok(f.calls[0].idempotency.startsWith('support-ticket-')); assert.ok(f.calls[0].idempotency.endsWith(suffix));
  assert.equal(f.calls[0].purpose, 'customer_support');
});
test('native message entropy supplies the customer-service grant key before native chat', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), pending = f.load('services/messaging.js').openCustomerService(); pending.catch(() => {});
  assert.equal(f.native.entropy.length, 1); assert.equal(f.calls.length, 0); assert.equal(f.native.chat.length, 0);
  const suffix = releaseMessageEntropy(f); await finishChat(f, pending);
  assert.equal((await pending).state, 'customer_service_opened');
  assert.ok(f.calls[0].idempotency.startsWith('wechat-customer-service-')); assert.ok(f.calls[0].idempotency.endsWith(suffix));
  assert.equal(f.calls[0].purpose, 'customer_support'); assert.equal(f.native.chat.length, 1);
});
test('native message entropy starts after the subscription gesture and before recording acceptance', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), pending = f.load('services/messaging.js').requestSubscriptions(f.offer()); pending.catch(() => {});
  assert.equal(f.native.subscribe.length, 1); assert.equal(f.native.entropy.length, 0);
  f.native.subscribe[0].success({ synthetic_template_0000001: 'accept' }); await f.settle();
  assert.equal(f.native.entropy.length, 1); assert.equal(f.calls.length, 0);
  const suffix = releaseMessageEntropy(f); assert.equal((await pending).state, 'server_recorded');
  assert.ok(f.calls[0].idempotency.startsWith('wechat-subscribe-')); assert.ok(f.calls[0].idempotency.endsWith(suffix));
  assert.equal(f.calls[0].purpose, 'notifications');
});
for (const action of ['ticket', 'grant', 'subscribe']) test(`native message entropy blocks replacement identity for ${action}`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), messaging = f.load('services/messaging.js');
  const pending = action === 'ticket' ? messaging.submitMinimalTicket(ticketInput()) : action === 'grant' ? messaging.openCustomerService() : messaging.requestSubscriptions(f.offer()); pending.catch(() => {});
  if (action === 'subscribe') { f.native.subscribe[0].success({ synthetic_template_0000001: 'accept' }); await f.settle(); }
  assert.equal(f.native.entropy.length, 1); const replacement = f.reinstall(true), checked = assert.rejects(pending, /MESSAGING_SESSION_CHANGED/);
  releaseMessageEntropy(f); await checked;
  assert.equal(f.calls.length, 0); assert.equal(f.native.chat.length, 0); assert.equal(f.session.get(), replacement);
});
test('native message entropy failure leaves the support write unsent', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), pending = f.load('services/messaging.js').submitMinimalTicket(ticketInput()); pending.catch(() => {});
  assert.equal(f.native.entropy.length, 1); const checked = assert.rejects(pending, /SECURE_RANDOM_FAILED/);
  f.native.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await checked; assert.equal(f.calls.length, 0);
});
test('native message refusal requests no entropy or server authorization', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), pending = f.load('services/messaging.js').requestSubscriptions(f.offer());
  f.native.subscribe[0].success({ synthetic_template_0000001: 'reject' });
  assert.equal((await pending).state, 'not_authorized'); assert.equal(f.native.entropy.length, 0); assert.equal(f.calls.length, 0);
});
test('native message automatic callback keeps same-session support functional', async t => {
  const f = await sessionFixture(t); assert.equal((await f.load('services/messaging.js').submitMinimalTicket(ticketInput())).state, 'queued');
  assert.equal(f.native.entropy.length, 1); assert.match(f.calls[0].idempotency, /^support-ticket-\d+-[a-f0-9]{32}$/);
});
test('native message entropy revalidates offer expiry before recording authorization', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }); let now = Date.now();
  class OfferClock extends Date { static now() { return now; } }
  const url = new URL('../miniprogram/services/messaging.js', import.meta.url), module = { exports: {} };
  runInNewContext(readFileSync(url, 'utf8'), { module, Error, Date: OfferClock,
    require: name => { assert.ok(['./api', './session'].includes(name)); return name === './api' ? f.load('services/api.js') : f.session; },
    wx: { requestSubscribeMessage: input => f.native.subscribe.push(input) } }, { filename: url.pathname + '#offer-expiry-clock' });
  const pending = module.exports.requestSubscriptions(f.offer()); pending.catch(() => {});
  f.native.subscribe[0].success({ synthetic_template_0000001: 'accept' }); await f.settle(); assert.equal(f.native.entropy.length, 1);
  now += 120000; const checked = assert.rejects(pending, /SUBSCRIPTION_OFFER_INVALID/); releaseMessageEntropy(f); await checked;
  assert.equal(f.calls.length, 0);
});
