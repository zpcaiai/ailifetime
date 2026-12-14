import assert from 'node:assert/strict';
import test from 'node:test';
import { sessionFixture } from './session-continuity-harness.mjs';

for(const clear of [false,true])test(`account modal cannot submit after reinstall clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account'),pending=page.withdrawPrivacy();
  const replacement=f.reinstall(clear);f.native.modal[0].success({confirm:true});await pending;
  assert.equal(f.session.get(),replacement);assert.equal(f.calls.length,0);
  assert.equal(page.data.privacyCases.length,0);assert.equal(page.data.privacyMessage,'');
});

for(const clear of [false,true])for(const stage of ['verify','catalog'])test(`failed old refresh preserves reinstalled candidate at ${stage} clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account'),gate=f.hold(stage),pending=page.refresh();
  await gate.ready;const replacement=f.reinstall(clear);page.onShow();gate.release();await pending;
  assert.equal(f.session.get(),replacement);assert.equal(page.data.error,'');
  assert.equal(f.app.globalData.policy,null);
});

for(const clear of [false,true])for(const action of ['refresh','logout','support'])test(`account ${action} checks owner after API resolution clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account'),api=f.load('services/api.js'),original=api.request;
  let replacement;
  api.request=(...args)=>original(...args).then(value=>{replacement=f.reinstall(clear);return value;});
  await page[action]();assert.equal(f.session.get(),replacement);
  assert.equal(page.data.error,'');assert.equal(f.native.modal.length,0);
  assert.equal(f.calls.length,1);
});

for(const clear of [false,true])for(const action of ['queryPrivacy','withdrawPrivacy'])test(`account ${action} discards resolved private results clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account'),rights=f.load('services/rights.js');
  const method=action==='queryPrivacy'?'list':'submit',original=rights[method];
  rights[method]=(...args)=>original(...args).then(value=>{f.reinstall(clear);return value;});
  const pending=page[action]();if(action==='withdrawPrivacy')f.native.modal[0].success({confirm:true});await pending;
  assert.equal(f.calls.length,1);assert.equal(page.data.privacyCases.length,0);assert.equal(page.data.privacyMessage,'');
});

test('real refresh verifies and installs its own candidate, then loads the actual policy DTO',{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account');await page.refresh();
  assert.equal(f.session.get().accessToken,'synthetic-refreshed-session-token');
  assert.notEqual(f.app.globalData.policy,null);assert.equal(f.app.globalData.policy.count,1);assert.equal(page.data.error,'');
  assert.deepEqual(f.calls.map(c=>c.stage),['refresh','verify','catalog']);
  assert.equal(f.calls[1].authorization,'Bearer synthetic-refreshed-session-token');
});

for(const stage of ['verify','catalog'])test(`failed own refresh removes only its own candidate at ${stage}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account');f.fail(stage);await page.refresh();
  assert.equal(f.session.get(),null);assert.equal(f.app.globalData.policy,null);assert.equal(page.data.authenticated,false);
});

test('same-person explicit retry after reinstall retains the unresolved rights idempotency key',{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account');f.fail('rights-submit');
  let pending=page.withdrawPrivacy();f.native.modal[0].success({confirm:true});await pending;
  f.reinstall(true);page.onShow();f.fail(null);
  pending=page.withdrawPrivacy();f.native.modal[1].success({confirm:true});await pending;
  assert.equal(f.calls.length,2);assert.equal(f.calls[0].data.input.requestId,f.calls[1].data.input.requestId);
  assert.equal(page.data.privacyCases.length,1);assert.match(page.data.privacyMessage,/尚未完成/);
});

test('same-session support and logout use actual HTTP and preserve the normal lifecycle',{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account');await page.support();
  assert.equal(f.native.modal.length,1);assert.match(f.native.modal[0].content,/synthetic-ticket/);
  await page.logout();assert.equal(f.session.get(),null);assert.equal(f.app.globalData.policy,null);
  assert.deepEqual(f.calls.map(c=>c.stage),['support','logout']);
});

for(const clear of [false,true])test(`account onShow removes old private receipts only after a new installation clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account'),pending=page.withdrawPrivacy();
  f.native.modal[0].success({confirm:true});await pending;
  page.onShow();assert.equal(page.data.privacyCases.length,1);
  f.reinstall(clear);page.onShow();assert.equal(page.data.privacyCases.length,0);assert.equal(page.data.privacyMessage,'');
});

for(const clear of [false,true])test(`late logout error cannot mark the replacement account as failed clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('account'),gate=f.hold('logout');f.fail('logout');
  const pending=page.logout();await gate.ready;const replacement=f.reinstall(clear);page.onShow();gate.release();await pending;
  assert.equal(f.session.get(),replacement);assert.equal(page.data.error,'');assert.equal(page.data.authenticated,true);
});
