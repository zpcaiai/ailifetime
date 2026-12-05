import assert from 'node:assert/strict';
import test from 'node:test';
import { sessionFixture } from './session-continuity-harness.mjs';

for(const clear of [false,true])test(`invitation clears accepted state on new installation clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('privacy');await page.agree();assert.equal(page.data.agreed,true);
  f.reinstall(clear);page.onShow();assert.equal(page.data.agreed,false);
  await page.agree();assert.equal(page.data.agreed,true);assert.equal(f.calls.length,2);
});

for(const clear of [false,true])test(`late consent completion cannot authorize a replacement installation clear=${clear}`,{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('privacy'),api=f.load('services/api.js'),original=api.requestForPurpose;
  api.requestForPurpose=(...args)=>original(...args).then(value=>{f.reinstall(clear);return value;});
  await page.agree();assert.equal(f.calls.length,1);assert.equal(page.data.agreed,false);assert.equal(page.data.error,'');
});

test('actual-session invitation retains same-session successful and uncertain retry behavior',{timeout:15000},async t=>{
  const f=await sessionFixture(t),page=f.page('privacy');f.fail('consent');await page.agree();assert.equal(page.data.agreed,false);
  f.fail(null);await page.agree();assert.equal(page.data.agreed,true);await page.agree();assert.equal(f.calls.length,2);
  assert.equal(f.calls[0].data.input.id,f.calls[1].data.input.id);
  assert.equal(f.calls[1].data.input.participantId,'self');
  assert.deepEqual(f.calls[1].data.input.scope.actions,['ingest','transform']);
});
