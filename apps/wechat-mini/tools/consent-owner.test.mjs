import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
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

function releaseConsentEntropy(f, index = 0) {
  const input = f.native.entropy[index];
  assert.equal(input?.length, 16); assert.equal(typeof input.success, 'function');
  const bytes = randomBytes(16); input.success({ randomValues: Uint8Array.from(bytes).buffer });
  return bytes.toString('hex');
}
test('native invitation entropy binds the consent body and header and locks repeated taps', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), page = f.page('privacy'), pending = page.agree();
  assert.equal(page.data.busy, true); assert.equal(f.native.entropy.length, 1); assert.equal(f.calls.length, 0);
  await page.agree(); assert.equal(f.native.entropy.length, 1);
  const suffix = releaseConsentEntropy(f); await pending;
  assert.equal(f.calls.length, 1); assert.equal(page.data.agreed, true); assert.equal(page.data.busy, false);
  assert.match(f.calls[0].idempotency, /^pair-consent-\d+-[a-f0-9]{32}$/);
  assert.ok(f.calls[0].idempotency.endsWith(suffix)); assert.equal(f.calls[0].data.input.id, f.calls[0].idempotency);
  assert.equal(f.calls[0].data.input.participantId, 'self');
});
for (const mode of ['reinstall', 'clear', 'hide', 'unload', 'asset', 'kind', 'participant']) test(`native invitation entropy rejects changed ${mode} before publishing or sending`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), page = f.page('privacy'), pending = page.agree();
  assert.equal(f.native.entropy.length, 1);
  if (mode === 'reinstall' || mode === 'clear') f.reinstall(mode === 'clear');
  else if (mode === 'hide' || mode === 'unload') page[mode === 'hide' ? 'onHide' : 'onUnload']();
  else page.setData(mode === 'asset' ? { assetId: 'replacement-source' } : mode === 'kind' ? { inviteKind: 'wardrobe' } : { participantId: 'replacement-partner' });
  releaseConsentEntropy(f); await pending;
  assert.equal(f.calls.length, 0); assert.equal(page.data.agreed, false); assert.equal(page.data.busy, false);
  assert.equal(page.consentId, null);
});
test('native invitation entropy failure releases busy and allows an explicit retry with a fresh ID', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), page = f.page('privacy'), pending = page.agree();
  assert.equal(f.native.entropy.length, 1); f.native.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await pending;
  assert.equal(f.calls.length, 0); assert.equal(page.data.busy, false); assert.equal(page.consentId, null);
  assert.match(page.data.error, /SECURE_RANDOM_FAILED/);
  const retry = page.agree(); assert.equal(f.native.entropy.length, 2);
  releaseConsentEntropy(f, 1); await retry; assert.equal(f.calls.length, 1); assert.equal(page.data.agreed, true);
});
test('old invitation entropy completion cannot clear or replace the new foreground run', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), page = f.page('privacy'), old = page.agree();
  assert.equal(f.native.entropy.length, 1); page.onHide(); page.onShow(); const fresh = page.agree();
  assert.equal(f.native.entropy.length, 2); releaseConsentEntropy(f); await old;
  assert.equal(f.calls.length, 0); assert.equal(page.consentId, null); assert.equal(page.data.busy, true);
  const suffix = releaseConsentEntropy(f, 1); await fresh;
  assert.equal(f.calls.length, 1); assert.ok(page.consentId.endsWith(suffix)); assert.equal(page.data.agreed, true);
});
