import assert from 'node:assert/strict';
import test from 'node:test';
import { randomBytes } from 'node:crypto';
import { sessionFixture } from './session-continuity-harness.mjs';

async function start(f, action) {
  const page = f.page('account');
  const pending = action === 'rights' ? page.deletePrivacy() : page[action]();
  if (action === 'rights') {
    assert.equal(f.native.modal.length, 1); assert.equal(f.native.entropy.length, 0);
    f.native.modal[0].success({ confirm: true }); await f.settle();
  }
  return { page, pending };
}
function release(f, index = 0) {
  const input = f.native.entropy[index]; assert.equal(input?.length, 16); assert.equal(typeof input.success, 'function');
  const bytes = randomBytes(16); input.success({ randomValues: Uint8Array.from(bytes).buffer }); return bytes.toString('hex');
}
const prefixes = { refresh: 'refresh', logout: 'logout', rights: 'rights', support: 'support' };
for (const action of Object.keys(prefixes)) test(`native account ${action} waits for entropy, locks duplicate taps and sends its key`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), { page, pending } = await start(f, action);
  assert.equal(f.native.entropy.length, 1); assert.equal(f.calls.length, 0);
  await (action === 'rights' ? page.deletePrivacy() : page[action]()); assert.equal(f.native.entropy.length, 1);
  const suffix = release(f); await pending;
  assert.ok(f.calls.length > 0); assert.ok(f.calls[0].idempotency.startsWith(prefixes[action] + '-')); assert.ok(f.calls[0].idempotency.endsWith(suffix));
  if (action === 'refresh') { assert.deepEqual(f.calls.map(row => row.stage), ['refresh', 'verify', 'catalog']); assert.equal(page.data.authenticated, true); }
  if (action === 'logout') { assert.equal(f.session.get(), null); assert.equal(page.data.authenticated, false); }
  if (action === 'rights') { assert.equal(f.calls[0].data.input.requestId, f.calls[0].idempotency); assert.equal(page.data.privacyCases.length, 1); }
  if (action === 'support') { assert.equal(f.calls[0].data.ticketId, f.calls[0].idempotency); assert.equal(f.native.modal.length, 1); }
});
for (const action of Object.keys(prefixes)) for (const mode of ['reinstall', 'clear', 'hide']) test(`native account ${action} rejects ${mode} during entropy without sending`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), { page, pending } = await start(f, action);
  assert.equal(f.native.entropy.length, 1); const owner = f.session.get();
  if (mode === 'hide') page.onHide(); else f.reinstall(mode === 'clear');
  const replacement = f.session.get(); release(f); await pending;
  assert.equal(f.calls.length, 0); assert.equal(f.session.get(), mode === 'hide' ? owner : replacement);
  assert.ok(!page._privacyIntent); assert.ok(!page._supportIntent); assert.ok(!page._authRun); assert.ok(!page._logoutRun); assert.ok(!page._supportRun);
  assert.equal(page.data.privacyBusy, false);
});
for (const action of Object.keys(prefixes)) test(`native account ${action} recovers from entropy failure only on explicit retry`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), { page, pending } = await start(f, action);
  assert.equal(f.native.entropy.length, 1); f.native.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await pending;
  assert.equal(f.calls.length, 0); assert.equal(page.data.privacyBusy, false); assert.ok(!page._privacyIntent); assert.ok(!page._supportIntent);
  assert.ok(!page._authRun); assert.ok(!page._logoutRun); assert.ok(!page._supportRun);
  const retry = action === 'rights' ? page.deletePrivacy() : page[action]();
  if (action === 'rights') { f.native.modal.at(-1).success({ confirm: true }); await f.settle(); }
  assert.equal(f.native.entropy.length, 2); release(f, 1); await retry; assert.ok(f.calls.length > 0);
});
for (const action of ['rights', 'support']) test(`native account ${action} keeps the unresolved intent key on a same-owner retry`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }); f.fail(action === 'rights' ? 'rights-submit' : 'support');
  const { page, pending } = await start(f, action); assert.equal(f.native.entropy.length, 1); release(f); await pending;
  const key = f.calls[0].idempotency; f.fail(null);
  const retry = action === 'rights' ? page.deletePrivacy() : page.support();
  if (action === 'rights') { f.native.modal.at(-1).success({ confirm: true }); await f.settle(); }
  await retry; assert.equal(f.native.entropy.length, 1); assert.equal(f.calls.length, 2); assert.equal(f.calls[1].idempotency, key);
});
for (const action of Object.keys(prefixes)) test(`native account ${action} ignores an entropy failure after page hide`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), { page, pending } = await start(f, action);
  assert.equal(f.native.entropy.length, 1); page.onHide(); const error = page.data.error;
  f.native.entropy[0].fail({ errMsg: 'synthetic late entropy failure' }); await pending;
  assert.equal(f.calls.length, 0); assert.equal(page.data.error, error); assert.equal(page._visible, false);
});
test('native account support rechecks capability withdrawal before publishing its ticket intent', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), { page, pending } = await start(f, 'support');
  assert.equal(f.native.entropy.length, 1); f.app.globalData.policy = null; release(f); await pending;
  assert.equal(f.calls.length, 0); assert.ok(!page._supportIntent); assert.ok(page.data.error.length > 0);
});
test('native account signed-out logout needs no entropy or server write', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }); f.session.clear(); const page = f.page('account'); await page.logout();
  assert.equal(f.calls.length, 0); assert.equal(f.native.entropy.length, 0); assert.equal(page.data.authenticated, false); assert.ok(!page._logoutRun);
});
