import assert from 'node:assert/strict';
import test from 'node:test';
import { nativeJourney } from './native-journey-harness.mjs';

const event = () => ({ currentTarget: { dataset: { id: 'synthetic-work' } } });
async function fixture(t) {
  const f = await nativeJourney(t, row => {
    if (row.path === '/v1/capabilities/B10') return { body: { data: { recordId: 'synthetic-record', externalCommandId: 'synthetic-export' } } };
    if (row.path === '/v1/queries') return { status: 503, body: { error: { code: 'SYNTHETIC_PROJECTION_UNAVAILABLE' } } };
    if (row.method === 'GET') return { body: { data: { commandId: 'synthetic-root', expectedCount: 1, nodes: [{ targetAge: 30, status: 'failed' }] } } };
    return { body: { data: {} } };
  }, { deferEntropy: true });
  const page = f.page('library'); page.setData({ items: [{ id: 'synthetic-work', participantIds: ['another-participant'], provenanceId: 'synthetic-proof' }],
    activeCommandId: 'synthetic-root', selectedNode: { targetAge: 30, attempts: 0, canRetry: true } });
  page.shareGrants['synthetic-work'] = [{ workId: 'synthetic-work', commandId: 'synthetic-export', recordId: 'synthetic-record', reference: 'synthetic-reference', expiresAt: new Date(Date.now() + 60000).toISOString(), state: 'active' }];
  return { ...f, page };
}
async function start(f, action) {
  if (action === 'retry') return { pending: f.page.retryAge() };
  if (action === 'revoke') return { pending: f.page.revoke(event()) };
  if (action === 'consent') {
    const pending = f.page.ensureExplicitSharingConsent('synthetic-work', ['self']); pending.catch(() => {});
    assert.equal(f.modals.length, 1); assert.equal(f.entropy.length, 0); f.modals[0].success({ confirm: true }); await f.settle(); return { pending };
  }
  f.page.shareGrants = Object.create(null); const pending = f.page.prepareShare(event()); await f.settle(); return { pending };
}
const prefixes = { retry: 'timeline-retry', share: 'share', consent: 'sharing-consent', revoke: 'share-revoke' };
for (const action of Object.keys(prefixes)) test(`native library ${action} binds its native key before the write`, async t => {
  const f = await fixture(t), { pending } = await start(f, action); assert.equal(f.entropy.length, 1); assert.equal(f.calls.length, 0);
  const suffix = f.release(); await pending; assert.ok(f.calls[0].key.startsWith(prefixes[action] + '-')); assert.ok(f.calls[0].key.endsWith(suffix));
  assert.equal(f.calls[0].authorization, 'Bearer synthetic-native-journey-token');
  if (action === 'consent') assert.equal(f.calls[0].body.input.id, f.calls[0].key);
});
for (const action of Object.keys(prefixes)) for (const mode of ['reinstall', 'clear', 'hide', 'resource']) test(`native library ${action} refuses changed ${mode} while waiting`, async t => {
  const f = await fixture(t), { pending } = await start(f, action); assert.equal(f.entropy.length, 1);
  if (mode === 'reinstall' || mode === 'clear') f.reinstall(mode === 'clear');
  else if (mode === 'hide') f.page.onHide();
  else { f.page.loadEpoch++; f.page.setData({ activeCommandId: 'different-root', selectedNode: { targetAge: 40, attempts: 0, canRetry: true } }); }
  const stopped = action === 'consent' ? assert.rejects(pending, /SHARE_REQUEST_CANCELLED/) : pending;
  f.release(); await stopped; assert.equal(f.calls.length, 0); assert.equal(f.page.shareSubmitting.size, 0); assert.equal(f.page.data.timelineBusy, false);
});
for (const action of ['retry', 'share', 'revoke']) test(`native library ${action} admits no duplicate while entropy is pending`, async t => {
  const f = await fixture(t), { pending } = await start(f, action); assert.equal(f.entropy.length, 1);
  const again = action === 'retry' ? f.page.retryAge() : action === 'share' ? f.page.prepareShare(event()) : f.page.revoke(event());
  await again; assert.equal(f.entropy.length, 1); f.release(); await pending;
});
for (const action of Object.keys(prefixes)) test(`native library ${action} entropy failure sends no request and releases its lock`, async t => {
  const f = await fixture(t), { pending } = await start(f, action); assert.equal(f.entropy.length, 1);
  const stopped = action === 'consent' ? assert.rejects(pending, /SECURE_RANDOM_FAILED/) : pending;
  f.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await stopped;
  assert.equal(f.calls.length, 0); assert.equal(f.page.shareSubmitting.size, 0); assert.equal(f.page.data.timelineBusy, false);
});
test('native library sharing consent refusal uses no entropy or command', async t => {
  const f = await fixture(t), pending = f.page.ensureExplicitSharingConsent('synthetic-work', ['self']);
  const stopped = assert.rejects(pending, /SHARING_CONSENT_NOT_CONFIRMED/); f.modals[0].success({ confirm: false }); await stopped;
  assert.equal(f.entropy.length, 0); assert.equal(f.calls.length, 0);
});
test('native library share rechecks capability withdrawal after entropy', async t => {
  const f = await fixture(t), { pending } = await start(f, 'share'); assert.equal(f.entropy.length, 1);
  f.app.globalData.policy = null; f.release(); await pending; assert.equal(f.calls.length, 0);
});
