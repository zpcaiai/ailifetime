import assert from 'node:assert/strict';
import test from 'node:test';
import { nativeJourney } from './native-journey-harness.mjs';

async function fixture(t, action = 'normal') {
  const f = await nativeJourney(t, row => row.body?.query === 'consent.list' ? { body: { data: [
    { id: 'synthetic-own-grant', version: 1, participantId: 'self', purpose: 'age_transformation', status: 'active', scope: { resource: 'media.asset:synthetic-source', actions: ['wardrobe'] } },
    { id: 'synthetic-other-grant', version: 1, participantId: 'other', purpose: 'age_transformation', status: 'active', scope: { resource: 'media.asset:synthetic-source', actions: ['wardrobe'] } },
  ] } } : row.body?.command ? { body: { data: {} } } : { status: 503, body: { error: { code: 'SYNTHETIC_OUTCOME_UNKNOWN' } } }, { deferEntropy: true });
  const page = f.page('wardrobe'); page.active = true;
  page.setData({ rootId: 'synthetic-root', targetAge: 30, sourcePath: '/synthetic-private-source', selectedSeriesId: 'daily', selectedStyleIds: ['daily-white-v1'],
    accepted: true, bundleCount: 1, commandId: 'synthetic-outfit', result: { canRetry: true, attempts: 0 },
    context: { sourceAssetId: 'synthetic-source', sourceNode: { asset: { sha256: 'a'.repeat(64) } }, catalogVersion: 'lifetime-wardrobe.v3', oppositeSelf: { available: true, authorized: false } },
    people: [{ participantId: 'self', authorized: false }],
    ...(action === 'opposite' ? { creationMode: 'opposite', sourceGender: 'male', targetGender: 'female', hairstyleId: 'natural-short-v1' } : {}),
  });
  let entered; const ready = new Promise(resolve => entered = resolve), rng = f.wx.getRandomValues;
  f.wx.getRandomValues = input => { const value = rng(input); entered(); return value; };
  return { ...f, page, ready, action, run: () => page[action === 'normal' || action === 'opposite' ? 'submit' : action === 'withdraw' ? 'revoke' : 'retry']() };
}
const writes = f => f.calls.filter(row => row.body?.command || row.path === '/v1/photo-purchases' || row.path.endsWith('/retry'));
async function start(f) { const pending = f.run(); pending.catch(() => {}); await f.ready; return { pending }; }
function releaseAll(f) { return f.entropy.map((_, i) => f.release(i)); }
for (const action of ['normal', 'opposite']) test(`native wardrobe ${action} publishes all keys only after entropy and binds consent/purchase IDs`, async t => {
  const f = await fixture(t, action), { pending } = await start(f); assert.equal(f.entropy.length, action === 'opposite' ? 3 : 2);
  assert.equal(f.page.intent, null); assert.equal(f.calls.length, 0); assert.equal(f.page.data.busy, true);
  await f.run(); assert.equal(f.entropy.length, action === 'opposite' ? 3 : 2);
  const suffixes = releaseAll(f); await pending;
  assert.ok(f.page.intent.key.endsWith(suffixes[0])); assert.ok(f.page.intent.consentKey.endsWith(suffixes[1]));
  assert.equal(f.page.intent.uncertain, true); assert.equal(f.page.data.busy, false);
  assert.equal(f.calls[0].key, f.page.intent.consentKey); assert.equal(f.calls[0].body.input.id, f.calls[0].key);
  assert.equal(f.calls.at(-1).key, f.page.intent.key); assert.ok(f.calls.at(-1).key.startsWith('wardrobe-series-'));
  if (action === 'opposite') { assert.equal(f.calls[1].body.input.scope.actions[0], 'opposite_self'); assert.ok(f.calls[1].key.endsWith(suffixes[2])); }
});
for (const action of ['normal', 'opposite', 'retry', 'withdraw']) for (const mode of ['reinstall', 'clear', 'hide', 'scope']) test(`native wardrobe ${action} rejects ${mode} during entropy`, async t => {
  const f = await fixture(t, action), { pending } = await start(f); assert.ok(f.entropy.length > 0);
  if (mode === 'reinstall' || mode === 'clear') f.reinstall(mode === 'clear');
  else if (mode === 'hide') f.page.onHide();
  else { f.page.setData({ context: { ...f.page.data.context, sourceAssetId: 'other-source' }, commandId: 'other-outfit', targetAge: 40 }); }
  releaseAll(f); await pending; assert.equal(writes(f).length, 0); assert.equal(f.page.data.busy, false); assert.equal(f.page.intent, null);
});
for (const action of ['normal', 'opposite']) test(`native wardrobe ${action} rejects withdrawn confirmation before publishing its intent`, async t => {
  const f = await fixture(t, action), { pending } = await start(f); assert.ok(f.entropy.length > 0);
  f.page.consentChanged({ detail: { value: [] } }); releaseAll(f); await pending;
  assert.equal(writes(f).length, 0); assert.equal(f.page.intent, null); assert.equal(f.page.data.busy, false);
});
for (const action of ['normal', 'opposite', 'retry', 'withdraw']) test(`native wardrobe ${action} entropy failure sends no write or partial intent`, async t => {
  const f = await fixture(t, action), { pending } = await start(f); assert.ok(f.entropy.length > 0);
  f.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); f.entropy.slice(1).forEach((_, i) => f.release(i + 1)); await pending;
  assert.equal(writes(f).length, 0); assert.equal(f.page.intent, null); assert.equal(f.page.data.busy, false);
});
for (const action of ['retry', 'withdraw']) test(`native wardrobe ${action} uses a native key and retains the original resource`, async t => {
  const f = await fixture(t, action), { pending } = await start(f); assert.equal(f.entropy.length, 1);
  const suffix = f.release(); await pending; const row = writes(f)[0]; assert.ok(row.key.endsWith(suffix));
  assert.ok(row.key.startsWith(action === 'retry' ? 'wardrobe-retry-' : 'wardrobe-withdraw-'));
  if (action === 'withdraw') assert.equal(row.body.input.consentId, 'synthetic-own-grant'); else assert.equal(row.body.targetAge, 30);
  assert.equal(row.authorization, 'Bearer synthetic-native-journey-token');
});
test('native wardrobe uncertain same-owner retry reuses all intent IDs without new entropy', async t => {
  const f = await fixture(t), { pending } = await start(f); assert.equal(f.entropy.length, 2); releaseAll(f); await pending;
  const intent = f.page.intent, keys = writes(f).map(row => row.key); await f.run();
  assert.equal(f.entropy.length, 2); assert.equal(f.page.intent, intent); assert.deepEqual(writes(f).slice(keys.length).map(row => row.key), keys);
});

const seriesPurchaseId = 'photo-' + 'd'.repeat(64);
const seriesItemId = 'daily-white-v1';
const seriesOrderPath = '/v1/photo-purchases/' + seriesPurchaseId;
const seriesRetryPath = `${seriesOrderPath}/items/${seriesItemId}/retry`;
const itemEvent = { currentTarget: { dataset: { item: seriesItemId } } };

async function retrySeriesFixture(t, holdRetryResponse = false) {
  const { WARDROBE_STYLES, WARDROBE_SERIES } = await import('../../../packages/capabilities/dist/wardrobe-plan.js');
  const age = 37;
  const wardrobePath = '/v1/timelines/synthetic-root/nodes/37/wardrobe?catalogVersion=lifetime-wardrobe.v3';
  const context = {
    sourceAssetId: 'synthetic-source', sourceRootCommandId: 'synthetic-root', targetAge: age,
    policyVersion: 'wardrobe-edit-consent-v1', catalogVersion: 'lifetime-wardrobe.v3', series: WARDROBE_SERIES,
    sourceNode: { status: 'ready', targetAge: age, asset: { sha256: 'a'.repeat(64) } },
    participants: [{ participantId: 'self', position: 'single', authorized: true }],
    styles: WARDROBE_STYLES.map(style => ({
      ...style, description: style.description ?? style.label, seriesId: style.seriesId ?? 'legacy',
      seriesLabel: style.seriesLabel ?? '基础款', minAge: style.minAge ?? 0, maxAge: style.maxAge ?? 100,
      minPeople: style.minPeople ?? 1, legacy: !style.seriesId, unavailableReason: '',
      available: age >= (style.minAge ?? 0) && age <= (style.maxAge ?? 100) && (style.minPeople ?? 1) <= 1,
    })),
  };
  let enteredRetry, releaseRetry;
  const retryReceived = new Promise(resolve => { enteredRetry = resolve; });
  const retryResponse = new Promise(resolve => { releaseRetry = resolve; });
  t.after(releaseRetry);
  let retryCount = 0;
  const f = await nativeJourney(t, async row => {
    if (row.path === wardrobePath && row.method === 'GET') return { body: { data: context } };
    if (row.path === seriesOrderPath && row.method === 'GET') return { body: { data: {
      schemaVersion: 'ltm.photo-purchase.v1', purchaseId: seriesPurchaseId, sku: 'wardrobe-series',
      sourceRootCommandId: 'synthetic-root', seriesId: 'daily', priceVersion: 'photo-retail-cny.v1', amountMinor: 990,
      currency: 'CNY', scopeSha256: 'b'.repeat(64), expectedCount: 1, readyCount: 0,
      state: 'processing', paymentState: 'paid',
      items: [{ itemId: seriesItemId, targetAge: age, status: retryCount ? 'retrying' : 'failed',
        attempts: retryCount ? 2 : 1, canRetry: !retryCount }],
    } } };
    if (row.path === seriesRetryPath && row.method === 'POST') {
      retryCount++;
      enteredRetry();
      if (holdRetryResponse) await retryResponse;
      return { body: { data: {} } };
    }
    assert.fail(`Unexpected series request ${row.method} ${row.path}`);
  }, { deferEntropy: true, wx: { requestPayment() { assert.fail('An item retry must not request payment'); } } });
  const page = f.page('wardrobe');
  await page.onLoad({ purchaseId: seriesPurchaseId });
  assert.equal(page.data.error, '');
  assert.equal(page.data.seriesItems[0]?.attempts, 1);
  assert.equal(page.data.seriesItems[0]?.canRetry, true);
  return { ...f, page, retryReceived, releaseRetry, wardrobePath };
}

for (const change of ['hide', 'replace order', 'replace item', 'advance attempt']) {
  test(`native wardrobe series retry blocks ${change} during key preparation`, { timeout: 5000 }, async t => {
    const f = await retrySeriesFixture(t);
    const before = f.calls.length;
    const pending = f.page.retrySeries(itemEvent);
    assert.equal(f.entropy.length, 1);
    assert.equal(f.calls.length, before);
    if (change === 'hide') f.page.onHide();
    else if (change === 'replace order') f.page.setData({ purchaseId: 'photo-' + 'e'.repeat(64) });
    else if (change === 'replace item') f.page.setData({ seriesItems: [{ ...f.page.data.seriesItems[0] }] });
    else f.page.data.seriesItems[0].attempts++;
    f.release();
    await pending;
    assert.equal(f.calls.length, before, 'a stale series retry must not dispatch after key preparation');
    assert.equal(f.page.data.busy, false);
  });
}

test('native wardrobe series retry stops read-back when the page hides during the POST', { timeout: 5000 }, async t => {
  const f = await retrySeriesFixture(t, true);
  const before = f.calls.length;
  const pending = f.page.retrySeries(itemEvent);
  f.release();
  try {
    await f.retryReceived;
    f.page.onHide();
  } finally { f.releaseRetry(); }
  await pending;
  assert.deepEqual(f.calls.slice(before).map(row => [row.method, row.path]), [['POST', seriesRetryPath]],
    'a stale series retry response must not dispatch a purchase read-back');
  assert.equal(f.page.data.seriesItems.length, 0);
});

test('native wardrobe series retry preserves its order, key and refreshed item on an active page', { timeout: 5000 }, async t => {
  const f = await retrySeriesFixture(t);
  const before = f.calls.length;
  const pending = f.page.retrySeries(itemEvent);
  const suffix = f.release();
  await pending;
  const calls = f.calls.slice(before);
  assert.deepEqual(calls.map(row => [row.method, row.path]), [
    ['POST', seriesRetryPath], ['GET', seriesOrderPath], ['GET', f.wardrobePath], ['GET', seriesOrderPath],
  ]);
  assert.deepEqual(calls[0].body, { attempt: 2 });
  assert.match(calls[0].key, /^photo-order-\d+-[a-f0-9]{32}$/);
  assert.ok(calls[0].key.endsWith(suffix));
  assert.equal(f.page.data.purchaseId, seriesPurchaseId);
  assert.equal(f.page.data.seriesItems[0].status, 'retrying');
  assert.equal(f.page.data.seriesItems[0].attempts, 2);
  assert.equal(f.page.data.busy, false);
});
