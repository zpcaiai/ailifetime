import assert from 'node:assert/strict';
import test from 'node:test';
import { nativeJourney } from './native-journey-harness.mjs';

const id = 'photo-' + 'a'.repeat(64);
const input = () => ({ sku: 'selected-age', generation: { targetAges: [37] } });
async function fixture(t) {
  const quote = { schemaVersion: 'ltm.photo-purchase.v1', purchaseId: id, sku: 'selected-age', title: 'Synthetic quote', priceVersion: 'photo-retail-cny.v1',
    amountMinor: 590, currency: 'CNY', expectedCount: 1, seriesId: null, seriesTitle: null, scopeSha256: 'b'.repeat(64), checkout: null, paymentState: 'pending',
    commandId: null, state: 'awaiting_payment', readyCount: 0, items: [{ itemId: 'age-37', targetAge: 37, status: 'awaiting_payment', attempts: 0, canRetry: false, commandId: null, downloadPath: null }] };
  const f = await nativeJourney(t, row => ({ body: { data: row.path === '/v1/photo-purchases' && row.method === 'GET' ? { items: [quote], nextCursor: null } : quote } }), { deferEntropy: true });
  return { ...f, purchases: f.load('services/photo-purchases.js') };
}
function start(f, action) { const pending = action === 'create' ? f.purchases.create(input()) : f.purchases.retry(id, 'age-37', 1); pending.catch(() => {}); return pending; }
for (const action of ['create', 'retry']) test(`native order ${action} binds its callback key before actual HTTP`, async t => {
  const f = await fixture(t), pending = start(f, action); assert.equal(f.entropy.length, 1); assert.equal(f.calls.length, 0);
  const suffix = f.release(); await pending; assert.match(f.calls[0].key, /^photo-order-\d+-[a-f0-9]{32}$/); assert.ok(f.calls[0].key.endsWith(suffix));
  assert.equal(f.calls[0].authorization, 'Bearer synthetic-native-journey-token'); assert.equal(f.calls[0].purpose, 'age_transformation');
});
for (const action of ['create', 'retry']) for (const clear of [false, true]) test(`native order ${action} refuses identical session replacement clear=${clear}`, async t => {
  const f = await fixture(t), pending = start(f, action); assert.equal(f.entropy.length, 1); const replacement = f.reinstall(clear);
  const stopped = assert.rejects(pending, /PHOTO_ACCOUNT_CHANGED/); f.release(); await stopped;
  assert.equal(f.calls.length, 0); assert.equal(f.session.get(), replacement);
});
for (const action of ['create', 'retry']) test(`native order ${action} entropy failure sends nothing and explicit retry remains possible`, async t => {
  const f = await fixture(t), pending = start(f, action); assert.equal(f.entropy.length, 1); const stopped = assert.rejects(pending, /SECURE_RANDOM_FAILED/);
  f.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await stopped; assert.equal(f.calls.length, 0);
  const fresh = start(f, action); assert.equal(f.entropy.length, 2); f.release(1); await fresh; assert.ok(f.calls.length > 0);
});
test('native order explicit stable key and reads require no additional entropy', async t => {
  const f = await fixture(t); await f.purchases.create(input(), 'synthetic-stable-order-key'); await f.purchases.get(id); await f.purchases.listPage();
  assert.equal(f.entropy.length, 0); assert.equal(f.calls[0].key, 'synthetic-stable-order-key'); assert.deepEqual(f.calls.map(row => row.method), ['POST', 'GET', 'GET']);
});
test('native order keeps the original generation input when its caller mutates the object during entropy', async t => {
  const f = await fixture(t), value = input(), pending = f.purchases.create(value); pending.catch(() => {}); assert.equal(f.entropy.length, 1);
  value.generation.targetAges[0] = 50; f.release(); const quote = await pending;
  assert.deepEqual(f.calls[0].body.generation.targetAges, [37]); assert.equal(quote.items[0].targetAge, 37);
});
test('native order rejects invalid selected ages before requesting entropy or HTTP', async t => {
  const f = await fixture(t); await assert.rejects(f.purchases.create({ sku: 'selected-age', generation: { targetAges: [101] } }), /PHOTO_PURCHASE_INVALID/);
  for (const value of [null, undefined, [], 'synthetic-invalid-input']) await assert.rejects(f.purchases.create(value), /PHOTO_PURCHASE_INVALID/);
  assert.equal(f.entropy.length, 0); assert.equal(f.calls.length, 0);
});
