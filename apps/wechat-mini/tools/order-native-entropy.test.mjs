import assert from 'node:assert/strict';
import test from 'node:test';
import { nativeJourney } from './native-journey-harness.mjs';

const id = 'photo-' + 'a'.repeat(64);
const input = () => ({ sku: 'selected-age', generation: { targetAges: [37] } });
async function fixture(t, awaitingPayment = false) {
  const quote = { schemaVersion: 'ltm.photo-purchase.v1', purchaseId: id, sku: 'selected-age', title: 'Synthetic quote', priceVersion: 'photo-retail-cny.v1',
    amountMinor: 590, currency: 'CNY', expectedCount: 1, seriesId: null, seriesTitle: null, scopeSha256: 'b'.repeat(64), checkout: null, paymentState: 'pending',
    commandId: null, state: 'awaiting_payment', readyCount: 0, items: [{ itemId: 'age-37', targetAge: 37, status: 'awaiting_payment', attempts: 0, canRetry: false, commandId: null, downloadPath: null }] };
  const paid = { ...quote, paymentState: 'paid', state: 'processing',
    items: [{ ...quote.items[0], status: 'pending' }] };
  const f = await nativeJourney(t, row => {
    if (row.path === '/v1/wechat/payments') {
      return { status: 503, body: { error: { code: 'SYNTHETIC_NO_PAYMENT_CHANNEL' } } };
    }
    if (row.path === '/v1/photo-purchases' && row.method === 'GET') {
      return { body: { data: { items: [quote], nextCursor: null } } };
    }
    const orderAction = row.path.startsWith(`/v1/photo-purchases/${id}/`);
    return { body: { data: orderAction && !awaitingPayment ? paid : quote } };
  }, { deferEntropy: true, wx: { requestPayment() { assert.fail('the fixture must never invoke native payment'); } } });
  return { ...f, quote, paid, purchases: f.load('services/photo-purchases.js') };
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

function waitForEntropy(f, index) {
  if (f.entropy[index]) return Promise.resolve();
  return new Promise(resolve => {
    const getRandomValues = f.wx.getRandomValues;
    f.wx.getRandomValues = function (input) {
      const result = getRandomValues.call(this, input);
      if (f.entropy[index]) {
        f.wx.getRandomValues = getRandomValues;
        resolve();
      }
      return result;
    };
  });
}

const checkoutPath = `/v1/photo-purchases/${id}/checkout`;
const confirmPath = `/v1/photo-purchases/${id}/confirm`;
const fulfillPath = `/v1/photo-purchases/${id}/fulfill`;

for (const [stage, earlier] of [
  ['checkout', []],
  ['confirm', [checkoutPath]],
  ['fulfill', [checkoutPath, confirmPath]],
  ['payment intent', [checkoutPath, confirmPath]],
]) {
  test(`native order execution fences a stale ${stage} after waiting for entropy`, { timeout: 5000 }, async t => {
    const awaitingPayment = stage === 'payment intent';
    const f = await fixture(t, awaitingPayment);
    let active = true;
    const outcome = f.purchases.execute(awaitingPayment ? f.quote : f.paid, { isCurrent: () => active })
      .then(() => 'resolved', error => error.message);
    if (awaitingPayment) {
      assert.equal(f.modals.length, 1);
      f.modals[0].success({ confirm: true });
    }
    for (const [index] of earlier.entries()) {
      await waitForEntropy(f, index);
      f.release(index);
    }
    await waitForEntropy(f, earlier.length);
    assert.deepEqual(f.calls.map(row => row.path), earlier);
    active = false;
    f.release(earlier.length);
    const result = await outcome;
    assert.deepEqual(f.calls.map(row => row.path), earlier, 'a stale native callback must not send another order request');
    assert.equal(result, 'PHOTO_BACKGROUND_RECOVERY_REQUIRED');
  });
}

test('native order execution preserves the three key-bound requests for a current paid order', { timeout: 5000 }, async t => {
  const f = await fixture(t);
  const pending = f.purchases.execute(f.paid, { isCurrent: () => true });
  const suffixes = [];
  for (const index of [0, 1, 2]) {
    await waitForEntropy(f, index);
    suffixes.push(f.release(index));
  }
  const result = await pending;
  assert.equal(result.purchaseId, id);
  assert.deepEqual(f.calls.map(row => row.path), [checkoutPath, confirmPath, fulfillPath]);
  assert.ok(f.calls.every((row, index) => /^photo-order-\d+-[a-f0-9]{32}$/.test(row.key) &&
    row.key.endsWith(suffixes[index]) && row.purpose === 'age_transformation'));
  assert.equal(f.modals.length, 0);
});
