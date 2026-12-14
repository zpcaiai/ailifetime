import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { nativeJourney } from './native-journey-harness.mjs';

const checkout = { checkoutId: 'checkout-synthetic-12345678' };
async function fixture(t, holdNative = false) {
  const native = []; let entered; const nativeReady = new Promise(resolve => entered = resolve);
  const intent = { schemaVersion: 'ltm.wechat.payment-intent.v1', checkoutId: checkout.checkoutId, orderId: 'order-synthetic-12345678', amountMinor: 590, currency: 'CNY',
    expiresAt: new Date(Date.now() + 60000).toISOString(), parameters: { timeStamp: String(Math.floor(Date.now() / 1000)), nonceStr: 'nonce-synthetic-12345678', package: 'prepay_id=synthetic_local_only', signType: 'RSA', paySign: 'A'.repeat(96) } };
  const f = await nativeJourney(t, row => ({ body: { data: row.path === '/v1/wechat/payments' ? intent : {
    schemaVersion: 'ltm.wechat.payment-projection.v1', checkoutId: checkout.checkoutId, orderId: intent.orderId, amountMinor: 590, currency: 'CNY', state: 'pending', version: 1, updatedAt: new Date().toISOString(), providerTransactionReference: null,
  } } }), { deferEntropy: true, wx: { requestPayment(input) { native.push(input); entered(); if (!holdNative) input.success({}); } } });
  return { ...f, intent, native, nativeReady, commerce: f.load('services/commerce.js') };
}
test('native commerce awaits its key and reports only pending verification after the synthetic native callback', async t => {
  const f = await fixture(t), pending = f.commerce.requestPayment(checkout); pending.catch(() => {});
  assert.equal(f.entropy.length, 1); assert.equal(f.calls.length, 0); assert.equal(f.native.length, 0);
  const suffix = f.release(), result = await pending;
  assert.match(f.calls[0].key, /^wechat-pay-\d+-[a-f0-9]{32}$/); assert.ok(f.calls[0].key.endsWith(suffix)); assert.equal(f.calls[0].purpose, 'commerce');
  assert.equal(result.state, 'native_payment_accepted_pending_server_verification'); assert.equal(f.native.length, 1);
});
for (const clear of [false, true]) test(`native commerce rejects identical replacement before intent HTTP clear=${clear}`, async t => {
  const f = await fixture(t), pending = f.commerce.requestPayment(checkout); pending.catch(() => {}); assert.equal(f.entropy.length, 1);
  const replacement = f.reinstall(clear), stopped = assert.rejects(pending, /PHOTO_ACCOUNT_CHANGED/); f.release(); await stopped;
  assert.equal(f.calls.length, 0); assert.equal(f.native.length, 0); assert.equal(f.session.get(), replacement);
});
test('native commerce locks the checkout before entropy and releases it after entropy failure', async t => {
  const f = await fixture(t), pending = f.commerce.requestPayment(checkout); pending.catch(() => {}); assert.equal(f.entropy.length, 1);
  await assert.rejects(f.commerce.requestPayment(checkout), /PAYMENT_ALREADY_IN_PROGRESS/); assert.equal(f.entropy.length, 1);
  const stopped = assert.rejects(pending, /SECURE_RANDOM_FAILED/); f.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await stopped;
  assert.equal(f.calls.length, 0); const fresh = f.commerce.requestPayment(checkout); assert.equal(f.entropy.length, 2); f.release(1); await fresh; assert.equal(f.native.length, 1);
});
test('native commerce rechecks the installation after an asynchronous pre-payment callback', async t => {
  const f = await fixture(t), pending = f.commerce.requestPayment(checkout, async () => { f.reinstall(true); }); pending.catch(() => {});
  assert.equal(f.entropy.length, 1); const stopped = assert.rejects(pending, /PHOTO_ACCOUNT_CHANGED/); f.release(); await stopped;
  assert.equal(f.calls.length, 1); assert.equal(f.native.length, 0);
});
test('native commerce rechecks the installation after a delayed native success', async t => {
  const f = await fixture(t, true), pending = f.commerce.requestPayment(checkout); pending.catch(() => {}); assert.equal(f.entropy.length, 1);
  f.release(); await f.nativeReady; f.reinstall(false); const stopped = assert.rejects(pending, /PHOTO_ACCOUNT_CHANGED/); f.native[0].success({}); await stopped;
  assert.equal(f.calls.length, 1);
});
for (const clear of [false, true]) test(`native commerce pending projection is bound to the installation that created it clear=${clear}`, async t => {
  const f = await fixture(t), pending = f.commerce.requestPayment(checkout); if (f.entropy.length) f.release(); await pending;
  const count = f.calls.length; f.reinstall(clear); await assert.rejects(f.commerce.projectPayment(f.intent.orderId), /PAYMENT_INTENT_NOT_IN_SESSION/); assert.equal(f.calls.length, count);
});
test('native commerce intent expires during an asynchronous callback before native payment admission', async t => {
  const f = await fixture(t); let now = Date.now(); class IntentClock extends Date { static now() { return now; } }
  const module = { exports: {} }, url = new URL('../miniprogram/services/commerce.js', import.meta.url);
  runInNewContext(readFileSync(url, 'utf8'), { module, Error, Date: IntentClock, setTimeout, wx: f.wx,
    require: name => f.load('services/' + name.slice(2) + '.js') }, { filename: url.pathname + '#intent-expiry-clock' });
  const pending = module.exports.requestPayment(checkout, async () => { now = Date.parse(f.intent.expiresAt) + 1; }); pending.catch(() => {});
  const stopped = assert.rejects(pending, /PAYMENT_INTENT_INVALID/); if (f.entropy.length) f.release(); await stopped;
  assert.equal(f.native.length, 0); assert.equal(f.calls.length, 1);
});
test('native commerce rejects an invalid checkout before entropy or native UI', async t => {
  const f = await fixture(t); await assert.rejects(f.commerce.requestPayment({ ...checkout, amountMinor: 1 }), /PAYMENT_CHECKOUT_INVALID/);
  assert.equal(f.entropy.length, 0); assert.equal(f.calls.length, 0); assert.equal(f.native.length, 0);
});
