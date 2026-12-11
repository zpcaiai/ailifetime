import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { webcrypto } from 'node:crypto';
import { runInNewContext } from 'node:vm';

// Actual client adapters over owned HTTP and synthetic dialog/payment callbacks.
// No acquiring channel, provider, real payment or authoritative finance evidence.
async function fixture(t, paid = false) {
  const app = { globalData: {} }, cache = new Map(), rows = [], dialogs = [], native = [];
  const id = 'photo-' + '5'.repeat(64), scope = 'a'.repeat(64);
  const checkout = { schemaVersion: 'ltm.photo-checkout.v1', checkoutId: id, orderId: 'synthetic-order-12345678', amountMinor: 590, currency: 'CNY', scopeSha256: scope };
  const quote = { schemaVersion: 'ltm.photo-purchase.v1', purchaseId: id, sku: 'selected-age', title: '合成照片订单',
    priceVersion: 'photo-retail-cny.v3', amountMinor: 590, currency: 'CNY', expectedCount: 1, scopeSha256: scope,
    checkout: null, paymentState: paid ? 'paid' : 'pending', commandId: null, state: 'awaiting_payment', readyCount: 0,
    items: [{ itemId: 'age-37', targetAge: 37, status: 'awaiting_payment' }] };
  let gate, confirms = 0;
  async function pause(stage) { if (gate?.stage === stage && !gate.seen) { gate.seen = true; gate.enter(); await gate.wait; } }
  const server = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const stage = req.url === '/v1/wechat/payments' ? 'intent' : req.url.endsWith('/checkout') ? 'checkout'
      : req.url.endsWith('/confirm') ? 'confirm' : req.url.endsWith('/fulfill') ? 'fulfill'
      : req.url === '/v1/photo-purchases/' + id ? 'get' : 'unexpected';
    rows.push({ path: req.url, stage, purpose: req.headers['x-purpose'], authorization: req.headers.authorization,
      body: chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined });
    let data = { ...quote, checkout };
    if (stage === 'confirm') data.paymentState = paid || ++confirms > 1 ? 'paid' : 'pending';
    if (stage === 'fulfill') data = { ...data, paymentState: 'paid', state: 'processing', commandId: 'synthetic-generation', items: [{ itemId: 'age-37', targetAge: 37, status: 'pending' }] };
    if (stage === 'intent') data = { schemaVersion: 'ltm.wechat.payment-intent.v1', checkoutId: id, orderId: checkout.orderId,
      amountMinor: 590, currency: 'CNY', expiresAt: new Date(Date.now() + 60000).toISOString(),
      parameters: { timeStamp: String(Math.floor(Date.now()/1000)), nonceStr: 'synthetic-payment-nonce', package: 'prepay_id=synthetic_order', signType: 'RSA', paySign: 'A'.repeat(96) } };
    await pause(stage); res.setHeader('content-type', 'application/json');
    if (stage === 'unexpected') { res.statusCode = 404; res.end(JSON.stringify({ error: { code: 'SYNTHETIC_ROUTE_NOT_ALLOWED' } })); return; }
    res.end(JSON.stringify({ data }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { gate?.release(); server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
  const wx = { getExtConfigSync: () => ({ apiBaseUrl: 'http://127.0.0.1:' + server.address().port }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    getRandomValues(input) { if (ArrayBuffer.isView(input)) return webcrypto.getRandomValues(input); input.success({ randomValues: webcrypto.getRandomValues(new Uint8Array(input.length)).buffer }); }, removeStorageSync() {},
    showModal(i) { dialogs.push(i); pause('modal').then(() => i.success({ confirm: true })); },
    requestPayment(i) { native.push(i); pause('native').then(() => i.success({})); },
    request(i) { fetch(i.url, { method: i.method, headers: i.header, ...(i.data === undefined ? {} : { body: JSON.stringify(i.data) }) })
      .then(async r => i.success({ statusCode: r.status, data: await r.json() }), i.fail); },
  };
  const root = new URL('../miniprogram/', import.meta.url);
  function load(path) {
    const url = new URL(path, root); assert.ok(url.href.startsWith(root.href)); if (cache.has(url.href)) return cache.get(url.href).exports;
    const module = { exports: {} }; cache.set(url.href, module);
    runInNewContext(readFileSync(url, 'utf8'), { module, exports: module.exports, Error, Date, Object, Array, Set,
      Uint8Array, setTimeout, clearTimeout, wx, getApp: () => app,
      require: name => { assert.ok(name.startsWith('.')); return load(new URL(name + '.js', url).href); } }, { filename: url.pathname }); return module.exports;
  }
  const session = load('services/session.js'); session.set({ accessToken: 'synthetic-purchase-session-token', expiresAt: new Date(Date.now()+3600000).toISOString(),
    actorId: 'synthetic-consumer', tenantId: 'synthetic-tenant', roles: ['consumer'], purpose: 'age_transformation' });
  const purchases = load('services/photo-purchases.js');
  return { session, purchases, quote, rows, dialogs, native, api: load('services/api.js'), options: { attempts: 2, intervalMs: 0, isCurrent: () => true },
    reinstall(clear) { const old = session.get(), candidate = { ...old }; if (clear) session.clear(); const next = session.set(candidate); assert.notEqual(next, old); assert.deepEqual(next, old); return next; },
    hold(stage) { let enter, release; const ready = new Promise(r => { enter = r; }), wait = new Promise(r => { release = r; }); gate = { stage, seen: false, enter, wait, release }; return { ready, release }; } };
}
test('order fixture native options entropy returns a real key without dispatch', async t => {
  const f = await fixture(t), result = await f.api.idempotencyKey('order-port', { native: true }).then(key => ({ key }), error => ({ error: error.message }));
  assert.equal(result.error, undefined); assert.match(result.key, /^order-port-\d+-[a-f0-9]{32}$/); assert.equal(f.rows.length, 0);
});
for (const clear of [false, true]) {
  for (const stage of ['modal', 'native']) test(`shared purchase stops ${stage} continuation after identical ${clear ? 'clear-and-relogin' : 'reinstall'}`, async t => {
    const f = await fixture(t), gate = f.hold(stage), pending = f.purchases.execute(f.quote, f.options); await gate.ready;
    const before = f.rows.length, next = f.reinstall(clear); const stopped = assert.rejects(pending, { message: 'PHOTO_ACCOUNT_CHANGED' }); gate.release(); await stopped;
    assert.equal(f.rows.length, before); assert.equal(f.rows.some(r => r.stage === 'fulfill'), false); assert.equal(f.session.get(), next);
  });
  for (const stage of ['checkout', 'confirm', 'intent']) test(`shared purchase retains actual HTTP response identity fencing at ${stage} after identical ${clear ? 'clear-and-relogin' : 'reinstall'}`, async t => {
    const f = await fixture(t), gate = f.hold(stage), pending = f.purchases.execute(f.quote, f.options); await gate.ready;
    const before = f.rows.length, next = f.reinstall(clear); const stopped = assert.rejects(pending, { message: 'SESSION_CHANGED' }); gate.release(); await stopped;
    assert.equal(f.rows.length, before); assert.equal(f.native.length, 0); assert.equal(f.session.get(), next);
  });
}
for (const paid of [false, true]) test(`shared purchase same-session synthetic ${paid ? 'paid' : 'pending'} flow preserves its original checks and bounded calls`, async t => {
  const f = await fixture(t, paid), owner = f.session.get(), result = await f.purchases.execute(f.quote, f.options);
  assert.equal(result.commandId, 'synthetic-generation'); assert.equal(f.session.get(), owner);
  assert.deepEqual(f.rows.map(r => r.stage), paid ? ['checkout','confirm','fulfill'] : ['checkout','confirm','intent','confirm','fulfill']);
  assert.equal(f.native.length, paid ? 0 : 1); assert.equal(f.dialogs.length, paid ? 0 : 1);
  assert.ok(f.rows.every(r => r.authorization === 'Bearer synthetic-purchase-session-token'));
  assert.ok(f.rows.every(r => r.purpose === (r.stage === 'intent' ? 'commerce' : 'age_transformation')));
});
test('shared purchase releases its execution lock so the new session can explicitly re-read and resume', async t => {
  const f = await fixture(t), gate = f.hold('modal'), pending = f.purchases.execute(f.quote, f.options); await gate.ready;
  f.reinstall(false); const stopped = assert.rejects(pending, { message: 'PHOTO_ACCOUNT_CHANGED' }); gate.release(); await stopped;
  const fresh = await f.purchases.get(f.quote.purchaseId); assert.equal(f.rows.at(-1).stage, 'get');
  const result = await f.purchases.execute(fresh, f.options); assert.equal(result.commandId, 'synthetic-generation');
  assert.equal(f.rows.filter(r => r.stage === 'fulfill').length, 1);
});
