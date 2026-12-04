import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { webcrypto } from 'node:crypto';
import { runInNewContext } from 'node:vm';

// Actual session, HTTP transport, policy, editor and photo-purchase modules.
// Platform dialogs and backend DTOs are synthetic; no acquiring/payment or
// official SDK/device acceptance is established by this owned HTTP fixture.
async function fixture(t) {
  const app = { globalData: {} }, calls = [], redirects = [], dialogs = [], cache = new Map();
  const purchaseId = 'photo-' + '8'.repeat(64);
  const quote = { schemaVersion: 'ltm.photo-purchase.v1', purchaseId, sku: 'selected-age', currency: 'CNY',
    amountMinor: 590, priceVersion: 'photo-retail-cny.v3', scopeSha256: 'a'.repeat(64), expectedCount: 1,
    title: '合成照片报价', state: 'awaiting_payment', paymentState: 'pending', readyCount: 0,
    items: [{ itemId: 'age-62', targetAge: 62, status: 'awaiting_payment' }] };
  let page, gate;
  const server = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : undefined;
    const stage = req.url === '/v1/commands' ? 'consent' : req.url === '/v1/capabilities/B07' ? 'intake'
      : req.url === '/v1/capabilities/B08' ? 'draft' : req.url === '/v1/photo-purchases' ? 'quote'
      : req.url === '/v1/photo-purchases/' + purchaseId ? 'lookup' : 'unexpected';
    calls.push({ stage, path: req.url, method: req.method, key: req.headers['idempotency-key'], body,
      authorization: req.headers.authorization, purpose: req.headers['x-purpose'] });
    if (gate?.stage === stage && !gate.seen) { gate.seen = true; gate.enter(); await gate.wait; }
    res.setHeader('content-type', 'application/json');
    if (stage === 'unexpected') { res.statusCode = 409; res.end(JSON.stringify({ error: { code: 'SYNTHETIC_EXTERNAL_EFFECT_NOT_ALLOWED' } })); return; }
    res.end(JSON.stringify({ data: stage === 'intake' ? { state: 'persisted' } : ['quote', 'lookup'].includes(stage) ? quote : {} }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { gate?.release(false); server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
  const wx = {
    getExtConfigSync: () => ({ apiBaseUrl: 'http://127.0.0.1:' + server.address().port }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    getRandomValues: array => webcrypto.getRandomValues(array), removeStorageSync() {}, navigateTo() {},
    redirectTo: input => redirects.push(input.url),
    showModal(input) {
      dialogs.push(input);
      if (gate?.stage === 'modal' && !gate.seen) {
        gate.seen = true; gate.enter(); gate.wait.then(() => input.success({ confirm: gate.confirm }));
      } else input.success({ confirm: false });
    },
    requestPayment() { assert.fail('this fixture must never invoke native payment'); },
    request(input) {
      fetch(input.url, { method: input.method, headers: input.header,
        ...(input.data === undefined ? {} : { body: JSON.stringify(input.data) }) })
        .then(async response => input.success({ statusCode: response.status, data: await response.json() }), input.fail);
    },
  };
  const root = new URL('../miniprogram/', import.meta.url);
  function load(path) {
    const url = new URL(path, root); assert.ok(url.href.startsWith(root.href));
    if (cache.has(url.href)) return cache.get(url.href).exports;
    const module = { exports: {} }; cache.set(url.href, module);
    runInNewContext(readFileSync(url, 'utf8'), { module, exports: module.exports, Error, Array, Object, Set, Date,
      Uint8Array, setTimeout, clearTimeout, encodeURIComponent, getApp: () => app, wx, Page: value => { page = value; },
      require: name => { assert.ok(name.startsWith('.')); return load(new URL(name + '.js', url).href); } }, { filename: url.pathname });
    return module.exports;
  }
  const session = load('services/session.js');
  session.set({ accessToken: 'synthetic-editor-session-token', expiresAt: new Date(Date.now() + 3600000).toISOString(),
    actorId: 'synthetic-consumer', tenantId: 'synthetic-tenant', roles: ['consumer'], purpose: 'age_transformation' });
  app.globalData.policy = { schemaVersion: 'ltm.visible-capability-manifest.v1', count: 3, requestId: 'synthetic-manifest',
    capabilities: ['B07', 'B08', 'B14'].map(batchId => ({ batchId, skill: 'age-transformation', operation: 'create',
      permission: 'record:create', portalId: 'consumer', mode: 'resource', requiresExternalEvidence: false,
      requirements: Array.from({ length: 5 }, (_, i) => `${batchId}-R0${i + 1}`) })),
    portals: [{ id: 'consumer', skills: ['age-transformation'], capabilityCount: 3 }] };
  load('pages/editor/index.js'); page.setData = value => Object.assign(page.data, value);
  page.onLoad({ assetId: 'synthetic-private-source' }); page.onShow();
  page.setData({ playMode: 'age', currentAge: '35', targetAge: '62', consentAccepted: true });
  function reinstall(clear) {
    const old = session.requireSession(), candidate = { ...old }; if (clear) session.clear();
    const next = session.set(candidate); assert.notEqual(next, old); assert.deepEqual(next, old); return next;
  }
  function hold(stage) {
    let enter, release; const ready = new Promise(resolve => { enter = resolve; }), wait = new Promise(resolve => { release = resolve; });
    gate = { stage, enter, ready, wait, seen: false, confirm: false,
      release(confirm = false) { gate.confirm = confirm; release(); } }; return gate;
  }
  return { page, session, calls, redirects, dialogs, reinstall, hold, quote };
}
function cleared(f) {
  assert.equal(f.page.data.assetId, ''); assert.equal(f.page.data.participantId, '');
  assert.equal(f.page.data.partnerParticipantId, ''); assert.equal(f.page.data.consentAccepted, false);
  assert.equal(f.page.assetOwner, null); assert.equal(f.page.submission, null); assert.equal(f.page.generationRun, null);
  assert.equal(f.page.data.busy, false); assert.equal(f.redirects.length, 0);
}
for (const clear of [false, true]) {
  for (const action of ['show', 'share', 'album', 'generate']) test(`editor ${action} refuses loaded source after identical ${clear ? 'clear-and-relogin' : 'reinstall'}`, async t => {
    const f = await fixture(t), next = f.reinstall(clear);
    if (action === 'show') f.page.onShow();
    else if (action === 'share') {
      f.page.setData({ subjectMode: 'couple', partnerParticipantId: 'synthetic-partner' });
      assert.equal(f.page.onShareAppMessage().path, '/pages/home/index');
    } else if (action === 'album') f.page.setAlbum(11, 'standard');
    else await f.page.generate();
    cleared(f); assert.equal(f.calls.length, 0); assert.equal(f.dialogs.length, 0);
    assert.equal(f.session.get(), next, 'cleanup must preserve the newly installed login');
  });
  for (const stage of ['consent', 'intake', 'draft', 'quote', 'modal']) test(`editor fences real ${stage} continuation after identical ${clear ? 'clear-and-relogin' : 'reinstall'}`, async t => {
    const f = await fixture(t), gate = f.hold(stage), pending = f.page.generate(); await gate.ready;
    const before = f.calls.length, next = f.reinstall(clear); gate.release(true); await pending;
    assert.equal(f.calls.length, before, 'no next request or checkout under replacement session'); cleared(f);
    await f.page.generate(); assert.equal(f.calls.length, before, 'explicit retry cannot resubmit an old private photo');
    assert.equal(f.session.get(), next); assert.ok(f.calls.every(r => r.purpose === 'age_transformation'));
    assert.ok(f.calls.every(r => r.authorization === 'Bearer synthetic-editor-session-token'));
  });
}
test('editor same-session cancelled confirmation retains exact quote and request keys for explicit recovery', async t => {
  const f = await fixture(t), original = f.session.get(); await f.page.generate();
  const submission = f.page.submission, before = f.calls.length, keys = f.calls.map(r => r.key);
  assert.equal(f.dialogs.length, 1); assert.equal(submission.purchaseId, f.quote.purchaseId);
  assert.equal(f.page.data.assetId, 'synthetic-private-source'); assert.equal(f.page.data.busy, false);
  await f.page.generate(); assert.equal(f.page.submission, submission); assert.equal(f.session.get(), original);
  assert.equal(f.calls.length, before + 4); assert.deepEqual(f.calls.slice(before, before + 3).map(r => r.key), keys.slice(0, 3));
  assert.equal(f.calls.at(-1).stage, 'lookup'); assert.equal(f.calls.filter(r => r.stage === 'quote').length, 1);
  assert.equal(f.dialogs.length, 2); assert.equal(f.redirects.length, 0);
});
test('editor same-session hidden quote retains one observed order and recovers it without resubmitting', async t => {
  const f = await fixture(t), gate = f.hold('quote'), pending = f.page.generate(); await gate.ready;
  const submission = f.page.submission; f.page.onHide(); gate.release(); await pending;
  assert.equal(submission.purchaseId, f.quote.purchaseId); assert.equal(f.dialogs.length, 0);
  f.page.onShow(); await f.page.generate(); assert.equal(f.page.submission, submission);
  assert.equal(f.calls.filter(r => r.stage === 'quote').length, 1); assert.equal(f.calls.at(-1).stage, 'lookup');
  assert.equal(f.dialogs.length, 1); assert.equal(f.redirects.length, 0);
});
test('editor owner fallback retains the actual session and preserves the same-session HTTP path', async t => {
  const f = await fixture(t); f.page.assetOwner = null; await f.page.generate();
  assert.deepEqual(f.calls.map(r => r.stage), ['consent', 'intake', 'draft', 'quote']);
  assert.equal(f.dialogs.length, 1); assert.equal(f.page.data.assetId, 'synthetic-private-source');
  assert.equal(f.page.submission.purchaseId, f.quote.purchaseId); assert.equal(f.session.get().actorId, 'synthetic-consumer');
});
