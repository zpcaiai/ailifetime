import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createHash, webcrypto } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { runInNewContext } from 'node:vm';

const ts = createRequire(new URL('../../xhs-mini/package.json', import.meta.url))('typescript');
const bytes = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=', 'base64');
const badStates = ['awaiting_payment', 'processing', 'partial', 'blocked', 'closed', 'refunded', 'failed'];
// Real client validators/transport, owned HTTP and disk. DTOs and native SDK
// callbacks are synthetic, not acquiring, finance or official device evidence.
async function fixture(t, profile) {
  const directory = fs.mkdtempSync(join(tmpdir(), 'miniapp-order-state-')), rows = [], saved = [], native = [];
  const foreign = join(directory, 'original.png'); fs.writeFileSync(foreign, bytes);
  const purchaseId = 'photo-' + '4'.repeat(64), count = profile === 'wechat-album' ? 21 : 1;
  const items = Array.from({ length: count }, (_, n) => {
    const targetAge = count === 1 ? 62 : n * 5, commandId = purchaseId + ':age';
    return { itemId: 'age-' + targetAge, targetAge, commandId, status: 'ready',
      downloadPath: `/v1/timelines/${encodeURIComponent(commandId)}/nodes/${targetAge}/image`,
      asset: { id: 'synthetic-image-' + n, sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, mimeType: 'image/png', width: 1, height: 1 } };
  });
  const order = { schemaVersion: 'ltm.photo-purchase.v1', purchaseId, sku: count === 1 ? 'selected-age' : 'lifespan-21',
    title: '合成照片状态用例', amountMinor: count === 1 ? 590 : 4990, currency: 'CNY', priceVersion: 'photo-retail-cny.v2',
    scopeSha256: 'a'.repeat(64), expectedCount: count, state: 'ready', paymentState: 'paid', readyCount: count, items };
  const server = createServer(async (req, res) => {
    const chunks = []; for await (const chunk of req) chunks.push(chunk);
    rows.push({ path: req.url, method: req.method, body: chunks.length ? Buffer.concat(chunks).toString() : null });
    assert.equal(req.headers.authorization, 'Bearer synthetic-state-session-token');
    assert.equal(req.headers['x-purpose'], 'age_transformation');
    if (req.url === items[0].downloadPath) { res.end(bytes); return; }
    assert.ok([`/v1/photo-purchases/${purchaseId}`, ...['checkout', 'confirm', 'fulfill'].map(action => `/v1/photo-purchases/${purchaseId}/${action}`)].includes(req.url));
    res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ data: order }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); fs.rmSync(directory, { recursive: true, force: true }); });
  const origin = 'http://127.0.0.1:' + server.address().port;
  const headers = { Authorization: 'Bearer synthetic-state-session-token', 'X-Purpose': 'age_transformation' };
  const request = async (path, options = {}) => {
    const response = await fetch(origin + path, { method: options.method || 'POST', headers: { ...headers, ...options.headers },
      ...(options.body === undefined ? {} : { body: JSON.stringify(options.body) }) });
    assert.equal(response.status, 200); return options.responseType === 'arraybuffer' ? response.arrayBuffer() : response.json();
  };
  function loadXhs(name, requirePort, xhs) {
    const source = fs.readFileSync(new URL('../../xhs-mini/src/services/' + name + '.ts', import.meta.url), 'utf8');
    const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
    const exports = {}; runInNewContext(code, { exports, Error, ArrayBuffer, Uint8Array, setTimeout, clearTimeout, require: requirePort, xhs }); return exports;
  }
  const generation = loadXhs('real-photo-generation');
  const filesystem = { mkdirSync: fs.mkdirSync, rmdirSync: fs.rmdirSync, readdirSync: fs.readdirSync, readFileSync: fs.readFileSync, unlinkSync: fs.unlinkSync,
    writeFileSync(path, value) { fs.writeFileSync(path, typeof value === 'string' ? value : Buffer.from(value)); },
    getFileInfo(input) { const data = fs.readFileSync(input.filePath); input.success({ size: data.length, digest: createHash('sha256').update(data).digest('hex') }); } };
  const exporter = loadXhs('real-photo-export', name => { assert.equal(name, './real-photo-generation'); return generation; },
    { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
      saveImageToPhotosAlbum(input) { assert.deepEqual(fs.readFileSync(input.filePath), bytes); saved.push(input.filePath); input.success({}); } });
  const app = { globalData: {} }, cache = new Map();
  const wx = { getExtConfigSync: () => ({ apiBaseUrl: origin }), getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    getRandomValues(input) { if (ArrayBuffer.isView(input)) return webcrypto.getRandomValues(input); input.success({ randomValues: webcrypto.getRandomValues(new Uint8Array(input.length)).buffer }); }, removeStorageSync() {},
    showModal(input) { native.push('modal'); input.success({ confirm: true }); },
    requestPayment(input) { native.push('payment'); input.success({}); },
    request(input) { fetch(input.url, { method: input.method, headers: input.header,
      ...(input.data === undefined ? {} : { body: JSON.stringify(input.data) }) })
      .then(async r => input.success({ statusCode: r.status, data: await r.json() }), input.fail); } };
  const root = new URL('../miniprogram/', import.meta.url);
  function load(path) {
    const url = new URL(path, root); assert.ok(url.href.startsWith(root.href)); if (cache.has(url.href)) return cache.get(url.href).exports;
    const module = { exports: {} }; cache.set(url.href, module);
    runInNewContext(fs.readFileSync(url, 'utf8'), { module, exports: module.exports, Error, Date, Object, Array, Set, Uint8Array,
      setTimeout, clearTimeout, wx, getApp: () => app,
      require: name => { assert.ok(name.startsWith('.')); return load(new URL(name + '.js', url).href); } }, { filename: url.pathname }); return module.exports;
  }
  load('services/session.js').set({ accessToken: 'synthetic-state-session-token', expiresAt: new Date(Date.now() + 3600000).toISOString(),
    actorId: 'synthetic-consumer', tenantId: 'synthetic-tenant', roles: ['consumer'], purpose: 'age_transformation' });
  const purchases = load('services/photo-purchases.js');
  return { order, rows, saved, native, directory, foreign, api: load('services/api.js'),
    read: () => profile === 'xhs' ? generation.refreshXhsPhotoPurchase(request, purchaseId) : purchases.get(purchaseId),
    continue: () => profile === 'xhs' ? exporter.saveXhsPhotoResult(request, order, 'state-guard', () => true)
      : purchases.execute(order, { attempts: 1, intervalMs: 0, isCurrent: () => true }) };
}
test('order fixture native options entropy supports the ready-state path without dispatch', async t => {
  const f = await fixture(t, 'wechat-album'), result = await f.api.idempotencyKey('ready-port', { native: true }).then(key => ({ key }), error => ({ error: error.message }));
  assert.equal(result.error, undefined); assert.match(result.key, /^ready-port-\d+-[a-f0-9]{32}$/); assert.equal(f.rows.length, 0);
});
async function outcome(pending) { try { return { value: await pending }; } catch (error) { return { error: error.message }; } }

for (const profile of ['xhs', 'wechat', 'wechat-album']) {
  for (const state of badStates) test(`${profile} fully ready paid order rejects contradictory ${state} state before continuing`, async t => {
    const f = await fixture(t, profile); f.order.state = state;
    const read = await outcome(f.read()), continued = await outcome(f.continue());
    const expected = profile === 'xhs' ? 'PHOTO_RESULT_INVALID' : 'PHOTO_PURCHASE_INVALID';
    assert.equal(read.error, expected); assert.equal(continued.error, expected);
    assert.ok(f.rows.every(row => row.method === 'GET' && row.path === '/v1/photo-purchases/' + f.order.purchaseId));
    assert.equal(f.rows.length, profile === 'xhs' ? 2 : 1); assert.equal(f.saved.length, 0); assert.equal(f.native.length, 0);
    assert.deepEqual(fs.readdirSync(f.directory), ['original.png']); assert.deepEqual(fs.readFileSync(f.foreign), bytes);
  });
  test(`${profile} coherent ready, in-progress, blocked and terminal history remain readable`, async t => {
    const f = await fixture(t, profile), ready = await f.read(); assert.equal(ready.state, 'ready');
    if (profile === 'xhs') assert.equal(ready.result.sha256, f.order.items[0].asset.sha256);
    for (const paymentState of ['closed', 'refunded', 'failed']) {
      f.order.state = f.order.paymentState = paymentState; const value = await f.read(); assert.equal(value.state, paymentState);
      if (profile === 'xhs') assert.equal(value.result, undefined);
    }
    f.order.paymentState = 'paid'; f.order.readyCount = 0;
    for (const item of f.order.items) item.status = 'pending';
    for (const state of ['processing', 'blocked']) {
      f.order.state = state;
      for (const item of f.order.items) item.status = state === 'blocked' ? 'review' : 'pending';
      const value = await f.read(); assert.equal(value.state, state);
    }
    if (profile === 'wechat-album') {
      f.order.state = 'partial'; f.order.readyCount = 1; f.order.items[0].status = 'ready';
      for (const item of f.order.items.slice(1)) item.status = 'pending';
      assert.equal((await f.read()).state, 'partial');
    }
    assert.ok(f.rows.every(row => row.method === 'GET')); assert.equal(f.saved.length, 0); assert.equal(f.native.length, 0);
    assert.deepEqual(fs.readdirSync(f.directory), ['original.png']);
  });
}
