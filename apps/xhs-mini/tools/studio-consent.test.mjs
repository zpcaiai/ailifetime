import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';

// Actual component, captured transport, uploader and quote code; synthetic disk
// and an owned HTTP listener adapt platform ports. Not official SDK/device or
// cloud consent-revocation evidence.
const require = createRequire(new URL('../package.json', import.meta.url));
const ts = require('typescript'), compiler = require('vue/compiler-sfc');
const compile = source => ts.transpileModule(source, { compilerOptions: {
  module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022,
} }).outputText;
const text = name => fs.readFileSync(new URL('../src/' + name, import.meta.url), 'utf8');
const apiSource = text('services/api.ts');
const apiTree = ts.createSourceFile('api.ts', apiSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
const names = ['validateProductionApiOrigin', 'requestLive', 'setAccessToken', 'captureSessionContinuity',
  'photoRequestForCurrentSession', 'requestForCapturedMiniSession'];
const selected = apiTree.statements.filter(n => names.includes(n.name?.text));
assert.equal(selected.length, names.length);
const apiCode = compile(selected.map(n => n.getText(apiTree)).join('\n'));
const descriptor = compiler.parse(text('components/LivePhotoStudio.vue')).descriptor;
const componentCode = compile(compiler.compileScript(descriptor, { id: 'studio-consent' }).content);
const origin = 'https://api.synthetic.product.cn', purchaseId = 'photo-' + '6'.repeat(64);
const quote = { schemaVersion: 'ltm.photo-purchase.v1', purchaseId, sku: 'selected-age', currency: 'CNY',
  amountMinor: 590, priceVersion: 'photo-retail-cny.v3', scopeSha256: 'a'.repeat(64), expectedCount: 1,
  state: 'awaiting_payment', paymentState: 'pending', readyCount: 0,
  items: [{ itemId: 'age-62', targetAge: 62, status: 'awaiting_payment' }] };

async function fixture(t) {
  const directory = fs.mkdtempSync(join(tmpdir(), 'xhs-studio-consent-'));
  const original = join(directory, 'original.jpg'), clean = join(directory, 'compressed.jpg');
  const bytes = Buffer.from([255,216,255,224,1,2,255,217]); fs.writeFileSync(original, bytes);
  const rows = [], hooks = {}, props = { active: true }, state = { stage: '', release: null, entered: null, ready: null,
    picks: 0, compressions: 0, reads: 0, saves: 0, keys: 0, paid: false };
  function hold(stage, send) {
    if (!stage || state.stage !== stage) { send(); return; }
    state.stage = ''; state.release = send; state.entered();
  }
  function arm(stage) { state.stage = stage; state.ready = new Promise(resolve => { state.entered = resolve; }); }
  const server = createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    const row = { path: req.url, method: req.method, purpose: req.headers['x-purpose'],
      authorization: req.headers.authorization, key: req.headers['idempotency-key'], body: Buffer.concat(chunks) }; rows.push(row);
    assert.equal(row.purpose, 'age_transformation'); assert.equal(row.authorization, 'Bearer synthetic-consumer');
    const orderPath = '/v1/photo-purchases/' + purchaseId;
    const order = state.paid ? { ...quote, state: 'processing', paymentState: 'paid',
      items: [{ ...quote.items[0], status: 'pending' }] } : quote;
    const response = req.url === '/v1/session' ? { session: { authenticationState: 'server_verified',
      purpose: 'age_transformation', roles: ['consumer'], actorId: 'synthetic-consumer' } }
      : req.url === '/v1/uploads' ? { uploadId: 'synthetic-upload', nextOffset: 0, chunkBytes: 5242880 }
      : req.url.endsWith('/chunks') ? { nextOffset: bytes.length }
      : req.url.endsWith('/complete') ? { uploadId: 'synthetic-upload', assetId: 'synthetic-asset', state: 'available' }
      : req.url === '/v1/capabilities/B07' ? { data: { state: 'persisted' } }
      : req.url === orderPath || req.url === orderPath + '/fulfill' ? { data: order }
      : req.url === '/v1/photo-purchases' ? { data: quote } : { data: {} };
    const stage = req.url === '/v1/session' ? 'session' : req.url === '/v1/uploads' ? 'create'
      : req.url.endsWith('/chunks') ? 'chunk' : req.url.endsWith('/complete') ? 'complete'
      : req.url === '/v1/commands' ? 'grant' : req.url === '/v1/capabilities/B07' ? 'intake'
      : req.url === '/v1/capabilities/B08' ? 'draft' : req.url === '/v1/photo-purchases' ? 'purchase'
      : req.url === orderPath ? 'order-preflight' : '';
    hold(stage, () => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(response)); });
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); fs.rmSync(directory, { recursive: true, force: true }); });
  const api = {};
  runInNewContext(apiCode, { exports: api, currentAccessToken: 'synthetic-consumer', currentSessionGeneration: {},
    IS_SANDBOX_MODE: false, DEFAULT_API_BASE_URL: origin, getCurrentPlatformChannel: () => 'mp-xhs', Error,
    uni: { request(input) {
      assert.ok(input.url.startsWith(origin + '/v1/'));
      const body = input.data === undefined ? undefined : input.data instanceof ArrayBuffer
        ? Buffer.from(input.data) : JSON.stringify(input.data);
      fetch(`http://127.0.0.1:${server.address().port}${input.url.slice(origin.length)}`, {
        method: input.method, headers: input.header, ...(body === undefined ? {} : { body }),
      }).then(async response => input.success({ statusCode: response.status, data: await response.json() }), input.fail);
    } } });
  const filesystem = {
    unlinkSync: path => fs.unlinkSync(path),
    getFileInfo(i) { const b = fs.readFileSync(i.filePath); i.success({ size: b.length, digest: createHash('sha256').update(b).digest('hex') }); },
    readFile(i) { state.reads++; hold('read', () => i.success({ data: Uint8Array.from(fs.readFileSync(i.filePath)).buffer })); },
  };
  const native = { chooseImage(i) { state.picks++; hold('picker', () => i.success({ tempFilePaths: [original] })); },
    getImageInfo(i) { hold(i.src === original ? 'source-info' : 'compressed-info', () => i.success({ type: 'jpeg', width: 600, height: 600 })); },
    compressImage(i) { state.compressions++; fs.copyFileSync(original, clean); hold('compress', () => i.success({ tempFilePath: clean })); },
    getFileSystemManager: () => filesystem };
  const upload = {}, generation = {};
  runInNewContext(compile(text('services/real-photo-upload.ts')), { exports: upload, xhs: native, Error, ArrayBuffer, Uint8Array, setTimeout, clearTimeout });
  runInNewContext(compile(text('services/real-photo-generation.ts')), { exports: generation, Error });
  const ports = {
    vue: { defineComponent: value => value, ref: value => ({ value }), watch: (_source, hook) => { hooks.watch = hook; },
      onMounted: hook => { hooks.mount = hook; }, onBeforeUnmount: hook => { hooks.unmount = hook; } },
    '../services/api': { ...api, createIdempotencyKey: prefix => `${prefix}-${++state.keys}`,
      apiClient: { exchangeMiniProgramSession() { assert.fail('authenticated fixture must not log in again'); } } },
    '../services/real-photo-upload': upload, '../services/real-photo-generation': generation,
    '../services/real-photo-export': { reconcileXhsPhotoExports() {}, saveXhsPhotoResult() { state.saves++; assert.fail('cancellation must never save'); } },
    '../utils/xhs-platform': { exchangePlatformSession() { assert.fail('authenticated fixture must not invoke native login'); } },
  };
  const component = {}; runInNewContext(componentCode, { exports: component, Error,
    require(name) { assert.ok(ports[name], name); return ports[name]; } });
  const ui = component.default.setup(props, { expose() {} }); hooks.mount();
  function consent(value) { ui.acceptConsent({ detail: { value: value ? ['self'] : [] } }); }
  async function uploaded() { consent(true); await ui.uploadPhoto(); assert.equal(ui.asset.value?.assetId, 'synthetic-asset'); ui.currentAge.value = '30'; ui.targetAge.value = '62'; }
  async function paidOrder() {
    await uploaded();
    await ui.quote();
    state.paid = true;
    await ui.refresh();
    assert.equal(ui.purchase.value?.paymentState, 'paid');
  }
  async function idle() { const until = performance.now() + 5000; while (ui.busy.value && performance.now() < until) await new Promise(resolve => setImmediate(resolve)); assert.equal(ui.busy.value, false); }
  return { ui, rows, hooks, props, state, original, clean, bytes, consent, uploaded, paidOrder, arm, idle,
    hide() { props.active = false; hooks.watch(false); }, show() { props.active = true; hooks.watch(true); } };
}

for (const stage of ['session', 'picker', 'source-info', 'compress', 'compressed-info', 'read', 'create', 'chunk', 'complete']) {
  test(`XHS local consent cancellation fences pending upload at ${stage}`, async t => {
    const f = await fixture(t); f.consent(true); f.arm(stage); const pending = f.ui.uploadPhoto(); await f.state.ready;
    const before = f.rows.length; f.consent(false); f.state.release(); await pending;
    assert.equal(f.ui.accepted.value, false); assert.equal(f.ui.asset.value, null); assert.equal(f.ui.purchase.value, null);
    assert.equal(f.ui.quoteInput.value, null); assert.equal(f.ui.busy.value, false);
    assert.ok(f.rows.slice(before).every(r => r.path.endsWith('/cancel')), JSON.stringify(f.rows.map(r => r.path)));
    assert.equal(fs.existsSync(f.clean), false); assert.deepEqual(fs.readFileSync(f.original), f.bytes);
    assert.equal(f.state.saves, 0); assert.match(f.ui.message.value, /隐私中心/);
    if (stage === 'session') assert.equal(f.state.picks, 0);
  });
}
for (const stage of ['grant', 'intake', 'draft', 'purchase']) {
  test(`XHS local consent cancellation fences pending quote at ${stage} and prevents foreground recovery`, async t => {
    const f = await fixture(t); await f.uploaded(); f.arm(stage); const pending = f.ui.quote(); await f.state.ready;
    const before = f.rows.length; f.consent(false); f.state.release(); await pending;
    assert.equal(f.ui.asset.value, null); assert.equal(f.ui.quoteInput.value, null); assert.equal(f.ui.purchase.value, null);
    assert.equal(f.ui.currentAge.value, ''); assert.equal(f.ui.targetAge.value, '');
    assert.equal(f.rows.length, before); f.hide(); f.show(); await f.idle(); await f.ui.refresh();
    assert.equal(f.rows.length, before, 'cancelled quote must not retain a hidden refresh pointer');
    assert.equal(f.ui.purchase.value, null); assert.equal(f.state.saves, 0);
  });
}
test('XHS rechecking local consent cannot revive an old upload after cancellation', async t => {
  const f = await fixture(t); f.consent(true); f.arm('compress'); const pending = f.ui.uploadPhoto(); await f.state.ready;
  f.consent(false); f.consent(true); assert.equal(f.ui.accepted.value, false); f.state.release(); await pending;
  assert.equal(f.ui.asset.value, null); assert.equal(f.rows.some(r => r.path === '/v1/uploads'), false);
  f.consent(true); await f.ui.uploadPhoto(); assert.equal(f.ui.asset.value.assetId, 'synthetic-asset');
  assert.equal(f.state.picks, 2); assert.equal(fs.existsSync(f.clean), false);
});
test('XHS rechecking after a cancelled dispatched quote cannot restore its response or recovery pointer', async t => {
  const f = await fixture(t); await f.uploaded(); f.arm('purchase'); const pending = f.ui.quote(); await f.state.ready;
  f.consent(false); f.consent(true); f.state.release(); await pending;
  const before = f.rows.length; f.consent(true); f.hide(); f.show(); await f.idle(); await f.ui.refresh();
  assert.equal(f.rows.length, before); assert.equal(f.ui.purchase.value, null); assert.equal(f.ui.asset.value, null);
});
test('XHS hiding a pending quote still recovers the same accepted order without resubmission', async t => {
  const f = await fixture(t); await f.uploaded(); f.arm('purchase'); const pending = f.ui.quote(); await f.state.ready;
  f.hide(); f.state.release(); await pending; assert.equal(f.ui.purchase.value, null); f.show(); await f.idle();
  assert.equal(f.ui.purchase.value.purchaseId, purchaseId);
  assert.equal(f.rows.filter(r => r.path === '/v1/photo-purchases' && r.method === 'POST').length, 1);
  assert.equal(f.rows.filter(r => r.path === '/v1/photo-purchases/' + purchaseId).length, 1);
});
for (const transition of ['hide', 'consent withdrawal', 'unmount']) {
  test(`XHS fulfillment waits for a current view after order preflight during ${transition}`, async t => {
    const f = await fixture(t);
    await f.paidOrder();
    f.arm('order-preflight');
    const pending = f.ui.fulfill();
    await f.state.ready;
    const before = f.rows.length;
    assert.equal(f.rows.at(-1).path, '/v1/photo-purchases/' + purchaseId);
    assert.equal(f.rows.at(-1).method, 'GET');
    if (transition === 'hide') f.hide();
    else if (transition === 'consent withdrawal') f.consent(false);
    else f.hooks.unmount();
    f.state.release();
    await pending;
    assert.equal(f.rows.length, before, 'a stale order preflight must not dispatch fulfillment');
    assert.equal(f.ui.purchase.value, null);
    assert.equal(f.ui.busy.value, false);
    assert.equal(f.state.saves, 0);
  });
}
test('XHS fulfillment dispatches exactly once for a current paid order after preflight', async t => {
  const f = await fixture(t);
  await f.paidOrder();
  const before = f.rows.length;
  f.arm('order-preflight');
  const pending = f.ui.fulfill();
  await f.state.ready;
  await f.ui.fulfill();
  f.state.release();
  await pending;
  assert.deepEqual(f.rows.slice(before).map(({ method, path }) => [method, path]), [
    ['GET', '/v1/photo-purchases/' + purchaseId],
    ['POST', '/v1/photo-purchases/' + purchaseId + '/fulfill'],
  ]);
  assert.equal(f.rows.at(-1).key, purchaseId + '-fulfill');
  assert.equal(f.ui.purchase.value.purchaseId, purchaseId);
  assert.equal(f.ui.purchase.value.state, 'processing');
});
test('XHS a queued cancellation after quote completion clears every order recovery reference', async t => {
  const f = await fixture(t); await f.uploaded(); await f.ui.quote();
  assert.equal(f.ui.purchase.value.purchaseId, purchaseId); f.consent(false);
  const before = f.rows.length; await f.ui.refresh(); f.hide(); f.show(); await f.idle();
  assert.equal(f.rows.length, before); assert.equal(f.ui.purchase.value, null);
  assert.equal(f.ui.asset.value, null); assert.equal(f.ui.quoteInput.value, null);
});
test('XHS stale hidden or disposed consent events cannot grant or cancel a later view', async t => {
  const f = await fixture(t); f.consent(true); f.hide(); f.consent(true); assert.equal(f.ui.accepted.value, false);
  f.show(); f.consent(true); assert.equal(f.ui.accepted.value, true); f.hooks.unmount(); f.consent(true); assert.equal(f.ui.accepted.value, false);
});
test('XHS consent control permits cancellation while blocking a new grant during work or after upload', () => {
  const template = compiler.compileTemplate({ source: descriptor.template.content, filename: 'LivePhotoStudio.vue', id: 'consent-control' });
  assert.equal(template.errors.length, 0);
  const ast = compiler.parse(text('components/LivePhotoStudio.vue')).descriptor.template.ast;
  let expression; function visit(n) { if (n.tag === 'checkbox') expression = n.props.find(p => p.type === 7 && p.name === 'bind' && p.arg?.content === 'disabled')?.exp?.content; for (const c of n.children || []) visit(c); } visit(ast);
  assert.ok(expression); const disabled = new Function('accepted', 'busy', 'asset', `return (${expression});`);
  assert.equal(disabled(true, true, null), false); assert.equal(disabled(true, false, { assetId: 'synthetic' }), false);
  assert.equal(disabled(false, true, null), true); assert.equal(disabled(false, false, { assetId: 'synthetic' }), true);
  assert.equal(disabled(false, false, null), false);
});
