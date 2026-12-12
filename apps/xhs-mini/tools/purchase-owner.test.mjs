import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';

// Real component, transport, quote and export code. Only the UI/platform ports
// are adapted to an owned HTTP listener and temporary filesystem; no device or
// real acquiring/provider acceptance is claimed.
const require = createRequire(new URL('../package.json', import.meta.url));
const ts = require('typescript'), compiler = require('vue/compiler-sfc');
const compile = source => ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
const apiSource = readFileSync(new URL('../src/services/api.ts', import.meta.url), 'utf8');
const apiTree = ts.createSourceFile('api.ts', apiSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
const names = ['validateProductionApiOrigin', 'requestLive', 'setAccessToken', 'captureSessionContinuity', 'photoRequestForCurrentSession', 'requestForCapturedMiniSession'];
const selected = apiTree.statements.filter(n => names.includes(n.name?.text));
assert.equal(selected.length, names.length);
const apiCode = compile(selected.map(n => n.getText(apiTree)).join('\n'));
const generationCode = compile(readFileSync(new URL('../src/services/real-photo-generation.ts', import.meta.url), 'utf8'));
const exportCode = compile(readFileSync(new URL('../src/services/real-photo-export.ts', import.meta.url), 'utf8'));
const descriptor = compiler.parse(readFileSync(new URL('../src/components/LivePhotoStudio.vue', import.meta.url), 'utf8')).descriptor;
const componentCode = compile(compiler.compileScript(descriptor, { id: 'purchase-owner' }).content);
const origin = 'https://api.fixture.product.cn', purchaseId = 'photo-'+'7'.repeat(64);
const image = Uint8Array.from([255,216,255,224,1,2,3,4,255,217]);
const imageHash = createHash('sha256').update(image).digest('hex');
const downloadPath = `/v1/timelines/${encodeURIComponent(purchaseId+':age')}/nodes/62/image`;
function snapshot() {
  return { schemaVersion: 'ltm.photo-purchase.v1', purchaseId, sku: 'selected-age', currency: 'CNY',
    amountMinor: 590, priceVersion: 'photo-retail-cny.v3', scopeSha256: 'a'.repeat(64), expectedCount: 1,
    state: 'ready', paymentState: 'paid', readyCount: 1,
    items: [{ itemId: 'age-62', targetAge: 62, status: 'ready', commandId: purchaseId+':age', downloadPath,
      asset: { id: 'asset-synthetic-result', sha256: imageHash, byteLength: image.length,
        mimeType: 'image/jpeg', width: 512, height: 512 } }] };
}
async function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'xhs-order-owner-'));
  const rows = [], saved = [], hooks = {}, props = { active: true };
  let authFailure = 0;
  const server = createServer(async (req, res) => {
    for await (const chunk of req) { assert.ok(chunk.length >= 0); }
    const row = { path: req.url, method: req.method, authorization: req.headers.authorization };
    rows.push(row);
    res.setHeader('content-type', 'application/json');
    if (authFailure && req.url.includes(purchaseId)) {
      res.writeHead(authFailure); res.end(JSON.stringify({ error: { code: 'SYNTHETIC_REJECTION' } })); return;
    }
    if (req.url.includes(purchaseId) && row.authorization !== 'Bearer synthetic-owner-A') {
      res.writeHead(403); res.end(JSON.stringify({ error: { code: 'NOT_OWNER' } })); return;
    }
    if (req.url === downloadPath) { res.setHeader('content-type', 'image/jpeg'); res.end(image); return; }
    const response = req.url === '/v1/session' ? { session: { authenticationState: 'server_verified',
      purpose: 'age_transformation', roles: ['consumer'], actorId: 'actor-synthetic', tenantId: 'tenant-synthetic' } }
      : req.url === '/v1/capabilities/B07' ? { data: { state: 'persisted' } }
      : req.url === '/v1/photo-purchases' && req.method === 'GET' ? { data: { items: [{
        purchaseId, title: '合成照片', sku: 'selected-age', priceVersion: 'photo-retail-cny.v3', currency: 'CNY',
        amountMinor: 590, expectedCount: 1, paymentState: 'paid', createdAt: '2026-01-01T00:00:00Z',
      }], nextCursor: null } }
      : req.url.startsWith('/v1/photo-purchases') ? { data: snapshot() } : {};
    res.end(JSON.stringify(response));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { await new Promise(resolve => server.close(resolve)); rmSync(directory, { recursive: true }); });
  const api = {}, apiContext = { exports: api, currentAccessToken: 'synthetic-owner-A', currentSessionGeneration: {},
    IS_SANDBOX_MODE: false, DEFAULT_API_BASE_URL: origin, getCurrentPlatformChannel: () => 'mp-xhs', Error,
    uni: { request(input) {
      assert.ok(input.url.startsWith(origin+'/v1/'));
      fetch(`http://127.0.0.1:${server.address().port}${input.url.slice(origin.length)}`, {
        method: input.method, headers: input.header, ...(input.data === undefined ? {} : { body: JSON.stringify(input.data) }),
      }).then(async response => input.success({ statusCode: response.status,
        data: input.responseType === 'arraybuffer' ? await response.arrayBuffer() : await response.json() }), input.fail);
    } } };
  runInNewContext(apiCode, apiContext);
  const generation = {}; runInNewContext(generationCode, { exports: generation, Error });
  const fs = { mkdirSync, readdirSync, rmdirSync, readFileSync, unlinkSync,
    writeFileSync(path, data) { writeFileSync(path, typeof data === 'string' ? data : Buffer.from(data)); },
    getFileInfo({ filePath, digestAlgorithm, success }) { assert.equal(digestAlgorithm, 'sha256');
      const bytes = readFileSync(filePath); success({ size: bytes.length, digest: createHash('sha256').update(bytes).digest('hex') }); } };
  const exported = {};
  runInNewContext(exportCode, { exports: exported, Error, ArrayBuffer, Uint8Array, setTimeout, clearTimeout,
    require(name) { assert.equal(name, './real-photo-generation'); return generation; },
    xhs: { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => fs,
      saveImageToPhotosAlbum({ filePath, success }) { saved.push(readFileSync(filePath)); success({}); } } });
  let loginCalls = 0, key = 0;
  const ports = {
    vue: { defineComponent: value => value, ref: value => ({ value }), watch: (_source, hook) => hooks.watch = hook,
      onMounted: hook => hooks.mount = hook, onBeforeUnmount: hook => hooks.unmount = hook },
    '../services/api': { ...api, createIdempotencyKey: prefix => `${prefix}-${++key}`,
      apiClient: { async exchangeMiniProgramSession() { loginCalls++; return { platform: 'mp-xhs', access_token: 'synthetic-owner-B' }; } } },
    '../services/real-photo-upload': { async chooseAndUploadXhsPhoto() { return { assetId: 'asset-synthetic-source' }; } },
    '../services/real-photo-generation': generation, '../services/real-photo-export': exported,
    '../utils/xhs-platform': { exchangePlatformSession: exchange => exchange({ platform: 'mp-xhs', js_code: 'synthetic-code' }) },
  };
  const component = {}; runInNewContext(componentCode, { exports: component, Error,
    require(name) { assert.ok(ports[name], name); return ports[name]; } },
    { filename: new URL('../src/components/LivePhotoStudio.vue', import.meta.url).href });
  const ui = component.default.setup(props, { expose() {} }); hooks.mount();
  async function accept(source) {
    if (source === 'quote') {
      ui.accepted.value = true; await ui.uploadPhoto(); ui.currentAge.value = '30'; ui.targetAge.value = '62'; await ui.quote();
    } else { await ui.loadHistory(); await ui.restoreHistory(ui.history.value[0]); }
    assert.equal(ui.purchase.value?.purchaseId, purchaseId); assert.ok(ui.purchase.value.result);
  }
  async function idle() {
    const end = performance.now()+5000;
    while (ui.busy.value && performance.now() < end) await new Promise(resolve => setImmediate(resolve));
    assert.equal(ui.busy.value, false);
  }
  return { ui, api, hooks, props, rows, saved, directory, accept, idle, loginCalls: () => loginCalls,
    rejectOrder: status => { authFailure = status; } };
}
async function action(f, name) {
  if (name !== 'return') { await f.ui[name](); return; }
  f.props.active = false; f.hooks.watch(false); f.props.active = true; f.hooks.watch(true); await f.idle();
}
for (const source of ['quote', 'history']) {
  for (const operation of ['refresh', 'fulfill', 'saveResult', 'return']) {
    for (const change of ['switch', 'reinstall', 'logout']) {
      test(`XHS ${source} ${operation} refuses old order dispatch after ${change}`, async t => {
        const f = await fixture(t); await f.accept(source); const before = f.rows.length;
        if (change === 'reinstall') { f.api.setAccessToken(null); f.api.setAccessToken('synthetic-owner-A'); }
        else f.api.setAccessToken(change === 'switch' ? 'synthetic-owner-B' : null);
        await action(f, operation);
        assert.deepEqual(f.rows.slice(before), [], 'No old order or automatic login may be sent under a replacement session');
        assert.equal(f.loginCalls(), 0); assert.equal(f.saved.length, 0);
        assert.equal(f.ui.purchase.value, null, 'An invalid owner cannot retain the prior private order in the visible UI');
        f.hooks.unmount();
      });
    }
    test(`XHS ${source} ${operation} keeps its accepted owner while the same session remains current`, async t => {
      const f = await fixture(t); await f.accept(source); const before = f.rows.length;
      await action(f, operation);
      const traffic = f.rows.slice(before); assert.ok(traffic.length > 0);
      assert.ok(traffic.every(row => row.authorization === 'Bearer synthetic-owner-A'));
      assert.equal(f.loginCalls(), 0); assert.equal(f.ui.purchase.value?.purchaseId, purchaseId);
      if (operation === 'saveResult') { assert.equal(f.saved.length, 1); assert.deepEqual(f.saved[0], Buffer.from(image)); }
      assert.deepEqual(readdirSync(f.directory), []); f.hooks.unmount();
    });
  }
  for (const reset of ['newPhoto', 'unmount']) test(`XHS ${source} releases the order binding on ${reset}`, async t => {
    const f = await fixture(t); await f.accept(source); const before = f.rows.length;
    if (reset === 'newPhoto') f.ui.newPhoto(); else f.hooks.unmount();
    await f.ui.refresh(); assert.deepEqual(f.rows.slice(before), []); assert.equal(f.ui.purchase.value, null);
    f.hooks.unmount();
  });
  for (const status of [401, 403]) for (const operation of ['refresh', 'fulfill', 'saveResult']) {
    test(`XHS ${source} ${operation} releases rejected owner after HTTP${status}`, async t => {
      const f = await fixture(t); await f.accept(source); f.rejectOrder(status);
      await action(f, operation);
      assert.equal(f.ui.purchase.value, null); assert.equal(f.ui.history.value.length, 0);
      assert.equal(f.saved.length, 0);
      const before = f.rows.length; f.rejectOrder(0); await f.ui.refresh();
      assert.equal(f.rows.length, before, 'A rejected binding cannot be silently retried'); f.hooks.unmount();
    });
  }
  test(`XHS ${source} retains its accepted order for recovery after a temporary HTTP500`, async t => {
    const f = await fixture(t); await f.accept(source); f.rejectOrder(500); await f.ui.refresh();
    assert.equal(f.ui.purchase.value?.purchaseId, purchaseId);
    const before = f.rows.length; f.rejectOrder(0); await f.ui.refresh();
    assert.ok(f.rows.length > before); assert.equal(f.ui.purchase.value?.purchaseId, purchaseId);
    assert.equal(f.rows.at(-1).authorization, 'Bearer synthetic-owner-A'); f.hooks.unmount();
  });
}
