import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, writeFileSync, readFileSync, statSync, copyFileSync, unlinkSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';
const require = createRequire(new URL('../../../apps/xhs-mini/package.json', import.meta.url));
const compiler = createRequire(require.resolve('vue/compiler-sfc'))('@vue/compiler-dom');
const markup = readFileSync(new URL('../miniprogram/pages/privacy/index.wxml', import.meta.url), 'utf8');
const tree = compiler.baseParse(markup);
function elements(node, tag) { return [...(node.type === 1 && node.tag === tag ? [node] : []), ...(node.children ?? []).flatMap(n => elements(n, tag))]; }
function text(node) { return node.type === 2 ? node.content : (node.children ?? []).map(text).join(''); }
const button = elements(tree, 'button').find(n => text(n).trim() === '同意并继续');
function attrs(node) { return Object.fromEntries(node.props.filter(p => p.type === 6).map(p => [p.name, p.value?.content])); }
const nativeButton = () => {
  assert.ok(button); const a = attrs(button);
  assert.equal(a.id, 'privacy-agree'); assert.equal(a['open-type'], 'agreePrivacyAuthorization');
  assert.equal(a.bindagreeprivacyauthorization, 'agree'); assert.equal(a.bindtap, undefined); return a;
};
function load(relative, environment) {
  const path = fileURLToPath(new URL('../miniprogram/' + relative, import.meta.url)), module = { exports: {} };
  runInNewContext(readFileSync(path, 'utf8'), { module, Error, URL, ArrayBuffer, Uint8Array, ...environment }, { filename: path });
  return module.exports;
}
async function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'wechat-native-privacy-'));
  const jpeg = createRequire(new URL('../../../services/client-integration-broker/package.json', import.meta.url))('jpeg-js');
  const bytes = jpeg.encode({ data: Buffer.alloc(512 * 512 * 4, 127), width: 512, height: 512 }, 80).data;
  const original = join(directory, 'synthetic.jpg'); writeFileSync(original, bytes);
  const application = { globalData: { privacyRequest: null } }, requests = [], decisions = [], navigation = [];
  const counts = { picks: 0, compressed: 0, back: 0, server: 0 }; let listener, gesture = false, nativeAuthorized = false;
  const filesystem = { stat(input) { input.success({ stats: { size: statSync(input.path).size } }); },
    readFile(input) { input.success({ data: Uint8Array.from(readFileSync(input.filePath).subarray(input.position, input.position + input.length)).buffer }); }, unlinkSync };
  const wx = { onNeedPrivacyAuthorization(callback) { listener = callback; },
    requirePrivacyAuthorize(input) {
      requests.push(input);
      if (nativeAuthorized) { input.success(); return; }
      listener(value => {
        decisions.push({ ...value });
        if (value.event === 'agree') {
          if (gesture && value.buttonId === 'privacy-agree') { nativeAuthorized = true; input.success(); } else input.fail();
        }
        if (value.event === 'disagree') input.fail();
      }, { referrer: 'chooseMedia' });
    }, navigateTo(input) { navigation.push(input.url); }, navigateBack() { counts.back++; },
    chooseMedia(input) { counts.picks++; input.success({ tempFiles: [{ tempFilePath: original }] }); },
    getImageInfo(input) { const image = jpeg.decode(readFileSync(input.src)); input.success({ type: 'jpeg', width: image.width, height: image.height }); },
    compressImage(input) { counts.compressed++; const path = original + '.compressed.jpg'; copyFileSync(original, path); input.success({ tempFilePath: path }); },
    getFileSystemManager() { return filesystem; }, request() { counts.server++; assert.fail('privacy/selection must not issue an upload or payment request'); },
  };
  const session = load('services/session.js', { wx, getApp: () => application });
  session.set({ actorId: 'synthetic-owner', tenantId: 'synthetic-tenant', accessToken: 'synthetic-native-privacy-token', purpose: 'age_transformation', roles: ['consumer'], expiresAt: new Date(Date.now() + 3600000).toISOString() });
  const privacy = load('services/privacy.js', { wx, getApp: () => application }); privacy.install();
  const sha = load('services/sha256.js', {}), upload = load('services/upload.js', { wx, require: n => n === './sha256' ? sha : {} });
  let capture;
  load('pages/capture/index.js', { wx, Page: value => { capture = value; }, require: n => n.endsWith('/session') ? session : n.endsWith('/privacy') ? privacy : upload });
  capture.setData = value => Object.assign(capture.data, value); capture.onShow(); capture.data.accepted = true;
  const pages = [];
  function page() {
    let value;
    load('pages/privacy/index.js', { wx, Page: p => { value = p; }, getApp: () => application,
      require: n => n.endsWith('/privacy') ? privacy : n.endsWith('/session') ? session : {} });
    value.setData = patch => Object.assign(value.data, patch); value.onLoad({}); pages.push(value); return value;
  }
  t.after(() => { capture.onHide(); privacy.clear(); rmSync(directory, { recursive: true, force: true }); });
  return { privacy, application, requests, decisions, navigation, counts, capture, page, original, bytes,
    async nativeAgree(p) { const a = nativeButton(); gesture = true; await p[a.bindagreeprivacyauthorization]({ type: 'agreeprivacyauthorization', currentTarget: { id: a.id } }); gesture = false; },
    authorize() { const state = { value: 'pending' }; const promise = privacy.requireAuthorization().then(() => { state.value = 'allowed'; }, e => { state.value = e.message; }); return { state, promise }; },
  };
}
test('privacy template binds the native agree event and an exact button id', () => { nativeButton(); });
test('native privacy gesture releases the actual capture picker and JPEG preflight once', async t => {
  const f = await fixture(t), pending = f.capture.choose(), p = f.page(); assert.equal(f.counts.picks, 0);
  await f.nativeAgree(p); await pending;
  assert.equal(f.counts.picks, 1); assert.equal(f.counts.compressed, 1); assert.equal(f.counts.back, 1);
  assert.equal(f.capture.file.digestAlgorithm, 'sha256'); assert.equal(f.capture.file.size, f.bytes.length);
  assert.deepEqual(readFileSync(f.original), f.bytes); assert.equal(f.counts.server, 0);
  assert.deepEqual(f.decisions.at(-1), { event: 'agree', buttonId: 'privacy-agree' });
});
for (const event of [undefined, { type: 'tap', currentTarget: { id: 'privacy-agree' } },
  { type: 'agreeprivacyauthorization', currentTarget: { id: 'foreign' } }, { type: 'agreeprivacyauthorization' }]) {
  test(`ordinary/malformed event ${JSON.stringify(event)} cannot settle native authorization`, async t => {
    const f = await fixture(t), r = f.authorize(), p = f.page(); await p.agree(event);
    assert.equal(r.state.value, 'pending'); assert.equal(f.counts.back, 0); assert.equal(f.decisions.filter(d => d.event === 'agree').length, 0);
    assert.match(p.data.error, /隐私授权按钮/); p.disagree(); await r.promise;
  });
}
test('explicit privacy rejection stops capture before picker or compression', async t => {
  const f = await fixture(t), pending = f.capture.choose(), p = f.page(); p.disagree(); await pending;
  assert.equal(f.counts.picks, 0); assert.equal(f.counts.compressed, 0); assert.equal(f.privacy.isAuthorized(), false);
});
test('old privacy page cannot approve a replacement prompt', async t => {
  const f = await fixture(t), a = f.authorize(), old = f.page(), b = f.authorize(), current = f.page();
  const native = { type: 'agreeprivacyauthorization', currentTarget: { id: 'privacy-agree' } };
  await old.agree(native); assert.equal(f.counts.back, 0); assert.equal(b.state.value, 'pending'); assert.match(old.data.error, /请求已变化/);
  await f.nativeAgree(current); await Promise.all([a.promise, b.promise]);
  assert.equal(a.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(b.state.value, 'allowed');
});
for (const method of ['disagree', 'onUnload']) test(`old privacy page ${method} cannot reject its replacement`, async t => {
  const f = await fixture(t), a = f.authorize(), old = f.page(), b = f.authorize(), current = f.page();
  assert.doesNotThrow(() => old[method]()); assert.equal(b.state.value, 'pending');
  await f.nativeAgree(current); await Promise.all([a.promise, b.promise]); assert.equal(b.state.value, 'allowed');
});
test('unloading the current privacy page rejects its owned request', async t => {
  const f = await fixture(t), r = f.authorize(), p = f.page(); p.onUnload(); await r.promise;
  assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_DENIED'); assert.equal(f.application.globalData.privacyRequest, null);
});
test('a hidden privacy page cannot accept a native event', async t => {
  const f = await fixture(t), r = f.authorize(), p = f.page(); p.onHide(); await f.nativeAgree(p);
  assert.equal(r.state.value, 'pending'); assert.equal(f.counts.back, 0); p.onUnload(); await r.promise;
});
test('application clear and late native success cannot release a stale capture picker', async t => {
  const f = await fixture(t), pending = f.capture.choose(); f.privacy.clear(); f.requests[0].success(); await pending;
  assert.equal(f.counts.picks, 0); assert.equal(f.counts.compressed, 0); assert.equal(f.privacy.isAuthorized(), false);
});
