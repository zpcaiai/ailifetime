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
    assert.ok(button);
    const a = attrs(button);
    assert.equal(a.id, 'privacy-agree');
    assert.equal(a['open-type'], 'agreePrivacyAuthorization');
    assert.equal(a.bindagreeprivacyauthorization, 'agree');
    assert.equal(a.bindtap, undefined);
    return a;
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
    const original = join(directory, 'synthetic.jpg');
    writeFileSync(original, bytes);
    const application = { globalData: { privacyRequest: null } }, requests = [], decisions = [], navigation = [];
    const counts = { picks: 0, compressed: 0, back: 0, server: 0 };
    let listener, gesture = false, nativeAuthorized = false;
    const filesystem = { stat(input) { input.success({ stats: { size: statSync(input.path).size } }); },
        readFile(input) { input.success({ data: Uint8Array.from(readFileSync(input.filePath).subarray(input.position, input.position + input.length)).buffer }); }, unlinkSync };
    const wx = { onNeedPrivacyAuthorization(callback) { listener = callback; },
        requirePrivacyAuthorize(input) {
            requests.push(input);
            if (nativeAuthorized) {
                input.success();
                return;
            }
            listener(value => {
                decisions.push({ ...value });
                if (value.event === 'agree') {
                    if (gesture && value.buttonId === 'privacy-agree') {
                        nativeAuthorized = true;
                        input.success();
                    }
                    else
                        input.fail();
                }
                if (value.event === 'disagree')
                    input.fail();
            }, { referrer: 'chooseMedia' });
        }, navigateTo(input) { navigation.push(input.url); }, navigateBack() { counts.back++; },
        chooseMedia(input) { counts.picks++; input.success({ tempFiles: [{ tempFilePath: original }] }); },
        getImageInfo(input) { const image = jpeg.decode(readFileSync(input.src)); input.success({ type: 'jpeg', width: image.width, height: image.height }); },
        compressImage(input) { counts.compressed++; const path = original + '.compressed.jpg'; copyFileSync(original, path); input.success({ tempFilePath: path }); },
        getFileSystemManager() { return filesystem; }, request() { counts.server++; assert.fail('privacy/selection must not issue an upload or payment request'); },
    };
    const session = load('services/session.js', { wx, getApp: () => application });
    session.set({ actorId: 'synthetic-owner', tenantId: 'synthetic-tenant', accessToken: 'synthetic-native-privacy-token', purpose: 'age_transformation', roles: ['consumer'], expiresAt: new Date(Date.now() + 3600000).toISOString() });
    const privacy = load('services/privacy.js', { wx, getApp: () => application });
    privacy.install();
    const sha = load('services/sha256.js', {}), upload = load('services/upload.js', { wx, require: n => n === './sha256' ? sha : {} });
    let capture;
    load('pages/capture/index.js', { wx, Page: value => { capture = value; }, require: n => n.endsWith('/session') ? session : n.endsWith('/privacy') ? privacy : upload });
    capture.setData = value => Object.assign(capture.data, value);
    capture.onShow();
    capture.data.accepted = true;
    const pages = [];
    function page() {
        let value;
        load('pages/privacy/index.js', { wx, Page: p => { value = p; }, getApp: () => application,
            require: n => n.endsWith('/privacy') ? privacy : n.endsWith('/session') ? session : {} });
        value.setData = patch => Object.assign(value.data, patch);
        value.onLoad({});
        pages.push(value);
        return value;
    }
    t.after(() => { capture.onHide(); privacy.clear(); rmSync(directory, { recursive: true, force: true }); });
    return { privacy, application, requests, decisions, navigation, counts, capture, page, original, bytes,
        async nativeAgree(p) { const a = nativeButton(); gesture = true; await p[a.bindagreeprivacyauthorization]({ type: 'agreeprivacyauthorization', currentTarget: { id: a.id } }); gesture = false; },
        authorize() { const state = { value: 'pending' }; const promise = privacy.requireAuthorization().then(() => { state.value = 'allowed'; }, e => { state.value = e.message; }); return { state, promise }; }, session, wx };
}

import { chmodSync } from 'node:fs';
import { dirname } from 'node:path';
const hint = '隐私授权已确认，请确认照片使用授权后再次选择照片。';
const cleanupHint = '临时照片尚未清理完成，请重试；完成清理前不能继续选择或上传。';
for (const order of ['show-before-grant', 'grant-before-show']) {
    test(`privacy return ${order} gives guidance without restoring old selection`, async t => {
        const f = await fixture(t), pending = f.capture.choose(), p = f.page();
        f.capture.onHide();
        if (order === 'show-before-grant') f.capture.onShow();
        await f.nativeAgree(p); await pending;
        if (order === 'grant-before-show') f.capture.onShow();
        assert.equal(f.capture.data.error, hint); assert.equal(f.capture.data.accepted, false);
        assert.equal(f.capture.data.choosing, false); assert.equal(f.capture.file, null);
        assert.equal(f.counts.picks, 0); assert.equal(f.counts.compressed, 0); assert.equal(f.counts.server, 0);
        assert.deepEqual(readFileSync(f.original), f.bytes);
    });
}
test('privacy return still requires a new checkbox and explicit picker action', async t => {
    const f = await fixture(t), pending = f.capture.choose(), p = f.page(); f.capture.onHide();
    await f.nativeAgree(p); await pending; f.capture.onShow(); assert.equal(f.capture.data.error, hint);
    await f.capture.choose(); assert.equal(f.counts.picks, 0); assert.match(f.capture.data.error, /请先确认/);
    f.capture.consentChanged({ detail: { value: ['accepted'] } }); await f.capture.choose();
    assert.equal(f.counts.picks, 1); assert.equal(f.capture.file.digestAlgorithm, 'sha256');
    assert.equal(f.capture.file.size, f.bytes.length); assert.equal(f.capture.data.error, ''); assert.equal(f.counts.server, 0);
});
test('consumed privacy guidance never overwrites a newer message', async t => {
    const f = await fixture(t), pending = f.capture.choose(), p = f.page(); f.capture.onHide();
    await f.nativeAgree(p); await pending; f.capture.onShow(); assert.equal(f.capture.data.error, hint);
    f.capture.setData({ error: '新的操作提示' }); f.capture.onShow(); assert.equal(f.capture.data.error, '新的操作提示');
});
for (const change of ['actorId', 'tenantId', 'accessToken', 'reinstall', 'logout']) {
    test(`privacy return cannot publish authorization guidance after ${change}`, async t => {
        const f = await fixture(t), pending = f.capture.choose(), p = f.page(); f.capture.onHide();
        if (change === 'logout') { f.wx.removeStorageSync = () => {}; f.session.clear(); }
        else f.session.set({ ...f.session.get(), ...(change === 'reinstall' ? {} : { [change]: 'synthetic-replacement-identity-token' }) });
        f.capture.onShow(); await f.nativeAgree(p); await pending;
        assert.notEqual(f.capture.data.error, hint); assert.equal(f.counts.picks, 0); assert.equal(f.capture.file, null);
    });
}
test('privacy rejection across a page roundtrip never looks authorized', async t => {
    const f = await fixture(t), pending = f.capture.choose(), p = f.page(); f.capture.onHide();
    p.disagree(); await pending; f.capture.onShow();
    assert.notEqual(f.capture.data.error, hint); assert.equal(f.counts.picks, 0); assert.equal(f.privacy.isAuthorized(), false);
});
test('explicit business-consent revocation invalidates a pending return notice', async t => {
    const f = await fixture(t), pending = f.capture.choose(), p = f.page(); f.capture.onHide(); f.capture.onShow();
    f.capture.consentChanged({ detail: { value: [] } }); await f.nativeAgree(p); await pending;
    assert.notEqual(f.capture.data.error, hint); assert.equal(f.capture.data.accepted, false); assert.equal(f.counts.picks, 0);
});
test('unloaded capture cannot publish a return notice', async t => {
    const f = await fixture(t), pending = f.capture.choose(), p = f.page(); f.capture.onUnload();
    await f.nativeAgree(p); await pending; f.capture.onShow();
    assert.notEqual(f.capture.data.error, hint); assert.equal(f.counts.picks, 0);
});
test('application clear and late native success cannot create a return notice', async t => {
    const f = await fixture(t), pending = f.capture.choose(); f.capture.onHide(); f.privacy.clear();
    f.requests[0].success(); await pending; f.capture.onShow();
    assert.notEqual(f.capture.data.error, hint); assert.equal(f.counts.picks, 0); assert.equal(f.privacy.isAuthorized(), false);
});
test('replacement selection cannot be overwritten by an old privacy response', async t => {
    const f = await fixture(t), first = f.capture.choose(); f.capture.onHide(); f.capture.onShow();
    f.capture.consentChanged({ detail: { value: ['accepted'] } }); const second = f.capture.choose(), p = f.page();
    await f.nativeAgree(p); await Promise.all([first, second]); f.requests[0].success();
    assert.notEqual(f.capture.data.error, hint); assert.equal(f.counts.picks, 1); assert.ok(f.capture.file);
});
test('actual private-copy cleanup refusal takes priority over privacy return guidance', async t => {
    const f = await fixture(t), initial = f.capture.choose(); await f.nativeAgree(f.page()); await initial;
    let release; f.wx.requirePrivacyAuthorize = input => { release = input.success; };
    const pending = f.capture.choose(); assert.ok(release); const directory = dirname(f.original);
    try {
        chmodSync(directory, 0o555); f.capture.onHide(); f.capture.onShow(); release(); await pending;
        assert.equal(f.capture.data.error, cleanupHint); assert.equal(f.counts.picks, 1);
        assert.deepEqual(readFileSync(f.original), f.bytes);
    } finally { chmodSync(directory, 0o755); assert.equal(f.capture.cleanupReady(), true); }
});
test('hide during native compression is not mistaken for a privacy prompt roundtrip', async t => {
    const f = await fixture(t); let release, entered;
    const reached = new Promise(resolve => { entered = resolve; });
    f.wx.compressImage = input => { const path = f.original + '.compressed.jpg'; copyFileSync(f.original, path); release = () => input.success({ tempFilePath: path }); entered(); };
    const pending = f.capture.choose(); await f.nativeAgree(f.page()); await reached;
    f.capture.onHide(); release(); await pending; f.capture.onShow();
    assert.notEqual(f.capture.data.error, hint); assert.equal(f.capture.file, null); assert.equal(f.counts.picks, 1);
});
test('an earlier authorization notice is cleared when the account changes', async t => {
    const f = await fixture(t), pending = f.capture.choose(), p = f.page(); f.capture.onHide();
    await f.nativeAgree(p); await pending; f.capture.onShow(); assert.equal(f.capture.data.error, hint);
    f.session.set({ ...f.session.get(), actorId: 'replacement-owner' }); f.capture.onShow();
    assert.notEqual(f.capture.data.error, hint); assert.equal(f.counts.picks, 0);
});
