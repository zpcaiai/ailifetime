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
function holdNavigation(f) {
    const calls = []; f.wx.navigateTo = input => calls.push(input); return calls;
}
function navigationFail(input) {
    assert.equal(typeof input.fail, 'function', 'native navigation must expose owned failure handling');
    input.fail({ errMsg: 'navigateTo:fail synthetic page stack full' });
}
const flushNavigation = async () => { await Promise.resolve(); await Promise.resolve(); };
test('failed privacy navigation releases capture without choosing or uploading', async t => {
    const f = await fixture(t), nav = holdNavigation(f), pending = f.capture.choose();
    assert.equal(f.capture.data.choosing, true); navigationFail(nav[0]); await pending;
    assert.equal(f.capture.data.choosing, false); assert.equal(f.capture.data.busy, false);
    assert.match(f.capture.data.error, /重新选择/); assert.equal(f.capture.file, null);
    assert.equal(f.privacy.isAuthorized(), false); assert.equal(f.application.globalData.privacyRequest, null);
    assert.equal(f.counts.picks, 0); assert.equal(f.counts.server, 0);
    assert.deepEqual(readFileSync(f.original), f.bytes);
});
test('synchronous privacy navigation exception clears the owned native resolver', async t => {
    const f = await fixture(t); f.wx.navigateTo = () => { throw new Error('synthetic navigate throw'); };
    await f.capture.choose(); assert.equal(f.capture.data.choosing, false);
    assert.equal(f.application.globalData.privacyRequest, null); assert.equal(f.privacy.isAuthorized(), false);
    assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1); assert.equal(f.counts.picks, 0);
});
test('failed navigation settles its attempt as failed before late native callbacks', async t => {
    const f = await fixture(t), nav = holdNavigation(f), r = f.authorize();
    navigationFail(nav[0]); await r.promise; assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_FAILED');
    f.requests[0].success(); f.requests[0].fail(); await flushNavigation();
    assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_FAILED'); assert.equal(f.privacy.isAuthorized(), false);
});
test('explicit retry after failed navigation can authorize and preflight a fresh synthetic photo', async t => {
    const f = await fixture(t), nav = holdNavigation(f), first = f.capture.choose();
    navigationFail(nav[0]); await first; f.capture.consentChanged({ detail: { value: ['accepted'] } });
    const retry = f.capture.choose(), page = f.page(); await f.nativeAgree(page); await retry;
    assert.equal(f.counts.picks, 1); assert.equal(f.capture.file.digestAlgorithm, 'sha256');
    assert.equal(f.capture.data.error, ''); assert.equal(f.counts.server, 0);
    navigationFail(nav[0]); assert.equal(f.privacy.isAuthorized(), true);
    assert.deepEqual(readFileSync(f.original), f.bytes);
});
test('duplicate navigation failures settle the native disagreement once', async t => {
    const f = await fixture(t), nav = holdNavigation(f), r = f.authorize();
    navigationFail(nav[0]); navigationFail(nav[0]); await r.promise;
    assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1);
    assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_FAILED');
});
test('navigation success fences a contradictory late failure while the prompt remains pending', async t => {
    const f = await fixture(t), nav = holdNavigation(f), r = f.authorize();
    assert.equal(typeof nav[0].success, 'function'); nav[0].success(); const prompt = f.application.globalData.privacyRequest;
    navigationFail(nav[0]); await flushNavigation(); assert.equal(r.state.value, 'pending');
    assert.equal(f.application.globalData.privacyRequest, prompt);
    await f.nativeAgree(f.page()); await r.promise; assert.equal(r.state.value, 'allowed');
});
test('navigation failure fences a contradictory late success and preserves failure', async t => {
    const f = await fixture(t), nav = holdNavigation(f), r = f.authorize();
    navigationFail(nav[0]); await r.promise; assert.equal(typeof nav[0].success, 'function'); nav[0].success();
    assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_FAILED'); assert.equal(f.application.globalData.privacyRequest, null);
});
test('old navigation failure cannot reject a replacement privacy prompt', async t => {
    const f = await fixture(t), nav = holdNavigation(f), a = f.authorize(), b = f.authorize();
    const current = f.application.globalData.privacyRequest; navigationFail(nav[0]); await flushNavigation();
    assert.equal(b.state.value, 'pending'); assert.equal(f.application.globalData.privacyRequest, current);
    await f.nativeAgree(f.page()); await Promise.all([a.promise, b.promise]);
    assert.equal(a.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(b.state.value, 'allowed');
});
test('late navigation failure after clear cannot revoke a new accepted authorization', async t => {
    const f = await fixture(t), nav = holdNavigation(f), a = f.authorize(); f.privacy.clear();
    const b = f.authorize(); await f.nativeAgree(f.page()); await Promise.all([a.promise, b.promise]);
    navigationFail(nav[0]); assert.equal(f.privacy.isAuthorized(), true); assert.equal(b.state.value, 'allowed');
});
test('late navigation failure after agreement cannot revoke the completed authorization', async t => {
    const f = await fixture(t), nav = holdNavigation(f), r = f.authorize();
    await f.nativeAgree(f.page()); await r.promise; navigationFail(nav[0]);
    assert.equal(f.privacy.isAuthorized(), true); assert.equal(r.state.value, 'allowed');
});
test('old prompt navigation failure cannot cancel a new attempt before its native prompt arrives', async t => {
    const f = await fixture(t), nav = holdNavigation(f), a = f.authorize();
    f.wx.requirePrivacyAuthorize = input => { f.requests.push(input); };
    const b = f.authorize(); navigationFail(nav[0]); await flushNavigation();
    assert.equal(a.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(b.state.value, 'pending');
    assert.equal(f.application.globalData.privacyRequest, null); f.requests[1].success();
    await Promise.all([a.promise, b.promise]); assert.equal(b.state.value, 'allowed');
});
test('reentrant native rejection preserves the fresh prompt installed during cleanup', async t => {
    const f = await fixture(t), nav = holdNavigation(f), a = f.authorize(); let b;
    const reject = f.requests[0].fail; f.requests[0].fail = () => { reject(); b = f.authorize(); };
    navigationFail(nav[0]); await flushNavigation(); assert.ok(b);
    const current = f.application.globalData.privacyRequest; assert.ok(current); assert.equal(b.state.value, 'pending');
    navigationFail(nav[0]); assert.equal(f.application.globalData.privacyRequest, current);
    await f.nativeAgree(f.page()); await Promise.all([a.promise, b.promise]); assert.equal(b.state.value, 'allowed');
});
for (const method of ['onHide', 'onUnload']) test(`failed navigation after capture ${method} cannot publish stale error or picker`, async t => {
    const f = await fixture(t), nav = holdNavigation(f), pending = f.capture.choose();
    f.capture[method](); f.capture.setData({ error: '新的页面提示' }); navigationFail(nav[0]); await pending;
    assert.equal(f.capture.data.error, '新的页面提示'); assert.equal(f.capture.file, null);
    assert.equal(f.counts.picks, 0); assert.equal(f.privacy.isAuthorized(), false);
});
test('a reused native resolver function cannot navigate a replaced prompt after reentrant exposure', async t => {
    const f = await fixture(t), nav = holdNavigation(f); let listener, reentered = false;
    f.wx.onNeedPrivacyAuthorization = callback => { listener = callback; }; f.privacy.install();
    const resolver = value => { if (value.event === 'exposureAuthorization' && !reentered) { reentered = true; listener(resolver, { referrer: 'newer' }); } };
    listener(resolver, { referrer: 'older' }); assert.equal(nav.length, 1);
    assert.equal(f.application.globalData.privacyRequest.referrer, 'newer');
});
test('old prompt navigation failure preserves a replacement already accepted without a new prompt', async t => {
    const f = await fixture(t), nav = holdNavigation(f), a = f.authorize();
    f.wx.requirePrivacyAuthorize = input => { f.requests.push(input); input.success(); };
    const b = f.authorize(); await Promise.all([a.promise, b.promise]);
    assert.equal(b.state.value, 'allowed'); assert.equal(f.privacy.isAuthorized(), true);
    navigationFail(nav[0]); assert.equal(f.privacy.isAuthorized(), true);
    assert.equal(b.state.value, 'allowed'); assert.equal(f.application.globalData.privacyRequest, null);
});
