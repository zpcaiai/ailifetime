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
const flushFailure = async () => { await Promise.resolve(); await Promise.resolve(); };
test('native denial clears the owned pending prompt and disagrees exactly once', async t => {
    const f = await fixture(t), r = f.authorize(); assert.ok(f.application.globalData.privacyRequest);
    f.requests[0].fail(); await r.promise;
    assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_DENIED'); assert.equal(f.application.globalData.privacyRequest, null);
    assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1); assert.equal(f.privacy.isAuthorized(), false);
});
test('a native exception after exposure reclaims the prompt and preserves its cause', async t => {
    const f = await fixture(t), native = f.wx.requirePrivacyAuthorize, cause = new Error('synthetic native throw');
    f.wx.requirePrivacyAuthorize = input => { native(input); throw cause; };
    const error = await f.privacy.requireAuthorization().catch(e => e);
    assert.equal(error.message, 'PRIVACY_AUTHORIZATION_FAILED'); assert.equal(error.cause, cause);
    assert.equal(f.application.globalData.privacyRequest, null); assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1);
});
test('native denial retains a thrown disagreement-cleanup cause', async t => {
    const f = await fixture(t), cleanup = new Error('synthetic resolver failure');
    const result = f.privacy.requireAuthorization().catch(e => e), fail = f.requests[0].fail;
    f.requests[0].fail = () => { throw cleanup; }; assert.doesNotThrow(() => fail()); const error = await result;
    assert.equal(error.message, 'PRIVACY_AUTHORIZATION_DENIED'); assert.ok(error.cause); assert.equal(error.cause.resolver, cleanup);
    assert.equal(f.application.globalData.privacyRequest, null); assert.equal(f.privacy.isAuthorized(), false);
});
test('native exception and disagreement exception are both preserved', async t => {
    const f = await fixture(t), native = f.wx.requirePrivacyAuthorize, primary = new Error('synthetic native failure'), cleanup = new Error('synthetic cleanup failure');
    f.wx.requirePrivacyAuthorize = input => { native(input); input.fail = () => { throw cleanup; }; throw primary; };
    const error = await f.privacy.requireAuthorization().catch(e => e);
    assert.equal(error.message, 'PRIVACY_AUTHORIZATION_FAILED'); assert.equal(f.application.globalData.privacyRequest, null);
    assert.equal(error.cause.authorization, primary); assert.equal(error.cause.resolver, cleanup);
});
test('duplicate failure callbacks do not repeat native disagreement', async t => {
    const f = await fixture(t), r = f.authorize(); f.requests[0].fail(); f.requests[0].fail(); await r.promise;
    assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1); assert.equal(f.application.globalData.privacyRequest, null);
    f.requests[0].success(); assert.equal(f.privacy.isAuthorized(), false);
});
test('replacement cancellation reclaims the old prompt before invoking the next native authorization', async t => {
    const f = await fixture(t), a = f.authorize(), native = f.wx.requirePrivacyAuthorize; let before;
    f.wx.requirePrivacyAuthorize = input => { before = f.application.globalData.privacyRequest; native(input); };
    const b = f.authorize(); assert.equal(before, null);
    await f.nativeAgree(f.page()); await Promise.all([a.promise, b.promise]);
    assert.equal(a.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(b.state.value, 'allowed');
    assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1);
});
test('a disagreement callback can reentrantly install a fresh pending attempt', async t => {
    const f = await fixture(t), a = f.authorize(), fail = f.requests[0].fail; let b;
    f.requests[0].fail = () => { fail(); b = f.authorize(); }; fail(); await flushFailure(); assert.ok(b);
    const next = f.application.globalData.privacyRequest; assert.ok(next); assert.equal(b.state.value, 'pending');
    await f.nativeAgree(f.page()); await Promise.all([a.promise, b.promise]);
    assert.equal(a.state.value, 'PRIVACY_AUTHORIZATION_DENIED'); assert.equal(b.state.value, 'allowed');
});
test('late failed callbacks cannot remove a fresh pending prompt after denial', async t => {
    const f = await fixture(t), a = f.authorize(); f.requests[0].fail(); await a.promise;
    assert.equal(f.application.globalData.privacyRequest, null); const b = f.authorize(), next = f.application.globalData.privacyRequest;
    f.requests[0].fail(); f.requests[0].success(); assert.equal(f.application.globalData.privacyRequest, next);
    await f.nativeAgree(f.page()); await b.promise; assert.equal(b.state.value, 'allowed');
});
test('late failed callbacks cannot revoke a replacement accepted after denial', async t => {
    const f = await fixture(t), a = f.authorize(); f.requests[0].fail(); await a.promise;
    const b = f.authorize(); await f.nativeAgree(f.page()); await b.promise; f.requests[0].fail();
    assert.equal(f.privacy.isAuthorized(), true); assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1);
});
test('capture native failure releases selection and explicit retry preflights a fresh photo', async t => {
    const f = await fixture(t), pending = f.capture.choose(); f.requests[0].fail(); await pending;
    assert.equal(f.application.globalData.privacyRequest, null); assert.equal(f.capture.data.choosing, false);
    assert.equal(f.counts.picks, 0); assert.equal(f.counts.server, 0); assert.match(f.capture.data.error, /重新选择/);
    const retry = f.capture.choose(); await f.nativeAgree(f.page()); await retry;
    assert.equal(f.counts.picks, 1); assert.equal(f.capture.file.digestAlgorithm, 'sha256'); assert.deepEqual(readFileSync(f.original), f.bytes);
});
test('hidden capture keeps newer UI state while its failed native prompt is reclaimed', async t => {
    const f = await fixture(t), pending = f.capture.choose(); f.capture.onHide(); f.capture.setData({error: '新的页面提示'});
    f.requests[0].fail(); await pending; assert.equal(f.application.globalData.privacyRequest, null);
    assert.equal(f.capture.data.error, '新的页面提示'); assert.equal(f.counts.picks, 0); assert.equal(f.capture.file, null);
});
test('clear followed by late failure keeps cancellation and emits only one disagreement', async t => {
    const f = await fixture(t), r = f.authorize(); f.privacy.clear(); f.requests[0].fail(); await r.promise;
    assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 1);
    assert.equal(f.application.globalData.privacyRequest, null);
});
test('normal native agreement remains successful and does not emit disagreement', async t => {
    const f = await fixture(t), r = f.authorize(); await f.nativeAgree(f.page()); await r.promise;
    assert.equal(r.state.value, 'allowed'); assert.equal(f.privacy.isAuthorized(), true);
    assert.equal(f.application.globalData.privacyRequest, null); assert.equal(f.decisions.filter(d => d.event === 'disagree').length, 0);
});
test('a newer attempt started by cancellation cannot be overwritten by the outer caller', async t => {
    const f = await fixture(t), a = f.authorize(), fail = f.requests[0].fail; let newest, once = false;
    f.requests[0].fail = () => { fail(); if (!once) { once = true; newest = f.authorize(); } };
    const outer = f.authorize(); await flushFailure(); assert.ok(newest);
    assert.equal(outer.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(newest.state.value, 'pending');
    assert.equal(f.requests.length, 2); await f.nativeAgree(f.page()); await Promise.all([a.promise, outer.promise, newest.promise]);
    assert.equal(newest.state.value, 'allowed'); assert.equal(f.privacy.isAuthorized(), true);
});
test('a newer cached authorization accepted during cancellation keeps its accepted flag', async t => {
    const f = await fixture(t), a = f.authorize(), fail = f.requests[0].fail; let newest, once = false;
    f.requests[0].fail = () => { fail(); if (!once) {
        once = true; f.wx.requirePrivacyAuthorize = input => { f.requests.push(input); input.success(); }; newest = f.authorize();
    } };
    const outer = f.authorize(); await flushFailure(); assert.ok(newest);
    assert.equal(outer.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(newest.state.value, 'allowed');
    assert.equal(f.requests.length, 2); assert.equal(f.privacy.isAuthorized(), true);
    f.requests[0].fail(); f.requests[0].success(); await Promise.all([a.promise, outer.promise, newest.promise]);
    assert.equal(f.privacy.isAuthorized(), true); assert.equal(f.application.globalData.privacyRequest, null);
});
