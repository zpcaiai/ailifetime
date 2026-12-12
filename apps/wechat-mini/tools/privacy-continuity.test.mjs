import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';

function fixture(native = () => {}) {
  const application = { globalData: { privacyRequest: null } }, calls = [], events = [], navigation = [];
  let listener;
  const module = { exports: {} }, filename = fileURLToPath(new URL('../miniprogram/services/privacy.js', import.meta.url));
  runInNewContext(readFileSync(filename, 'utf8'), { module, Error, getApp: () => application,
    wx: { onNeedPrivacyAuthorization: callback => { listener = callback; },
      requirePrivacyAuthorize(input) { calls.push(input); native(input); }, navigateTo: input => navigation.push(input.url) },
  }, { filename });
  const privacy = module.exports; privacy.install();
  const request = () => {
    const state = { value: 'pending' };
    const promise = privacy.requireAuthorization().then(() => { state.value = 'allowed'; }, error => { state.value = error.message; });
    return { state, promise };
  };
  return { privacy, application, calls, events, navigation, request,
    prompt(resolver) { listener(resolver ?? (value => events.push({ ...value })), { referrer: 'chooseMedia' }); return application.globalData.privacyRequest; } };
}
const flush = async () => { await Promise.resolve(); await Promise.resolve(); };

test('privacy clear promptly cancels a pending native authorization', async () => {
  const f = fixture(), r = f.request(); f.privacy.clear(); await flush();
  assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(f.privacy.isAuthorized(), false);
});
for (const late of ['success', 'fail']) test(`privacy late ${late} after clear cannot change authorization`, async () => {
  const f = fixture(), r = f.request(); f.privacy.clear(); f.calls[0][late](); await r.promise;
  assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(f.privacy.isAuthorized(), false);
});
test('a replacement authorization promptly settles its predecessor without waiting for native callbacks', async () => {
  const f = fixture(), a = f.request(), b = f.request(); await flush();
  assert.equal(a.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(b.state.value, 'pending');
  f.calls[1].success(); await b.promise; assert.equal(f.privacy.isAuthorized(), true);
});
for (const late of ['success', 'fail']) test(`old ${late} cannot alter the accepted replacement authorization`, async () => {
  const f = fixture(), a = f.request(), b = f.request(); f.calls[1].success(); await b.promise;
  f.calls[0][late](); await a.promise;
  assert.equal(a.state.value, 'PRIVACY_AUTHORIZATION_CANCELLED'); assert.equal(b.state.value, 'allowed'); assert.equal(f.privacy.isAuthorized(), true);
});
for (const first of ['success', 'fail']) test(`privacy first ${first} callback wins over a contradictory callback`, async () => {
  const f = fixture(), r = f.request(); f.calls[0][first](); await r.promise;
  f.calls[0][first === 'success' ? 'fail' : 'success']();
  assert.equal(f.privacy.isAuthorized(), first === 'success');
  assert.equal(r.state.value, first === 'success' ? 'allowed' : 'PRIVACY_AUTHORIZATION_DENIED');
});
test('native synchronous failure cannot later grant authorization', async () => {
  const f = fixture(() => { throw new Error('synthetic native failure'); }), r = f.request(); await r.promise;
  f.calls[0].success(); assert.equal(f.privacy.isAuthorized(), false); assert.notEqual(r.state.value, 'allowed');
});
test('new authorization does not inherit a previous accepted flag while pending', async () => {
  const f = fixture(), a = f.request(); f.calls[0].success(); await a.promise;
  const b = f.request(); assert.equal(f.privacy.isAuthorized(), false); f.calls[1].fail(); await b.promise;
});
test('clear keeps a new prompt installed reentrantly by the old disagree callback', () => {
  const f = fixture(); let installed = false;
  f.prompt(value => { if (value.event === 'disagree' && !installed) { installed = true; f.prompt(); } });
  f.privacy.clear(); const next = f.application.globalData.privacyRequest;
  assert.ok(next); f.privacy.decide(false, undefined, next.requestId);
  assert.equal(f.events.at(-1).event, 'disagree'); assert.equal(f.application.globalData.privacyRequest, null);
});
test('reentrant replacement cannot expose or navigate an already replaced prompt', () => {
  const f = fixture(); let once = false;
  f.prompt(value => { if (value.event === 'disagree' && !once) { once = true; f.prompt(); } });
  f.prompt(); assert.equal(f.navigation.length, 2);
  assert.equal(f.events.filter(value => value.event === 'exposureAuthorization').length, 1);
  const current = f.application.globalData.privacyRequest; f.privacy.decide(false, undefined, current.requestId);
});
test('native button id and exact pending prompt id reach the original resolver', () => {
  const f = fixture(), prompt = f.prompt(); f.privacy.decide(true, 'privacy-agree', prompt.requestId);
  assert.deepEqual(f.events.at(-1), { event: 'agree', buttonId: 'privacy-agree' }); assert.equal(f.privacy.isAuthorized(), true);
});
test('a stale prompt decision cannot settle its replacement', () => {
  const f = fixture(), old = f.prompt(), current = f.prompt();
  assert.notEqual(old.requestId, current.requestId);
  assert.throws(() => f.privacy.decide(true, 'privacy-agree', old.requestId), /PRIVACY_DECISION_NOT_PENDING/);
  f.privacy.decide(false, undefined, current.requestId); assert.equal(f.events.at(-1).event, 'disagree');
});
for (const buttonId of ['', '../foreign', 1, null, 'x'.repeat(129)]) test(`invalid native button id ${String(buttonId)} leaves the prompt pending`, () => {
  const f = fixture(), prompt = f.prompt();
  assert.throws(() => f.privacy.decide(true, buttonId, prompt.requestId), /PRIVACY_BUTTON_ID_INVALID/);
  f.privacy.decide(false, undefined, prompt.requestId); assert.equal(f.events.at(-1).event, 'disagree');
});
test('legacy explicit rejection still reports authorization denied', async () => {
  const f = fixture(), r = f.request(); f.prompt(value => { if (value.event === 'disagree') f.calls[0].fail(); });
  f.privacy.decide(false); await r.promise; assert.equal(r.state.value, 'PRIVACY_AUTHORIZATION_DENIED');
});
