import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { setImmediate } from 'node:timers/promises';
function loginSession(token = 'synthetic-auth-owner-token-0001') { return { accessToken: token, actorId: 'owner', tenantId: 'tenant', roles: ['consumer'],
  purpose: 'age_transformation', expiresAt: new Date(Date.now() + 3600000).toISOString() }; }
function fixture() {
  let page, login, navigated = 0; const requests = [], app = { globalData: { session: null, policy: null } }, cache = new Map();
  const wx = { login: input => { login = input; }, request: input => requests.push(input), getRandomValues: bytes => bytes.fill(2),
    getExtConfigSync: () => ({ apiBaseUrl: 'http://127.0.0.1' }), getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    removeStorageSync() {}, navigateBack() { navigated++; } };
  function load(url) { if (cache.has(url.href)) return cache.get(url.href).exports; const module = { exports: {} }; cache.set(url.href, module);
    runInNewContext(readFileSync(url, 'utf8'), { module, wx, URL, Error, getApp: () => app, Page: value => { page = value; },
      require: name => load(new URL(name + '.js', url)) }); return module.exports; }
  const session = load(new URL('../miniprogram/services/session.js', import.meta.url));
  load(new URL('../miniprogram/pages/auth/index.js', import.meta.url)); page.setData = values => Object.assign(page.data, values);
  page.onShow?.(); page.consentChanged({ detail: { value: ['accepted'] } });
  return { page, session, requests, app, get login() { return login; }, get navigated() { return navigated; } };
}
function verified(candidate) { return { requestId: 'verified-login-projection', session: { actorId: candidate.actorId, tenantId: candidate.tenantId,
  roles: candidate.roles, purpose: candidate.purpose, stepUp: false, guardianVerified: false, authenticationState: 'server_verified' } }; }
test('hidden or unchecked login never exchanges a late native code or installs a late session', async () => {
  for (const stage of ['native-hide', 'native-uncheck', 'exchange-hide']) {
    const f = fixture(), pending = f.page.login();
    if (stage === 'native-uncheck') f.page.consentChanged({ detail: { value: [] } });
    else if (stage === 'native-hide') f.page.onHide();
    f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
    if (stage === 'exchange-hide') { assert.equal(f.requests.length, 1); f.page.onHide(); f.requests[0].success({ statusCode: 200, data: { session: loginSession() } }); }
    await pending; assert.equal(f.session.get(), null); assert.equal(f.navigated, 0); assert.equal(f.app.globalData.policy, null);
    assert.equal(f.requests.length, stage === 'exchange-hide' ? 1 : 0);
  }
});
test('a superseded login cannot replace or clear a newer session on success or failure', async () => {
  for (const statusCode of [200, 503]) {
    const f = fixture(), pending = f.page.login(); f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
    f.session.set({ ...loginSession('synthetic-new-session-token-0002'), actorId: 'other' });
    f.requests[0].success({ statusCode, data: statusCode === 200 ? { session: loginSession() } : { error: { code: 'BACKEND_NOT_CONFIGURED' } } });
    await pending; assert.equal(f.session.get().actorId, 'other'); assert.equal(f.navigated, 0); assert.equal(f.requests.length, 1);
  }
});
test('hide clears only a provisional login, while fully verified login survives successful navigation', async () => {
  for (const finish of [false, true]) {
    const f = fixture(), candidate = loginSession(), pending = f.page.login(); f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
    f.requests[0].success({ statusCode: 200, data: { session: candidate } }); await setImmediate();
    if (!finish) { f.page.onHide(); f.requests[1].success({ statusCode: 200, data: verified(candidate) }); await pending;
      assert.equal(f.session.get(), null); assert.equal(f.requests.length, 2); assert.equal(f.navigated, 0); }
    else { f.requests[1].success({ statusCode: 200, data: verified(candidate) }); await setImmediate();
      f.requests[2].success({ statusCode: 200, data: { schemaVersion: 'ltm.visible-capability-manifest.v1' } }); await pending;
      assert.equal(f.navigated, 1); f.page.onHide(); assert.equal(f.session.get().actorId, 'owner'); }
  }
});
test('a current verification401 clears the provisional session and leaves a visible retry message', async () => {
  const f = fixture(), pending = f.page.login(); f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
  f.requests[0].success({ statusCode: 200, data: { session: loginSession() } }); await setImmediate();
  f.requests[1].success({ statusCode: 401, data: { error: { code: 'TOKEN_EXPIRED' } } }); await pending;
  assert.equal(f.session.get(), null); assert.equal(f.navigated, 0); assert.equal(f.page.data.errorCode, 'LOGIN_FAILED');
  assert.ok(f.page.data.error.length > 0); assert.equal(f.page.data.busy, false);
});

test('native login does not exchange a code after a login/logout returns to the same null state', async () => {
  const f = fixture(), pending = f.page.login();
  f.session.set(loginSession()); f.session.clear();
  f.login.success({ code: 'superseded-native-code' }); await setImmediate();
  if (f.requests[0]) f.requests[0].success({ statusCode: 503, data: {} });
  await pending;
  assert.equal(f.requests.length, 0); assert.equal(f.session.get(), null); assert.equal(f.navigated, 0);
});

test('an exchange response cannot install a session after a null-state ABA', async () => {
  const f = fixture(), candidate = loginSession(), pending = f.page.login();
  f.login.success({ code: 'superseded-exchange-code' }); await setImmediate();
  f.session.set(loginSession('synthetic-external-session-token')); f.session.clear();
  f.requests[0].success({ statusCode: 200, data: { session: candidate } }); await setImmediate();
  if (f.requests[1]) { f.requests[1].success({ statusCode: 200, data: verified(candidate) }); await setImmediate(); }
  if (f.requests[2]) f.requests[2].success({ statusCode: 200, data: { schemaVersion: 'ltm.visible-capability-manifest.v1' } });
  await pending;
  assert.equal(f.requests.length, 1); assert.equal(f.session.get(), null); assert.equal(f.navigated, 0);
});

for (const stage of ['projection', 'manifest', 'hide']) {
  test(`provisional login cleanup preserves an identically reinstalled session at ${stage}`, async () => {
    const f = fixture(), candidate = loginSession(), pending = f.page.login();
    f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
    f.requests[0].success({ statusCode: 200, data: { session: candidate } }); await setImmediate();
    if (stage === 'manifest') { f.requests[1].success({ statusCode: 200, data: verified(candidate) }); await setImmediate(); }
    const replacement = f.session.set({ ...candidate });
    if (stage === 'hide') f.page.onHide();
    const index = stage === 'manifest' ? 2 : 1;
    f.requests[index].success({ statusCode: 503, data: {} }); await pending;
    assert.equal(f.session.get(), replacement); assert.equal(f.navigated, 0);
    assert.equal(f.app.globalData.policy, null);
  });
}

test('a hidden login releases busy and its old finally cannot unlock a newer native login', async () => {
  const f = fixture(), first = f.page.login(), oldNative = f.login;
  f.page.onHide(); f.page.onShow();
  const second = f.page.login(), newNative = f.login;
  oldNative.success({ code: 'obsolete-native-code' }); await first;
  assert.notEqual(newNative, oldNative); assert.equal(f.page.data.busy, true); assert.equal(f.requests.length, 0);
  newNative.fail({ errMsg: 'cancelled' }); await second;
  assert.equal(f.page.data.busy, false); assert.equal(f.navigated, 0);
});
