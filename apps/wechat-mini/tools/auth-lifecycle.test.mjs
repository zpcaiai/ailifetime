import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { setImmediate } from 'node:timers/promises';
function loginSession(token = 'synthetic-auth-owner-token-0001') { return { accessToken: token, actorId: 'owner', tenantId: 'tenant', roles: ['consumer'],
  purpose: 'age_transformation', expiresAt: new Date(Date.now() + 3600000).toISOString() }; }
function fixture(options = {}) {
  let page, login, navigated = 0; const requests = [], app = { globalData: { session: null, policy: null } }, cache = new Map();
  const entropy = [], timers = new Map(); let timerId = 0;
  const wx = { login: input => { login = input; }, request: input => requests.push(input), getRandomValues(input) {
      entropy.push(input);
      if (options.entropy) return options.entropy(input);
      if (!options.deferEntropy) queueMicrotask(() => input.success({ randomValues: new Uint8Array(16).fill(2).buffer }));
    },
    getExtConfigSync: () => ({ apiBaseUrl: 'http://127.0.0.1' }), getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    removeStorageSync() {}, navigateBack() { navigated++; } };
  function load(url) { if (cache.has(url.href)) return cache.get(url.href).exports; const module = { exports: {} }; cache.set(url.href, module);
    runInNewContext(readFileSync(url, 'utf8'), { module, wx, URL, Error,
      setTimeout(callback, milliseconds) { assert.equal(milliseconds, 10000); const id = ++timerId; timers.set(id, callback); return id; },
      clearTimeout: id => timers.delete(id), getApp: () => app, Page: value => { page = value; },
      require: name => load(new URL(name + '.js', url)) }, { filename: url.pathname }); return module.exports; }
  const session = load(new URL('../miniprogram/services/session.js', import.meta.url));
  load(new URL('../miniprogram/pages/auth/index.js', import.meta.url)); page.setData = values => Object.assign(page.data, values);
  page.onShow?.(); page.consentChanged({ detail: { value: ['accepted'] } });
  const api = load(new URL('../miniprogram/services/api.js', import.meta.url));
  return { page, session, requests, app, api, entropy, timers, wx, get login() { return login; }, get navigated() { return navigated; } };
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

function nativeKey(f, prefix = 'native-key') {
  const pending = f.api.idempotencyKey(prefix, { native: true });
  assert.equal(typeof pending?.then, 'function');
  return pending;
}
const randomResult = value => ({ randomValues: new Uint8Array(16).fill(value).buffer });

test('native entropy uses the options callback and exact returned bytes, even across realms', async () => {
  const f = fixture({ deferEntropy: true }), first = nativeKey(f), second = nativeKey(f);
  assert.equal(f.entropy.length, 2); assert.equal(f.entropy[0].length, 16);
  assert.equal(typeof f.entropy[0].success, 'function'); assert.equal(typeof f.entropy[0].fail, 'function');
  f.entropy[1].success(randomResult(0xa5)); f.entropy[0].success(randomResult(0x0b));
  assert.match(await first, /^native-key-\d+-[0-9a-f]{32}$/);
  assert.ok((await first).endsWith('-' + '0b'.repeat(16)));
  assert.ok((await second).endsWith('-' + 'a5'.repeat(16)));
  assert.notEqual(await first, await second); assert.equal(f.timers.size, 0);
});

test('native entropy accepts only the first callback and clears its deadline', async () => {
  const f = fixture({ deferEntropy: true }), pending = nativeKey(f), callback = f.entropy[0];
  assert.equal(typeof callback.success, 'function');
  callback.success(randomResult(3)); callback.fail({ errMsg: 'late failure' }); callback.success(randomResult(8));
  let lateReads = 0;
  callback.success({ get randomValues() { lateReads++; throw new Error('late native bytes must remain untouched'); } });
  assert.equal(lateReads, 0);
  assert.ok((await pending).endsWith('03'.repeat(16))); assert.equal(f.timers.size, 0);
});

test('native entropy failure keeps its cause and cannot be rescued by a late success', async () => {
  const f = fixture({ deferEntropy: true }), pending = nativeKey(f), reason = { errMsg: 'native failure' };
  const checked = assert.rejects(pending, error => { assert.equal(error.message, 'SECURE_RANDOM_FAILED'); assert.equal(error.cause, reason); return true; });
  f.entropy[0].fail(reason); f.entropy[0].success(randomResult(3)); await checked;
  assert.equal(f.timers.size, 0);
});

for (const invalid of [undefined, {}, { randomValues: new Uint8Array(16) }, { randomValues: new ArrayBuffer(15) },
  { randomValues: new ArrayBuffer(17) }, { randomValues: { byteLength: 16, [Symbol.toStringTag]: 'ArrayBuffer' } }]) {
  test(`native entropy rejects malformed bytes ${String(invalid?.randomValues?.byteLength ?? 'missing')}`, async () => {
    const f = fixture({ deferEntropy: true }), pending = nativeKey(f), checked = assert.rejects(pending, /SECURE_RANDOM_INVALID/);
    f.entropy[0].success(invalid); f.entropy[0].success(randomResult(4)); await checked;
    assert.equal(f.timers.size, 0);
  });
}

test('native entropy times out without accepting late bytes or leaking its timer', async () => {
  const f = fixture({ deferEntropy: true }), pending = nativeKey(f), checked = assert.rejects(pending, /SECURE_RANDOM_TIMEOUT/);
  assert.equal(f.timers.size, 1); [...f.timers.values()][0]();
  f.entropy[0].success(randomResult(1)); await checked; assert.equal(f.timers.size, 0);
});

test('native entropy rejects unavailable APIs and synchronous native throws', async () => {
  const unavailable = fixture({ deferEntropy: true }); delete unavailable.wx.getRandomValues;
  await assert.rejects(async () => nativeKey(unavailable), /SECURE_RANDOM_UNAVAILABLE/);
  assert.equal(unavailable.timers.size, 0);
  const cause = new Error('native entropy exception'), thrown = fixture({ entropy() { throw cause; } });
  await assert.rejects(async () => nativeKey(thrown), error => { assert.equal(error.message, 'SECURE_RANDOM_FAILED'); assert.equal(error.cause, cause); return true; });
  assert.equal(thrown.timers.size, 0);
});

test('native entropy login waits for both role-specific keys before exchanging its code', async () => {
  const f = fixture({ deferEntropy: true }), pending = f.page.login(); f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
  assert.equal(f.requests.length, 0); assert.equal(f.entropy.length, 1);
  f.entropy[0].success(randomResult(0x11)); await setImmediate();
  assert.equal(f.requests.length, 0); assert.equal(f.entropy.length, 2);
  f.entropy[1].success(randomResult(0x22)); await setImmediate();
  assert.equal(f.requests.length, 1);
  assert.ok(f.requests[0].data.clientRequestId.startsWith('wechat-login-')); assert.ok(f.requests[0].data.clientRequestId.endsWith('11'.repeat(16)));
  assert.ok(f.requests[0].header['Idempotency-Key'].startsWith('wechat-session-')); assert.ok(f.requests[0].header['Idempotency-Key'].endsWith('22'.repeat(16)));
  f.requests[0].success({ statusCode: 503, data: {} }); await pending;
  assert.equal(f.session.get(), null); assert.equal(f.page.data.busy, false); assert.equal(f.timers.size, 0);
});

for (const stage of [0, 1]) for (const transition of ['hide', 'consent', 'session']) {
  test(`native entropy login blocks stale ${transition} at entropy stage ${stage}`, async () => {
    const f = fixture({ deferEntropy: true }), pending = f.page.login(); f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
    assert.equal(f.requests.length, 0);
    if (stage === 1) { f.entropy[0].success(randomResult(1)); await setImmediate(); }
    if (transition === 'hide') f.page.onHide();
    else if (transition === 'consent') f.page.consentChanged({ detail: { value: [] } });
    else f.session.set(loginSession('synthetic-replacement-session'));
    f.entropy[stage].success(randomResult(2)); await setImmediate();
    assert.equal(f.requests.length, 0); assert.equal(f.entropy.length, stage + 1);
    await pending;
    assert.equal(f.requests.length, 0); assert.equal(f.entropy.length, stage + 1); assert.equal(f.navigated, 0);
    assert.equal(f.page.data.busy, false); assert.equal(f.timers.size, 0);
    assert.equal(f.session.get()?.accessToken ?? null, transition === 'session' ? 'synthetic-replacement-session' : null);
  });
}

test('native entropy login fails closed and supports an explicit native retry', async () => {
  const f = fixture({ deferEntropy: true }), pending = f.page.login(); f.login.success({ code: 'synthetic-native-code' }); await setImmediate();
  assert.equal(f.requests.length, 0); assert.equal(typeof f.entropy[0].fail, 'function');
  f.entropy[0].fail({ errMsg: 'denied' }); await pending;
  assert.equal(f.requests.length, 0); assert.equal(f.page.data.errorCode, 'LOGIN_FAILED'); assert.equal(f.page.data.busy, false);
  const retry = f.page.login(); assert.equal(f.page.data.busy, true); f.login.fail({ errMsg: 'cancel' }); await retry;
  assert.equal(f.page.data.busy, false); assert.equal(f.session.get(), null);
});
