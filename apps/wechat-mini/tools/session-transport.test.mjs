import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
export function transport(native = {}) {
  let current = { accessToken: 'synthetic-owner-token-00001', actorId: 'owner', tenantId: 'tenant', purpose: 'age_transformation' }, cleared = 0;
  const calls = [], session = { requireSession() { if (!current) throw new Error('AUTHENTICATION_REQUIRED'); return current; }, clear() { cleared++; current = null; } };
  const wx = { getExtConfigSync: () => ({ apiBaseUrl: native.base || 'http://127.0.0.1' }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    request: input => { calls.push(input); native.request?.(input); }, getRandomValues: input => input.success({ randomValues: new Uint8Array(input.length).fill(1).buffer }), ...native };
  const module = { exports: {} };
  runInNewContext(readFileSync(new URL('../miniprogram/services/api.js', import.meta.url), 'utf8'), { module, require: () => session, wx, Error, URL, setTimeout, clearTimeout });
  return { api: module.exports, session, wx, calls, switch() { current = { ...current, accessToken: 'synthetic-other-token-00001', actorId: 'other' }; },
    get current() { return current; }, get cleared() { return cleared; } };
}
test('native transport discards old success, old401 and old network callbacks without clearing the new session', async () => {
  for (const outcome of ['success', 'unauthorized', 'network']) {
    const f = transport(); const pending = f.api.request('/v1/private', { method: 'GET' });
    f.switch();
    if (outcome === 'network') f.calls[0].fail({ errMsg: 'timeout' });
    else f.calls[0].success({ statusCode: outcome === 'success' ? 200 : 401, data: { private: 'old-owner-only' } });
    await assert.rejects(pending, /SESSION_CHANGED/); assert.equal(f.cleared, 0); assert.equal(f.current.actorId, 'other');
  }
});
test('native bound-purpose requests retain their original identity between steps and preserve active401 behavior', async () => {
  const f = transport(); const request = f.api.boundRequestForPurpose('privacy_rights');
  const first = request('/v1/session', { method: 'GET' }); assert.equal(f.calls[0].header['X-Purpose'], 'privacy_rights');
  f.calls[0].success({ statusCode: 200, data: { valid: true } }); await first;
  f.switch(); assert.throws(() => request('/v1/commands', { data: {} }), /SESSION_CHANGED/); assert.equal(f.calls.length, 1);
  const active = f.api.request('/v1/private'); f.calls[1].success({ statusCode: 401, data: { error: { code: 'TOKEN_EXPIRED' } } });
  await assert.rejects(active, /TOKEN_EXPIRED/); assert.equal(f.cleared, 1);
  assert.throws(() => f.api.boundRequestForPurpose('marketing'), /UNSUPPORTED_EXPLICIT_PURPOSE/);
});

test('actual HTTP and file upload never sends a chunk or completion under a replacement session', async () => {
  const [{ createServer }, { once }, fs, { tmpdir }, { join }] = await Promise.all([
    import('node:http'), import('node:events'), import('node:fs'), import('node:os'), import('node:path')]);
  const directory = fs.mkdtempSync(join(tmpdir(), 'session-upload-')), path = join(directory, 'synthetic.jpg');
  fs.writeFileSync(path, Buffer.from([1, 2, 3, 4])); const calls = [];
  const server = createServer(async (req, res) => {
    for await (const ignored of req) assert.ok(ignored.length > 0);
    calls.push({ path: req.url, token: req.headers.authorization });
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(req.url === '/v1/uploads' ? { uploadId: 'owned-upload', nextOffset: 0, chunkBytes: 5 * 1024 * 1024 } : { nextOffset: 4 }));
  }); server.listen(0, '127.0.0.1'); await once(server, 'listening');
  try {
    const f = transport({ base: 'http://127.0.0.1:' + server.address().port,
      request(input) { fetch(input.url, { method: input.method, headers: input.header,
        body: input.data instanceof ArrayBuffer ? Buffer.from(input.data) : JSON.stringify(input.data) })
        .then(async res => input.success({ statusCode: res.status, data: await res.json() })).catch(input.fail); } });
    f.wx.getFileSystemManager = () => ({ readFile(input) {
      const bytes = fs.readFileSync(input.filePath).subarray(input.position, input.position + input.length);
      f.switch(); input.success({ data: Uint8Array.from(bytes).buffer });
    } });
    const sha = { exports: {} }, upload = { exports: {} };
    runInNewContext(readFileSync(new URL('../miniprogram/services/sha256.js', import.meta.url), 'utf8'), { module: sha, ArrayBuffer, Uint8Array });
    runInNewContext(readFileSync(new URL('../miniprogram/services/upload.js', import.meta.url), 'utf8'), {
      module: upload, require: name => name === './api' ? f.api : sha.exports, wx: f.wx, ArrayBuffer, Uint8Array, Error });
    await assert.rejects(upload.exports.resumableUpload({ path, size: 4, digest: 'a'.repeat(64), digestAlgorithm: 'sha256' }, () => {}), /SESSION_CHANGED/);
    assert.deepEqual(calls, [{ path: '/v1/uploads', token: 'Bearer synthetic-owner-token-00001' }]);
    assert.equal(f.current.actorId, 'other'); assert.equal(f.cleared, 0);
  } finally { await new Promise(resolve => server.close(resolve)); fs.rmSync(directory, { recursive: true, force: true }); }
});

function actualSessionTransport() {
  const app = { globalData: {} }, calls = [];
  const wx = {
    getExtConfigSync: () => ({ apiBaseUrl: 'http://127.0.0.1' }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    request: input => calls.push(input), removeStorageSync() {},
  };
  const owner = { accessToken: 'synthetic-owner-token-00001', actorId: 'owner', tenantId: 'tenant',
    roles: ['consumer'], purpose: 'age_transformation', expiresAt: new Date(Date.now() + 3600000).toISOString() };
  const sessionModule = { exports: {} }, apiModule = { exports: {} };
  runInNewContext(readFileSync(new URL('../miniprogram/services/session.js', import.meta.url), 'utf8'),
    { module: sessionModule, getApp: () => app, wx, Error });
  runInNewContext(readFileSync(new URL('../miniprogram/services/api.js', import.meta.url), 'utf8'),
    { module: apiModule, require: () => sessionModule.exports, wx, Error, URL });
  sessionModule.exports.set(owner);
  return { api: apiModule.exports, session: sessionModule.exports, calls, owner };
}

test('real session logout and identical-token re-login never revive old success,401 or failure callbacks', async () => {
  for (const outcome of ['success', 'unauthorized', 'network']) {
    const f = actualSessionTransport();
    const pending = f.api.request('/v1/session', { method: 'GET' });
    const before = f.session.get();
    f.session.clear();
    f.session.set(f.owner);
    const replacement = f.session.get();
    assert.notEqual(before, replacement);
    assert.equal(before.accessToken, replacement.accessToken);
    if (outcome === 'network') f.calls[0].fail({ errMsg: 'timeout' });
    else f.calls[0].success({ statusCode: outcome === 'success' ? 200 : 401, data: { error: { code: 'TOKEN_EXPIRED' }, private: 'old' } });
    await assert.rejects(pending, /SESSION_CHANGED/);
    assert.equal(f.session.get(), replacement);
    const fresh = f.api.request('/v1/session', { method: 'GET' });
    f.calls[1].success({ statusCode: 200, data: { current: true } });
    assert.deepEqual(await fresh, { current: true });
  }
});

test('real session reinstall blocks an old multi-step closure before sending even when all credential fields match', async () => {
  const f = actualSessionTransport();
  const bound = f.api.boundRequestForPurpose('age_transformation');
  const first = bound('/v1/uploads', { data: { fileSize: 4 } });
  f.calls[0].success({ statusCode: 200, data: { uploadId: 'owned-upload' } });
  await first;
  f.session.set(f.owner);
  assert.throws(() => bound('/v1/uploads/owned-upload/complete', { data: {} }), /SESSION_CHANGED/);
  assert.equal(f.calls.length, 1);
});

for (const replace of [false, true]) {
  test(`public401 never revokes an authenticated session (replacement=${replace})`, async () => {
    const f = actualSessionTransport();
    const pending = f.api.publicRequest('/v1/auth/wechat/session', { data: { code: 'synthetic-code' } });
    assert.equal(f.calls[0].header.Authorization, undefined);
    assert.equal(f.calls[0].header['X-Purpose'], undefined);
    if (replace) {
      f.session.clear();
      f.session.set({ ...f.owner, actorId: 'replacement', accessToken: 'synthetic-replacement-token-00001' });
    }
    const active = f.session.get();
    f.calls[0].success({ statusCode: 401, data: { error: { code: 'LOGIN_CODE_REJECTED' } } });
    await assert.rejects(pending, /LOGIN_CODE_REJECTED/);
    assert.equal(f.session.get(), active);
    const protectedRequest = f.api.request('/v1/session', { method: 'GET' });
    f.calls[1].success({ statusCode: 401, data: { error: { code: 'TOKEN_REVOKED' } } });
    await assert.rejects(protectedRequest, /TOKEN_REVOKED/);
    assert.equal(f.session.get(), null);
  });
}
