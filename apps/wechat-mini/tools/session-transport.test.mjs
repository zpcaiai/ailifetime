import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
export function transport(native = {}) {
  let current = { accessToken: 'synthetic-owner-token-00001', actorId: 'owner', tenantId: 'tenant', purpose: 'age_transformation' }, cleared = 0;
  const calls = [], session = { requireSession() { if (!current) throw new Error('AUTHENTICATION_REQUIRED'); return current; }, clear() { cleared++; current = null; } };
  const wx = { getExtConfigSync: () => ({ apiBaseUrl: native.base || 'http://127.0.0.1' }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    request: input => { calls.push(input); native.request?.(input); }, getRandomValues: bytes => bytes.fill(1), ...native };
  const module = { exports: {} };
  runInNewContext(readFileSync(new URL('../miniprogram/services/api.js', import.meta.url), 'utf8'), { module, require: () => session, wx, Error, URL });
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
    res.end(JSON.stringify(req.url === '/v1/uploads' ? { uploadId: 'owned-upload', nextOffset: 0 } : { nextOffset: 4 }));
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
