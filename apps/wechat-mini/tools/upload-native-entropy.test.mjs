import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'node:http';
import { once, EventEmitter } from 'node:events';
import { randomBytes, createHash } from 'node:crypto';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { runInNewContext } from 'node:vm';
import { setImmediate } from 'node:timers/promises';

// Actual API/session/upload code, synthetic JPEG, disk and HTTP. Native callbacks
// are controlled test ports; this does not qualify a device or private storage.
async function fixture(t) {
  const directory = mkdtempSync(join(tmpdir(), 'native-upload-entropy-'));
  const jpeg = createRequire(new URL('../../../services/client-integration-broker/package.json', import.meta.url))('jpeg-js');
  const bytes = jpeg.encode({ data: Buffer.alloc(512 * 512 * 4, 127), width: 512, height: 512 }, 80).data;
  const path = join(directory, 'synthetic.jpg'); writeFileSync(path, bytes);
  const calls = [], entropy = [], readPaths = [], app = { globalData: {} }, cache = new Map(), events = new EventEmitter(); let reads = 0;
  const server = createServer(async (req, res) => {
    const parts = []; for await (const part of req) parts.push(part);
    calls.push({ route: req.url, key: req.headers['idempotency-key'], body: Buffer.concat(parts) });
    const data = req.url === '/v1/uploads' ? { uploadId: 'synthetic-upload', nextOffset: 0, chunkBytes: 5242880 }
      : req.url.endsWith('/chunks') ? { nextOffset: bytes.length }
      : req.url.endsWith('/cancel') ? { cancelled: true }
      : { uploadId: 'synthetic-upload', assetId: 'synthetic-asset', state: 'available' };
    res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(data));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); rmSync(directory, { recursive: true, force: true }); });
  const wx = {
    getExtConfigSync: () => ({ apiBaseUrl: 'http://127.0.0.1:' + server.address().port }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }), removeStorageSync() {},
    getRandomValues(input) { entropy.push(input); events.emit('entropy'); },
    getFileSystemManager: () => ({ readFile(input) {
      reads++; readPaths.push(input.filePath); const part = readFileSync(input.filePath).subarray(input.position, input.position + input.length);
      input.success({ data: Uint8Array.from(part).buffer });
    } }),
    request(input) {
      const body = input.data instanceof ArrayBuffer ? Buffer.from(input.data) : JSON.stringify(input.data);
      fetch(input.url, { method: input.method, headers: input.header, body })
        .then(async response => input.success({ statusCode: response.status, data: await response.json() }), input.fail);
    },
  };
  function load(name) {
    if (cache.has(name)) return cache.get(name).exports;
    const url = new URL('../miniprogram/services/' + name + '.js', import.meta.url), module = { exports: {} }; cache.set(name, module);
    runInNewContext(readFileSync(url, 'utf8'), { module, wx, ArrayBuffer, Uint8Array, URL, Error, setTimeout, clearTimeout,
      getApp: () => app, require: value => load(value.slice(2)) }, { filename: url.pathname }); return module.exports;
  }
  const session = load('session'), upload = load('upload');
  session.set({ actorId: 'owner', tenantId: 'tenant', accessToken: 'synthetic-upload-owner-token', roles: ['consumer'],
    purpose: 'age_transformation', expiresAt: new Date(Date.now() + 3600000).toISOString() });
  const signal = { cancelled: false }, file = { path, size: bytes.length, digestAlgorithm: 'sha256', digest: createHash('sha256').update(bytes).digest('hex') };
  return { calls, entropy, readPaths, upload, session, signal, file, bytes, get reads() { return reads; },
    start(progress = () => {}) { const pending = upload.resumableUpload(file, progress, signal); pending.catch(() => {}); return pending; },
    async waitForEntropy(count) { while (entropy.length < count) await once(events, 'entropy', { signal: AbortSignal.timeout(5000) }); },
    async release(index) {
      assert.equal(typeof entropy[index]?.success, 'function'); assert.equal(entropy[index].length, 16);
      const bytes = randomBytes(16); entropy[index].success({ randomValues: Uint8Array.from(bytes).buffer }); await setImmediate(); return bytes.toString('hex');
    },
  };
}

test('upload waits for native create keys and transfers exact synthetic JPEG bytes over HTTP', async t => {
  const f = await fixture(t), pending = f.start(); await setImmediate();
  assert.equal(f.entropy.length, 1); assert.equal(f.calls.length, 0); assert.equal(f.reads, 0);
  const requestHex = await f.release(0); assert.equal(f.entropy.length, 2); assert.equal(f.calls.length, 0); assert.equal(f.reads, 0);
  const headerHex = await f.release(1), result = await pending;
  assert.equal(result.assetId, 'synthetic-asset'); assert.equal(f.calls.length, 3);
  assert.ok(f.calls[0].key.endsWith(headerHex)); assert.ok(f.calls[0].key.startsWith('upload-create-'));
  const create = JSON.parse(f.calls[0].body); assert.ok(create.clientRequestId.endsWith(requestHex)); assert.ok(create.clientRequestId.startsWith('wechat-upload-'));
  assert.equal(create.fileDigest, f.file.digest); assert.deepEqual(f.calls[1].body, f.bytes);
  assert.equal(createHash('sha256').update(f.calls[1].body).digest('hex'), f.file.digest); assert.equal(f.reads, 1);
});

for (const stage of [0, 1]) test(`upload cancellation at native entropy stage ${stage} sends and reads nothing`, async t => {
  const f = await fixture(t), pending = f.start(); await setImmediate();
  assert.equal(f.entropy.length, 1); if (stage === 1) await f.release(0);
  f.signal.cancelled = true; const checked = assert.rejects(pending, error => { assert.equal(error.message, 'UPLOAD_CANCELLED'); assert.notEqual(error.requiresReconciliation, true); return true; });
  await f.release(stage); await checked;
  assert.equal(f.entropy.length, stage + 1); assert.equal(f.calls.length, 0); assert.equal(f.reads, 0);
});

test('upload native entropy failure before dispatch is retryable without an uncertain upload', async t => {
  const f = await fixture(t), pending = f.start(); await setImmediate();
  assert.equal(f.entropy.length, 1); assert.equal(typeof f.entropy[0].fail, 'function');
  const checked = assert.rejects(pending, error => { assert.equal(error.message, 'SECURE_RANDOM_FAILED'); assert.notEqual(error.requiresReconciliation, true); return true; });
  f.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await checked;
  assert.equal(f.calls.length, 0); assert.equal(f.reads, 0);
});

test('upload refuses a replaced session after native entropy instead of sending its captured token', async t => {
  const f = await fixture(t), pending = f.start(); await setImmediate();
  assert.equal(f.entropy.length, 1); f.session.set({ ...f.session.requireSession() });
  await f.release(0); const checked = assert.rejects(pending, /SESSION_CHANGED/); await f.release(1); await checked;
  assert.equal(f.calls.length, 0); assert.equal(f.reads, 0);
});

for (const failure of [false, true]) test(`upload abort native entropy ${failure ? 'failure preserves reconciliation' : 'success precedes confirmed cancellation'}`, async t => {
  const f = await fixture(t), pending = f.start(() => { throw new Error('SYNTHETIC_PROGRESS_CANCEL'); }); await setImmediate();
  assert.equal(f.entropy.length, 1); await f.release(0); await f.release(1);
  await f.waitForEntropy(3);
  assert.equal(f.entropy.length, 3); assert.equal(f.calls.length, 2);
  const checked = assert.rejects(pending, error => {
    assert.equal(error.message, 'SYNTHETIC_PROGRESS_CANCEL'); assert.equal(error.requiresReconciliation === true, failure);
    if (failure) assert.equal(error.uploadId, 'synthetic-upload'); return true;
  });
  if (failure) { assert.equal(typeof f.entropy[2].fail, 'function'); f.entropy[2].fail({ errMsg: 'synthetic abort entropy failure' }); }
  else { const suffix = await f.release(2); await checked; assert.ok(f.calls[2].key.endsWith(suffix)); assert.ok(f.calls[2].key.startsWith('upload-cancel-')); }
  await checked; assert.equal(f.calls.length, failure ? 2 : 3);
  assert.equal(f.calls.some(row => row.route.endsWith('/complete')), false);
});

for (const stage of [0, 1, 'progress']) {
  test(`upload retains its originally selected JPEG descriptor across ${stage} mutation`, async t => {
    const f = await fixture(t), original = { ...f.file }, replacement = original.path + '.replacement.jpg';
    writeFileSync(replacement, f.bytes);
    const mutate = () => Object.assign(f.file, { path: replacement, size: 0, digest: 'f'.repeat(64), digestAlgorithm: 'md5' });
    const pending = f.start(stage === 'progress' ? mutate : () => {}); await setImmediate();
    if (stage === 0) mutate();
    await f.release(0); if (stage === 1) mutate(); await f.release(1);
    assert.equal((await pending).assetId, 'synthetic-asset');
    assert.deepEqual(f.calls.map(row => row.route), ['/v1/uploads', '/v1/uploads/synthetic-upload/chunks', '/v1/uploads/synthetic-upload/complete']);
    const created = JSON.parse(f.calls[0].body), completed = JSON.parse(f.calls[2].body);
    assert.equal(created.fileSize, original.size); assert.equal(created.fileDigest, original.digest); assert.equal(created.digestAlgorithm, original.digestAlgorithm);
    assert.deepEqual(f.readPaths, [original.path]); assert.deepEqual(f.calls[1].body, f.bytes);
    assert.deepEqual(completed, { fileDigest: original.digest, digestAlgorithm: original.digestAlgorithm });
    assert.equal(f.reads, 1); assert.deepEqual(readFileSync(original.path), f.bytes); assert.deepEqual(readFileSync(replacement), f.bytes);
  });
}
