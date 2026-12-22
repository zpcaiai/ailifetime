import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createHash, randomFillSync } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, writeFileSync, readFileSync, statSync, unlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const jpeg = createRequire(new URL('../../../services/client-integration-broker/package.json', import.meta.url))('jpeg-js');
const photo = jpeg.encode({ data: Buffer.alloc(512 * 512 * 4, 127), width: 512, height: 512 }, 80).data;
const pendingMessage = '上传状态尚未确认，请先核对作品或联系客服，暂勿重复上传。';
function load(relative, environment) {
  const path = fileURLToPath(new URL('../miniprogram/' + relative, import.meta.url));
  const module = { exports: {} };
  runInNewContext(readFileSync(path, 'utf8'), { module, Error, URL, ArrayBuffer, Uint8Array, setTimeout, clearTimeout, ...environment }, { filename: path });
  return module.exports;
}

async function fixture(t, timers = { setTimeout, clearTimeout }) {
  const dir = mkdtempSync(join(tmpdir(), 'wechat-abort-')), path = join(dir, 'synthetic.jpg');
  writeFileSync(path, photo);
  const calls = [], navigations = [], copies = [];
  const state = { read: 'ok', chunk: 'ok', cancel: 'ok', complete: 'ok', create: 'ok', resume: false, selected: path };
  const signal = { cancelled: false }, app = { globalData: {} };
  const file = { path, size: photo.length, digest: createHash('sha256').update(photo).digest('hex'), digestAlgorithm: 'sha256' };
  let pause, nativeRead;
  function deliverRead(stage, input, value) {
    if (nativeRead?.stage !== stage) { input.success(value); return; }
    const held = nativeRead;
    nativeRead = undefined;
    held.enter(() => input.success(value));
  }
  const server = createServer(async (req, res) => {
    const parts = []; for await (const part of req) parts.push(part);
    const body = Buffer.concat(parts);
    calls.push({ route: req.url, token: req.headers.authorization, purpose: req.headers['x-purpose'], bytes: body });
    if (pause && req.url.endsWith(pause.suffix)) {
      const held = pause;
      pause = undefined;
      held.enter();
      await held.resume;
    }
    if (req.url.endsWith('/cancel') && state.cancel === 'network') { req.socket.destroy(); return; }
    const failure = req.url === '/v1/uploads' && state.create === 'reject' ? 'SYNTHETIC_CREATE_FAILED'
      : req.url.endsWith('/chunks') && state.chunk === 'reject' ? 'SYNTHETIC_CHUNK_FAILED'
      : req.url.endsWith('/cancel') && state.cancel === 'reject' ? 'SYNTHETIC_CANCEL_FAILED'
      : req.url.endsWith('/complete') && state.complete === 'reject' ? 'SYNTHETIC_COMPLETE_FAILED' : null;
    res.setHeader('content-type', 'application/json');
    if (failure) { res.statusCode = 503; res.end(JSON.stringify({ error: { code: failure } })); return; }
    const value = req.url === '/v1/uploads'
      ? { uploadId: state.create === 'invalid' ? '../foreign' : 'owned-upload', nextOffset: state.resume ? file.size : 0, chunkBytes: 5 * 1024 * 1024 }
      : req.url.endsWith('/chunks') ? { nextOffset: state.chunk === 'offset' ? body.length - 1 : body.length }
      : req.url.endsWith('/complete') ? { uploadId: 'owned-upload', assetId: 'synthetic-asset', state: state.complete === 'invalid' ? 'scanning' : 'available' }
      : { cancelled: true, requestId: 'synthetic-request' };
    res.end(JSON.stringify(value));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { await new Promise(resolve => server.close(resolve)); rmSync(dir, { recursive: true, force: true }); });
  let session, activePage;
  let reads = 0;
  const wx = {
    getExtConfigSync: () => ({ apiBaseUrl: 'http://127.0.0.1:' + server.address().port }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }),
    getRandomValues: input => queueMicrotask(() => input.success({ randomValues: randomFillSync(new Uint8Array(input.length)).buffer })), removeStorageSync() {},
    chooseMedia: input => input.success({ tempFiles: [{ tempFilePath: state.selected }] }),
    getImageInfo: input => deliverRead(copies.includes(input.src) ? 'compressed-info' : 'source-info',
      input, { type: 'jpeg', width: 512, height: 512 }),
    compressImage(input) {
      const copy = join(dir, `private-${copies.length}.jpg`);
      copyFileSync(input.src, copy);
      copies.push(copy);
      input.success({ tempFilePath: copy });
    },
    getFileSystemManager() {
      if (state.read === 'filesystem') throw new Error('MEDIA_FILESYSTEM_FAILED');
      return {
        unlinkSync,
        stat: input => deliverRead('file-stat', input, { stats: statSync(input.path) }),
        readFile(input) {
          reads++;
          if (state.read === 'fail') { input.fail(); return; }
          let bytes = readFileSync(input.filePath).subarray(input.position, input.position + input.length);
          if (state.read === 'length') bytes = bytes.subarray(1);
          if (state.read === 'cancel') { signal.cancelled = true; activePage?.cancel(); }
          if (state.read === 'switch') session.set({ ...owner, actorId: 'replacement' });
          deliverRead('read-bytes', input, { data: Uint8Array.from(bytes).buffer });
        },
      };
    },
    request(input) {
      fetch(input.url, { method: input.method, headers: input.header,
        body: input.data instanceof ArrayBuffer ? Buffer.from(input.data) : JSON.stringify(input.data) })
        .then(async response => {
          const data = await response.json();
          if (input.url.endsWith('/chunks') && state.chunk === 'cancel') { signal.cancelled = true; activePage?.cancel(); }
          if (input.url.endsWith('/complete') && state.complete === 'cancel') { signal.cancelled = true; activePage?.cancel(); }
          input.success({ statusCode: response.status, data });
        }).catch(() => input.fail({ errMsg: 'synthetic connection unavailable' }));
    },
  };
  const owner = { actorId: 'owner', tenantId: 'tenant', accessToken: 'synthetic-upload-owner-token',
    purpose: 'age_transformation', roles: ['consumer'], expiresAt: new Date(Date.now() + 3600000).toISOString() };
  session = load('services/session.js', { wx, getApp: () => app }); session.set(owner);
  const api = load('services/api.js', { wx, require: () => session });
  const sha = load('services/sha256.js', {});
  const upload = load('services/upload.js', { wx, ...timers, require: name => name === './api' ? api : sha });
  return { state, signal, calls, file, upload, wx, session, navigations, get reads() { return reads; },
    async run(progress = () => {}) { return upload.resumableUpload(file, progress, signal); },
    page({ throughPicker = false } = {}) {
      let page;
      load('pages/capture/index.js', { wx: { ...wx, navigateTo(input) {
        assert.ok(throughPicker, 'a failed upload must not navigate');
        navigations.push(input.url);
      } }, Page: value => { page = value; },
        require: name => name.endsWith('/session') ? session : name.endsWith('/privacy') ? { requireAuthorization: async () => {} } : upload });
      page.setData = value => Object.assign(page.data, value); page.onShow();
      page.data.accepted = true;
      if (!throughPicker) {
        page.file = file;
        page.fileOwner = { ...session.get(), isCurrent: session.captureContinuity() };
      }
      activePage = page;
      return page;
    },
    hold(suffix) {
      let enter, release;
      const ready = new Promise(resolve => { enter = resolve; });
      const resume = new Promise(resolve => { release = resolve; });
      pause = { suffix, enter, resume };
      return { ready, release };
    },
    holdNativeRead(stage) { return new Promise(enter => { nativeRead = { stage, enter }; }); },
    selectDifferentPhoto() {
      const alternate = join(dir, 'alternate.jpg');
      const jpegBytes = jpeg.encode({ data: Buffer.alloc(512 * 512 * 4, 63), width: 512, height: 512 }, 80).data;
      writeFileSync(alternate, jpegBytes);
      state.selected = alternate;
    },
    assertLocalCleanup() {
      assert.deepEqual(readFileSync(path), photo);
      assert.ok(copies.every(copy => !existsSync(copy)));
    },
  };
}
const routes = f => f.calls.map(call => call.route);
function assertBound(f) { for (const call of f.calls) { assert.equal(call.token, 'Bearer synthetic-upload-owner-token'); assert.equal(call.purpose, 'age_transformation'); } }

function readDeadline() {
  const timers = new Map();
  return {
    environment: {
      setTimeout(callback, delay) {
        const id = Symbol();
        timers.set(id, { callback, delay });
        return id;
      },
      clearTimeout(id) { timers.delete(id); },
    },
    expire() {
      assert.equal(timers.size, 1, 'stalled native read must have a deadline');
      const [[id, { callback, delay }]] = timers;
      assert.equal(delay, 30_000);
      timers.delete(id);
      callback();
    },
    assertIdle() { assert.equal(timers.size, 0); },
  };
}

for (const stage of ['source-info', 'compressed-info', 'file-stat', 'read-bytes']) {
  test(`capture ${stage} timeout clears selection and permits a fresh preflight`, async t => {
    const deadline = readDeadline();
    const f = await fixture(t, deadline.environment);
    const page = f.page({ throughPicker: true });
    const entered = f.holdNativeRead(stage);
    const pending = page.choose();
    const releaseLate = await entered;
    deadline.expire();
    await pending;
    assert.equal(page.data.choosing, false);
    assert.equal(page.file, null);
    f.assertLocalCleanup();
    assert.deepEqual(routes(f), []);
    releaseLate();
    await page.choose();
    assert.equal(page.file.digest, f.file.digest);
    assert.deepEqual(routes(f), []);
    deadline.assertIdle();
    page.onUnload();
    f.assertLocalCleanup();
  });
}

for (const cancel of ['ok', 'network']) {
  test(`upload read timeout sends only cancel and respects the ${cancel} abort result`, async t => {
    const deadline = readDeadline();
    const f = await fixture(t, deadline.environment);
    f.state.cancel = cancel;
    const page = f.page({ throughPicker: true });
    await page.choose();
    const selected = page.file.path;
    const entered = f.holdNativeRead('read-bytes');
    const pending = page.upload();
    const releaseLate = await entered;
    assert.deepEqual(routes(f), ['/v1/uploads']);
    deadline.expire();
    await pending;
    assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/cancel']);
    assert.equal(page.data.busy, false);
    assert.equal(f.session.pendingPhotoUploadDigests().has(f.file.digest), cancel === 'network');
    assert.deepEqual(f.navigations, []);
    assert.deepEqual(readFileSync(selected), photo);
    releaseLate();
    await page.upload();
    const retry = cancel === 'ok'
      ? ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/complete']
      : [];
    assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/cancel', ...retry]);
    assert.equal(f.navigations.length, cancel === 'ok' ? 1 : 0);
    assertBound(f);
    deadline.assertIdle();
    page.onUnload();
    f.assertLocalCleanup();
  });
}

for (const [read, message] of [['fail', 'MEDIA_READ_FAILED'], ['length', 'MEDIA_READ_LENGTH_MISMATCH'], ['filesystem', 'MEDIA_FILESYSTEM_FAILED']]) {
  test(`known upload aborts once after local ${read} failure`, async t => {
    const f = await fixture(t); f.state.read = read;
    await assert.rejects(f.run(), { message });
    assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/cancel']);
    assertBound(f); assert.deepEqual(readFileSync(f.file.path), photo);
  });
}
for (const [chunk, message] of [['reject', 'SYNTHETIC_CHUNK_FAILED'], ['offset', 'UPLOAD_OFFSET_MISMATCH']]) {
  test(`known upload aborts once after chunk ${chunk}`, async t => {
    const f = await fixture(t); f.state.chunk = chunk;
    await assert.rejects(f.run(), { message });
    assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/cancel']); assertBound(f);
  });
}
test('progress callback failure aborts before completion dispatch', async t => {
  const f = await fixture(t);
  await assert.rejects(f.run(() => { throw new Error('SYNTHETIC_PROGRESS_FAILED'); }), { message: 'SYNTHETIC_PROGRESS_FAILED' });
  assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/cancel']);
});
for (const stage of ['read', 'chunk']) test(`visible cancellation at ${stage} issues exactly one abort`, async t => {
  const f = await fixture(t); f.state[stage] = 'cancel';
  await assert.rejects(f.run(), { message: 'UPLOAD_CANCELLED' });
  assert.equal(routes(f).filter(route => route.endsWith('/cancel')).length, 1);
  assert.equal(routes(f).some(route => route.endsWith('/complete')), false); assertBound(f);
});
for (const stage of ['read', 'chunk']) for (const cancel of ['reject', 'network']) {
  test(`failed ${stage} compensation with ${cancel} exposes pending state without retry`, async t => {
    const f = await fixture(t); f.state[stage] = stage === 'read' ? 'fail' : 'offset'; f.state.cancel = cancel;
    await assert.rejects(f.run(), error => {
      assert.equal(error.message, stage === 'read' ? 'MEDIA_READ_FAILED' : 'UPLOAD_OFFSET_MISMATCH');
      assert.equal(error.requiresReconciliation, true); assert.equal(error.uploadId, 'owned-upload'); return true;
    });
    assert.equal(routes(f).filter(route => route.endsWith('/cancel')).length, 1);
    assert.equal(routes(f).some(route => route.endsWith('/complete')), false); assertBound(f);
  });
}
for (const [complete, message] of [['reject', 'SYNTHETIC_COMPLETE_FAILED'], ['invalid', 'UPLOAD_COMPLETION_INVALID'], ['cancel', 'UPLOAD_CANCELLED']]) {
  test(`completion ${complete} is pending and never aborts possibly available media`, async t => {
    const f = await fixture(t); f.state.complete = complete;
    await assert.rejects(f.run(), error => { assert.equal(error.message, message); assert.equal(error.requiresReconciliation, true); assert.equal(error.uploadId, 'owned-upload'); return true; });
    assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/complete']);
  });
}
for (const [create, message] of [['reject', 'SYNTHETIC_CREATE_FAILED'], ['invalid', 'UPLOAD_SESSION_INVALID']]) {
  test(`creation ${create} never asserts cancellation or targets an untrusted upload id`, async t => {
    const f = await fixture(t); f.state.create = create;
    await assert.rejects(f.run(), error => { assert.equal(error.message, message); assert.equal(error.requiresReconciliation, true); assert.equal(error.uploadId, undefined); return true; });
    assert.deepEqual(routes(f), ['/v1/uploads']); assert.equal(f.reads, 0);
  });
}
test('replacement session cannot dispatch compensation with the new identity', async t => {
  const f = await fixture(t); f.state.read = 'switch';
  await assert.rejects(f.run(), error => { assert.equal(error.message, 'SESSION_CHANGED'); assert.equal(error.requiresReconciliation, true); return true; });
  assert.deepEqual(routes(f), ['/v1/uploads']); assert.equal(f.session.get().actorId, 'replacement');
});
for (const resume of [false, true]) test(`stable upload with resume=${resume} retains byte transport and completion`, async t => {
  const f = await fixture(t); f.state.resume = resume;
  assert.equal((await f.run()).assetId, 'synthetic-asset'); assert.equal(f.reads, Number(!resume));
  assert.equal(routes(f).some(route => route.endsWith('/cancel')), false);
  if (!resume) assert.deepEqual(f.calls.find(call => call.route.endsWith('/chunks')).bytes, photo);
  assertBound(f);
});
for (const scenario of ['creation', 'cancel-cleanup', 'completion']) test(`capture page fences ${scenario} uncertainty for the selected photo`, async t => {
  const f = await fixture(t), page = f.page();
  if (scenario === 'creation') f.state.create = 'reject';
  else if (scenario === 'cancel-cleanup') { f.state.read = 'cancel'; f.state.cancel = 'reject'; }
  else f.state.complete = 'reject';
  await page.upload();
  assert.equal(page.data.error, pendingMessage); assert.equal(page.data.busy, false);
  assert.equal(page.completedUpload, null); assert.deepEqual(readFileSync(f.file.path), photo);
  const attempted = routes(f);
  const reads = f.reads;
  assert.ok(attempted.length > 0);
  await page.upload();
  assert.deepEqual(routes(f), attempted);
  assert.equal(f.reads, reads);
  assert.equal(page.data.error, pendingMessage);
  assert.equal(page.data.busy, false);
});

test('capture page can retry the selected photo after a confirmed abort', async t => {
  const f = await fixture(t), page = f.page();
  f.state.read = 'fail';
  await page.upload();
  assert.notEqual(page.data.error, pendingMessage);
  await page.upload();
  assert.deepEqual(routes(f), [
    '/v1/uploads', '/v1/uploads/owned-upload/cancel',
    '/v1/uploads', '/v1/uploads/owned-upload/cancel',
  ]);
  assert.notEqual(page.data.error, pendingMessage);
  assert.equal(page.data.busy, false);
});

// Corrupt only the platform response boundary after the real HTTP cancel has
// returned. Actual API/session/upload/page modules and the original owner stay.
function overrideAbortReply(f, data) {
  const send = f.wx.request;
  f.wx.request = input => send(input.url.endsWith('/cancel') ? {
    ...input, success: result => input.success({ ...result, data }),
  } : input);
}
for (const [label, response] of [
  ['null', null], ['missing', undefined], ['empty', {}], ['false', { cancelled: false }],
  ['string', { cancelled: 'true' }], ['number', { cancelled: 1 }],
]) {
  test(`abort confirmation ${label} cannot erase a primary upload failure`, async t => {
    const f = await fixture(t); overrideAbortReply(f, response); f.state.read = 'fail';
    await assert.rejects(f.run(), error => {
      assert.equal(error.message, 'MEDIA_READ_FAILED'); assert.equal(error.requiresReconciliation, true);
      assert.equal(error.uploadId, 'owned-upload'); return true;
    });
    assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/cancel']); assertBound(f);
  });
  test(`capture treats abort confirmation ${label} as pending`, async t => {
    const f = await fixture(t); overrideAbortReply(f, response); const page = f.page(); f.state.read = 'cancel';
    await page.upload(); assert.equal(page.data.error, pendingMessage);
    assert.equal(page.completedUpload, null); assert.equal(page.data.busy, false);
    assert.equal(routes(f).filter(route => route.endsWith('/cancel')).length, 1); assertBound(f);
  });
}
test('strict true cancellation confirmation retains the recoverable original error', async t => {
  const f = await fixture(t); overrideAbortReply(f, { cancelled: true, requestId: 'synthetic-confirmed' }); f.state.read = 'fail';
  await assert.rejects(f.run(), error => { assert.equal(error.message, 'MEDIA_READ_FAILED'); assert.notEqual(error.requiresReconciliation, true); return true; });
  assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/cancel']); assertBound(f);
});

for (const transition of ['hide', 'revoke', 'remount']) {
  test(`capture session retains unresolved photo across ${transition}`, async t => {
    const f = await fixture(t);
    let page = f.page({ throughPicker: true });
    await page.choose();
    assert.equal(page.file.digest, f.file.digest);
    f.state.create = 'reject';
    await page.upload();
    assert.equal(page.data.error, pendingMessage);

    if (transition === 'hide') { page.onHide(); page.onShow(); }
    else if (transition === 'revoke') page.consentChanged({ detail: { value: [] } });
    else { page.onUnload(); page = f.page({ throughPicker: true }); }
    f.assertLocalCleanup();
    page.consentChanged({ detail: { value: ['accepted'] } });
    f.state.create = 'ok';
    await page.choose();
    const reads = f.reads;
    await page.upload();
    assert.deepEqual(routes(f), ['/v1/uploads']);
    assert.equal(f.reads, reads);
    assert.equal(page.data.error, pendingMessage);
    assert.deepEqual(f.navigations, []);
    page.onUnload();
    f.assertLocalCleanup();
  });
}

for (const replace of [false, true]) {
  test(`capture session isolates late completion across remount with replacement=${replace}`, async t => {
    const f = await fixture(t);
    const first = f.page({ throughPicker: true });
    await first.choose();
    const held = f.hold('/complete');
    const pending = first.upload();
    await held.ready;
    let reopened;
    try {
      first.onUnload();
      if (replace) f.session.set(f.session.get());
      reopened = f.page({ throughPicker: true });
      await reopened.choose();
      if (!replace) {
        const reads = f.reads;
        await reopened.upload();
        assert.equal(f.reads, reads);
        assert.equal(reopened.data.error, pendingMessage);
        assert.deepEqual(f.navigations, []);
      }
    } finally {
      held.release();
      await pending;
    }
    assert.equal(first.file, null);
    await reopened.upload();
    assert.equal(routes(f).filter(route => route === '/v1/uploads').length, replace ? 2 : 1);
    assert.equal(f.navigations.length, replace ? 1 : 0);
    if (!replace) {
      assert.equal(reopened.data.error, pendingMessage);
      f.selectDifferentPhoto();
      await reopened.choose();
      await reopened.upload();
      assert.equal(routes(f).filter(route => route === '/v1/uploads').length, 2);
      assert.equal(f.navigations.length, 1);
    }
    f.assertLocalCleanup();
  });
}

test('capture session releases an in-flight digest after a late confirmed abort', async t => {
  const f = await fixture(t);
  const first = f.page({ throughPicker: true });
  await first.choose();
  const held = f.hold('/chunks');
  const pending = first.upload();
  await held.ready;
  let reopened;
  try {
    first.onUnload();
    reopened = f.page({ throughPicker: true });
    await reopened.choose();
    await reopened.upload();
    assert.equal(reopened.data.error, pendingMessage);
    assert.deepEqual(f.navigations, []);
  } finally {
    held.release();
    await pending;
  }
  assert.deepEqual(routes(f), ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/cancel']);
  await reopened.upload();
  assert.equal(routes(f).filter(route => route === '/v1/uploads').length, 2);
  assert.equal(f.navigations.length, 1);
  f.assertLocalCleanup();
});
