import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { createHash, randomFillSync } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';

const bytes = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=', 'base64');
function load(name, ports) {
  const module = { exports: {} };
  runInNewContext(fs.readFileSync(new URL('../miniprogram/services/' + name + '.js', import.meta.url), 'utf8'),
    { module, Error, ArrayBuffer, Uint8Array, ...ports });
  return module.exports;
}
// Native callbacks are synthetic; the subject, disk, hashes and owned HTTP run.
// This is not official device or physical storage-erasure acceptance.
async function fixture(t) {
  const root = fs.mkdtempSync(join(tmpdir(), 'wechat-delete-confirm-'));
  const foreign = join(root, 'original.png'); fs.writeFileSync(foreign, bytes);
  const state = { mode: 'ok', verifying: false }, requests = [], saved = [], unlinks = [];
  const node = { status: 'ready', targetAge: 0, commandId: 'root', downloadPath: '/v1/timelines/root/nodes/0/image',
    asset: { id: 'synthetic-image', mimeType: 'image/png', sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, width: 1, height: 1 } };
  const server = createServer((req, res) => {
    requests.push(req.url); assert.equal(req.headers.authorization, 'Bearer synthetic-private-token');
    assert.equal(req.headers['x-purpose'], 'age_transformation');
    if (req.url === '/v1/timelines/root') {
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ data: { commandId: 'root', mediaAvailable: true, reconciliationState: 'clear', expectedCount: 1, nodes: [node] } }));
    } else { assert.equal(req.url, node.downloadPath); res.end(bytes); }
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); fs.rmSync(root, { recursive: true, force: true }); });
  const baseUrl = 'http://127.0.0.1:' + server.address().port;
  const filesystem = {
    readdirSync(path) {
      if (state.verifying) {
        if (state.mode === 'scan-throw' || state.mode === 'deleted-scan-throw') throw Error('synthetic-directory-denied');
        if (state.mode === 'scan-object' || state.mode === 'deleted-scan-object') return {};
        if (state.mode === 'scan-oversized') return Array(10001).fill('unrelated');
        if (state.mode === 'scan-nonstring') return [null];
        if (state.mode === 'scan-long-name') return ['x'.repeat(257)];
      }
      return fs.readdirSync(path);
    },
    unlink(input) {
      unlinks.push(input.filePath);
      if (state.mode === 'unlink-throw') throw Error('synthetic-unlink-throw');
      if (state.mode === 'unlink-fail') { input.fail({}); return; }
      state.verifying = true;
      if (state.mode === 'ok' || state.mode.startsWith('deleted-')) {
        try { fs.unlinkSync(input.filePath); }
        catch (error) { input.fail(error); return; }
      }
      input.success();
    },
    stat: input => input.success({ stats: fs.statSync(input.path) }),
    readFile: input => input.success({ data: Uint8Array.from(fs.readFileSync(input.filePath).subarray(input.position, input.position + input.length)).buffer }),
  };
  const active = Object.freeze({ accessToken: 'synthetic-private-token', actorId: 'owner', tenantId: 'tenant' });
  const wx = { env: { USER_DATA_PATH: root }, getFileSystemManager: () => filesystem,
    getRandomValues: input => input.success({ randomValues: randomFillSync(new Uint8Array(16)).buffer }),
    downloadFile(input) { fetch(input.url, { headers: input.header }).then(async response => {
      fs.writeFileSync(input.filePath, Buffer.from(await response.arrayBuffer())); input.success({ statusCode: response.status, filePath: input.filePath });
    }).catch(input.fail); },
    getImageInfo: input => input.success({ width: 1, height: 1 }),
    saveImageToPhotosAlbum(input) { assert.deepEqual(fs.readFileSync(input.filePath), bytes); saved.push(input.filePath); input.success({}); } };
  const media = load('timeline-media', { wx, require: name => ({ './api': { configuration: () => ({ baseUrl }),
    async requestForPurpose(path, purpose, options) { const response = await fetch(baseUrl + path, { method: options.method,
      headers: { Authorization: 'Bearer synthetic-private-token', 'X-Purpose': purpose } }); return response.json(); } },
    './session': { requireSession: () => active }, './privacy': { async requireAuthorization() {} }, './sha256': load('sha256', {}) }[name]) });
  const owned = () => fs.readdirSync(root).filter(name => name.startsWith('ltm-timeline-'));
  const unchanged = () => assert.deepEqual(fs.readFileSync(foreign), bytes);
  return { root, foreign, state, requests, saved, unlinks, node, media, owned, unchanged };
}

for (const mode of ['noop', 'scan-throw', 'scan-object', 'scan-oversized', 'scan-nonstring', 'scan-long-name', 'unlink-throw', 'unlink-fail']) {
  test(`WeChat ${mode} deletion cannot forget a private file or start a new download`, async t => {
    const f = await fixture(t), path = await f.media.download(f.node); f.state.mode = mode;
    assert.equal(await f.media.remove(path), false);
    assert.deepEqual(fs.readFileSync(path), bytes);
    assert.equal(await f.media.clearAll(), false);
    await assert.rejects(f.media.download(f.node), /TIMELINE_PRIVATE_CLEANUP_FAILED/);
    assert.equal(f.requests.length, 1); assert.equal(f.saved.length, 0);
    f.state.mode = 'ok'; assert.equal(await f.media.clearAll(), true); assert.equal(fs.existsSync(path), false);
    const next = await f.media.download(f.node); assert.equal(f.requests.length, 2);
    assert.equal(await f.media.remove(next), true); assert.deepEqual(f.owned(), []); f.unchanged();
  });
}
test('WeChat successful album callback cannot mask an undeleted private export', async t => {
  const f = await fixture(t); f.state.mode = 'noop';
  await assert.rejects(f.media.save(f.node), /TIMELINE_PRIVATE_CLEANUP_FAILED/);
  assert.equal(f.saved.length, 1); assert.equal(f.owned().length, 1); const count = f.requests.length;
  await assert.rejects(f.media.save(f.node), /TIMELINE_PRIVATE_CLEANUP_FAILED/);
  assert.equal(f.saved.length, 1); assert.equal(f.requests.length, count);
  f.state.mode = 'ok'; assert.equal(await f.media.clearAll(), true);
  assert.equal(f.saved.length, 1); assert.deepEqual(f.owned(), []); f.unchanged();
});
test('WeChat a second retained file keeps cleanup blocked after the first is confirmed absent', async t => {
  const f = await fixture(t), first = await f.media.download(f.node), second = await f.media.download(f.node);
  f.state.mode = 'noop'; assert.equal(await f.media.remove(second), false);
  f.state.mode = 'ok'; assert.equal(await f.media.remove(first), true);
  f.state.mode = 'noop'; await assert.rejects(f.media.download(f.node), /TIMELINE_PRIVATE_CLEANUP_FAILED/);
  assert.equal(f.requests.length, 2); assert.equal(fs.existsSync(first), false); assert.equal(fs.existsSync(second), true);
  f.state.mode = 'ok'; assert.equal(await f.media.clearAll(), true); assert.deepEqual(f.owned(), []); f.unchanged();
});
test('WeChat confirmed deletion is idempotent and cannot unlink an unrelated source', async t => {
  const f = await fixture(t), path = await f.media.download(f.node);
  assert.equal(await f.media.remove(f.foreign), false); assert.equal(f.unlinks.length, 0);
  assert.equal(await f.media.remove(path), true); assert.equal(fs.existsSync(path), false);
  assert.equal(await f.media.remove(path), false); assert.equal(f.unlinks.length, 1);
  assert.equal(await f.media.clearAll(), true); await f.media.save(f.node);
  assert.equal(f.saved.length, 1); assert.deepEqual(f.owned(), []); f.unchanged();
});
for (const mode of ['deleted-scan-throw', 'deleted-scan-object']) {
  test(`WeChat ${mode} can reconcile a confirmed missing file after directory reads recover`, async t => {
    const f = await fixture(t), path = await f.media.download(f.node); f.state.mode = mode;
    assert.equal(await f.media.remove(path), false); assert.equal(fs.existsSync(path), false);
    await assert.rejects(f.media.download(f.node), /TIMELINE_PRIVATE_CLEANUP_FAILED/);
    assert.equal(f.requests.length, 1);
    f.state.mode = 'ok'; assert.equal(await f.media.clearAll(), true);
    assert.equal(await f.media.remove(path), false);
    const next = await f.media.download(f.node); assert.equal(f.requests.length, 2);
    assert.equal(await f.media.remove(next), true); assert.deepEqual(f.owned(), []); f.unchanged();
  });
}
