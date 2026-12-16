import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join, basename } from 'node:path';
import { runInNewContext } from 'node:vm';
const require = createRequire(new URL('../package.json', import.meta.url)), ts = require('typescript');
const compile = name => ts.transpileModule(fs.readFileSync(new URL('../src/services/' + name + '.ts', import.meta.url), 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
const exporterCode = compile('real-photo-export'), generationCode = compile('real-photo-generation');
const OWNER = 'ltm.private-photo-export.v1\n';
// Real temporary files and owned HTTP, with synthetic SDK/ready-order ports.
// No official device, cloud physical-erasure or real payment evidence.
async function fixture(t, extension = 'jpg') {
  const root = fs.mkdtempSync(join(tmpdir(), 'xhs-export-cleanup-')), bytes = Buffer.from([255,216,255,224,1,2,255,217]);
  const rows = [], attempts = [], saved = [], state = { target: '', mode: 'ok' };
  let exportedBytes = bytes;
  const foreign = join(root, 'ltm-export-foreign'); fs.mkdirSync(foreign); fs.writeFileSync(join(foreign, '.owner'), 'foreign-owner'); fs.writeFileSync(join(foreign, 'result.jpg'), 'foreign-photo');
  const original = join(root, 'original.jpg'); fs.writeFileSync(original, bytes);
  const purchaseId = 'photo-' + '2'.repeat(64), commandId = purchaseId + ':age', downloadPath = `/v1/timelines/${encodeURIComponent(commandId)}/nodes/62/image`;
  const order = { data: { schemaVersion: 'ltm.photo-purchase.v1', purchaseId, sku: 'selected-age', currency: 'CNY', amountMinor: 590,
    priceVersion: 'photo-retail-cny.v3', scopeSha256: 'a'.repeat(64), expectedCount: 1, state: 'ready', paymentState: 'paid', readyCount: 1,
    items: [{ itemId: 'age-62', targetAge: 62, status: 'ready', commandId, downloadPath,
      asset: { id: 'synthetic-image', sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length,
        mimeType: extension === 'jpg' ? 'image/jpeg' : 'image/png', width: 600, height: 600 } }] } };
  const server = createServer((req, res) => {
    rows.push(req.url); assert.equal(req.method, 'GET');
    if (req.url === downloadPath) { res.end(exportedBytes); return; }
    assert.equal(req.url, '/v1/photo-purchases/' + purchaseId); res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(order));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); fs.rmSync(root, { recursive: true, force: true }); });
  function failure(target, path) {
    attempts.push({ target, path }); if (state.target !== target || state.mode === 'ok') return { blocked: false };
    if (state.mode === 'throw') throw Error('synthetic-private-cleanup-denied');
    return { blocked: true, result: state.mode === 'false' ? false : undefined };
  }
  const filesystem = { mkdirSync: fs.mkdirSync, readdirSync: fs.readdirSync, readFileSync: fs.readFileSync,
    writeFileSync(path, data) { fs.writeFileSync(path, typeof data === 'string' ? data : Buffer.from(data)); },
    unlinkSync(path) { const result = failure(basename(path) === '.owner' ? 'marker' : 'image', path); if (result.blocked) return result.result; fs.unlinkSync(path); state.afterUnlink?.(path); },
    rmdirSync(path) { state.beforeRmdir?.(path); const result = failure('directory', path); if (result.blocked) return result.result; fs.rmdirSync(path); },
    getFileInfo(i) { const b = fs.readFileSync(i.filePath); i.success({ size: b.length, digest: createHash('sha256').update(b).digest('hex') }); },
  };
  const generation = {}, exporter = {}; runInNewContext(generationCode, { exports: generation, Error });
  runInNewContext(exporterCode, { exports: exporter, Error, ArrayBuffer, Uint8Array, setTimeout, clearTimeout,
    require(name) { assert.equal(name, './real-photo-generation'); return generation; },
    xhs: { env: { USER_DATA_PATH: root }, getFileSystemManager: () => filesystem,
      saveImageToPhotosAlbum(i) {
        assert.deepEqual(fs.readFileSync(i.filePath), exportedBytes);
        saved.push(i.filePath);
        state.beforeAlbumAcknowledged?.();
        i.success({});
      } } });
  const request = async (path, options) => { const r = await fetch('http://127.0.0.1:' + server.address().port + path); return options.responseType === 'arraybuffer' ? r.arrayBuffer() : r.json(); };
  function owned(key = 'owned') { const path = join(root, 'ltm-export-' + key); fs.mkdirSync(path); fs.writeFileSync(join(path, '.owner'), OWNER); fs.writeFileSync(join(path, 'result.' + extension), bytes); return path; }
  function untouched() { assert.equal(fs.readFileSync(join(foreign, '.owner'), 'utf8'), 'foreign-owner'); assert.equal(fs.readFileSync(join(foreign, 'result.jpg'), 'utf8'), 'foreign-photo'); assert.deepEqual(fs.readFileSync(original), bytes); }
  function replaceResult() {
    exportedBytes = Buffer.from(bytes);
    exportedBytes[4] ^= 1;
    order.data.items[0].asset.sha256 = createHash('sha256').update(exportedBytes).digest('hex');
  }
  return { root, state, exporter, rows, attempts, saved, owned, untouched, request, replaceResult, quote: { purchaseId, amountMinor: 590 }, extension };
}
for (const extension of ['jpg', 'png']) for (const mode of ['false', 'noop', 'throw']) {
  test(`XHS ${extension} ${mode} unlink retains marker and blocks new export until physical recovery`, async t => {
    const f = await fixture(t, extension), path = f.owned(); f.state.target = 'image'; f.state.mode = mode;
    assert.throws(() => f.exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
    assert.equal(fs.existsSync(join(path, 'result.' + extension)), true); assert.equal(fs.readFileSync(join(path, '.owner'), 'utf8'), OWNER);
    assert.equal(f.attempts.some(x => x.target === 'marker'), false);
    await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'blocked', () => true), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
    assert.equal(f.rows.length, 0); assert.equal(f.saved.length, 0); f.state.mode = 'ok'; f.exporter.reconcileXhsPhotoExports();
    assert.equal(fs.existsSync(path), false); await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'recovered', () => true);
    assert.equal(f.saved.length, 1); assert.equal(f.rows.length, 3); f.untouched();
  });
  test(`XHS successful ${extension} save cannot hide ${mode} cleanup failure or discard its marker`, async t => {
    const f = await fixture(t, extension); f.state.target = 'image'; f.state.mode = mode;
    await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'saved', () => true), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
    const path = join(f.root, 'ltm-export-saved'); assert.equal(fs.readFileSync(join(path, '.owner'), 'utf8'), OWNER);
    assert.equal(fs.existsSync(join(path, 'result.' + extension)), true); assert.equal(f.saved.length, 1); const requests = f.rows.length;
    await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'retry', () => true), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
    assert.equal(f.rows.length, requests); assert.equal(f.saved.length, 1); f.state.mode = 'ok'; f.exporter.reconcileXhsPhotoExports();
    assert.equal(fs.existsSync(path), false); assert.equal(f.saved.length, 1); f.untouched();
  });
}
for (const mode of ['false', 'noop', 'throw']) {
  test(`XHS ${mode} marker removal remains recoverable without claiming cleanup success`, async t => {
    const f = await fixture(t), path = f.owned(); f.state.target = 'marker'; f.state.mode = mode;
    assert.throws(() => f.exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
    assert.equal(fs.readFileSync(join(path, '.owner'), 'utf8'), OWNER); assert.equal(fs.existsSync(join(path, 'result.jpg')), false);
    f.state.mode = 'ok'; f.exporter.reconcileXhsPhotoExports(); assert.equal(fs.existsSync(path), false); f.untouched();
  });
  test(`XHS ${mode} directory removal retains an owned cleanup marker for retry`, async t => {
    const f = await fixture(t), path = f.owned(); f.state.target = 'directory'; f.state.mode = mode;
    assert.throws(() => f.exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
    assert.equal(fs.readFileSync(join(path, '.owner'), 'utf8'), OWNER); assert.equal(fs.existsSync(join(path, 'result.jpg')), false);
    await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'blocked', () => true), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
    assert.equal(f.rows.length, 0); f.state.mode = 'ok'; f.exporter.reconcileXhsPhotoExports(); assert.equal(fs.existsSync(path), false); f.untouched();
  });
}
for (const extension of ['jpg', 'png']) test(`XHS normal ${extension} export leaves no owned directory and preserves foreign files`, async t => {
  const f = await fixture(t, extension); await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'success', () => true);
  assert.equal(fs.existsSync(join(f.root, 'ltm-export-success')), false); assert.equal(f.rows.length, 3); assert.equal(f.saved.length, 1); f.untouched();
});
test('XHS exports an original received as an ArrayBuffer from another JS realm', async t => {
  const f = await fixture(t);
  const request = async (path, options) => {
    const value = await f.request(path, options);
    if (options.responseType !== 'arraybuffer') return value;
    const bridged = runInNewContext('Uint8Array.from(bytes).buffer', { bytes: new Uint8Array(value) });
    assert.equal(bridged instanceof ArrayBuffer, false);
    return bridged;
  };
  await f.exporter.saveXhsPhotoResult(request, f.quote, 'bridged', () => true);
  assert.equal(f.rows.length, 3);
  assert.equal(f.saved.length, 1);
  assert.equal(fs.existsSync(join(f.root, 'ltm-export-bridged')), false);
  f.untouched();
});

for (const response of ['wrong length', 'shadowed length', 'lookalike', 'wrong digest']) {
  test(`XHS rejects an original with ${response} before album export`, async t => {
    const f = await fixture(t);
    const request = async (path, options) => {
      const value = await f.request(path, options);
      if (options.responseType !== 'arraybuffer') return value;
      const shortened = value.slice(1);
      switch (response) {
        case 'wrong length': return shortened;
        case 'shadowed length':
          return Object.defineProperty(shortened, 'byteLength', { value: value.byteLength });
        case 'lookalike':
          return Object.create(ArrayBuffer.prototype, { byteLength: { value: value.byteLength } });
        case 'wrong digest':
          new Uint8Array(value)[value.byteLength - 1] ^= 1;
          return value;
      }
    };
    await assert.rejects(f.exporter.saveXhsPhotoResult(request, f.quote, 'invalid', () => true),
      { message: 'PHOTO_RESULT_INTEGRITY_FAILED' });
    assert.equal(f.rows.length, 2);
    assert.equal(f.saved.length, 0);
    assert.equal(fs.existsSync(join(f.root, 'ltm-export-invalid')), false);
    assert.equal(f.attempts.some(attempt => attempt.target === 'image'), response === 'wrong digest');
    f.untouched();
  });
}

test('XHS recovers a confirmed album write after cleaning its private copy', async t => {
  const f = await fixture(t);
  f.state.target = 'image';
  f.state.mode = 'throw';
  await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'initial', () => true),
    { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  assert.equal(f.saved.length, 1);
  f.state.mode = 'ok';
  const requests = f.rows.length;
  await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'retry', () => true);
  assert.deepEqual(f.rows.slice(requests), ['/v1/photo-purchases/' + f.quote.purchaseId]);
  assert.equal(f.saved.length, 1);
  assert.equal(fs.existsSync(join(f.root, 'ltm-export-initial')), false);
  await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'explicit-save', () => true);
  assert.equal(f.saved.length, 2);
  f.untouched();
});

test('XHS recovers an album acknowledgement received after the page stopped', async t => {
  const f = await fixture(t);
  let current = true;
  f.state.beforeAlbumAcknowledged = () => { current = false; };
  await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'interrupted', () => current),
    { message: 'PHOTO_EXPORT_CANCELLED' });
  assert.equal(f.saved.length, 1);
  assert.equal(fs.existsSync(join(f.root, 'ltm-export-interrupted')), false);
  await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'retry', () => true);
  assert.equal(f.saved.length, 1);
  f.untouched();
});

test('XHS never consumes a pending album acknowledgement under another authenticated request', async t => {
  const f = await fixture(t);
  f.state.target = 'image';
  f.state.mode = 'throw';
  await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'initial', () => true),
    { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  f.state.mode = 'ok';
  const anotherRequest = (path, options) => f.request(path, options);
  await f.exporter.saveXhsPhotoResult(anotherRequest, f.quote, 'another-request', () => true);
  assert.equal(f.saved.length, 2);
  await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'retry', () => true);
  assert.equal(f.saved.length, 2);
  f.untouched();
});

test('XHS can save a replacement result with the same purchase id', async t => {
  const f = await fixture(t);
  f.state.target = 'image';
  f.state.mode = 'throw';
  await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'initial', () => true),
    { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  f.state.mode = 'ok';
  f.replaceResult();
  await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'replacement', () => true);
  assert.equal(f.saved.length, 2);
  f.untouched();
});

test('XHS unknown owned contents block cleanup without deleting any file', async t => {
  const f = await fixture(t), path = f.owned(); fs.writeFileSync(join(path, 'unrelated.txt'), 'preserve');
  assert.throws(() => f.exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  assert.equal(f.attempts.length, 0); assert.equal(fs.readFileSync(join(path, '.owner'), 'utf8'), OWNER); assert.equal(fs.readFileSync(join(path, 'unrelated.txt'), 'utf8'), 'preserve'); f.untouched();
});
test('XHS foreign ownership marker never authorizes deletion', async t => {
  const f = await fixture(t); f.exporter.reconcileXhsPhotoExports(); assert.equal(f.attempts.length, 0); f.untouched();
});
test('XHS a new unknown file during image removal cannot lose the owned marker', async t => {
  const f = await fixture(t), path = f.owned();
  f.state.afterUnlink = removed => { if (basename(removed) === 'result.jpg') fs.writeFileSync(join(path, 'foreign.txt'), 'preserve'); };
  assert.throws(() => f.exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  assert.equal(fs.readFileSync(join(path, '.owner'), 'utf8'), OWNER); assert.equal(fs.readFileSync(join(path, 'foreign.txt'), 'utf8'), 'preserve');
  assert.equal(f.attempts.some(x => x.target === 'marker'), false); f.untouched();
});
test('XHS failed directory removal cannot overwrite a marker introduced by another writer', async t => {
  const f = await fixture(t), path = f.owned(); f.state.target = 'directory'; f.state.mode = 'throw';
  f.state.beforeRmdir = directory => fs.writeFileSync(join(directory, '.owner'), 'new-foreign-owner');
  assert.throws(() => f.exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  assert.equal(fs.readFileSync(join(path, '.owner'), 'utf8'), 'new-foreign-owner'); assert.equal(fs.existsSync(join(path, 'result.jpg')), false); f.untouched();
});
