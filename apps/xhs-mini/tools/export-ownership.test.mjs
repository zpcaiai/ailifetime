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
import { fileURLToPath } from 'node:url';
const require = createRequire(new URL('../package.json', import.meta.url)), ts = require('typescript');
const compile = name => ts.transpileModule(fs.readFileSync(new URL('../src/services/' + name + '.ts', import.meta.url), 'utf8'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
const exporterCode = compile('real-photo-export'), generationCode = compile('real-photo-generation');
const OWNER = 'ltm.private-photo-export.v1\n';
// Real temporary files and owned HTTP, with synthetic SDK/ready-order ports.
// No official device, cloud physical-erasure or real payment evidence.
async function fixture(t, extension = 'jpg') {
  const jpeg = createRequire(new URL('../../../services/client-integration-broker/package.json', import.meta.url))('jpeg-js');
  const root = fs.mkdtempSync(join(tmpdir(), 'xhs-export-ownership-')), bytes = jpeg.encode({data: Buffer.alloc(512 * 512 * 4, 127), width: 512, height: 512}, 80).data;
  const rows = [], attempts = [], saved = [], state = { target: '', mode: 'ok' };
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
    if (req.url === downloadPath) { res.end(bytes); return; }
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
  const generation = {}, exporter = {}; runInNewContext(generationCode, { exports: generation, Error }, {filename: fileURLToPath(new URL('../src/services/real-photo-generation.ts', import.meta.url))});
  runInNewContext(exporterCode, { exports: exporter, Error, ArrayBuffer, Uint8Array, setTimeout, clearTimeout,
    require(name) { assert.equal(name, './real-photo-generation'); return generation; },
    xhs: { env: { USER_DATA_PATH: root }, getFileSystemManager: () => filesystem,
      saveImageToPhotosAlbum(i) { state.beforeSave?.(i); assert.deepEqual(fs.readFileSync(i.filePath), bytes); saved.push(i.filePath); state.afterSave?.(i); i.success({}); } } }, {filename: fileURLToPath(new URL('../src/services/real-photo-export.ts', import.meta.url))});
  const request = async (path, options) => { const r = await fetch('http://127.0.0.1:' + server.address().port + path); return options.responseType === 'arraybuffer' ? r.arrayBuffer() : r.json(); };
  function owned(key = 'owned') { const path = join(root, 'ltm-export-' + key); fs.mkdirSync(path); fs.writeFileSync(join(path, '.owner'), OWNER); fs.writeFileSync(join(path, 'result.' + extension), bytes); return path; }
  function untouched() { assert.equal(fs.readFileSync(join(foreign, '.owner'), 'utf8'), 'foreign-owner'); assert.equal(fs.readFileSync(join(foreign, 'result.jpg'), 'utf8'), 'foreign-photo'); assert.deepEqual(fs.readFileSync(original), bytes); }
  return { root, state, exporter, rows, attempts, saved, owned, untouched, request, filesystem, bytes, quote: { purchaseId, amountMinor: 590 }, extension };
}
for (const change of ['replace', 'remove']) test(`ownership ${change} during native hash blocks album save and preserves image`, async t => {
  const f = await fixture(t), original = f.filesystem.getFileInfo;
  f.filesystem.getFileInfo = input => {
    const marker = join(input.filePath, '..', '.owner');
    if (change === 'replace') fs.writeFileSync(marker, 'new-foreign-owner'); else fs.unlinkSync(marker);
    original(input);
  };
  await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'hash', () => true), {message: 'PHOTO_EXPORT_CLEANUP_FAILED'});
  const directory = join(f.root, 'ltm-export-hash'); assert.deepEqual(fs.readFileSync(join(directory, 'result.jpg')), f.bytes);
  assert.equal(f.saved.length, 0); assert.equal(f.attempts.length, 0);
  if (change === 'replace') assert.equal(fs.readFileSync(join(directory, '.owner'), 'utf8'), 'new-foreign-owner');
  else assert.equal(fs.existsSync(join(directory, '.owner')), false);
  f.untouched();
});
for (const change of ['replace', 'remove']) test(`ownership ${change} after album callback preserves the remaining private image`, async t => {
  const f = await fixture(t);
  f.state.afterSave = input => {
    const marker = join(input.filePath, '..', '.owner');
    if (change === 'replace') fs.writeFileSync(marker, 'new-foreign-owner'); else fs.unlinkSync(marker);
    fs.writeFileSync(input.filePath, 'new-foreign-image');
  };
  await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'album', () => true), {message: 'PHOTO_EXPORT_CLEANUP_FAILED'});
  const directory = join(f.root, 'ltm-export-album'); assert.equal(fs.readFileSync(join(directory, 'result.jpg'), 'utf8'), 'new-foreign-image');
  assert.equal(f.saved.length, 1); assert.equal(f.attempts.length, 0); f.untouched();
});
for (const change of ['replace', 'remove']) test(`ownership ${change} after first cleanup unlink cannot remove marker or directory`, async t => {
  const f = await fixture(t), directory = f.owned();
  f.state.afterUnlink = path => { if (basename(path) === 'result.jpg') {
    if (change === 'replace') fs.writeFileSync(join(directory, '.owner'), 'new-foreign-owner'); else fs.unlinkSync(join(directory, '.owner'));
  } };
  assert.throws(() => f.exporter.reconcileXhsPhotoExports(), {message: 'PHOTO_EXPORT_CLEANUP_FAILED'});
  assert.equal(fs.existsSync(directory), true); assert.equal(fs.existsSync(join(directory, 'result.jpg')), false);
  assert.equal(f.attempts.filter(x => x.target !== 'image').length, 0); f.untouched();
});
test('ownership is checked again before deleting a second image', async t => {
  const f = await fixture(t), directory = f.owned(); fs.writeFileSync(join(directory, 'result.png'), 'new-foreign-image');
  f.state.afterUnlink = path => { if (basename(path) === 'result.jpg') fs.writeFileSync(join(directory, '.owner'), 'new-foreign-owner'); };
  assert.throws(() => f.exporter.reconcileXhsPhotoExports(), {message: 'PHOTO_EXPORT_CLEANUP_FAILED'});
  assert.equal(fs.readFileSync(join(directory, 'result.png'), 'utf8'), 'new-foreign-image');
  assert.equal(fs.readFileSync(join(directory, '.owner'), 'utf8'), 'new-foreign-owner'); assert.equal(f.attempts.length, 1); f.untouched();
});
test('ownership changed after directory inventory blocks the first image unlink', async t => {
  const f = await fixture(t), directory = f.owned(), read = f.filesystem.readdirSync; let inventories = 0;
  f.filesystem.readdirSync = path => { const rows = read(path); if (path === directory && ++inventories === 2) fs.writeFileSync(join(directory, '.owner'), 'new-foreign-owner'); return rows; };
  assert.throws(() => f.exporter.reconcileXhsPhotoExports(), {message: 'PHOTO_EXPORT_CLEANUP_FAILED'});
  assert.deepEqual(fs.readFileSync(join(directory, 'result.jpg')), f.bytes); assert.equal(f.attempts.length, 0); f.untouched();
});
for (const mode of ['false', 'noop', 'partial']) test(`a ${mode} ownership-marker write cannot publish private photo bytes`, async t => {
  const f = await fixture(t), write = f.filesystem.writeFileSync;
  f.filesystem.writeFileSync = (path, data) => { if (basename(path) === '.owner') {
    if (mode === 'partial') fs.writeFileSync(path, 'partial-marker'); return mode === 'false' ? false : undefined;
  } return write(path, data); };
  await assert.rejects(f.exporter.saveXhsPhotoResult(f.request, f.quote, 'marker', () => true), {message: 'PHOTO_EXPORT_CLEANUP_FAILED'});
  const directory = join(f.root, 'ltm-export-marker'); assert.equal(fs.existsSync(join(directory, 'result.jpg')), false);
  assert.equal(f.saved.length, 0); assert.equal(f.attempts.length, 0); f.untouched();
});
test('normal export and owned reconciliation preserve unrelated files', async t => {
  const f = await fixture(t), old = f.owned(); f.exporter.reconcileXhsPhotoExports(); assert.equal(fs.existsSync(old), false);
  await f.exporter.saveXhsPhotoResult(f.request, f.quote, 'normal', () => true); assert.equal(f.saved.length, 1);
  assert.equal(fs.existsSync(join(f.root, 'ltm-export-normal')), false); f.untouched();
});
