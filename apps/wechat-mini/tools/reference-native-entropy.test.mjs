import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
import { nativeJourney } from './native-journey-harness.mjs';

const image = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=', 'base64');
async function fixture(t) {
  const f = await nativeJourney(t, () => ({ status: 500, body: { error: { code: 'NO_REFERENCE_BACKEND' } } }), { deferEntropy: true });
  const source = join(f.directory, 'synthetic-selected.png'); fs.writeFileSync(source, image);
  const destination = join(f.directory, 'wardrobe-template-' + createHash('sha256').update(JSON.stringify(['tenant', 'self'])).digest('hex') + '.image');
  const previous = Buffer.concat([image, Buffer.from('synthetic-previous-version')]); fs.writeFileSync(destination, previous);
  const operations = [], pickers = [], renders = []; let cancelled = false, removeStage = false, entered;
  const ready = new Promise(resolve => entered = resolve), rng = f.wx.getRandomValues;
  f.wx.getRandomValues = input => { const value = rng(input); entered(); return value; };
  f.wx.requirePrivacyAuthorize = input => input.success({});
  f.wx.chooseMedia = input => { pickers.push(input); if (cancelled) input.fail({ errMsg: 'chooseMedia:fail cancel' }); else input.success({ tempFiles: [{ tempFilePath: source, size: fs.statSync(source).size }] }); };
  f.wx.getImageInfo = input => { const bytes = fs.readFileSync(input.src); assert.equal(bytes.subarray(0, 8).toString('hex'), '89504e470d0a1a0a'); input.success({ type: 'png', width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) }); };
  Object.assign(f.filesystem, { accessSync: fs.accessSync, unlinkSync: fs.unlinkSync,
    copyFileSync(from, to) { operations.push({ kind: 'copy', from, to }); fs.copyFileSync(from, to); },
    renameSync(from, to) { operations.push({ kind: 'rename', from, to }); if (removeStage) fs.unlinkSync(from); fs.renameSync(from, to); },
  });
  const page = f.page('wardrobe'); page.active = true; page.setData({ context: { sourceAssetId: 'synthetic-source' }, customTemplatePath: destination });
  page.setData = (values, rendered) => { Object.assign(page.data, values); if (rendered) renders.push(rendered); };
  return { ...f, page, source, destination, previous, operations, pickers, renders, ready,
    cancel: () => cancelled = true, race: () => removeStage = true };
}
async function start(f) { const pending = f.page.chooseCustomTemplate(); pending.catch(() => {}); await f.ready; return { pending }; }
test('native reference waits until after picker/image validation and reads back the complete private replacement', async t => {
  const f = await fixture(t), { pending } = await start(f); assert.equal(f.pickers.length, 1); assert.equal(f.entropy.length, 1);
  assert.equal(f.operations.length, 0); assert.deepEqual(fs.readFileSync(f.destination), f.previous); assert.equal(f.page.data.choosingTemplate, true);
  const suffix = f.release(); await pending;
  assert.deepEqual(f.operations.map(row => row.kind), ['copy', 'rename']); assert.ok(f.operations[0].to.endsWith(suffix + '.tmp'));
  assert.match(f.operations[0].to, /\.preview-\d+-[a-f0-9]{32}\.tmp$/); assert.deepEqual(fs.readFileSync(f.destination), image);
  assert.equal(f.renders.length, 1); f.renders[0](); assert.equal(f.page.data.customTemplatePath, f.destination);
  assert.equal(f.page.data.choosingTemplate, false); assert.equal(f.calls.length, 0); assert.equal(fs.readdirSync(f.directory).filter(n => n.endsWith('.tmp')).length, 0);
});
for (const mode of ['reinstall', 'clear', 'hide', 'scope', 'privacy']) test(`native reference ${mode} during entropy cannot replace private bytes`, async t => {
  const f = await fixture(t), { pending } = await start(f); assert.equal(f.entropy.length, 1);
  if (mode === 'reinstall' || mode === 'clear') f.reinstall(mode === 'clear');
  else if (mode === 'hide') f.page.onHide();
  else if (mode === 'scope') { f.page.epoch++; f.page.setData({ context: { sourceAssetId: 'other-source' } }); }
  else f.load('services/privacy.js').clear();
  f.release(); await pending; assert.equal(f.operations.length, 0); assert.deepEqual(fs.readFileSync(f.destination), f.previous); assert.equal(f.page.data.choosingTemplate, false);
});
test('native reference entropy failure preserves the prior file and permits an explicit retry', async t => {
  const f = await fixture(t), { pending } = await start(f); assert.equal(f.entropy.length, 1);
  f.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await pending;
  assert.equal(f.operations.length, 0); assert.deepEqual(fs.readFileSync(f.destination), f.previous); assert.ok(f.page.data.templateError.length > 0);
  const retry = f.page.chooseCustomTemplate(); await f.settle(); assert.equal(f.entropy.length, 2); f.release(1); await retry;
  assert.deepEqual(fs.readFileSync(f.destination), image); assert.equal(f.page.data.choosingTemplate, false);
});
test('native reference old entropy cannot finish or unlock a replacement selection', async t => {
  const f = await fixture(t), { pending } = await start(f); assert.equal(f.entropy.length, 1);
  f.page.clearCustomTemplate(); const fresh = f.page.chooseCustomTemplate(); await f.settle(); assert.equal(f.entropy.length, 2);
  f.release(); await pending; assert.equal(f.operations.length, 0); assert.equal(f.page.data.choosingTemplate, true);
  f.release(1); await fresh; assert.equal(f.operations.length, 2); assert.deepEqual(fs.readFileSync(f.destination), image);
});
test('native reference old rendered callback cannot restore a preview during a new selection', async t => {
  const f = await fixture(t), { pending } = await start(f); assert.equal(f.entropy.length, 1); f.release(); await pending;
  assert.equal(f.renders.length, 1); const fresh = f.page.chooseCustomTemplate(); await f.settle(); assert.equal(f.entropy.length, 2);
  f.renders[0](); assert.equal(f.page.data.customTemplatePath, ''); f.release(1); await fresh;
  assert.equal(f.renders.length, 2); f.renders[1](); assert.equal(f.page.data.customTemplatePath, f.destination);
});
test('native reference actual ENOENT at rename preserves the prior destination and removes staging', async t => {
  const f = await fixture(t), { pending } = await start(f); assert.equal(f.entropy.length, 1); f.race(); f.release(); await pending;
  assert.deepEqual(fs.readFileSync(f.destination), f.previous); assert.equal(f.page.data.choosingTemplate, false); assert.ok(f.page.data.templateError.length > 0);
  assert.equal(fs.readdirSync(f.directory).filter(n => n.endsWith('.tmp')).length, 0);
});
test('native reference picker cancellation requests no entropy and keeps the prior destination', async t => {
  const f = await fixture(t); f.cancel(); await f.page.chooseCustomTemplate(); assert.equal(f.entropy.length, 0);
  assert.deepEqual(fs.readFileSync(f.destination), f.previous); assert.equal(f.operations.length, 0);
});
