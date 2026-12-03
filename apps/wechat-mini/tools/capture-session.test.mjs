import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
function fixture(stage) {
  const directory = fs.mkdtempSync(join(tmpdir(), 'capture-owner-')), original = join(directory, 'original.jpg'); fs.writeFileSync(original, 'synthetic camera bytes');
  let current = { actorId: 'owner', tenantId: 'tenant', accessToken: 'synthetic-owner-token' }, page, release, progress;
  const calls = [], navigations = [], removed = [];
  const change = () => { current = { ...current, actorId: 'other', accessToken: 'synthetic-other-token' }; };
  const transition = name => { calls.push(name); if (stage === name) change(); };
  const wx = { chooseMedia(input) { transition('picker'); input.success({ tempFiles: [{ tempFilePath: original }] }); },
    getFileSystemManager: () => ({ unlink(input) { removed.push(input.filePath); try { fs.unlinkSync(input.filePath); input.success?.({}); } catch { input.fail?.({}); } } }),
    navigateTo: input => navigations.push(input.url) };
  const upload = { async sanitize(path) { const clean = join(directory, 'clean.jpg'); fs.copyFileSync(path, clean); transition('sanitize'); return clean; },
    async preflight(path) { transition('preflight'); return { path, size: fs.statSync(path).size, width: 600, height: 600 }; },
    resumableUpload(file, update) { transition('upload'); progress = update; return new Promise(resolve => { release = resolve; }); } };
  runInNewContext(fs.readFileSync(new URL('../miniprogram/pages/capture/index.js', import.meta.url), 'utf8'), { Page: p => { page = p; }, wx, Error,
    require: name => name.endsWith('/session') ? { get: () => current } : name.endsWith('/privacy') ? { async requireAuthorization() { transition('privacy'); } } : upload });
  page.setData = value => Object.assign(page.data, value); page.onShow(); page.data.accepted = true;
  return { page, calls, navigations, removed, original, change, set current(value) { current = value; }, progress: value => progress(value), complete: () => release({ assetId: 'safe-asset' }),
    cleanup() { fs.rmSync(directory, { recursive: true, force: true }); } };
}
test('capture never retains a photo selected across a session change at any async native boundary', async () => {
  for (const stage of ['privacy', 'picker', 'sanitize', 'preflight']) {
    const f = fixture(stage);
    try { await f.page.choose(); assert.equal(f.page.file, null); assert.equal(f.page.data.preview, ''); assert.equal(f.page.data.accepted, false);
      assert.equal(f.page.data.choosing, false); assert.ok(fs.existsSync(f.original)); assert.ok(!f.removed.includes(f.original));
      if (stage === 'sanitize' || stage === 'preflight') assert.ok(f.removed.some(path => path.endsWith('clean.jpg')));
    } finally { f.cleanup(); }
  }
});
test('capture rejects a replacement identity before upload and drops late progress and completion after a switch', async () => {
  const f = fixture();
  try { await f.page.choose(); f.change(); const attempted = f.page.upload(); if (f.calls.includes('upload')) f.complete(); await attempted;
    assert.ok(!f.calls.includes('upload'));
    assert.equal(f.navigations.length, 0); assert.equal(f.page.file, null); assert.equal(f.page.data.accepted, false);
  } finally { f.cleanup(); }
  const g = fixture();
  try { await g.page.choose(); const pending = g.page.upload(); g.change(); g.progress(100); g.complete(); await pending;
    assert.equal(g.navigations.length, 0); assert.equal(g.page.data.progress, 0); assert.equal(g.page.data.preview, ''); assert.equal(g.page.data.busy, false);
  } finally { g.cleanup(); }
});
test('capture requires a current session and preserves the same-session successful path', async () => {
  const f = fixture();
  try { f.current = null; await f.page.choose(); assert.deepEqual(f.calls, []); assert.equal(f.page.file, null); }
  finally { f.cleanup(); }
  const g = fixture();
  try { await g.page.choose(); const pending = g.page.upload(); g.progress(50); assert.equal(g.page.data.progress, 50); g.complete(); await pending;
    assert.equal(g.navigations.length, 1); assert.match(g.navigations[0], /assetId=safe-asset/); assert.equal(g.page.file, null);
  } finally { g.cleanup(); }
});
test('visible cancellation rejects late upload progress and never navigates on a late completion', async () => {
  const f = fixture();
  try { await f.page.choose(); const pending = f.page.upload(); f.progress(50); f.page.cancel(); f.progress(100);
    const observed = f.page.data.progress; f.complete(); await pending;
    assert.equal(observed, 50); assert.equal(f.navigations.length, 0); assert.equal(f.page.data.busy, false);
  } finally { f.cleanup(); }
});
