import assert from 'node:assert/strict';
import test from 'node:test';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
function fixture() {
  const directory = fs.mkdtempSync(join(tmpdir(), 'app-private-cleanup-'));
  const owned = join(directory, 'ltm-timeline-1700000000000-' + 'd'.repeat(32)), foreign = join(directory, 'keep.png');
  fs.writeFileSync(owned, 'synthetic private bytes'); fs.writeFileSync(foreign, 'unrelated bytes');
  let denied = false, scanDenied = false, app; const calls = [], logs = [];
  const filesystem = { readdirSync(path) { if (scanDenied) throw new Error('private path unavailable'); return fs.readdirSync(path); },
    unlink(input) { if (denied) { input.fail({ errMsg: 'permission denied' }); return; } try { fs.unlinkSync(input.filePath); input.success(); } catch { input.fail(); } } };
  const wx = { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem };
  const session = { clear: () => calls.push('session'), clearPrivateUrls: () => calls.push('urls'), requireSession: () => ({ accessToken: 'synthetic-token' }) };
  const commerce = { clear: () => calls.push('commerce') }, privacy = { install: () => calls.push('privacy-install'), clear: () => calls.push('privacy-clear') };
  function load(name, ports) { const module = { exports: {} }; runInNewContext(fs.readFileSync(new URL('../miniprogram/' + name + '.js', import.meta.url), 'utf8'),
    { module, Error, ArrayBuffer, Uint8Array, wx, ...ports }); return module.exports; }
  const sha = load('services/sha256', {});
  const media = load('services/timeline-media', { require: name => ({ './api': {}, './session': session, './privacy': privacy, './sha256': sha }[name]) });
  load('app', { App: value => { app = value; }, console: { error: value => logs.push(value) },
    require: name => ({ './services/session': session, './services/commerce': commerce, './services/privacy': privacy, './services/timeline-media': media }[name]) });
  return { directory, owned, foreign, app, media, calls, logs, set denied(v) { denied = v; }, set scanDenied(v) { scanDenied = v; },
    cleanup() { fs.rmSync(directory, { recursive: true, force: true }); } };
}
test('actual App startup and background entrypoints remove registered namespace files and keep unrelated bytes', async () => {
  const f = fixture();
  try {
    f.app.onLaunch(); assert.equal(await f.app._privateCleanupTask, true); assert.equal(fs.existsSync(f.owned), false);
    assert.equal(fs.readFileSync(f.foreign, 'utf8'), 'unrelated bytes'); assert.deepEqual(f.calls, ['session', 'commerce', 'privacy-install']);
    f.app.onHide(); assert.equal(await f.app._privateCleanupTask, true);
    assert.deepEqual(f.calls.slice(3), ['urls', 'commerce', 'privacy-clear']); assert.deepEqual(f.logs, []);
  } finally { f.cleanup(); }
});
test('App cleanup reports physical failures without leaking private paths or forging a successful cleanup', async () => {
  const f = fixture();
  try {
    f.denied = true; f.app.onLaunch(); assert.equal(await f.app._privateCleanupTask, false); assert.ok(fs.existsSync(f.owned));
    assert.equal(f.logs.length, 1); assert.ok(f.logs.every(value => !value.includes(f.directory)));
    f.denied = false; f.app.onHide(); assert.equal(await f.app._privateCleanupTask, true); assert.equal(fs.existsSync(f.owned), false);
  } finally { f.cleanup(); }
  const g = fixture();
  try {
    g.scanDenied = true; g.app.onLaunch(); await assert.rejects(g.app._privateCleanupTask, /TIMELINE_PRIVATE_CLEANUP_FAILED/);
    assert.equal(g.logs.length, 1); assert.ok(fs.existsSync(g.owned)); assert.ok(g.logs.every(value => !value.includes(g.directory)));
    g.scanDenied = false; g.app.onHide(); assert.equal(await g.app._privateCleanupTask, true);
  } finally { g.cleanup(); }
});
