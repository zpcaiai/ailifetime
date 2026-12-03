import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createHash, randomFillSync } from 'node:crypto';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
const bytes = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=', 'base64');
function load(name, ports) { const module = { exports: {} }; runInNewContext(fs.readFileSync(new URL('../miniprogram/services/' + name + '.js', import.meta.url), 'utf8'),
  { module, Error, ArrayBuffer, Uint8Array, ...ports }); return module.exports; }
test('private media rejects switched sessions at download401, file read and permission boundaries with real HTTP and disk cleanup', async () => {
  const directory = fs.mkdtempSync(join(tmpdir(), 'timeline-session-'));
  let mode, current, cleared, saved, infoCalls; const requests = [];
  const switchSession = () => { current = { ...current, actorId: 'other', accessToken: 'synthetic-other-token' }; };
  const server = createServer((req, res) => { requests.push(req.headers.authorization); res.statusCode = mode === '401' ? 401 : 200; res.end(bytes); });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const baseUrl = 'http://127.0.0.1:' + server.address().port;
  const filesystem = { readdirSync: path => fs.readdirSync(path), stat: input => input.success({ stats: fs.statSync(input.path) }),
    readFile(input) { const part = fs.readFileSync(input.filePath).subarray(input.position, input.position + input.length);
      if (mode === 'read') switchSession(); input.success({ data: Uint8Array.from(part).buffer }); },
    unlink(input) { try { fs.unlinkSync(input.filePath); input.success(); } catch { input.fail(); } } };
  const wx = { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
    getRandomValues: input => input.success({ randomValues: randomFillSync(new Uint8Array(16)).buffer }),
    downloadFile(input) { fetch(input.url, { headers: input.header }).then(async response => {
      fs.writeFileSync(input.filePath, Buffer.from(await response.arrayBuffer())); if (mode === '401') switchSession();
      input.success({ statusCode: response.status, filePath: input.filePath }); }).catch(input.fail); },
    getImageInfo(input) { infoCalls++; input.success({ width: 1, height: 1 }); },
    saveImageToPhotosAlbum(input) { saved++; input.success({}); } };
  const session = { requireSession() { if (!current) throw new Error('AUTHENTICATION_REQUIRED'); return current; }, clear() { cleared++; current = null; } };
  const sha = load('sha256', {});
  const media = load('timeline-media', { wx, require: name => ({ './api': { configuration: () => ({ baseUrl }) }, './session': session,
    './privacy': { async requireAuthorization() { if (mode === 'permission') switchSession(); } }, './sha256': sha }[name]) });
  const node = { status: 'ready', downloadPath: '/v1/timelines/root/nodes/0/image', asset: {
    sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, width: 1, height: 1 } };
  try {
    for (mode of ['401', 'read', 'permission']) {
      current = { actorId: 'owner', tenantId: 'tenant', accessToken: 'synthetic-owner-token' }; cleared = saved = infoCalls = 0; requests.length = 0;
      await assert.rejects(mode === 'permission' ? media.save(node) : media.download(node), /MEDIA_REQUEST_CANCELLED/);
      assert.equal(cleared, 0); assert.equal(current.actorId, 'other'); assert.equal(saved, 0); assert.equal(infoCalls, 0);
      assert.equal(requests.length, mode === 'permission' ? 0 : 1); assert.deepEqual(fs.readdirSync(directory), []);
    }
  } finally { await media.clearAll(); await new Promise(resolve => server.close(resolve)); fs.rmSync(directory, { recursive: true, force: true }); }
});
test('private cleanup refuses unrelated paths and blocks new writes after a real unlink failure until recovery', async () => {
  const directory = fs.mkdtempSync(join(tmpdir(), 'timeline-cleanup-')), foreign = join(directory, 'unrelated.png'); fs.writeFileSync(foreign, bytes);
  let denied = false, downloads = 0;
  const filesystem = { readdirSync: path => fs.readdirSync(path), stat: input => input.success({ stats: fs.statSync(input.path) }),
    readFile: input => input.success({ data: Uint8Array.from(fs.readFileSync(input.filePath).subarray(input.position, input.position + input.length)).buffer }),
    unlink(input) { if (denied) { input.fail({ errMsg: 'permission denied' }); return; } try { fs.unlinkSync(input.filePath); input.success(); } catch { input.fail(); } } };
  const wx = { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
    getRandomValues: input => input.success({ randomValues: randomFillSync(new Uint8Array(16)).buffer }),
    downloadFile(input) { downloads++; fs.writeFileSync(input.filePath, bytes); input.success({ statusCode: 200, filePath: input.filePath }); },
    getImageInfo: input => input.success({ width: 1, height: 1 }) };
  const media = load('timeline-media', { wx, require: name => ({ './api': { configuration: () => ({ baseUrl: 'http://127.0.0.1' }) },
    './session': { requireSession: () => ({ accessToken: 'synthetic-token' }) }, './sha256': load('sha256', {}), './privacy': {} }[name]) });
  const node = { status: 'ready', downloadPath: '/v1/timelines/root/nodes/0/image', asset: {
    sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, width: 1, height: 1 } };
  try {
    assert.equal(await media.remove(foreign), false); assert.deepEqual(fs.readFileSync(foreign), bytes);
    const path = await media.download(node); denied = true; assert.equal(await media.remove(path), false);
    await assert.rejects(media.download(node), /TIMELINE_PRIVATE_CLEANUP_FAILED/); assert.equal(downloads, 1); assert.ok(fs.existsSync(path));
    denied = false; assert.equal(await media.clearAll(), true); assert.equal(fs.existsSync(path), false);
    const next = await media.download(node); assert.equal(downloads, 2); assert.ok(fs.existsSync(next)); assert.ok(fs.existsSync(foreign));
  } finally { denied = false; await media.clearAll(); fs.rmSync(directory, { recursive: true, force: true }); }
});
test('a cold media module recovers only marked private files and rejects unreadable or oversized directories', async () => {
  for (let mode of ['ready', 'deny', 'scan-failure', 'oversized']) {
    const directory = fs.mkdtempSync(join(tmpdir(), 'timeline-cold-'));
    const owned = ['ltm-timeline-1700000000000-' + 'a'.repeat(32), 'ltm-timeline-1700000000001-' + 'b'.repeat(32)];
    const foreign = ['album.png', 'ltm-timeline-unrelated.png'];
    for (const name of [...owned, ...foreign]) fs.writeFileSync(join(directory, name), bytes);
    let nativeStarts = 0;
    const filesystem = { readdirSync(path) { if (mode === 'scan-failure') throw new Error('permission denied');
        return mode === 'oversized' ? Array(10001).fill('foreign') : fs.readdirSync(path); },
      unlink(input) { if (mode === 'deny') { input.fail(); return; } try { fs.unlinkSync(input.filePath); input.success(); } catch { input.fail(); } } };
    const media = load('timeline-media', { wx: { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
      getRandomValues(input) { nativeStarts++; input.fail({}); } }, require: name => ({ './api': {},
      './session': { requireSession: () => ({ accessToken: 'synthetic-owner-token' }) }, './sha256': load('sha256', {}), './privacy': {} }[name]) });
    const node = { status: 'ready', downloadPath: '/v1/timelines/root/nodes/0/image', asset: {
      sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, width: 1, height: 1 } };
    try {
      if (mode === 'ready') assert.equal(await media.clearAll(), true);
      else { await assert.rejects(media.download(node), /TIMELINE_PRIVATE_CLEANUP_FAILED/); assert.equal(nativeStarts, 0);
        assert.ok(owned.every(name => fs.existsSync(join(directory, name)))); mode = 'ready'; assert.equal(await media.clearAll(), true); }
      assert.ok(owned.every(name => !fs.existsSync(join(directory, name))));
      assert.ok(foreign.every(name => fs.readFileSync(join(directory, name)).equals(bytes)));
    } finally { mode = 'ready'; await media.clearAll(); fs.rmSync(directory, { recursive: true, force: true }); }
  }
});
test('new private downloads wait for the physical cold cleanup already in progress', async () => {
  const directory = fs.mkdtempSync(join(tmpdir(), 'timeline-cold-race-'));
  const orphan = join(directory, 'ltm-timeline-1700000000000-' + 'c'.repeat(32)); fs.writeFileSync(orphan, bytes);
  let release, nativeStarts = 0;
  const filesystem = { readdirSync: path => fs.readdirSync(path), unlink(input) { release = () => { fs.unlinkSync(input.filePath); input.success(); }; } };
  const media = load('timeline-media', { wx: { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
    getRandomValues(input) { nativeStarts++; input.fail({}); } }, require: name => ({ './session': { requireSession: () => ({ accessToken: 'synthetic-token' }) }, './sha256': load('sha256', {}) }[name]) });
  try {
    const cleaning = media.clearAll();
    const downloading = media.download({ status: 'ready', downloadPath: '/v1/timelines/root/nodes/0/image', asset: {
      sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, width: 1, height: 1 } });
    const rejected = assert.rejects(downloading, /TIMELINE_RANDOM_UNAVAILABLE/);
    await new Promise(resolve => setTimeout(resolve, 0)); assert.equal(nativeStarts, 0); assert.ok(fs.existsSync(orphan));
    release(); assert.equal(await cleaning, true); await rejected; assert.equal(nativeStarts, 1); assert.equal(fs.existsSync(orphan), false);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});
