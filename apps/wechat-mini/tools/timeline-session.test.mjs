import assert from 'node:assert/strict';
import test from 'node:test';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createHash, randomFillSync } from 'node:crypto';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import { nativeJourney } from './native-journey-harness.mjs';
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
  const installed = { accessToken: 'synthetic-token' };
  const media = load('timeline-media', { wx, require: name => ({ './api': { configuration: () => ({ baseUrl: 'http://127.0.0.1' }) },
    './session': { requireSession: () => installed }, './sha256': load('sha256', {}), './privacy': {} }[name]) });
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
    const installed = { accessToken: 'synthetic-owner-token' };
    const filesystem = { readdirSync(path) { if (mode === 'scan-failure') throw new Error('permission denied');
        return mode === 'oversized' ? Array(10001).fill('foreign') : fs.readdirSync(path); },
      unlink(input) { if (mode === 'deny') { input.fail(); return; } try { fs.unlinkSync(input.filePath); input.success(); } catch { input.fail(); } } };
    const media = load('timeline-media', { wx: { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
      getRandomValues(input) { nativeStarts++; input.fail({}); } }, require: name => ({ './api': {},
      './session': { requireSession: () => installed }, './sha256': load('sha256', {}), './privacy': {} }[name]) });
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
  const installed = { accessToken: 'synthetic-token' };
  const filesystem = { readdirSync: path => fs.readdirSync(path), unlink(input) { release = () => { fs.unlinkSync(input.filePath); input.success(); }; } };
  const media = load('timeline-media', { wx: { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
    getRandomValues(input) { nativeStarts++; input.fail({}); } }, require: name => ({ './session': { requireSession: () => installed }, './sha256': load('sha256', {}) }[name]) });
  try {
    const cleaning = media.clearAll();
    const downloading = media.download({ status: 'ready', downloadPath: '/v1/timelines/root/nodes/0/image', asset: {
      sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, width: 1, height: 1 } });
    const rejected = assert.rejects(downloading, /TIMELINE_RANDOM_UNAVAILABLE/);
    await new Promise(resolve => setTimeout(resolve, 0)); assert.equal(nativeStarts, 0); assert.ok(fs.existsSync(orphan));
    release(); assert.equal(await cleaning, true); await rejected; assert.equal(nativeStarts, 1); assert.equal(fs.existsSync(orphan), false);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

// The actual session/API/media modules run with real HTTP, SHA-256 and temporary
// image files. Native callbacks and the backend DTO are synthetic ports only.
async function continuityFixture(t, held) {
  let enter, release, released = false;
  const entered = new Promise(resolve => { enter = resolve; });
  const pause = (stage, action) => {
    if (stage !== held || released) { action(); return; }
    assert.equal(release, undefined, 'one owned callback per hold');
    release = action; enter();
  };
  const node = { status: 'ready', commandId: 'root', targetAge: 0, downloadPath: '/v1/timelines/root/nodes/0/image', asset: {
    id: 'synthetic-image', mimeType: 'image/png', sha256: createHash('sha256').update(bytes).digest('hex'), byteLength: bytes.length, width: 1, height: 1 } };
  const state = { mediaAvailable: true, reconciliationState: 'clear', imageStatus: 200, nodes: [node] };
  const f = await nativeJourney(t, row => {
    assert.equal(row.path, '/v1/timelines/root'); assert.equal(row.method, 'GET');
    return { body: { data: { commandId: 'root', mediaAvailable: state.mediaAvailable, reconciliationState: state.reconciliationState,
      expectedCount: state.nodes.length, nodes: state.nodes } } };
  });
  const downloads = [], album = join(f.directory, 'synthetic-album'); fs.mkdirSync(album);
  const server = createServer((req, res) => {
    downloads.push({ path: req.url, token: req.headers.authorization, purpose: req.headers['x-purpose'] });
    res.writeHead(state.imageStatus, { 'Content-Type': 'image/png' }); res.end(bytes);
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); });
  const imageOrigin = 'http://127.0.0.1:' + server.address().port;
  Object.assign(f.filesystem, {
    stat(input) { const stats = fs.statSync(input.path); pause('stat', () => input.success({ stats })); },
    readFile(input) {
      const part = fs.readFileSync(input.filePath).subarray(input.position, input.position + input.length);
      pause('read', () => input.success({ data: Uint8Array.from(part).buffer }));
    },
    unlink(input) { pause('cleanup', () => fs.unlink(input.filePath, error => error ? input.fail(error) : input.success({}))); },
  });
  Object.assign(f.wx, {
    getRandomValues(input) { pause('entropy', () => input.success({ randomValues: randomFillSync(new Uint8Array(input.length)).buffer })); },
    downloadFile(input) {
      fetch(imageOrigin + new URL(input.url).pathname, { headers: input.header }).then(async response => {
        const downloaded = Buffer.from(await response.arrayBuffer());
        const write = (failed = false) => {
          fs.writeFileSync(input.filePath, downloaded);
          if (failed) input.fail(new Error('synthetic native write failure'));
          else pause('download', () => input.success({ statusCode: response.status, filePath: input.filePath }));
        };
        if (held === 'before-failed-write' && !released) pause('before-failed-write', () => write(true));
        else pause('before-write', write);
      }).catch(input.fail);
    },
    getImageInfo(input) {
      const png = fs.readFileSync(input.src); assert.deepEqual(png.subarray(0, 8), bytes.subarray(0, 8));
      pause('info', () => input.success({ width: png.readUInt32BE(16), height: png.readUInt32BE(20) }));
    },
    requirePrivacyAuthorize(input) { pause('privacy', () => input.success({})); },
    saveImageToPhotosAlbum(input) { fs.copyFileSync(input.filePath, join(album, 'saved.png')); pause('album', () => input.success({})); },
    openSetting(input) { pause('settings', () => input.success({ authSetting: { 'scope.writePhotosAlbum': true } })); },
  });
  const media = f.load('services/timeline-media.js');
  return { ...f, media, node, state, downloads, album, entered, release() { assert.equal(typeof release, 'function'); released = true; release(); },
    ownedFiles: () => fs.readdirSync(f.directory).filter(name => name.startsWith('ltm-timeline-')) };
}

async function openLibrary(f) {
  const page = f.page('library');
  await page.openTimeline({ currentTarget: { dataset: { id: 'root' } } });
  return page;
}

test('library selects another ready age by replacing the physical preview', async t => {
  const f = await continuityFixture(t, 'unused');
  const selected = { ...f.node, targetAge: 25, downloadPath: '/v1/timelines/root/nodes/25/image' };
  f.state.nodes.push(selected);
  const page = await openLibrary(f), old = page.data.previewPath;
  assert.deepEqual(fs.readFileSync(old), bytes);
  await page.selectAge({ currentTarget: { dataset: { age: 25 } } });
  assert.equal(page.data.selectedAge, 25);
  assert.equal(fs.existsSync(old), false);
  assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, selected.downloadPath]);
  assert.deepEqual(fs.readFileSync(page.data.previewPath), bytes);
});

test('library retries an empty preview after a native HTTP failure and reuses the recovered file', async t => {
  const f = await continuityFixture(t, 'unused');
  f.state.imageStatus = 503;
  const page = await openLibrary(f);
  assert.equal(page.data.previewPath, '');
  assert.deepEqual(f.ownedFiles(), []);
  f.state.imageStatus = 200;
  await page.refreshTimeline();
  const recovered = page.data.previewPath;
  assert.equal(f.downloads.length, 2);
  assert.deepEqual(fs.readFileSync(recovered), bytes);
  await page.refreshTimeline();
  assert.equal(page.data.previewPath, recovered);
  assert.equal(f.downloads.length, 2);
});

test('library clears a cached original when storage is unavailable and downloads again after recovery', async t => {
  const f = await continuityFixture(t, 'unused');
  const page = await openLibrary(f), old = page.data.previewPath;
  assert.deepEqual(fs.readFileSync(old), bytes);
  f.state.mediaAvailable = false;
  f.state.nodes = [{ ...f.node, downloadPath: null }];
  await page.refreshTimeline();
  assert.equal(page.data.previewPath, '');
  assert.equal(fs.existsSync(old), false);
  assert.equal(f.downloads.length, 1);
  f.state.mediaAvailable = true;
  f.state.nodes = [f.node];
  await page.refreshTimeline();
  assert.equal(f.downloads.length, 2);
  assert.deepEqual(fs.readFileSync(page.data.previewPath), bytes);
});

test('library drops the cached preview while delivery awaits reconciliation', async t => {
  const f = await continuityFixture(t, 'unused');
  const page = await openLibrary(f), old = page.data.previewPath;
  assert.deepEqual(fs.readFileSync(old), bytes);
  f.state.reconciliationState = 'reconciliation_required';
  await page.refreshTimeline();
  assert.equal(page.data.previewPath, '');
  assert.equal(fs.existsSync(old), false);
  assert.equal(f.downloads.length, 1);
});

function trackLibrarySaves(f) {
  const observed = { privacy: 0, album: 0 };
  const { requirePrivacyAuthorize, saveImageToPhotosAlbum } = f.wx;
  f.wx.requirePrivacyAuthorize = input => { observed.privacy++; requirePrivacyAuthorize(input); };
  f.wx.saveImageToPhotosAlbum = input => { observed.album++; saveImageToPhotosAlbum(input); };
  return observed;
}

for (const blockage of [{ mediaAvailable: false }, { reconciliationState: 'reconciliation_required' }]) {
  test(`library blocks original saves for ${Object.keys(blockage)[0]} and resumes after refresh`, async t => {
    const f = await continuityFixture(t, 'unused');
    const second = { ...f.node, targetAge: 25, downloadPath: '/v1/timelines/root/nodes/25/image' };
    f.state.nodes.push(second);
    Object.assign(f.state, blockage);
    const observed = trackLibrarySaves(f);
    const page = await openLibrary(f);
    await page.saveOriginal();
    await page.saveAll();
    assert.deepEqual(observed, { privacy: 0, album: 0 });
    assert.equal(f.downloads.length, 0);
    assert.equal(f.calls.length, 1);
    assert.equal(page.data.selectedNode.downloadPath, null);
    assert.equal(page.data.batchTotal, 0);
    assert.deepEqual(f.ownedFiles(), []);

    Object.assign(f.state, { mediaAvailable: true, reconciliationState: 'clear' });
    await page.refreshTimeline();
    assert.equal(page.data.selectedNode.downloadPath, f.node.downloadPath);
    assert.equal(page.data.batchTotal, 2);
    await page.saveAll();
    assert.deepEqual(observed, { privacy: 2, album: 2 });
    assert.equal(page.data.batchSaved, 2);
    assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, f.node.downloadPath, second.downloadPath]);
    assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
    assert.deepEqual(f.ownedFiles(), [page.data.previewPath.split('/').at(-1)]);
  });
}

test('library leaves the valid age saveable when another node has a mismatched original path', async t => {
  const f = await continuityFixture(t, 'unused');
  const otherAge = { ...f.node, targetAge: 25, downloadPath: '/v1/timelines/root/nodes/25/image' };
  f.state.nodes = [{ ...f.node, downloadPath: otherAge.downloadPath }, otherAge];
  const observed = trackLibrarySaves(f);
  const page = await openLibrary(f);
  await page.saveOriginal();
  assert.deepEqual(observed, { privacy: 0, album: 0 });
  assert.equal(f.downloads.length, 0);
  assert.equal(page.data.selectedNode.downloadPath, null);
  assert.equal(page.data.batchTotal, 1);
  await page.saveAll();
  assert.deepEqual(observed, { privacy: 1, album: 1 });
  assert.deepEqual(f.downloads.map(row => row.path), [otherAge.downloadPath]);
  assert.equal(page.data.batchSaved, 1);
  assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
  assert.deepEqual(f.ownedFiles(), []);
});

function addBatchAge(f) {
  const second = { ...f.node, targetAge: 25, downloadPath: '/v1/timelines/root/nodes/25/image' };
  f.state.nodes.push(second);
  return second;
}

test('library batch skips an original confirmed after the user stops the batch', async t => {
  const f = await continuityFixture(t, 'album'), second = addBatchAge(f);
  const observed = trackLibrarySaves(f);
  const page = await openLibrary(f);
  const saving = page.saveAll();
  await f.entered;
  page.cancelBatch();
  f.release();
  await saving;
  assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
  assert.equal(page.data.batchSaved, 1);
  assert.equal(observed.album, 1);
  await page.saveAll();
  assert.equal(page.data.batchSaved, 2);
  assert.equal(observed.album, 2);
  assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, f.node.downloadPath, second.downloadPath]);
});

test('library batch preserves a confirmed write through private cleanup failure', async t => {
  const f = await continuityFixture(t, 'unused'), second = addBatchAge(f);
  const page = await openLibrary(f);
  const unlink = f.filesystem.unlink, save = f.wx.saveImageToPhotosAlbum;
  let firstSavePath;
  f.wx.saveImageToPhotosAlbum = input => { firstSavePath ??= input.filePath; save(input); };
  const observed = trackLibrarySaves(f);
  f.filesystem.unlink = input => input.filePath === firstSavePath ? input.fail() : unlink(input);
  await page.saveAll();
  assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
  assert.ok(fs.existsSync(firstSavePath));
  assert.equal(page.data.batchSaved, 1);
  assert.equal(observed.album, 1);
  f.filesystem.unlink = unlink;
  await page.saveAll();
  assert.equal(page.data.batchSaved, 2);
  assert.equal(observed.album, 2);
  assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, f.node.downloadPath, second.downloadPath]);
  assert.deepEqual(f.ownedFiles(), []);
});

test('library batch refuses to carry a confirmed receipt across session replacement during cleanup', async t => {
  const f = await continuityFixture(t, 'unused');
  addBatchAge(f);
  const page = await openLibrary(f);
  const unlink = f.filesystem.unlink, save = f.wx.saveImageToPhotosAlbum;
  let firstSavePath, release, markCleanup;
  const cleanupStarted = new Promise(resolve => { markCleanup = resolve; });
  f.wx.saveImageToPhotosAlbum = input => { firstSavePath ??= input.filePath; save(input); };
  const observed = trackLibrarySaves(f);
  f.filesystem.unlink = input => {
    if (input.filePath === firstSavePath && !release) { release = () => unlink(input); markCleanup(); }
    else unlink(input);
  };
  const saving = page.saveAll();
  await cleanupStarted;
  const installed = f.reinstall(true);
  release();
  await saving;
  assert.equal(f.session.requireSession(), installed);
  assert.equal(observed.album, 1);
  assert.equal(page.data.batchSaved, 0);
  assert.equal(page.data.delivery, null);
  assert.deepEqual(f.ownedFiles(), []);
});

test('library batch retries the original if the platform rejects the album write', async t => {
  const f = await continuityFixture(t, 'unused'), second = addBatchAge(f);
  const page = await openLibrary(f), save = f.wx.saveImageToPhotosAlbum;
  f.wx.saveImageToPhotosAlbum = input => input.fail({ errMsg: 'native album save failed' });
  await page.saveAll();
  assert.equal(page.data.batchSaved, 0);
  assert.equal(fs.existsSync(join(f.album, 'saved.png')), false);
  f.wx.saveImageToPhotosAlbum = save;
  const observed = trackLibrarySaves(f);
  await page.saveAll();
  assert.equal(page.data.batchSaved, 2);
  assert.equal(observed.album, 2);
  assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, f.node.downloadPath, f.node.downloadPath, second.downloadPath]);
});

function jobFor(f) {
  const page = f.page('job');
  page.setData({ commandId: 'root' });
  return page;
}

for (const interruption of ['stopping', 'hiding', 'cleanup failure']) {
  test(`job batch resumes without duplicating the first confirmed photo after ${interruption}`, async t => {
    const failCleanup = interruption === 'cleanup failure';
    const f = await continuityFixture(t, failCleanup ? 'unused' : 'album');
    const second = addBatchAge(f);
    const page = jobFor(f);
    const unlink = f.filesystem.unlink, save = f.wx.saveImageToPhotosAlbum;
    let firstSavePath;
    f.wx.saveImageToPhotosAlbum = input => { firstSavePath ??= input.filePath; save(input); };
    const observed = trackLibrarySaves(f);
    if (failCleanup) f.filesystem.unlink = input => input.filePath === firstSavePath ? input.fail() : unlink(input);

    const saving = page.saveAll();
    if (!failCleanup) {
      await f.entered;
      if (interruption === 'hiding') { page.onHide(); page.onShow(); }
      else page.cancelSave();
      f.release();
    }
    await saving;
    assert.equal(observed.album, 1);
    assert.equal(page.data.savedCount, interruption === 'hiding' ? 0 : 1);
    assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
    assert.equal(fs.existsSync(firstSavePath), failCleanup);
    f.filesystem.unlink = unlink;
    await page.saveAll();
    assert.equal(page.data.savedCount, 2);
    assert.equal(observed.album, 2);
    assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, second.downloadPath]);
    assert.deepEqual(f.ownedFiles(), []);
  });
}

test('job batch resumes without duplicating an album write acknowledged after app cleanup', async t => {
  const f = await continuityFixture(t, 'album');
  const second = addBatchAge(f);
  const page = jobFor(f);
  const observed = trackLibrarySaves(f);
  const saving = page.saveAll();
  await f.entered;

  page.onHide();
  assert.equal(await f.media.clearAll(), true);
  assert.deepEqual(f.ownedFiles(), []);
  assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
  page.onShow();
  f.release();
  await saving;

  assert.equal(observed.album, 1);
  assert.equal(page.data.savedCount, 0);
  await page.saveAll();
  assert.equal(page.data.savedCount, 2);
  assert.equal(observed.album, 2);
  assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, second.downloadPath]);
  assert.deepEqual(f.ownedFiles(), []);
});

test('private media never confirms an old album write to a reinstalled login after app cleanup', async t => {
  const f = await continuityFixture(t, 'album');
  let receipts = 0;
  const saving = f.media.save(f.node, { cancelled: false }, () => { receipts++; });
  const cancelled = assert.rejects(saving, { message: 'MEDIA_REQUEST_CANCELLED' });
  await f.entered;

  assert.equal(await f.media.clearAll(), true);
  const oldSession = f.session.requireSession();
  const installed = f.reinstall(true);
  assert.notEqual(installed, oldSession);
  assert.deepEqual(installed, oldSession);
  f.release();
  await cancelled;

  assert.equal(receipts, 0);
  assert.equal(f.session.requireSession(), installed);
  assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
  assert.deepEqual(f.ownedFiles(), []);
});

test('job batch clears the old receipt when an identical session is reinstalled during cleanup', async t => {
  const f = await continuityFixture(t, 'unused');
  addBatchAge(f);
  const page = jobFor(f);
  const unlink = f.filesystem.unlink;
  let release, markCleanup;
  const cleanup = new Promise(resolve => { markCleanup = resolve; });
  f.filesystem.unlink = input => {
    if (release) unlink(input);
    else { release = () => unlink(input); markCleanup(); }
  };
  const observed = trackLibrarySaves(f);
  const saving = page.saveAll();
  await cleanup;
  const oldSession = f.session.requireSession(), installed = f.reinstall(true);
  assert.notEqual(oldSession, installed);
  assert.deepEqual(oldSession, installed);
  release();
  await saving;
  assert.equal(f.session.requireSession(), installed);
  assert.equal(observed.album, 1);
  assert.equal(page.data.savedCount, 0);
  assert.equal(page.data.commandId, '');
  assert.equal(page.savedState, null);
  assert.deepEqual(f.ownedFiles(), []);
});

test('job batch retries an original without a native album confirmation', async t => {
  const f = await continuityFixture(t, 'unused'), second = addBatchAge(f);
  const page = jobFor(f);
  const save = f.wx.saveImageToPhotosAlbum;
  f.wx.saveImageToPhotosAlbum = input => input.fail({ errMsg: 'native album save failed' });
  await page.saveAll();
  assert.equal(page.data.savedCount, 0);
  assert.equal(fs.existsSync(join(f.album, 'saved.png')), false);
  f.wx.saveImageToPhotosAlbum = save;
  const observed = trackLibrarySaves(f);
  await page.saveAll();
  assert.equal(page.data.savedCount, 2);
  assert.equal(observed.album, 2);
  assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath, f.node.downloadPath, second.downloadPath]);
});

for (const stage of ['entropy', 'download', 'stat', 'read', 'info', 'privacy', 'album', 'settings']) {
  test(`private media cancels the old installed session at ${stage} even when replacement claims match`, async t => {
    const f = await continuityFixture(t, stage), old = f.session.requireSession();
    const operation = stage === 'settings' ? f.media.openAlbumSettings()
      : ['privacy', 'album'].includes(stage) ? f.media.save(f.node) : f.media.download(f.node);
    const rejected = assert.rejects(operation, /MEDIA_REQUEST_CANCELLED/);
    await f.entered;
    const installed = f.reinstall(true); assert.notEqual(installed, old); assert.deepEqual(installed, old);
    f.release(); await rejected;
    assert.equal(f.session.requireSession(), installed); assert.deepEqual(f.ownedFiles(), []);
    assert.equal(f.downloads.length, ['entropy', 'privacy', 'settings'].includes(stage) ? 0 : 1);
    assert.equal(f.calls.length, stage === 'album' ? 1 : 0);
    assert.equal(fs.existsSync(join(f.album, 'saved.png')), stage === 'album');
    // Album I/O was already dispatched before that callback. Cancellation
    // reports the stale result; it cannot claim to roll back an OS write.
    if (stage === 'album') assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes);
  });
}

test('a download queued behind cold cleanup retains its requesting installed session', async t => {
  const f = await continuityFixture(t, 'cleanup');
  const orphan = join(f.directory, 'ltm-timeline-1700000000000-' + 'd'.repeat(32)); fs.writeFileSync(orphan, bytes);
  const cleaning = f.media.clearAll(); await f.entered;
  const operation = f.media.download(f.node), rejected = assert.rejects(operation, /MEDIA_REQUEST_CANCELLED/);
  const installed = f.reinstall(true); f.release(); assert.equal(await cleaning, true); await rejected;
  assert.equal(f.session.requireSession(), installed); assert.equal(f.downloads.length, 0); assert.deepEqual(f.ownedFiles(), []);
});

for (const stage of ['before-write', 'before-failed-write']) {
  test(`cleanup keeps ownership until the native writer settles at ${stage}`, async t => {
    const f = await continuityFixture(t, stage);
    const foreign = join(f.directory, 'foreign.png'); fs.writeFileSync(foreign, bytes);
    const operation = f.media.download(f.node);
    const rejected = assert.rejects(operation, stage === 'before-write' ? /MEDIA_REQUEST_CANCELLED/ : /synthetic native write failure/);
    await f.entered;
    const clearedWhileWriting = await f.media.clearAll();
    const blocked = clearedWhileWriting ? null : assert.rejects(f.media.download(f.node), /TIMELINE_PRIVATE_CLEANUP_FAILED/);
    if (blocked) await blocked;
    f.release(); await rejected;
    assert.deepEqual(f.ownedFiles(), [], 'the late native write must be physically removed');
    assert.equal(clearedWhileWriting, false);
    assert.equal(f.downloads.length, 1);
    assert.deepEqual(fs.readFileSync(foreign), bytes);
    assert.equal(await f.media.clearAll(), true);
    const next = await f.media.download(f.node);
    assert.deepEqual(fs.readFileSync(next), bytes);
    assert.equal(await f.media.remove(next), true);
  });
}

test('a second lifecycle cleanup fences queued work without duplicating the pending unlink', async t => {
  const f = await continuityFixture(t, 'cleanup');
  const orphan = join(f.directory, 'ltm-timeline-1700000000000-' + 'a'.repeat(32)); fs.writeFileSync(orphan, bytes);
  const first = f.media.clearAll(); await f.entered;
  const operation = f.media.download(f.node), rejected = assert.rejects(operation, /MEDIA_REQUEST_CANCELLED/);
  const second = f.media.clearAll();
  f.release();
  assert.deepEqual(await Promise.all([first, second]), [true, true]);
  await rejected;
  assert.equal(f.downloads.length, 0); assert.deepEqual(f.ownedFiles(), []);
  const next = await f.media.download(f.node);
  assert.deepEqual(fs.readFileSync(next), bytes);
  assert.equal(await f.media.remove(next), true);
});

for (const stage of ['entropy', 'cleanup']) {
  test(`private download snapshots the path and nested descriptor before ${stage} waiting`, async t => {
    const f = await continuityFixture(t, stage); let cleaning;
    if (stage === 'cleanup') {
      fs.writeFileSync(join(f.directory, 'ltm-timeline-1700000000000-' + 'e'.repeat(32)), bytes);
      cleaning = f.media.clearAll(); await f.entered;
    }
    const selected = { ...f.node, asset: { ...f.node.asset } }, operation = f.media.download(selected);
    if (stage === 'entropy') await f.entered;
    selected.status = 'missing'; selected.downloadPath = '/v1/timelines/replaced/nodes/9/image';
    selected.asset.sha256 = '0'.repeat(64); selected.asset.byteLength = 1; selected.asset.width = 9;
    f.release(); if (cleaning) assert.equal(await cleaning, true);
    const path = await operation;
    assert.deepEqual(fs.readFileSync(path), bytes);
    assert.deepEqual(f.downloads.map(row => row.path), [f.node.downloadPath]);
    assert.equal(f.downloads[0].purpose, 'age_transformation');
    assert.equal(f.downloads[0].token, 'Bearer ' + f.session.requireSession().accessToken);
    assert.equal(await f.media.remove(path), true); assert.deepEqual(f.ownedFiles(), []);
  });
}

test('a private download performs owned cold cleanup before writing its selected image', async t => {
  const f = await continuityFixture(t, 'unused');
  const orphan = join(f.directory, 'ltm-timeline-1700000000000-' + 'f'.repeat(32)); fs.writeFileSync(orphan, bytes);
  const path = await f.media.download(f.node);
  assert.equal(fs.existsSync(orphan), false); assert.deepEqual(fs.readFileSync(path), bytes);
  assert.equal(f.downloads.length, 1); assert.equal(await f.media.remove(path), true); assert.deepEqual(f.ownedFiles(), []);
});

test('internally initiated cleanup cannot rebind a download to a replacement session', async t => {
  const f = await continuityFixture(t, 'cleanup');
  fs.writeFileSync(join(f.directory, 'ltm-timeline-1700000000000-' + 'a'.repeat(32)), bytes);
  const operation = f.media.download(f.node), rejected = assert.rejects(operation, /MEDIA_REQUEST_CANCELLED/);
  await f.entered; const installed = f.reinstall(true); f.release(); await rejected;
  assert.equal(f.session.requireSession(), installed); assert.equal(f.downloads.length, 0); assert.deepEqual(f.ownedFiles(), []);
});

test('unconfirmed native cleanup retains the real orphan and blocks all new HTTP writes', async t => {
  const f = await continuityFixture(t, 'unused');
  const orphan = join(f.directory, 'ltm-timeline-1700000000000-' + 'b'.repeat(32)); fs.writeFileSync(orphan, bytes);
  const originalUnlink = f.filesystem.unlink;
  f.filesystem.unlink = input => fs.unlink(input.filePath + '/missing', error => { assert.ok(error); input.fail(error); });
  await assert.rejects(f.media.download(f.node), /TIMELINE_PRIVATE_CLEANUP_FAILED/);
  assert.equal(f.downloads.length, 0); assert.deepEqual(fs.readFileSync(orphan), bytes);
  f.filesystem.unlink = originalUnlink; assert.equal(await f.media.clearAll(), true); assert.deepEqual(f.ownedFiles(), []);
});

test('album cancellation after OS dispatch rejects completion and clears only the private original', async t => {
  const f = await continuityFixture(t, 'album'), signal = { cancelled: false };
  const operation = f.media.save(f.node, signal), rejected = assert.rejects(operation, /MEDIA_REQUEST_CANCELLED/);
  await f.entered; signal.cancelled = true; f.release(); await rejected;
  assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes); assert.deepEqual(f.ownedFiles(), []);
  assert.equal(f.calls.length, 1); assert.equal(f.downloads.length, 1);
});

test('the first authorized album save recovers cold private files and reads back the actual saved PNG', async t => {
  const f = await continuityFixture(t, 'unused');
  const orphan = join(f.directory, 'ltm-timeline-1700000000000-' + 'c'.repeat(32)); fs.writeFileSync(orphan, bytes);
  const installed = f.session.requireSession();
  await f.media.save(f.node);
  assert.equal(f.session.requireSession(), installed); assert.equal(fs.existsSync(orphan), false);
  assert.deepEqual(fs.readFileSync(join(f.album, 'saved.png')), bytes); assert.deepEqual(f.ownedFiles(), []);
  assert.equal(f.downloads.length, 1); assert.equal(f.calls.length, 1);
});

test('cold album recovery refuses a replacement owner without starting download or album I/O', async t => {
  const f = await continuityFixture(t, 'cleanup');
  fs.writeFileSync(join(f.directory, 'ltm-timeline-1700000000000-' + 'd'.repeat(32)), bytes);
  const operation = f.media.save(f.node), rejected = assert.rejects(operation, /MEDIA_REQUEST_CANCELLED/);
  await f.entered; const installed = f.reinstall(true); f.release(); await rejected;
  assert.equal(f.session.requireSession(), installed); assert.equal(f.downloads.length, 0); assert.equal(f.calls.length, 0);
  assert.equal(fs.existsSync(join(f.album, 'saved.png')), false); assert.deepEqual(f.ownedFiles(), []);
});

test('privacy denial precedes cold save recovery and any native download or album action', async t => {
  const f = await continuityFixture(t, 'unused');
  const orphan = join(f.directory, 'ltm-timeline-1700000000000-' + 'e'.repeat(32)); fs.writeFileSync(orphan, bytes);
  f.wx.requirePrivacyAuthorize = input => input.fail({ errMsg: 'synthetic explicit privacy denial' });
  await assert.rejects(f.media.save(f.node), /PRIVACY_AUTHORIZATION_DENIED/);
  assert.deepEqual(fs.readFileSync(orphan), bytes); assert.equal(f.downloads.length, 0); assert.equal(f.calls.length, 0);
  assert.equal(fs.existsSync(join(f.album, 'saved.png')), false); assert.equal(await f.media.clearAll(), true);
});
