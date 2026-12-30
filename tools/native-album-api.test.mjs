import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createNativeAlbumService } from './native-album-api.mjs';
import { FileTimelineArtifactStore } from '../services/api/dist/timeline-artifacts.js';

test('real isolated SQLite/API delivers one and21 integrity-bound test images with expiring authentication', {timeout:15000}, async context => {
  const parent = mkdtempSync(join(realpathSync(tmpdir()), 'ltm-native-album-'));
  const directory = join(parent, 'service');
  const imageDirectory = join(directory, 'images');
  const issuedAt = Date.parse('2030-01-01T00:00:00Z');
  let identityTime = issuedAt;
  const put = FileTimelineArtifactStore.prototype.put;
  let pendingWrites = 0, peakWrites = 0, completedWrites = 0;
  context.mock.method(FileTimelineArtifactStore.prototype, 'put', async function (...args) {
    if (this.directory !== imageDirectory) return put.apply(this, args);
    peakWrites = Math.max(peakWrites, ++pendingWrites);
    try {
      const asset = await put.apply(this, args);
      completedWrites++;
      return asset;
    } finally {
      pendingWrites--;
    }
  });
  let service;
  try {
    service = await createNativeAlbumService({
      directory, syntheticTestImages: true, lifetimeSeconds: 3, identityClock: () => identityTime,
    });
    assert.equal(Date.parse(service.identity.expiresAt), issuedAt + 3000);
    const address = await service.listen(0);
    const base = `http://127.0.0.1:${address.port}`;
    const headers = {authorization: `Bearer ${service.identity.accessToken}`, 'x-purpose': 'age_transformation'};
    assert.equal((await fetch(base + '/native-album/config')).status, 401);
    assert.equal((await fetch(base + '/native-album/config', {headers: {...headers, 'x-purpose': 'commerce'}})).status, 403);
    const config = await (await fetch(base + '/native-album/config', {headers})).json();
    assert.equal(config.fixtureKind, 'synthetic-album-transport-only');
    assert.equal(config.expiresAt, service.identity.expiresAt);
    assert.equal(config.commands.single, 'single-root'); assert.equal(config.commands.batch, 'root');
    assert.equal('accessToken' in config, false);
    assert.equal((await fetch(base + '/v1/session', {headers})).status, 200);
    assert.equal((await fetch(base + '/v1/commands', {method:'POST', headers})).status, 404);
    assert.equal((await fetch(base + '/v1/timelines/other', {headers})).status, 404);
    assert.equal((await fetch(base + '/v1/timelines/root', {headers: {...headers, origin:'https://foreign.invalid'}})).status, 403);
    for (const [id, count] of [['single-root', 1], ['root', 21]]) {
      const response = await fetch(`${base}/v1/timelines/${id}`, {headers});
      assert.equal(response.status, 200);
      const view = (await response.json()).data; assert.equal(view.expectedCount, count); assert.equal(view.readyCount, count);
      const digests = new Set();
      for (const node of view.nodes) {
        const image = await fetch(base + node.downloadPath, {headers}); assert.equal(image.status, 200);
        const bytes = Buffer.from(await image.arrayBuffer());
        assert.equal(bytes.length, node.asset.byteLength);
        assert.equal(createHash('sha256').update(bytes).digest('hex'), node.asset.sha256);
        digests.add(node.asset.sha256);
      }
      assert.equal(digests.size, count);
    }
    assert.equal(statSync(join(parent, 'service/identity.json')).mode & 0o077, 0);
    assert.equal(statSync(join(parent, 'service/runtime.sqlite')).size > 0, true);
    assert.equal(JSON.parse(readFileSync(join(parent, 'service/manifest.json'))).nativeAcceptance, 'NOT_RUN');
    assert.equal(completedWrites, 22);
    assert.equal(peakWrites, 4);
    assert.equal(pendingWrites, 0);
    identityTime = issuedAt + 2999;
    assert.equal((await fetch(base + '/native-album/config', {headers})).status, 200);
    identityTime = issuedAt + 3000;
    assert.equal((await fetch(base + '/native-album/config', {headers})).status, 401);
    assert.equal((await fetch(base + '/v1/timelines/root', {headers})).status, 401);
  } finally { if (service) await service.close(); rmSync(parent, {recursive:true, force:true}); }
});

test('native album startup waits for in-flight file writes before reporting a seed failure', async context => {
  const parent = mkdtempSync(join(realpathSync(tmpdir()), 'ltm-native-album-write-failure-'));
  const directory = join(parent, 'service');
  const imageDirectory = join(directory, 'images');
  const put = FileTimelineArtifactStore.prototype.put;
  const failure = Error('controlled file-store delivery failure');
  const writes = [];
  let activeWrites = 0;
  context.mock.method(FileTimelineArtifactStore.prototype, 'put', async function (id, ...args) {
    if (this.directory !== imageDirectory) return put.call(this, id, ...args);
    if (id === 'native-test-5') throw failure;
    activeWrites++;
    const write = put.call(this, id, ...args);
    writes.push(write);
    try {
      return await write;
    } finally {
      activeWrites--;
    }
  });
  try {
    const unrelatedStore = new FileTimelineArtifactStore(join(parent, 'unrelated'));
    const image = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=', 'base64');
    const [unrelated, controlled] = await Promise.allSettled([
      unrelatedStore.put('native-test-5', image, 'image/png'),
      assert.rejects(
        createNativeAlbumService({directory, syntheticTestImages:true}),
        error => error === failure,
      ),
    ]);
    assert.equal(controlled.status, 'fulfilled');
    assert.equal(unrelated.status, 'fulfilled');
    assert.deepEqual(await unrelatedStore.read(unrelated.value), image);
    assert.equal(writes.length, 3);
    assert.equal(activeWrites, 0);
  } finally {
    await Promise.allSettled(writes);
    rmSync(parent,{recursive:true,force:true});
  }
});

test('service requires explicit synthetic-image scope and a new isolated directory', async () => {
  const parent = mkdtempSync(join(tmpdir(), 'ltm-native-scope-'));
  try {
    await assert.rejects(createNativeAlbumService({directory: join(parent, 'none')}), /EXPLICIT_SYNTHETIC_TEST_IMAGES_REQUIRED/);
    await assert.rejects(createNativeAlbumService({directory: parent, syntheticTestImages:true}), /OUTPUT_MUST_NOT_EXIST/);
    await assert.rejects(createNativeAlbumService({directory: 'relative', syntheticTestImages:true}), /ABSOLUTE_OUTPUT_REQUIRED/);
  } finally { rmSync(parent, {recursive:true, force:true}); }
});
