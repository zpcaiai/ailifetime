import assert from 'node:assert/strict';
import test from 'node:test';
import { once } from 'node:events';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomFillSync } from 'node:crypto';
import { runInNewContext } from 'node:vm';
import { createApiServer, StaticTokenAuthenticator } from '../dist/index.js';
import { FileTimelineArtifactStore } from '../dist/timeline-artifacts.js';
import { timelineFixture, syntheticPng } from './timeline-fixtures.mjs';
const mini = new URL('../../../apps/wechat-mini/miniprogram/', import.meta.url);
function load(name, ports) { const module = { exports: {} }; runInNewContext(fs.readFileSync(new URL(name, mini), 'utf8'),
  { module, ArrayBuffer, Uint8Array, Error, ...ports }); return module.exports; }
for (const mode of ['valid', 'withdraw', 'changed', 'mutated-input', 'malformed', 'null-node', 'network', 'cancel', 'session']) {
  test('private native save reauthorizes actual HTTP/SQL after disk verification: ' + mode, async () => {
    const directory = fs.mkdtempSync(join(tmpdir(), 'save-reauthorize-'));
    const f = await timelineFixture(join(directory, 'runtime.sqlite'), { targetAges: [35], verifiedConsent: true });
    const store = new FileTimelineArtifactStore(join(directory, 'images')), bytes = syntheticPng(3);
    let server, saved = 0, metadata = 0, verified = false, current = { ...f.actor, accessToken: 'synthetic-private-save-token' };
    const signal = { cancelled: false };
    try {
      const asset = await store.put('save-asset', bytes, 'image/png'), ready = await f.readyNode(asset, 35);
      await f.runtime.applyExternalBusinessEvent(f.service, f.callback('root', 'succeeded', { schemaVersion: 'ltm.timeline-results.v1',
        sourceAssetId: 'source', planVersion: 'age-portrait-plan.v1', aiLabel: true, nodes: [ready] }));
      server = createApiServer({ runtime: f.runtime, capabilityRegistry: f.registry, timelineArtifacts: store, appEnvironment: 'test', staticDirectory: null,
        authenticator: new StaticTokenAuthenticator([{ token: current.accessToken, actorId: 'user', tenantId: 'tenant', roles: ['consumer'], allowedPurposes: ['age_transformation'] }]) });
      server.listen(0, '127.0.0.1'); await once(server, 'listening'); const base = 'http://127.0.0.1:' + server.address().port;
      const api = { configuration: () => ({ baseUrl: base }), async requestForPurpose(path, purpose, options) {
        assert.equal(purpose, 'age_transformation'); assert.equal(options.method, 'GET');
        const response = await fetch(base + path, { headers: { Authorization: 'Bearer synthetic-private-save-token', 'X-Purpose': purpose } });
        const body = await response.json();
        if (verified) {
          metadata++; if (mode === 'network') throw new Error('NETWORK_UNAVAILABLE');
          if (mode === 'cancel') signal.cancelled = true;
          if (mode === 'session') current = { ...current, actorId: 'other', accessToken: 'other-synthetic-token' };
          if (mode === 'changed' || mode === 'mutated-input') body.data.nodes[0].asset = { ...body.data.nodes[0].asset, sha256: 'a'.repeat(64) };
          if (mode === 'malformed') body.data.nodes.push(body.data.nodes[0]);
          if (mode === 'null-node') body.data.nodes[0] = null;
        }
        if (!response.ok) throw new Error(body.error.code); return body;
      } };
      const session = { requireSession: () => current, clear() { current = null; } };
      const filesystem = { readdirSync: path => fs.readdirSync(path), stat: input => input.success({ stats: fs.statSync(input.path) }),
        readFile: input => input.success({ data: Uint8Array.from(fs.readFileSync(input.filePath).subarray(input.position, input.position + input.length)).buffer }),
        unlink(input) { try { fs.unlinkSync(input.filePath); input.success(); } catch { input.fail(); } } };
      const wx = { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
        getRandomValues: input => input.success({ randomValues: randomFillSync(new Uint8Array(16)).buffer }),
        downloadFile(input) { fetch(input.url, { headers: input.header }).then(async response => {
          fs.writeFileSync(input.filePath, Buffer.from(await response.arrayBuffer())); input.success({ statusCode: response.status, filePath: input.filePath }); }).catch(input.fail); },
        getImageInfo(input) { const png = fs.readFileSync(input.src); verified = true;
          if (mode === 'mutated-input') node.asset = { ...node.asset, sha256: 'a'.repeat(64) };
          if (mode === 'withdraw') f.runtime.withdrawConsent(f.actor, { consentId: f.consent.value.id, expectedVersion: f.consent.value.version,
            reason: 'withdraw during local image verification', idempotencyKey: 'save-withdraw-after-download' });
          input.success({ width: png.readUInt32BE(16), height: png.readUInt32BE(20) }); },
        saveImageToPhotosAlbum(input) { saved++; fs.copyFileSync(input.filePath, join(directory, 'album.png')); input.success({}); } };
      const sha = load('services/sha256.js', {}), media = load('services/timeline-media.js', { wx,
        require: name => ({ './api': api, './session': session, './privacy': { async requireAuthorization() {} }, './sha256': sha }[name]) });
      const node = (await api.requestForPurpose('/v1/timelines/root', 'age_transformation', { method: 'GET' })).data.nodes[0];
      if (mode === 'valid') { await media.save(node, signal); assert.deepEqual(fs.readFileSync(join(directory, 'album.png')), bytes); assert.equal(saved, 1); }
      else { const expected = { withdraw: 'CONSENT_WITHDRAWN', changed: 'TIMELINE_SAVE_SCOPE_CHANGED', 'mutated-input': 'TIMELINE_SAVE_SCOPE_CHANGED', malformed: 'TIMELINE_SAVE_SCOPE_CHANGED',
        'null-node': 'TIMELINE_SAVE_SCOPE_CHANGED', network: 'NETWORK_UNAVAILABLE', cancel: 'MEDIA_REQUEST_CANCELLED', session: 'MEDIA_REQUEST_CANCELLED' };
        await assert.rejects(media.save(node, signal), error => error.message === expected[mode]);
        assert.equal(saved, 0); assert.equal(fs.existsSync(join(directory, 'album.png')), false); }
      assert.equal(metadata, 1); assert.deepEqual(fs.readdirSync(directory).filter(name => name.startsWith('ltm-timeline-')), []);
      await media.clearAll();
    } finally { if (server?.listening) await new Promise(resolve => server.close(resolve)); f.runtime.close(); fs.rmSync(directory, { recursive: true, force: true }); }
  });
}
