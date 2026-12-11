import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { webcrypto, randomBytes } from 'node:crypto';
import { runInNewContext } from 'node:vm';

// Real client modules, HTTP and disposable files. Backend responses and native
// dialogs are synthetic; this is not official SDK/device or acquiring evidence.
export async function nativeJourney(t, route, options = {}) {
  const directory = fs.mkdtempSync(join(tmpdir(), 'miniapp-native-journey-'));
  const app = { globalData: {} }, cache = new Map(), calls = [], entropy = [], modals = [], pages = [], errors = [];
  const server = createServer(async (req, res) => {
    try {
      const chunks = []; for await (const chunk of req) chunks.push(chunk);
      const row = { path: req.url, method: req.method, body: chunks.length ? JSON.parse(Buffer.concat(chunks)) : undefined,
        key: req.headers['idempotency-key'], authorization: req.headers.authorization, purpose: req.headers['x-purpose'] };
      calls.push(row); const result = await route(row);
      res.statusCode = result.status ?? 200; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(result.body));
    } catch (error) { errors.push(error); res.statusCode = 500; res.end(JSON.stringify({ error: { code: 'SYNTHETIC_ROUTE_FAILURE' } })); }
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const filesystem = { readdirSync: fs.readdirSync, mkdirSync: fs.mkdirSync,
    unlink(input) { fs.unlink(input.filePath, error => error ? input.fail(error) : input.success({})); } };
  const wx = { env: { USER_DATA_PATH: directory }, getFileSystemManager: () => filesystem,
    getExtConfigSync: () => ({ apiBaseUrl: `http://127.0.0.1:${server.address().port}` }),
    getAccountInfoSync: () => ({ miniProgram: { envVersion: 'develop' } }), removeStorageSync() {},
    getRandomValues(input) {
      if (ArrayBuffer.isView(input)) return webcrypto.getRandomValues(input);
      entropy.push(input); if (!options.deferEntropy) queueMicrotask(() => input.success({ randomValues: Uint8Array.from(randomBytes(input.length)).buffer }));
    },
    showModal: input => modals.push(input), navigateTo() {}, navigateBack() {}, ...options.wx,
    request(input) {
      fetch(input.url, { method: input.method, headers: input.header, ...(input.data === undefined ? {} : { body: JSON.stringify(input.data) }) })
        .then(async response => input.success({ statusCode: response.status, data: await response.json() }), error => input.fail({ errMsg: String(error) }));
    },
  };
  const root = new URL('../miniprogram/', import.meta.url);
  function load(path) {
    const url = new URL(path, root); assert.ok(url.href.startsWith(root.href));
    if (cache.has(url.href)) return cache.get(url.href).exports;
    const module = { exports: {} }; cache.set(url.href, module);
    runInNewContext(fs.readFileSync(url, 'utf8'), { module, exports: module.exports, Error, ArrayBuffer, Uint8Array, URL, setTimeout, clearTimeout,
      wx, getApp: () => app, Page: page => pages.push(page), require: name => { assert.ok(name.startsWith('.')); return load(new URL(name + '.js', url).href); } }, { filename: url.pathname });
    return module.exports;
  }
  const session = load('services/session.js');
  session.set({ actorId: 'self', tenantId: 'tenant', accessToken: 'synthetic-native-journey-token', roles: ['consumer'], purpose: 'age_transformation', expiresAt: new Date(Date.now() + 3600000).toISOString() });
  app.globalData.policy = { schemaVersion: 'ltm.visible-capability-manifest.v1', requestId: 'synthetic-journey-manifest', count: 1,
    capabilities: [{ batchId: 'B10', skill: 'sharing', operation: 'create', permission: 'sharing:create', portalId: 'consumer', mode: 'external-command', requirements: [1, 2, 3, 4, 5].map(i => `B10-R0${i}`), requiresExternalEvidence: false }],
    portals: [{ id: 'consumer', skills: ['sharing'], capabilityCount: 1 }] };
  t.after(async () => {
    for (const input of entropy) input.fail({ errMsg: 'synthetic fixture closed' });
    for (const page of pages) page.onHide?.();
    server.closeAllConnections(); await new Promise(resolve => server.close(resolve));
    fs.rmSync(directory, { recursive: true, force: true }); assert.deepEqual(errors, []);
  });
  return { app, wx, filesystem, directory, session, load, calls, entropy, modals,
    page(path) { load(`pages/${path}/index.js`); const page = pages.at(-1); page.setData = value => Object.assign(page.data, value); return page; },
    reinstall(clear = false) { const value = { ...session.requireSession() }; if (clear) session.clear(); return session.set(value); },
    release(index = 0) { const input = entropy[index]; assert.equal(input?.length, 16); const bytes = randomBytes(16); input.success({ randomValues: Uint8Array.from(bytes).buffer }); return bytes.toString('hex'); },
    async settle() { await new Promise(resolve => setImmediate(resolve)); },
  };
}
