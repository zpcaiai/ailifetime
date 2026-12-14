import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { runRelease } from './upload.mjs';
import { configureApi } from '../tools/configure-api.mjs';

const material = 'synthetic-signing-key-material-'.repeat(12);

function fixture(t) {
  const base = mkdtempSync(join(tmpdir(), 'release-key-'));
  const root = join(base, 'project');
  t.after(() => rmSync(base, { recursive: true, force: true }));
  mkdirSync(join(root, 'miniprogram'), { recursive: true });
  writeFileSync(join(root, 'package.json'), '{"type":"module"}');
  writeFileSync(join(root, '.gitignore'), 'node_modules/\n');
  writeFileSync(join(root, 'project.config.json'), JSON.stringify({
    appid: 'wx0123456789abcdef', compileType: 'miniprogram', miniprogramRoot: 'miniprogram/',
    setting: { urlCheck: true }, __usePrivacyCheck__: true,
  }));
  configureApi({ project: root, apiBaseUrl: 'https://api.product.cn' });
  const git = args => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', timeout: 10_000 }).trim();
  git(['init', '--quiet']);
  git(['add', '.']);
  git(['-c', 'user.name=Synthetic Release Test', '-c', 'user.email=synthetic@example.invalid', 'commit', '--quiet', '-m', 'synthetic signing boundary']);
  const key = join(base, 'private.key');
  writeFileSync(key, material, { mode: 0o600 });
  chmodSync(key, 0o600);
  const env = {
    LTM_WECHAT_APP_ID: 'wx0123456789abcdef', LTM_WECHAT_PRIVATE_KEY_PATH: key,
    LTM_WECHAT_VERSION: '2.0.0', LTM_WECHAT_RELEASE_DESCRIPTION: 'synthetic signing file boundary',
  };
  return { base, root, key, env, git };
}

function mutate(f, kind) {
  if (kind === 'permissions') chmodSync(f.key, 0o644);
  if (kind === 'content') writeFileSync(f.key, material.replaceAll('synthetic', 'SYNTHETIC'));
  if (kind === 'replacement') {
    const replacement = join(f.base, 'replacement.key');
    writeFileSync(replacement, material, { mode: 0o600 });
    renameSync(replacement, f.key);
  }
  if (kind === 'symlink') {
    const target = join(f.base, 'target.key');
    writeFileSync(target, material, { mode: 0o600 });
    unlinkSync(f.key);
    symlinkSync(target, f.key);
  }
  if (kind === 'removed') unlinkSync(f.key);
}

function provider(f, phase, kind) {
  const calls = { project: 0, operation: 0 };
  class Project {
    constructor(config) {
      calls.project++;
      this.config = config;
      if (phase === 'constructor') mutate(f, kind);
    }
  }
  const operate = async () => {
    calls.operation++;
    if (phase === 'operation') mutate(f, kind);
  };
  return { calls, ci: { Project, preview: operate, upload: operate } };
}

const healthy = async (_url, request) => {
  const requestId = request.headers['x-request-id'] ?? 'fixture-ready';
  return new Response(JSON.stringify({ ready: true, requestId }), {
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-request-id': requestId },
  });
};
for (const kind of ['permissions', 'content', 'replacement', 'symlink', 'removed']) {
  test(`preview blocks signing ${kind} observed after readiness before Project`, async t => {
    const f = fixture(t), p = provider(f);
    await assert.rejects(runRelease('preview', f.env, {
      projectRoot: f.root, ci: p.ci, fetch: async (...args) => { mutate(f, kind); return healthy(...args); },
    }), { message: 'RELEASE_PRIVATE_KEY_CHANGED' });
    assert.deepEqual(p.calls, { project: 0, operation: 0 });
  });
  for (const mode of ['preview', 'upload']) {
    test(`${mode} blocks signing ${kind} observed after Project before dispatch`, async t => {
      const f = fixture(t), p = provider(f, 'constructor', kind);
      await assert.rejects(runRelease(mode, f.env, { projectRoot: f.root, ci: p.ci, fetch: healthy }),
        { message: 'RELEASE_PRIVATE_KEY_CHANGED' });
      assert.deepEqual(p.calls, { project: 1, operation: 0 });
    });
  }
}

test('SDK acquisition cannot replace signing content before Project', async t => {
  const f = fixture(t), p = provider(f);
  const dependencies = { projectRoot: f.root, get ci() { mutate(f, 'content'); return p.ci; } };
  await assert.rejects(runRelease('upload', f.env, dependencies), { message: 'RELEASE_PRIVATE_KEY_CHANGED' });
  assert.deepEqual(p.calls, { project: 0, operation: 0 });
});

for (const mode of ['preview', 'upload']) {
  for (const kind of ['content', 'permissions']) {
    test(`${mode} returned after signing ${kind} drift requires reconciliation without key disclosure`, async t => {
      const f = fixture(t), p = provider(f, 'operation', kind);
      await assert.rejects(runRelease(mode, f.env, { projectRoot: f.root, ci: p.ci, fetch: healthy }), error => {
        assert.equal(error.code, 'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');
        assert.equal(error.requiresReconciliation, true);
        assert.equal(error.providerOperation, mode + '_returned_unverified');
        assert.equal(error.commit, f.git(['rev-parse', 'HEAD']));
        assert.equal(JSON.stringify(error).includes(material), false);
        assert.equal(JSON.stringify(error).includes(f.key), false);
        return true;
      });
      assert.equal(p.calls.operation, 1);
    });
  }
  test(`stable signing file preserves ${mode} receipt v1 without exporting its identity`, async t => {
    const f = fixture(t), p = provider(f);
    const receipt = await runRelease(mode, f.env, { projectRoot: f.root, ci: p.ci, fetch: healthy });
    assert.equal(receipt.schemaVersion, 'ltm.wechat.provider-operation.v1');
    assert.equal(receipt.providerOperation, mode + '_completed');
    assert.equal(p.calls.operation, 1);
    assert.equal(JSON.stringify(receipt).includes(material), false);
    assert.equal(JSON.stringify(receipt).includes(f.key), false);
    assert.equal(Object.keys(receipt).some(key => /private|signing|fingerprint/i.test(key)), false);
  });
}

test('CLI signing drift emits a fixed safe error and never calls upload', t => {
  const f = fixture(t);
  mkdirSync(join(f.root, 'release'));
  mkdirSync(join(f.root, 'tools'));
  copyFileSync(new URL('./upload.mjs', import.meta.url), join(f.root, 'release/upload.mjs'));
  copyFileSync(new URL('../tools/configure-api.mjs', import.meta.url), join(f.root, 'tools/configure-api.mjs'));
  mkdirSync(join(f.root, 'node_modules/miniprogram-ci'), { recursive: true });
  writeFileSync(join(f.root, 'node_modules/miniprogram-ci/package.json'), '{"type":"module","exports":"./index.js"}');
  writeFileSync(join(f.root, 'node_modules/miniprogram-ci/index.js'), `
    import { writeFileSync, chmodSync } from 'node:fs';
    import { join } from 'node:path';
    export default {
      Project: class { constructor(config) { chmodSync(config.privateKeyPath, 0o644); } },
      async upload() { writeFileSync(join(process.env.LTM_WECHAT_PRIVATE_KEY_PATH, '..', 'dispatch-observed'), 'unexpected'); }
    };
  `);
  f.git(['add', '.']);
  f.git(['-c', 'user.name=Synthetic Release Test', '-c', 'user.email=synthetic@example.invalid', 'commit', '--quiet', '-m', 'synthetic CLI boundary']);
  const child = spawnSync(process.execPath, [join(f.root, 'release/upload.mjs'), 'upload'], {
    env: { ...process.env, ...f.env }, encoding: 'utf8', timeout: 10_000,
  });
  assert.equal(child.signal, null);
  assert.equal(child.status, 1);
  assert.equal(child.stdout, '');
  assert.equal(child.stderr.trim(), 'RELEASE_PRIVATE_KEY_CHANGED');
  assert.equal(child.stderr.includes(f.key), false);
  assert.equal(child.stderr.includes(material), false);
  assert.equal(existsSync(join(f.base, 'dispatch-observed')), false);
  assert.equal(readFileSync(f.key, 'utf8'), material);
});
