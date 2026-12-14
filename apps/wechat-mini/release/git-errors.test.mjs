import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { test } from 'node:test';
import { runRelease } from './upload.mjs';
import { configureApi } from '../tools/configure-api.mjs';

function fixture(t) {
  const base = mkdtempSync(join(tmpdir(), 'release-git-private-'));
  const root = join(base, 'project');
  t.after(() => rmSync(base, { recursive: true, force: true }));
  mkdirSync(join(root, 'miniprogram'), { recursive: true });
  writeFileSync(join(root, 'package.json'), '{"type":"module"}');
  writeFileSync(join(root, '.gitignore'), 'node_modules/\n');
  writeFileSync(join(root, 'project.config.json'), JSON.stringify({ appid: 'wx0123456789abcdef', compileType: 'miniprogram',
    miniprogramRoot: 'miniprogram/', setting: { urlCheck: true }, __usePrivacyCheck__: true }));
  configureApi({ project: root, apiBaseUrl: 'https://api.product.cn' });
  const git = args => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10_000 }).trim();
  git(['init', '--quiet']);
  const commit = () => { git(['add', '.']); git(['-c', 'user.name=Synthetic Git Test', '-c', 'user.email=synthetic@example.invalid', 'commit', '--quiet', '-m', 'synthetic release source']); return git(['rev-parse', 'HEAD']); };
  const initial = commit();
  const key = join(base, 'private.key');
  writeFileSync(key, 'synthetic-git-boundary-key-'.repeat(12), { mode: 0o600 });
  chmodSync(key, 0o600);
  return { base, root, commit, initial, env: { LTM_WECHAT_APP_ID: 'wx0123456789abcdef', LTM_WECHAT_PRIVATE_KEY_PATH: key,
    LTM_WECHAT_VERSION: '2.0.0', LTM_WECHAT_RELEASE_DESCRIPTION: 'synthetic git failure boundary' } };
}

function breakGit(f, kind) {
  if (kind === 'head') writeFileSync(join(f.root, '.git/HEAD'), 'ref: refs/heads/synthetic-missing\n');
  else writeFileSync(join(f.root, '.git/index'), 'synthetic-invalid-index');
}

for (const phase of ['initial', 'readiness', 'constructor']) {
  for (const kind of ['head', 'index']) {
    test(`native Git ${kind} failure at ${phase} has a fixed error and no dispatch`, async t => {
      const f = fixture(t), calls = { project: 0, operation: 0 };
      if (phase === 'initial') breakGit(f, kind);
      class Project {
        constructor() { calls.project++; if (phase === 'constructor') breakGit(f, kind); }
      }
      const operate = async () => { calls.operation++; };
      const fetch = async (_url, request) => {
        if (phase === 'readiness') breakGit(f, kind);
        const requestId = request.headers['x-request-id'] ?? 'fixture-ready';
        return new Response(JSON.stringify({ ready: true, requestId }), {
          headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-request-id': requestId },
        });
      };
      await assert.rejects(runRelease(phase === 'readiness' ? 'preview' : 'upload', f.env,
        { projectRoot: f.root, ci: { Project, preview: operate, upload: operate }, fetch }), error => {
        assert.equal(error.message, 'RELEASE_CHECKOUT_UNAVAILABLE');
        assert.equal(error.message.includes(f.base), false);
        assert.equal(Object.hasOwn(error, 'stderr'), false);
        assert.equal(Object.hasOwn(error, 'cause'), false);
        return true;
      });
      assert.equal(calls.project, phase === 'constructor' ? 1 : 0);
      assert.equal(calls.operation, 0);
    });
  }
}

function installCli(f, phase, kind) {
  mkdirSync(join(f.root, 'release'));
  mkdirSync(join(f.root, 'tools'));
  copyFileSync(new URL('./upload.mjs', import.meta.url), join(f.root, 'release/upload.mjs'));
  copyFileSync(new URL('../tools/configure-api.mjs', import.meta.url), join(f.root, 'tools/configure-api.mjs'));
  mkdirSync(join(f.root, 'node_modules/miniprogram-ci'), { recursive: true });
  writeFileSync(join(f.root, 'node_modules/miniprogram-ci/package.json'), '{"type":"module","exports":"./index.js"}');
  const fault = kind === 'head'
    ? "writeFileSync(join(project.config.projectPath,'.git/HEAD'),'ref: refs/heads/synthetic-missing\\n');"
    : "writeFileSync(join(project.config.projectPath,'.git/index'),'synthetic-invalid-index');";
  writeFileSync(join(f.root, 'node_modules/miniprogram-ci/index.js'), `
    import { writeFileSync } from 'node:fs';
    import { join } from 'node:path';
    writeFileSync(new URL('../../../sdk-observed', import.meta.url), 'called');
    let calls = 0;
    export default {
      Project: class { constructor(config) { this.config = config; } },
      async upload({project}) {
        calls++;
        writeFileSync(new URL('../../../operation-observed', import.meta.url), String(calls));
        ${phase === 'operation' ? fault : ''}
      }
    };
  `);
  const commit = f.commit();
  if (phase === 'initial') breakGit(f, kind);
  return commit;
}

for (const mode of ['preview', 'upload']) {
  for (const kind of ['head', 'index']) {
    test(`CLI ${mode} native Git ${kind} failure never forwards the command or raw stderr`, t => {
      const f = fixture(t);
      installCli(f, 'initial', kind);
      const child = spawnSync(process.execPath, [join(f.root, 'release/upload.mjs'), mode], {
        env: { ...process.env, ...f.env }, encoding: 'utf8', timeout: 10_000,
      });
      assert.equal(child.signal, null);
      assert.equal(child.status, 1);
      assert.equal(child.stdout, '');
      assert.equal(child.stderr.trim(), 'RELEASE_CHECKOUT_UNAVAILABLE');
      assert.equal(child.stderr.includes(f.base), false);
      assert.equal(child.stderr.includes('fatal:'), false);
      assert.equal(existsSync(join(f.base, 'sdk-observed')), false);
    });
  }
}

for (const kind of ['head', 'index']) {
  test(`CLI returned upload with native Git ${kind} failure preserves only reconciliation metadata`, t => {
    const f = fixture(t), commit = installCli(f, 'operation', kind);
    const child = spawnSync(process.execPath, [join(f.root, 'release/upload.mjs'), 'upload'], {
      env: { ...process.env, ...f.env }, encoding: 'utf8', timeout: 10_000,
    });
    assert.equal(child.signal, null);
    assert.equal(child.status, 1);
    assert.equal(child.stdout, '');
    const error = JSON.parse(child.stderr.trim());
    assert.equal(error.code, 'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');
    assert.equal(error.requiresReconciliation, true);
    assert.equal(error.commit, commit);
    assert.equal(error.providerOperation, 'upload_returned_unverified');
    assert.equal(error.appid, f.env.LTM_WECHAT_APP_ID);
    assert.equal(error.apiConfigurationSha256.length, 64);
    assert.equal(child.stderr.includes(f.base), false);
    assert.equal(child.stderr.includes('fatal:'), false);
    assert.equal(readFileSync(join(f.base, 'operation-observed'), 'utf8'), '1');
  });
}
