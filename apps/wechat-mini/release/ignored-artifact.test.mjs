import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { configureApi } from '../tools/configure-api.mjs';
import { runRelease } from './upload.mjs';

function fixture(t, kind = 'repository') {
  const base = mkdtempSync(join(tmpdir(), 'release-ignored-'));
  const repository = join(base, 'repository'), root = join(repository, 'project');
  t.after(() => rmSync(base, { recursive: true, force: true }));
  mkdirSync(join(root, 'miniprogram/pages/home'), { recursive: true });
  writeFileSync(join(root, 'package.json'), JSON.stringify({ type: 'module' }));
  writeFileSync(join(root, 'project.config.json'), JSON.stringify({
    appid: 'wx0123456789abcdef', compileType: 'miniprogram', miniprogramRoot: 'miniprogram/',
    setting: { urlCheck: true }, __usePrivacyCheck__: true,
  }));
  writeFileSync(join(root, 'miniprogram/pages/home/index.js'), 'Page({})\n');
  writeFileSync(join(root, '.gitignore'), 'node_modules/\ndist/\nrelease/\ntools/\n' +
    (kind === 'repository' ? 'miniprogram/private-*\n' : ''));
  configureApi({ project: root, apiBaseUrl: 'https://api.product.cn' });
  const git = args => execFileSync('git', ['-C', root, ...args], {
    encoding: 'utf8', timeout: 10_000, stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
  execFileSync('git', ['-C', repository, 'init', '--quiet']);
  if (kind === 'local-exclude') {
    writeFileSync(join(git(['rev-parse', '--absolute-git-dir']), 'info/exclude'), 'project/miniprogram/private-*\n');
  } else if (kind === 'global-exclude') {
    const excludes = join(base, 'synthetic-global-ignore');
    writeFileSync(excludes, 'private-*\n');
    git(['config', 'core.excludesFile', excludes]);
  }
  git(['add', '.']);
  git(['-c', 'user.name=Synthetic Ignore Test', '-c', 'user.email=synthetic@example.invalid',
    'commit', '--quiet', '-m', 'synthetic release project']);
  const key = join(base, 'private.key');
  writeFileSync(key, 'synthetic-ignore-key-'.repeat(16), { mode: 0o600 });
  chmodSync(key, 0o600);
  return { base, repository, root, git, commit: git(['rev-parse', 'HEAD']), env: {
    LTM_WECHAT_APP_ID: 'wx0123456789abcdef', LTM_WECHAT_PRIVATE_KEY_PATH: key,
    LTM_WECHAT_VERSION: '2.0.0', LTM_WECHAT_RELEASE_DESCRIPTION: 'synthetic ignored release boundary test',
  } };
}

function ignoredArtifact(f) {
  writeFileSync(join(f.root, 'miniprogram/private-customer-photo.js'), 'Page({synthetic:true})\n');
  assert.equal(f.git(['status', '--porcelain', '--untracked-files=all']), '', 'old status must hide the artifact');
}

function boundary(f, stage) {
  const calls = { project: 0, operation: 0 };
  class Project {
    constructor() {
      calls.project++;
      if (stage === 'constructor') ignoredArtifact(f);
    }
  }
  const operation = async () => {
    calls.operation++;
    if (stage === 'provider') ignoredArtifact(f);
  };
  return { calls, dependencies: { projectRoot: f.root, git: f.git,
    ci: { Project, preview: operation, upload: operation }, fetch: async (_url, request) => {
      if (stage === 'readiness') ignoredArtifact(f);
      const requestId = request.headers['x-request-id'] ?? 'fixture-ready';
      return new Response(JSON.stringify({ ready: true, requestId }), {
        headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-request-id': requestId },
      });
    },
  } };
}

for (const kind of ['repository', 'local-exclude', 'global-exclude']) {
  for (const mode of ['preview', 'upload']) {
    test(`${mode} refuses an initial ${kind} ignored runtime artifact`, async t => {
      const f = fixture(t, kind), b = boundary(f);
      ignoredArtifact(f);
      await assert.rejects(runRelease(mode, f.env, b.dependencies), { message: 'RELEASE_IGNORED_ARTIFACT_UNSAFE' });
      assert.deepEqual(b.calls, { project: 0, operation: 0 });
    });
    test(`${mode} rejects ${kind} ignored artifact added by Project before dispatch`, async t => {
      const f = fixture(t, kind), b = boundary(f, 'constructor');
      await assert.rejects(runRelease(mode, f.env, b.dependencies), { message: 'RELEASE_IGNORED_ARTIFACT_UNSAFE' });
      assert.deepEqual(b.calls, { project: 1, operation: 0 });
    });
    test(`${mode} returned with ${kind} ignored artifact requires reconciliation`, async t => {
      const f = fixture(t, kind), b = boundary(f, 'provider');
      await assert.rejects(runRelease(mode, f.env, b.dependencies), error => {
        assert.equal(error.message, 'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');
        assert.equal(error.requiresReconciliation, true);
        assert.equal(error.providerOperation, `${mode}_returned_unverified`);
        assert.equal(error.commit, f.commit);
        assert.equal(JSON.stringify(error).includes('private-customer-photo'), false);
        return true;
      });
      assert.deepEqual(b.calls, { project: 1, operation: 1 });
    });
  }
  test(`readiness rejects newly added ${kind} ignored runtime artifact`, async t => {
    const f = fixture(t, kind), b = boundary(f, 'readiness');
    await assert.rejects(runRelease('preview', f.env, b.dependencies), { message: 'RELEASE_IGNORED_ARTIFACT_UNSAFE' });
    assert.deepEqual(b.calls, { project: 0, operation: 0 });
  });
}

for (const mode of ['preview', 'upload']) {
  test(`stable ${mode} permits only the existing SDK exclusions and confines Git scope to the project`, async t => {
    const f = fixture(t), b = boundary(f);
    for (const name of ['node_modules', 'dist', 'release', 'tools']) {
      mkdirSync(join(f.root, name, 'nested'), { recursive: true });
      writeFileSync(join(f.root, name, 'nested/synthetic.js'), 'synthetic excluded fixture');
    }
    const outside = join(f.repository, 'outside');
    mkdirSync(outside);
    writeFileSync(join(outside, 'unrelated.js'), 'synthetic ignored sibling');
    writeFileSync(join(f.git(['rev-parse', '--absolute-git-dir']), 'info/exclude'), 'outside/\n');
    assert.equal(f.git(['status', '--porcelain', '--untracked-files=all']), '');
    const result = await runRelease(mode, f.env, b.dependencies);
    assert.equal(result.commit, f.commit);
    assert.equal(result.providerOperation, `${mode}_completed`);
    assert.deepEqual(b.calls, { project: 1, operation: 1 });
  });
}

test('ignored-artifact Git query failure returns only the existing bounded safe error', async t => {
  const f = fixture(t), b = boundary(f);
  b.dependencies.git = args => {
    if (args.includes('--ignored')) throw new Error('synthetic://secret@host/private-customer-photo');
    return f.git(args);
  };
  await assert.rejects(runRelease('upload', f.env, b.dependencies), { message: 'RELEASE_CHECKOUT_UNAVAILABLE' });
  assert.deepEqual(b.calls, { project: 0, operation: 0 });
});
