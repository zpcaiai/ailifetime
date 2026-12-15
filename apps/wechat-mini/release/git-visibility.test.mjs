import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { configureApi } from '../tools/configure-api.mjs';
import { runRelease } from './upload.mjs';

function commitFixture(git) {
  git(['-c', 'user.name=Synthetic Visibility Test', '-c', 'user.email=synthetic@example.invalid',
    'commit', '--quiet', '-m', 'synthetic release artifact']);
}

function fixture(t) {
  const base = mkdtempSync(join(tmpdir(), 'release-visibility-'));
  const root = join(base, 'project');
  t.after(() => rmSync(base, { recursive: true, force: true }));
  mkdirSync(join(root, 'miniprogram/pages/home'), { recursive: true });
  writeFileSync(join(root, 'package.json'), JSON.stringify({ type: 'module' }));
  writeFileSync(join(root, 'project.config.json'), JSON.stringify({
    appid: 'wx0123456789abcdef', compileType: 'miniprogram', miniprogramRoot: 'miniprogram/',
    setting: { urlCheck: true }, __usePrivacyCheck__: true,
  }));
  const page = join(root, 'miniprogram/pages/home/index.js');
  writeFileSync(page, 'Page({})\n');
  configureApi({ project: root, apiBaseUrl: 'https://api.product.cn' });
  const git = args => execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', timeout: 10_000 }).trim();
  git(['init', '--quiet']);
  git(['add', '.']);
  commitFixture(git);
  git(['config', 'status.showUntrackedFiles', 'no']);
  const key = join(base, 'private.key');
  writeFileSync(key, 'synthetic-visibility-key-'.repeat(16), { mode: 0o600 });
  chmodSync(key, 0o600);
  return { root, page, git, commit: git(['rev-parse', 'HEAD']), env: {
    LTM_WECHAT_APP_ID: 'wx0123456789abcdef', LTM_WECHAT_PRIVATE_KEY_PATH: key,
    LTM_WECHAT_VERSION: '2.0.0', LTM_WECHAT_RELEASE_DESCRIPTION: 'synthetic Git visibility boundary test',
  } };
}

function hideChange(f, kind) {
  if (kind === 'untracked') {
    writeFileSync(join(f.root, 'miniprogram/pages/hidden.js'), 'Page({changed:true})\n');
  } else {
    f.git(['update-index', `--${kind}`, '--', 'miniprogram/pages/home/index.js']);
    writeFileSync(f.page, 'Page({changed:true})\n');
  }
  assert.equal(f.git(['status', '--porcelain']), '', 'fixture must hide the change from the old observer');
}

function boundary(f, stage, kind) {
  const calls = { project: 0, operation: 0 };
  class Project {
    constructor() {
      calls.project++;
      if (stage === 'constructor') hideChange(f, kind);
    }
  }
  const operation = async () => {
    calls.operation++;
    if (stage === 'provider') hideChange(f, kind);
  };
  const fetch = async (_url, request) => {
    if (stage === 'readiness') hideChange(f, kind);
    const requestId = request.headers['x-request-id'] ?? 'fixture-ready';
    return new Response(JSON.stringify({ ready: true, requestId }), {
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-request-id': requestId },
    });
  };
  return { calls, dependencies: { projectRoot: f.root, git: f.git, fetch,
    ci: { Project, preview: operation, upload: operation } } };
}

function addNonRegularIndexEntry(f, kind) {
  const relativePath = 'miniprogram/fixture-entry';
  const entry = join(f.root, relativePath);
  if (kind === 'symlink') {
    symlinkSync('pages/home/index.js', entry);
  } else {
    mkdirSync(entry);
    const nestedGit = args => f.git(['-C', entry, ...args]);
    nestedGit(['init', '--quiet']);
    writeFileSync(join(entry, 'fixture.txt'), 'synthetic gitlink contents\n');
    nestedGit(['add', 'fixture.txt']);
    commitFixture(nestedGit);
  }
  f.git(['-c', 'advice.addEmbeddedRepo=false', 'add', '--', relativePath]);
  commitFixture(f.git);
  assert.match(f.git(['ls-files', '--stage', '--', relativePath]),
    kind === 'symlink' ? /^120000 / : /^160000 /);
  assert.equal(f.git(['status', '--porcelain', '--untracked-files=all', '--ignore-submodules=none']), '');
}

for (const mode of ['preview', 'upload']) {
  for (const kind of ['symlink', 'gitlink']) {
    test(`${mode} rejects committed ${kind} in a clean checkout before the provider boundary`, async t => {
      const f = fixture(t), b = boundary(f);
      addNonRegularIndexEntry(f, kind);
      let probes = 0;
      const fetch = (...args) => { probes++; return b.dependencies.fetch(...args); };
      await assert.rejects(runRelease(mode, f.env, { ...b.dependencies, git: undefined, fetch }),
        { message: 'RELEASE_CHECKOUT_INDEX_UNSAFE' });
      assert.equal(probes, 0);
      assert.deepEqual(b.calls, { project: 0, operation: 0 });
    });
  }
}

test('stable upload accepts the executable regular-file Git mode', async t => {
  const f = fixture(t), b = boundary(f);
  const entry = 'miniprogram/executable fixture.js';
  writeFileSync(join(f.root, entry), 'module.exports = {};\n', { mode: 0o755 });
  f.git(['add', '--chmod=+x', '--', entry]);
  commitFixture(f.git);
  assert.match(f.git(['ls-files', '--stage', '--', entry]), /^100755 /);
  assert.equal((await runRelease('upload', f.env, { ...b.dependencies, git: undefined })).providerOperation,
    'upload_completed');
  assert.deepEqual(b.calls, { project: 1, operation: 1 });
});

for (const mode of ['preview', 'upload']) {
  test(`${mode} refuses initially hidden untracked artifact`, async t => {
    const f = fixture(t), b = boundary(f);
    hideChange(f, 'untracked');
    await assert.rejects(runRelease(mode, f.env, b.dependencies), { message: 'RELEASE_CHECKOUT_NOT_CLEAN' });
    assert.deepEqual(b.calls, { project: 0, operation: 0 });
  });
}

for (const kind of ['assume-unchanged', 'skip-worktree']) {
  for (const mode of ['preview', 'upload']) {
    test(`${mode} rejects initial ${kind} index even before a content edit`, async t => {
      const f = fixture(t), b = boundary(f);
      f.git(['update-index', `--${kind}`, '--', 'miniprogram/pages/home/index.js']);
      assert.equal(f.git(['status', '--porcelain']), '');
      await assert.rejects(runRelease(mode, f.env, b.dependencies), { message: 'RELEASE_CHECKOUT_INDEX_UNSAFE' });
      assert.deepEqual(b.calls, { project: 0, operation: 0 });
    });
  }
}

for (const kind of ['untracked', 'assume-unchanged', 'skip-worktree']) {
  test(`readiness cannot hide ${kind} changes before Project`, async t => {
    const f = fixture(t), b = boundary(f, 'readiness', kind);
    await assert.rejects(runRelease('preview', f.env, b.dependencies), {
      message: kind === 'untracked' ? 'RELEASE_CHECKOUT_CHANGED' : 'RELEASE_CHECKOUT_INDEX_UNSAFE',
    });
    assert.deepEqual(b.calls, { project: 0, operation: 0 });
  });
  for (const mode of ['preview', 'upload']) {
    test(`${mode} Project cannot hide ${kind} changes before dispatch`, async t => {
      const f = fixture(t), b = boundary(f, 'constructor', kind);
      await assert.rejects(runRelease(mode, f.env, b.dependencies), {
        message: kind === 'untracked' ? 'RELEASE_CHECKOUT_CHANGED' : 'RELEASE_CHECKOUT_INDEX_UNSAFE',
      });
      assert.deepEqual(b.calls, { project: 1, operation: 0 });
    });
    test(`${mode} returned with hidden ${kind} changes requires reconciliation`, async t => {
      const f = fixture(t), b = boundary(f, 'provider', kind);
      await assert.rejects(runRelease(mode, f.env, b.dependencies), error => {
        assert.equal(error.message, 'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');
        assert.equal(error.requiresReconciliation, true);
        assert.equal(error.providerOperation, `${mode}_returned_unverified`);
        assert.equal(error.commit, f.commit);
        assert.equal(error.mode, mode);
        return true;
      });
      assert.deepEqual(b.calls, { project: 1, operation: 1 });
    });
  }
}

for (const mode of ['preview', 'upload']) {
  test(`stable ${mode} remains valid with untracked display disabled`, async t => {
    const f = fixture(t), b = boundary(f);
    const result = await runRelease(mode, f.env, b.dependencies);
    assert.equal(result.commit, f.commit);
    assert.equal(result.providerOperation, `${mode}_completed`);
    assert.equal(result.externalCertification, 'NOT_CERTIFIED');
    assert.deepEqual(b.calls, { project: 1, operation: 1 });
  });
}
