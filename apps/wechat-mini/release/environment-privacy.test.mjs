import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { validateReleaseEnvironment } from './upload.mjs';

function fixture(t) {
  const base = mkdtempSync(join(tmpdir(), 'release-env-private-'));
  const root = join(base, 'project');
  t.after(() => rmSync(base, { recursive: true, force: true }));
  mkdirSync(root);
  const key = join(base, 'synthetic-signing-private.key');
  writeFileSync(key, 'synthetic-environment-key-'.repeat(12), { mode: 0o600 });
  chmodSync(key, 0o600);
  const env = {
    LTM_WECHAT_APP_ID: 'wx0123456789abcdef', LTM_WECHAT_PRIVATE_KEY_PATH: key,
    LTM_WECHAT_VERSION: '2.0.0', LTM_WECHAT_RELEASE_DESCRIPTION: 'synthetic environment validation',
  };
  return { base, root, key, env };
}

function fixedError(f, message) {
  return error => {
    assert.equal(error.message, message);
    assert.equal(error.message.includes(f.base), false);
    assert.equal(JSON.stringify(error).includes(f.base), false);
    assert.equal(Object.hasOwn(error, 'path'), false);
    assert.equal(Object.hasOwn(error, 'cause'), false);
    assert.equal(Object.hasOwn(error, 'syscall'), false);
    return true;
  };
}

for (const kind of ['missing', 'regular-file', 'dangling-alias']) {
  test(`project root ${kind} is rejected with a fixed private error`, t => {
    const f = fixture(t);
    const root = join(f.base, 'unusable-project-root');
    if (kind === 'regular-file') writeFileSync(root, 'synthetic root file');
    if (kind === 'dangling-alias') symlinkSync(join(f.base, 'missing-directory'), root, 'dir');
    assert.throws(() => validateReleaseEnvironment(f.env, { projectRoot: root }), fixedError(f, 'RELEASE_PROJECT_ROOT_UNSAFE'));
  });
}

function brokenKey(f, kind) {
  const key = join(f.base, 'unusable-signing.key');
  if (kind === 'missing-parent') return join(f.base, 'absent-parent', 'private.key');
  if (kind === 'file-parent') {
    const parent = join(f.base, 'file-parent');
    writeFileSync(parent, 'synthetic parent file');
    return join(parent, 'private.key');
  }
  if (kind === 'dangling-symlink') symlinkSync(join(f.base, 'absent-target'), key);
  if (kind === 'broken-parent-alias') {
    const parent = join(f.base, 'broken-parent');
    symlinkSync(join(f.base, 'absent-parent'), parent, 'dir');
    return join(parent, 'private.key');
  }
  if (kind === 'symlink-cycle') {
    const other = join(f.base, 'other-link');
    symlinkSync(other, key);
    symlinkSync(key, other);
  }
  return key;
}

for (const kind of ['missing-file', 'missing-parent', 'file-parent', 'dangling-symlink', 'broken-parent-alias', 'symlink-cycle']) {
  test(`signing key ${kind} does not expose the filesystem diagnostic`, t => {
    const f = fixture(t), key = brokenKey(f, kind);
    assert.throws(() => validateReleaseEnvironment({ ...f.env, LTM_WECHAT_PRIVATE_KEY_PATH: key }, { projectRoot: f.root }),
      fixedError(f, 'PRIVATE_KEY_FILE_UNSAFE'));
  });
}

test('directory signing keys retain the existing fixed policy rejection', t => {
  const f = fixture(t), key = join(f.base, 'key-directory');
  mkdirSync(key);
  assert.throws(() => validateReleaseEnvironment({ ...f.env, LTM_WECHAT_PRIVATE_KEY_PATH: key }, { projectRoot: f.root }),
    fixedError(f, 'PRIVATE_KEY_FILE_UNSAFE'));
});

test('valid directory aliases retain the canonical project and private key ABI', t => {
  const f = fixture(t), alias = join(f.base, 'project-alias');
  symlinkSync(f.root, alias, 'dir');
  const value = validateReleaseEnvironment(f.env, { projectRoot: alias });
  assert.equal(value.projectRoot, realpathSync(f.root));
  assert.equal(value.privateKeyPath, realpathSync(f.key));
  assert.equal(value.appid, f.env.LTM_WECHAT_APP_ID);
  assert.equal(Object.isFrozen(value), true);
});

for (const mode of ['preview', 'upload']) {
  for (const kind of ['missing-file', 'dangling-symlink']) {
    test(`CLI ${mode} with ${kind} emits no path and never imports the SDK`, t => {
      const f = fixture(t), key = brokenKey(f, kind);
      mkdirSync(join(f.root, 'release'));
      mkdirSync(join(f.root, 'tools'));
      writeFileSync(join(f.root, 'package.json'), '{"type":"module"}');
      copyFileSync(new URL('./upload.mjs', import.meta.url), join(f.root, 'release/upload.mjs'));
      copyFileSync(new URL('../tools/configure-api.mjs', import.meta.url), join(f.root, 'tools/configure-api.mjs'));
      mkdirSync(join(f.root, 'node_modules/miniprogram-ci'), { recursive: true });
      writeFileSync(join(f.root, 'node_modules/miniprogram-ci/package.json'), '{"type":"module","exports":"./index.js"}');
      writeFileSync(join(f.root, 'node_modules/miniprogram-ci/index.js'), "import{writeFileSync}from'node:fs';writeFileSync(new URL('../../../sdk-observed',import.meta.url),'unexpected');export default{};");
      const child = spawnSync(process.execPath, [join(f.root, 'release/upload.mjs'), mode], {
        env: { ...process.env, ...f.env, LTM_WECHAT_PRIVATE_KEY_PATH: key }, encoding: 'utf8', timeout: 10_000,
      });
      assert.equal(child.signal, null);
      assert.equal(child.status, 1);
      assert.equal(child.stdout, '');
      assert.equal(child.stderr.trim(), 'PRIVATE_KEY_FILE_UNSAFE');
      assert.equal(child.stderr.includes(f.base), false);
      assert.equal(existsSync(join(f.base, 'sdk-observed')), false);
    });
  }
}
