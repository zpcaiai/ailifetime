import assert from 'node:assert/strict';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { configureApi, readVerifiedApiConfiguration } from './configure-api.mjs';

const APP_ID = 'wx0123456789abcdef';
const PRIVATE_TEXT = 'synthetic-private-config-fragment';
function fixture(t) {
  const base = mkdtempSync(join(tmpdir(), 'release-config-private-'));
  const root = join(base, 'project');
  t.after(() => rmSync(base, { recursive: true, force: true }));
  mkdirSync(join(root, 'miniprogram'), { recursive: true });
  const config = { appid: APP_ID, compileType: 'miniprogram', miniprogramRoot: 'miniprogram/', setting: { urlCheck: true }, __usePrivacyCheck__: true };
  writeFileSync(join(root, 'project.config.json'), JSON.stringify(config));
  configureApi({ project: root, apiBaseUrl: 'https://api.product.cn' });
  return { base, root, config, ext: join(root, 'miniprogram/ext.json') };
}
function fault(f, kind) {
  const path = join(f.root, 'project.config.json');
  if (kind === 'missing-project-file') rmSync(path);
  if (kind === 'project-file-directory') { rmSync(path); mkdirSync(path); }
  if (kind === 'project-file-symlink') {
    const foreign = join(f.base, 'outside-project.json');
    writeFileSync(foreign, JSON.stringify(f.config));
    rmSync(path);
    symlinkSync(foreign, path);
  }
  if (kind === 'oversized-project-file') writeFileSync(path, JSON.stringify(f.config) + ' '.repeat(1024 * 1024));
  if (kind === 'malformed-json') writeFileSync(path, PRIVATE_TEXT);
  if (kind === 'null-json') writeFileSync(path, 'null');
  if (kind === 'missing-miniprogram') rmSync(join(f.root, 'miniprogram'), { recursive: true });
  if (kind === 'invalid-miniprogram-type') writeFileSync(path, JSON.stringify({ ...f.config, miniprogramRoot: { private: PRIVATE_TEXT } }));
}
const faults = ['missing-project-file', 'project-file-directory', 'project-file-symlink', 'oversized-project-file',
  'malformed-json', 'null-json', 'missing-miniprogram', 'invalid-miniprogram-type'];
for (const kind of [...faults, 'missing-root']) {
  test(`release configuration ${kind} has a fixed error without raw path or content`, t => {
    const f = fixture(t); fault(f, kind);
    assert.throws(() => readVerifiedApiConfiguration(kind === 'missing-root' ? join(f.root, PRIVATE_TEXT) : f.root, APP_ID), error => {
      assert.equal(error.message, 'RELEASE_API_CONFIGURATION_UNAVAILABLE');
      assert.equal(error.message.includes(f.base), false);
      assert.equal(error.message.includes(PRIVATE_TEXT), false);
      assert.equal(Object.hasOwn(error, 'cause'), false);
      assert.equal(Object.hasOwn(error, 'path'), false);
      return true;
    });
  });
}

const known = [
  ['PROJECT_CONFIGURATION_INVALID', f => writeFileSync(join(f.root, 'project.config.json'), JSON.stringify({ ...f.config, compileType: 'plugin' }))],
  ['MINIPROGRAM_ROOT_OUTSIDE_PROJECT', f => {
    mkdirSync(join(f.base, 'outside')); symlinkSync(join(f.base, 'outside'), join(f.root, 'outside'));
    writeFileSync(join(f.root, 'project.config.json'), JSON.stringify({ ...f.config, miniprogramRoot: 'outside' }));
  }],
  ['RELEASE_PROJECT_APP_ID_MISMATCH', f => writeFileSync(join(f.root, 'project.config.json'), JSON.stringify({ ...f.config, appid: 'wx1111111111111111' }))],
  ['RELEASE_API_CONFIGURATION_REQUIRED', f => rmSync(f.ext)],
  ['EXT_CONFIGURATION_UNSAFE', f => { rmSync(f.ext); mkdirSync(f.ext); }],
  ['EXT_CONFIGURATION_INVALID', f => writeFileSync(f.ext, PRIVATE_TEXT)],
  ['EXT_CONFIGURATION_EXISTS', f => writeFileSync(f.ext, JSON.stringify({ extEnable: false }))],
  ['EXT_CONFIGURATION_ALLOWLIST_INVALID', f => {
    const data = JSON.parse(readFileSync(f.ext)); data.ext.apiAllowedOrigins = []; writeFileSync(f.ext, JSON.stringify(data));
  }],
  ['RELEASE_API_CONFIGURATION_UNEXPECTED_FIELDS', f => {
    const data = JSON.parse(readFileSync(f.ext)); data.extra = PRIVATE_TEXT; writeFileSync(f.ext, JSON.stringify(data));
  }],
];
for (const [code, change] of known) {
  test(`release configuration preserves ${code}`, t => {
    const f = fixture(t); change(f);
    assert.throws(() => readVerifiedApiConfiguration(f.root, APP_ID), error => error.message === code);
  });
}
test('verified API configuration retains exact bytes and accepts a valid directory alias', t => {
  const f = fixture(t), bytes = readFileSync(f.ext);
  symlinkSync(f.root, join(f.base, 'alias'));
  assert.deepEqual(readVerifiedApiConfiguration(join(f.base, 'alias'), APP_ID), {
    apiOrigin: 'https://api.product.cn', sha256: createHash('sha256').update(bytes).digest('hex'),
  });
  assert.deepEqual(readFileSync(f.ext), bytes);
});

test('a FIFO project configuration is rejected without a writer or a blocking read', t => {
  const f = fixture(t), path = join(f.root, 'project.config.json');
  rmSync(path);
  execFileSync('mkfifo', [path]);
  const program = `
    const { readVerifiedApiConfiguration } = await import(process.argv[1]);
    readVerifiedApiConfiguration(process.argv[2], process.argv[3]);
  `;
  const child = spawnSync(process.execPath, [
    '--input-type=module', '-e', program, new URL('./configure-api.mjs', import.meta.url).href, f.root, APP_ID,
  ], { encoding: 'utf8', timeout: 5_000 });
  assert.ifError(child.error);
  assert.equal(child.status, 1);
  assert.match(child.stderr, /RELEASE_API_CONFIGURATION_UNAVAILABLE/);
  assert.equal(child.stderr.includes(f.base), false);
});

for (const mode of ['preview', 'upload']) {
  for (const kind of ['missing-project-file', 'project-file-symlink', 'oversized-project-file',
    'malformed-json', 'null-json', 'invalid-miniprogram-type']) {
    test(`native release CLI ${mode} ${kind} rejects before SDK import with only fixed error`, t => {
      const f = fixture(t);
      writeFileSync(join(f.root, 'package.json'), '{"type":"module"}');
      writeFileSync(join(f.root, '.gitignore'), 'node_modules/\n');
      mkdirSync(join(f.root, 'release')); mkdirSync(join(f.root, 'tools'));
      copyFileSync(new URL('../release/upload.mjs', import.meta.url), join(f.root, 'release/upload.mjs'));
      copyFileSync(new URL('./configure-api.mjs', import.meta.url), join(f.root, 'tools/configure-api.mjs'));
      mkdirSync(join(f.root, 'node_modules/miniprogram-ci'), { recursive: true });
      writeFileSync(join(f.root, 'node_modules/miniprogram-ci/package.json'), '{"type":"module","exports":"./index.js"}');
      writeFileSync(join(f.root, 'node_modules/miniprogram-ci/index.js'), `import {writeFileSync} from 'node:fs'; writeFileSync(new URL('../../../sdk-observed',import.meta.url),'unexpected'); export default {};`);
      fault(f, kind);
      const git = args => execFileSync('git', ['-C', f.root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10_000 });
      git(['init', '--quiet']); git(['add', '.']);
      git(['-c', 'user.name=Synthetic Config Test', '-c', 'user.email=synthetic@example.invalid', 'commit', '--quiet', '-m', 'synthetic config faults']);
      const key = join(f.base, 'private.key'); writeFileSync(key, 'synthetic-config-boundary-key-'.repeat(12), { mode: 0o600 }); chmodSync(key, 0o600);
      const child = spawnSync(process.execPath, [join(f.root, 'release/upload.mjs'), mode], {
        encoding: 'utf8', timeout: 10_000,
        env: { ...process.env, LTM_WECHAT_APP_ID: APP_ID, LTM_WECHAT_PRIVATE_KEY_PATH: key,
          LTM_WECHAT_VERSION: '2.0.0', LTM_WECHAT_RELEASE_DESCRIPTION: 'synthetic configuration boundary' },
      });
      assert.equal(child.signal, null); assert.equal(child.status, 1); assert.equal(child.stdout, '');
      assert.equal(child.stderr.trim(), 'RELEASE_API_CONFIGURATION_UNAVAILABLE');
      assert.equal(child.stderr.includes(f.base), false); assert.equal(child.stderr.includes(PRIVATE_TEXT), false);
      assert.equal(existsSync(join(f.base, 'sdk-observed')), false);
    });
  }
}

for (const mode of ['preview', 'upload']) {
  test(`symlink release CLI ${mode} runs configuration guards before SDK initialization`, t => {
    const f = fixture(t);
    writeFileSync(join(f.root, 'package.json'), '{"type":"module"}');
    mkdirSync(join(f.root, 'release')); mkdirSync(join(f.root, 'tools'));
    copyFileSync(new URL('../release/upload.mjs', import.meta.url), join(f.root, 'release/upload.mjs'));
    copyFileSync(new URL('./configure-api.mjs', import.meta.url), join(f.root, 'tools/configure-api.mjs'));
    const alias = join(f.base, 'release-alias.mjs'); symlinkSync(join(f.root, 'release/upload.mjs'), alias);
    fault(f, 'missing-project-file');
    const git = args => execFileSync('git', ['-C', f.root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 10_000 });
    git(['init', '--quiet']); git(['add', '.']);
    git(['-c', 'user.name=Synthetic CLI Alias Test', '-c', 'user.email=synthetic@example.invalid', 'commit', '--quiet', '-m', 'synthetic CLI alias fault']);
    const key = join(f.base, 'private.key'); writeFileSync(key, 'synthetic-alias-boundary-key-'.repeat(12), { mode: 0o600 });
    const child = spawnSync(process.execPath, [alias, mode], {
      encoding: 'utf8', timeout: 10_000,
      env: { ...process.env, LTM_WECHAT_APP_ID: APP_ID, LTM_WECHAT_PRIVATE_KEY_PATH: key,
        LTM_WECHAT_VERSION: '2.0.0', LTM_WECHAT_RELEASE_DESCRIPTION: 'synthetic CLI alias boundary' },
    });
    assert.equal(child.signal, null); assert.equal(child.status, 1); assert.equal(child.stdout, '');
    assert.equal(child.stderr.trim(), 'RELEASE_API_CONFIGURATION_UNAVAILABLE');
    assert.equal(child.stderr.includes(f.base), false);
  });
}
