import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { preflightXhsExperience } from './validate-launch-readiness.mjs';

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'xhs-artifact-fence-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = join(root, 'dist/build/mp-xhs');
  for (const path of ['services', 'utils', 'pages/studio']) mkdirSync(join(dir, path), { recursive: true });
  const appId = '0123456789abcdef01234567', apiOrigin = 'https://api.product.cn', identityOrigin = 'https://identity.product.cn';
  const api = `const apiOrigin=${JSON.stringify(apiOrigin)}; const identityOrigin=${JSON.stringify(identityOrigin)};`;
  writeFileSync(join(dir, 'services/api.js'), api);
  writeFileSync(join(dir, 'project.config.json'), JSON.stringify({ appid: appId, setting: { urlCheck: true, minified: true } }));
  writeFileSync(join(dir, 'release-build.json'), JSON.stringify({ version: 1, platform: 'mp-xhs', appId, apiOrigin, identityOrigin,
    apiSha256: createHash('sha256').update(api).digest('hex') }));
  writeFileSync(join(dir, 'app.json'), JSON.stringify({ pages: ['pages/studio/index'] }));
  writeFileSync(join(dir, 'utils/xhs-platform.js'), 'const supportedProducts = ["life_0_100", "personal_intro"];');
  writeFileSync(join(dir, 'pages/studio/index.js'), 'const exportPath = "/v1/timecapsule/cards/render-export"; const invalidConfig = "PRODUCTION_API_ORIGIN_INVALID";');
  writeFileSync(join(dir, 'pages/studio/index.json'), '{}');
  writeFileSync(join(dir, 'pages/studio/index.xhsml'), '<view>合成测试</view>');
  writeFileSync(join(dir, 'pages/studio/index.css'), '.stage { color: red; }');
  return { root, dir, options: { xhsRoot: root, xhsAppId: appId, productionApiOrigin: apiOrigin, xhsIdentityOrigin: identityOrigin } };
}

async function readiness(t, mutate, {
  bodyRequestId = requestId => requestId,
  cacheControl = 'no-store',
  encodeBody = JSON.stringify,
} = {}) {
  let calls = 0;
  const server = createServer((req, res) => {
    assert.equal(req.url, '/health/ready'); calls++; mutate();
    const requestId = req.headers['x-request-id'] ?? 'fixture-ready';
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': cacheControl, 'x-request-id': requestId });
    res.end(encodeBody({ ready: true, requestId: bodyRequestId(requestId), note: '就绪' }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return { calls: () => calls, fetcher: (url, options) => {
    assert.equal(url.origin, 'https://api.product.cn');
    return fetch(`http://127.0.0.1:${server.address().port}${url.pathname}`, options);
  } };
}

test('stable XHS experience binds the complete artifact without claiming certification', async t => {
  const f = fixture(t), live = await readiness(t, () => {});
  const first = await preflightXhsExperience(f.options, live.fetcher);
  const second = await preflightXhsExperience(f.options, live.fetcher);
  assert.equal(first.status, 'EXPERIENCE_API_READY'); assert.equal(first.platformRelease, 'NOT_CERTIFIED');
  assert.equal(first.identityOrigin, f.options.xhsIdentityOrigin);
  assert.equal(first.identityReadiness, 'NOT_RUN');
  assert.equal(second.identityOrigin, first.identityOrigin);
  assert.match(first.artifactSha256, /^[a-f0-9]{64}$/); assert.equal(first.artifactSha256, second.artifactSha256);
  assert.equal(first.apiSha256, second.apiSha256); assert.equal(live.calls(), 2);
  assert.equal(Object.hasOwn(first, 'artifact'), false);
});

test('XHS hands off the full verified snapshot independently of the build tree', async t => {
  const f = fixture(t), live = await readiness(t, () => {});
  const assets = join(f.dir, 'assets');
  mkdirSync(join(assets, 'empty'), { recursive: true });
  const payload = Buffer.from([0, 0x7f, 0xff, 0x23]);
  writeFileSync(join(assets, 'synthetic.bin'), payload);
  const before = await preflightXhsExperience(f.options, live.fetcher);
  const report = await preflightXhsExperience({ ...f.options, exportArtifact: true }, live.fetcher);
  assert.ok(report.artifact?.path);
  const handoffRoot = dirname(dirname(dirname(report.artifact.path)));
  t.after(() => rmSync(handoffRoot, { recursive: true, force: true }));
  assert.notEqual(report.artifact.path, f.dir);
  assert.equal(report.artifact.sha256, before.artifactSha256);
  assert.equal(report.artifact.sha256, report.artifactSha256);
  assert.equal(report.artifact.files, 10);
  assert.equal(statSync(handoffRoot).mode & 0o777, 0o700);
  assert.equal(statSync(report.artifact.path).mode & 0o777, 0o700);
  assert.equal(statSync(join(report.artifact.path, 'assets/synthetic.bin')).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(join(report.artifact.path, 'assets/empty')), []);
  writeFileSync(join(assets, 'synthetic.bin'), 'replacement local source');
  assert.deepEqual(readFileSync(join(report.artifact.path, 'assets/synthetic.bin')), payload);
  const readback = await preflightXhsExperience({ ...f.options, xhsRoot: handoffRoot }, live.fetcher);
  assert.equal(readback.artifactSha256, report.artifactSha256);
  assert.equal(live.calls(), 3);
});

function experienceCliFixture(t, responseStatus) {
  const f = fixture(t);
  const xhs = join(f.root, 'cli/apps/xhs-mini');
  const wechat = join(f.root, 'cli/apps/wechat-mini');
  const handoffs = join(f.root, 'handoffs');
  mkdirSync(join(xhs, 'tools'), { recursive: true });
  mkdirSync(join(wechat, 'tools'), { recursive: true });
  mkdirSync(handoffs);
  cpSync(f.dir, join(xhs, 'dist/build/mp-xhs'), { recursive: true });
  const script = join(xhs, 'tools/validate-launch-readiness.mjs');
  cpSync(new URL('./validate-launch-readiness.mjs', import.meta.url), script);
  for (const name of ['validate-miniprogram.mjs', 'configure-api.mjs']) {
    cpSync(new URL('../../wechat-mini/tools/' + name, import.meta.url), join(wechat, 'tools', name));
  }
  const preload = 'globalThis.fetch=async(_url,request)=>{const status=Number(process.env.FIXTURE_READY_STATUS),requestId=request.headers["x-request-id"];return new Response(JSON.stringify({ready:status===200,requestId}),{status,headers:{"content-type":"application/json","cache-control":"no-store","x-request-id":requestId}});};';
  const child = spawnSync(process.execPath, ['--import', 'data:text/javascript,' + encodeURIComponent(preload), script, '--experience'], {
    env: { ...process.env, TMPDIR: handoffs, FIXTURE_READY_STATUS: String(responseStatus),
      LTM_XHS_APP_ID: f.options.xhsAppId, LTM_PRODUCTION_API_ORIGIN: f.options.productionApiOrigin,
      LTM_XHS_IDENTITY_ORIGIN: f.options.xhsIdentityOrigin },
    encoding: 'utf8', timeout: 10_000,
  });
  assert.equal(child.signal, null);
  return { child, f, handoffs };
}

test('XHS --experience publishes the private developer-tools import path', t => {
  const { child, f, handoffs } = experienceCliFixture(t, 200);
  assert.equal(child.status, 0, child.stderr);
  assert.equal(child.stderr, '');
  const report = JSON.parse(child.stdout);
  assert.ok(report.artifact?.path?.startsWith(realpathSync(handoffs) + '/'));
  assert.equal(report.artifact.sha256, report.artifactSha256);
  assert.equal(report.readiness.httpStatus, 200);
  assert.equal(report.identityReadiness, 'NOT_RUN');
  assert.deepEqual(readFileSync(join(report.artifact.path, 'project.config.json')), readFileSync(join(f.dir, 'project.config.json')));
  assert.equal(readdirSync(handoffs).length, 1);
});

test('XHS --experience creates no import when the API does not return ready', t => {
  const { child, handoffs } = experienceCliFixture(t, 503);
  assert.equal(child.status, 1);
  assert.equal(child.stdout, '');
  assert.equal(child.stderr.trim(), 'EXPERIENCE_API_NOT_READY');
  assert.deepEqual(readdirSync(handoffs), []);
});

test('XHS experience rejects an identity origin that differs from the enrolled origin', async t => {
  const f = fixture(t), live = await readiness(t, () => {});
  const configuration = { ...f.options, xhsIdentityOrigin: 'https://different.product.cn' };
  await assert.rejects(preflightXhsExperience(configuration, live.fetcher), {
    code: 'PRODUCTION_XHS_ARTIFACT_CONFIG_MISMATCH',
  });
  assert.equal(live.calls(), 0);
});

test('XHS experience rejects a changed identity origin during the API probe', async t => {
  const f = fixture(t), live = await readiness(t, () => {
    f.options.xhsIdentityOrigin = 'https://different.product.cn';
  });
  await assert.rejects(preflightXhsExperience(f.options, live.fetcher), {
    code: 'PRODUCTION_XHS_ARTIFACT_CONFIG_MISMATCH',
  });
  assert.equal(live.calls(), 1);
});

test('XHS experience gate refuses a readiness body from an earlier probe', async t => {
  const f = fixture(t), live = await readiness(t, () => {}, { bodyRequestId: () => 'previous-probe-id' });
  await assert.rejects(preflightXhsExperience(f.options, live.fetcher), { message: 'EXPERIENCE_API_NOT_READY' });
  assert.equal(live.calls(), 1);
});

for (const [label, options] of [
  ['quoted no-store', { cacheControl: 'private, extension="a,no-store,b"' }],
  ['unterminated cache argument', { cacheControl: 'no-store, extension="unfinished' }],
  ['public and no-store', { cacheControl: 'public, no-store' }],
  ['no-store with an argument', { cacheControl: 'no-store, no-store=1' }],
  ['malformed UTF-8', { encodeBody: body => Buffer.from(JSON.stringify({ ...body, note: '\xc3(' }), 'latin1') }],
]) {
  test('XHS experience rejects readiness with ' + label, async t => {
    const f = fixture(t), live = await readiness(t, () => {}, options);
    await assert.rejects(preflightXhsExperience(f.options, live.fetcher), { message: 'EXPERIENCE_API_NOT_READY' });
    assert.equal(live.calls(), 1);
  });
}

test('XHS experience accepts UTF-8 JSON and a real no-store beside quoted extension text', async t => {
  const f = fixture(t), live = await readiness(t, () => {}, {
    cacheControl: 'extension="before\\",public,after", No-Store',
  });
  const result = await preflightXhsExperience(f.options, live.fetcher);
  assert.equal(result.status, 'EXPERIENCE_API_READY');
  assert.equal(result.readiness.responseSha256, createHash('sha256').update(JSON.stringify({
    ready: true, requestId: result.readiness.requestId, note: '就绪',
  })).digest('hex'));
  assert.equal(live.calls(), 1);
});

for (const [label, corrupt, code] of [
  ['missing app manifest', dir => rmSync(join(dir, 'app.json')), 'FILE_MISSING'],
  ['empty page inventory', dir => writeFileSync(join(dir, 'app.json'), '{"pages":[]}'), 'COMPILED_XHS_PAGES_INVALID'],
  ['invalid page inventory', dir => writeFileSync(join(dir, 'app.json'), '{"pages":[null]}'), 'COMPILED_XHS_PAGES_INVALID'],
  ['page template replaced by a directory', dir => {
    const template = join(dir, 'pages/studio/index.xhsml');
    rmSync(template);
    mkdirSync(template);
  }, 'COMPILED_XHS_PAGE_MISSING'],
  ['missing integration reference', dir => writeFileSync(join(dir, 'utils/xhs-platform.js'), 'const products = [];'), 'BUNDLE_CONTRACT_TOKEN_MISSING'],
  ['forbidden local payment assertion', dir => writeFileSync(join(dir, 'utils/xhs-platform.js'),
    'const products = ["life_0_100", "personal_intro"]; const rejectedStatus = "native_payment_accepted_pending_server_verification";'), 'UNVERIFIED_NATIVE_PAYMENT_CLAIM'],
]) {
  test(`XHS experience blocks an incomplete compiled package: ${label}`, async t => {
    const f = fixture(t), live = await readiness(t, () => {});
    corrupt(f.dir);
    await assert.rejects(preflightXhsExperience(f.options, live.fetcher), { code });
    assert.equal(live.calls(), 0);
  });
}

for (const kind of ['page-bytes', 'style-bytes', 'added-file', 'deleted-file', 'renamed-file']) {
  test(`XHS readiness rejects ${kind} drift outside the unchanged API module`, async t => {
    const f = fixture(t), api = readFileSync(join(f.dir, 'services/api.js'));
    const live = await readiness(t, () => {
      const page = join(f.dir, 'pages/studio/index.js');
      if (kind === 'page-bytes') writeFileSync(page, 'const stage = "after!";');
      if (kind === 'style-bytes') writeFileSync(join(f.dir, 'pages/studio/index.css'), '.stage { color: blue; }');
      if (kind === 'added-file') writeFileSync(join(f.dir, 'new-entry.js'), 'const extra = 1;');
      if (kind === 'deleted-file') rmSync(page);
      if (kind === 'renamed-file') renameSync(page, join(dirname(page), 'other.js'));
    });
    await assert.rejects(preflightXhsExperience(f.options, live.fetcher), { code: 'EXPERIENCE_ARTIFACT_CHANGED' });
    assert.deepEqual(readFileSync(join(f.dir, 'services/api.js')), api); assert.equal(live.calls(), 1);
  });
}

for (const file of ['project.config.json', 'release-build.json', 'services/api.js']) {
  test(`XHS checks snapshot drift before revalidating changed ${file}`, async t => {
    const f = fixture(t);
    const changed = join(f.dir, file);
    const live = await readiness(t, () => writeFileSync(changed, '{"synthetic-broken":'));
    await assert.rejects(preflightXhsExperience(f.options, live.fetcher), error => {
      assert.equal(error.code, 'EXPERIENCE_ARTIFACT_CHANGED');
      assert.equal(error.message.includes(changed), false);
      assert.equal(error.message.includes('synthetic-broken'), false);
      return true;
    });
    assert.equal(live.calls(), 1);
  });
}

test('XHS rejects malformed or absent captured inputs without probing readiness', async t => {
  const f = fixture(t), meta = join(f.dir, 'release-build.json');
  writeFileSync(meta, '{"synthetic-private-fragment":');
  const noFetch = () => assert.fail('invalid artifact reached readiness');
  await assert.rejects(preflightXhsExperience(f.options, noFetch), error => {
    assert.equal(error.code, 'JSON_INVALID');
    assert.equal(error.message, 'JSON_INVALID: release-build.json is not valid JSON');
    return true;
  });
  rmSync(meta);
  await assert.rejects(preflightXhsExperience(f.options, noFetch), {
    code: 'FILE_MISSING', message: 'FILE_MISSING: release-build.json',
  });
});

for (const segment of ['dist', 'dist/build']) {
  test(`XHS rejects an aliased artifact ancestor ${segment} before probing`, async t => {
    const f = fixture(t), ancestor = join(f.root, segment);
    const separate = mkdtempSync(join(tmpdir(), 'xhs-other-artifact-'));
    t.after(() => rmSync(separate, { recursive: true, force: true }));
    const otherDirectory = join(separate, 'package');
    renameSync(ancestor, otherDirectory);
    symlinkSync(otherDirectory, ancestor);
    const live = await readiness(t, () => {});
    await assert.rejects(preflightXhsExperience(f.options, live.fetcher),
      { code: 'EXPERIENCE_ARTIFACT_UNSAFE' });
    assert.equal(live.calls(), 0);
  });
}

test('XHS rejects a byte-identical replacement artifact directory after readiness', async t => {
  const f = fixture(t), replacement = join(f.root, 'replacement');
  cpSync(f.dir, replacement, { recursive: true });
  const live = await readiness(t, () => {
    renameSync(f.dir, join(f.root, 'former-artifact'));
    renameSync(replacement, f.dir);
  });
  await assert.rejects(preflightXhsExperience(f.options, live.fetcher), { code: 'EXPERIENCE_ARTIFACT_CHANGED' });
  assert.equal(live.calls(), 1);
});

test('XHS preflight accepts a deliberately selected project-root alias', async t => {
  const f = fixture(t), aliasParent = mkdtempSync(join(tmpdir(), 'xhs-project-alias-'));
  t.after(() => rmSync(aliasParent, { recursive: true, force: true }));
  const alias = join(aliasParent, 'project');
  symlinkSync(f.root, alias);
  const live = await readiness(t, () => {});
  const report = await preflightXhsExperience({ ...f.options, xhsRoot: alias }, live.fetcher);
  assert.equal(report.status, 'EXPERIENCE_API_READY');
  assert.equal(live.calls(), 1);
});

for (const kind of ['file-alias', 'directory-alias', 'fifo', 'oversized', 'entry-limit', 'depth-limit', 'root-alias']) {
  test(`XHS experience rejects ${kind} before a network request`, async t => {
    const f = fixture(t);
    if (kind === 'file-alias') {
      writeFileSync(join(f.root, 'outside.js'), 'synthetic foreign bytes'); symlinkSync(join(f.root, 'outside.js'), join(f.dir, 'alias.js'));
    }
    if (kind === 'directory-alias') {
      mkdirSync(join(f.root, 'outside')); symlinkSync(join(f.root, 'outside'), join(f.dir, 'alias'));
    }
    if (kind === 'fifo') execFileSync('mkfifo', [join(f.dir, 'stream')]);
    if (kind === 'oversized') writeFileSync(join(f.dir, 'oversized.bin'), Buffer.alloc(2 * 1024 * 1024 + 1));
    if (kind === 'entry-limit') for (let i = 0; i < 4097; i++) writeFileSync(join(f.dir, `empty-${i}`), '');
    if (kind === 'depth-limit') mkdirSync(join(f.dir, ...Array.from({ length: 34 }, () => 'nested')), { recursive: true });
    if (kind === 'root-alias') {
      const outside = join(f.root, 'outside'); renameSync(f.dir, outside); symlinkSync(outside, f.dir);
    }
    await assert.rejects(preflightXhsExperience(f.options, () => assert.fail('unsafe artifact reached the network')),
      { code: 'EXPERIENCE_ARTIFACT_UNSAFE' });
  });
}

test('XHS readiness rejects a late non-API alias without reading its target', async t => {
  const f = fixture(t), foreign = join(f.root, 'outside.js'); writeFileSync(foreign, 'synthetic private external bytes');
  const live = await readiness(t, () => symlinkSync(foreign, join(f.dir, 'late-alias.js')));
  await assert.rejects(preflightXhsExperience(f.options, live.fetcher), { code: 'EXPERIENCE_ARTIFACT_UNSAFE' });
  assert.equal(live.calls(), 1); assert.equal(readFileSync(foreign, 'utf8'), 'synthetic private external bytes');
});

test('XHS experience rejects a filename that cannot roundtrip as UTF-8', async t => {
  const f = fixture(t);
  writeFileSync(join(f.dir, 'bad-\ufffd.js'), 'valid replacement-character filename');
  const invalid = Buffer.concat([Buffer.from(f.dir + '/bad-'), Buffer.from([0xff]), Buffer.from('.js')]);
  writeFileSync(invalid, 'synthetic unrepresentable filename');
  let calls = 0;
  const fetcher = async () => { calls++; return new Response('{"ready":true}', { headers: { 'Content-Type': 'application/json' } }); };
  await assert.rejects(preflightXhsExperience(f.options, fetcher), { code: 'EXPERIENCE_ARTIFACT_UNSAFE' });
  assert.equal(calls, 0);
  assert.equal(readFileSync(invalid, 'utf8'), 'synthetic unrepresentable filename');
});
