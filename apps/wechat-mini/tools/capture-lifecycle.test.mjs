import assert from 'node:assert/strict';import test from 'node:test';import{readFileSync}from'node:fs';import{runInNewContext}from'node:vm';
import { fileURLToPath } from 'node:url';
const captureSource = fileURLToPath(new URL('../miniprogram/pages/capture/index.js', import.meta.url));
function page(overrides = {}, navigate = ({ success }) => success()) {
  let p;
  let seq = 0;
  let owner = { actorId: 'user' };
  const removed = [], navigations = [], calls = [];
  const upload = {
    sanitize: async () => '/clean-' + (++seq),
    preflight: async path => ({ path, width: 600, height: 600, size: 99 }),
    resumableUpload: async (...args) => {
      calls.push(args);
      return { assetId: 'asset' };
    },
    ...overrides,
  };
  runInNewContext(readFileSync(captureSource, 'utf8'), {
    Page: v => p = v,
    require: name => name.endsWith('/session') ? { get: () => owner }
      : name.endsWith('/privacy') ? { requireAuthorization: async () => {} } : upload,
    wx: {
      chooseMedia: ({ success }) => success({ tempFiles: [{ tempFilePath: '/original' }] }),
      getFileSystemManager: () => ({ unlink: ({ filePath }) => removed.push(filePath) }),
      navigateTo: options => {
        navigations.push(options.url);
        navigate(options);
      },
    },
  }, { filename: captureSource });
  p.setData = v => Object.assign(p.data, v);
  p.onShow();
  return { p, removed, navigations, calls, signOut: () => owner = null };
}
test('capture handlers require consent, block duplicate choices, remove replacements and failed sanitized files',async()=>{
 const f=page();await f.p.choose();assert.equal(f.p.file,null);f.p.data.accepted=true;await f.p.choose();assert.equal(f.p.file.path,'/clean-1');await f.p.choose();assert.ok(f.removed.includes('/clean-1'));f.p.data.accepted=false;await f.p.upload();assert.equal(f.calls.length,0);
 const g=page({preflight:async()=>{throw Error('bad image');}});g.p.data.accepted=true;await g.p.choose();assert.deepEqual(g.removed,['/clean-1']);assert.equal(g.p.file,null);
 const original=page({sanitize:async()=>'/original'});original.p.data.accepted=true;await original.p.choose();assert.equal(original.p.file,null);assert.deepEqual(original.removed,[]);
 let release;const h=page({sanitize:()=>new Promise(r=>release=r)});h.p.data.accepted=true;const opening=h.p.choose();for(let i=0;i<5&&!release;i++)await Promise.resolve();await h.p.choose();assert.ok(release);h.p.onHide();release('/late');await opening;assert.equal(h.p.file,null);assert.equal(h.p.data.preview,'');assert.ok(h.removed.includes('/late'));
});
test('capture cancels hidden upload and fences late progress/completion from navigation or a new view',async()=>{
 let release,signal,progress;const f=page({resumableUpload:(_file,onProgress,cancel)=>{signal=cancel;progress=onProgress;return new Promise(r=>release=r);}});f.p.data.accepted=true;await f.p.choose();const uploading=f.p.upload();f.p.onHide();assert.equal(signal.cancelled,true);progress(100);release({assetId:'late'});await uploading;assert.equal(f.navigations.length,0);assert.equal(f.p.data.preview,'');assert.equal(f.p.data.progress,0);
 const g=page();g.p.data.accepted=true;await g.p.choose();await g.p.upload();assert.match(g.navigations[0],/assetId=asset/);assert.ok(g.removed.includes('/clean-1'));
 f.p.onShow();f.p.data.busy=true;f.p.consentChanged({detail:{value:[]}});assert.equal(f.p.data.busy,false);assert.equal(f.p.data.choosing,false);
});

test('editor navigation failure can be retried without uploading the same photo again', async () => {
  let attempts = 0;
  const f = page({}, options => {
    if (++attempts === 1) options.fail?.({ errMsg: 'navigateTo:fail page stack limit' });
    else options.success();
  });
  f.p.data.accepted = true;
  await f.p.choose();
  await f.p.upload();
  assert.equal(f.p.data.preview, '/clean-1');
  assert.equal(f.p.data.uploaded, true);
  assert.equal(f.p.data.busy, false);
  assert.match(f.p.data.error, /重试/);
  assert.deepEqual(f.removed, []);

  await f.p.upload();
  assert.deepEqual(f.navigations, [
    '/pages/editor/index?assetId=asset',
    '/pages/editor/index?assetId=asset',
  ]);
  assert.equal(f.calls.length, 1);
  assert.deepEqual(f.removed, ['/clean-1']);
  assert.equal(f.p.data.preview, '');
});

test('replacing a pending editor photo uploads the new selection', async () => {
  const uploaded = [];
  let attempts = 0;
  const f = page({
    resumableUpload: async file => {
      uploaded.push(file.path);
      return { assetId: 'asset-' + uploaded.length };
    },
  }, options => {
    if (++attempts === 1) options.fail?.({});
    else options.success();
  });
  f.p.data.accepted = true;
  await f.p.choose();
  await f.p.upload();
  await f.p.choose();
  assert.equal(f.p.data.uploaded, false);
  await f.p.upload();
  assert.deepEqual(uploaded, ['/clean-1', '/clean-2']);
  assert.deepEqual(f.navigations, [
    '/pages/editor/index?assetId=asset-1',
    '/pages/editor/index?assetId=asset-2',
  ]);
});

test('a late editor failure after hiding cannot restore the completed upload', async () => {
  let beginNavigation;
  const started = new Promise(resolve => { beginNavigation = resolve; });
  const f = page({}, beginNavigation);
  f.p.data.accepted = true;
  await f.p.choose();
  const pending = f.p.upload();
  const navigation = await started;
  assert.equal(f.p.data.uploaded, true);
  f.p.onHide();
  f.p.onShow();
  navigation.fail({});
  await pending;
  assert.equal(f.p.data.preview, '');
  assert.equal(f.p.data.uploaded, false);
  assert.equal(f.p.data.busy, false);
  assert.deepEqual(f.removed, ['/clean-1']);
});

test('signing out after an editor navigation failure clears the upload on retry', async () => {
  const f = page({}, ({ fail }) => fail?.({}));
  f.p.data.accepted = true;
  await f.p.choose();
  await f.p.upload();
  f.signOut();
  await f.p.upload();
  assert.equal(f.calls.length, 1);
  assert.equal(f.navigations.length, 1);
  assert.equal(f.p.data.uploaded, false);
  assert.equal(f.p.data.accepted, false);
});

test('signing out during upload clears the selection instead of opening the editor', async () => {
  let finishUpload;
  const f = page({ resumableUpload: () => new Promise(resolve => { finishUpload = resolve; }) });
  f.p.data.accepted = true;
  await f.p.choose();
  const pending = f.p.upload();
  f.signOut();
  finishUpload({ assetId: 'asset' });
  await pending;
  assert.deepEqual(f.navigations, []);
  assert.deepEqual(f.removed, ['/clean-1']);
  assert.equal(f.p.data.accepted, false);
  assert.match(f.p.data.error, /登录状态已变化/);
});
