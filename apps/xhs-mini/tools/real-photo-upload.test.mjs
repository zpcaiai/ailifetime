import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
import './purchase-owner.test.mjs';
import './captured-headers.test.mjs';
import './studio-consent.test.mjs';
import './export-cleanup.test.mjs';

const require = createRequire(new URL('../package.json', import.meta.url));
const ts = require('typescript');
const source = readFileSync(new URL('../src/services/real-photo-upload.ts', import.meta.url), 'utf8');
const program = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

function selectedAgeFields(targetAge = 62) {
  return { scopeSha256: '9'.repeat(64), priceVersion: 'photo-retail-cny.v3', expectedCount: 1,
    items: [{ itemId: `age-${targetAge}`, targetAge, status: 'awaiting_payment', commandId: null, downloadPath: null }] };
}

function platform(path, declaredSize) {
  return {
    chooseImage: ({ success }) => success({ tempFilePaths: [path] }),
    compressImage: ({ success }) => { const copy = path + '.compressed.jpg'; copyFileSync(path, copy); success({ tempFilePath: copy }); },
    getImageInfo: ({ success }) => success({ type: 'jpeg', width: 600, height: 600 }),
    getFileSystemManager: () => ({
      unlinkSync: path => unlinkSync(path),
      getFileInfo({ filePath, digestAlgorithm, success }) {
        assert.equal(digestAlgorithm, 'sha256');
        const bytes = readFileSync(filePath);
        success({ size: declaredSize ?? bytes.length, digest: createHash('sha256').update(bytes).digest('hex') });
      },
      readFile({ filePath, position, length, success }) {
        success({ data: Uint8Array.from(readFileSync(filePath).subarray(position, position + length)).buffer });
      },
    }),
  };
}

function load(xhs) {
  const exports = {};
  runInNewContext(program, { exports, xhs, ArrayBuffer, Uint8Array, setTimeout, clearTimeout });
  return exports.chooseAndUploadXhsPhoto;
}

test('XHS native compression bounds the longest edge and preserves original proportions',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'xhs-image-proportion-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const bytes=Buffer.from([255,216,255,224,1,2,3,4,255,217]);
 for(const[width,height,expected]of [[4000,3000,[2048,1536]],[3000,4000,[1536,2048]],[8192,2048,[2048,512]],[640,800,[640,800]]]){
  const path=join(directory,'source.jpg'),clean=join(directory,'compressed.jpg');writeFileSync(path,bytes);let options;
  const native=platform(path);
  native.compressImage=input=>{options=input;writeFileSync(clean,bytes);input.success({tempFilePath:clean});};
  native.getImageInfo=input=>input.success({type:'jpeg',width:input.src===path?width:expected[0],height:input.src===path?height:expected[1]});
  const request=async route=>route==='/v1/uploads'?{uploadId:'upload-fixture',nextOffset:0,chunkBytes:5242880}:route.endsWith('/chunks')?{nextOffset:bytes.length}:{uploadId:'upload-fixture',assetId:'asset-fixture',state:'available'};
  const result=await load(native)(request,'aspect-boundary',()=>true);
  assert.equal(result.assetId,'asset-fixture');assert.deepEqual([options.compressedWidth,options.compressedHeight],expected);
 }
});

test('XHS invalid source dimensions stop before compression or an API request',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'xhs-invalid-source-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const path=join(directory,'source.jpg');writeFileSync(path,Buffer.from([255,216,255,224,1,2,3,4,255,217]));
 for(const width of [0,-1,1.5,Infinity,NaN,65536]){
  const native=platform(path);let compressed=0,requests=0;
  native.getImageInfo=input=>input.success({type:'jpeg',width,height:1024});
  native.compressImage=input=>{compressed++;input.success({tempFilePath:path});};
  await assert.rejects(load(native)(async()=>{requests++;return{};},'invalid-source',()=>true),{message:'PHOTO_SOURCE_INVALID'});
  assert.equal(compressed,0);assert.equal(requests,0);
 }
});

test('XHS cancellation during source inspection cannot start native compression',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'xhs-source-cancel-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const path=join(directory,'source.jpg');writeFileSync(path,Buffer.from([255,216,255,224,1,2,3,4,255,217]));
 const native=platform(path);let visible=true,compressed=0,requests=0;
 native.getImageInfo=input=>{visible=false;input.success({type:'jpeg',width:2048,height:1024});};
 native.compressImage=input=>{compressed++;input.success({tempFilePath:path});};
 await assert.rejects(load(native)(async()=>{requests++;return{};},'source-inspect-cancel',()=>visible),{message:'PHOTO_UPLOAD_CANCELLED'});
 assert.equal(compressed,0);assert.equal(requests,0);
});

test('XHS refuses a compression result that aliases the original without deleting or sending it',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'xhs-original-alias-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const path=join(directory,'original.jpg'),bytes=Buffer.from([255,216,255,224,1,2,255,217]);writeFileSync(path,bytes);
 const native=platform(path);native.compressImage=input=>input.success({tempFilePath:path});
 let requests=0;
 await assert.rejects(load(native)(async()=>{requests++;return{uploadId:'upload',nextOffset:0,chunkBytes:5242880};},'alias-check',()=>true),{message:'PHOTO_SOURCE_INVALID'});
 assert.deepEqual(readFileSync(path),bytes);assert.equal(requests,0);
});

test('XHS removes only the generated compressed copy after success, local failure, HTTP failure or cancellation',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'xhs-upload-cleanup-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const bytes=Buffer.from([255,216,255,224,1,2,255,217]);
 for(const mode of ['success','format','size','read','create','chunk','complete','cancel-compress','cancel-read']){
  const path=join(directory,mode+'.jpg');writeFileSync(path,bytes);let current=true;
  const native=platform(path,mode==='size'?4*1024*1024+1:undefined),fs=native.getFileSystemManager();native.getFileSystemManager=()=>fs;
  if(mode==='format')native.getImageInfo=input=>input.success({width:600,height:600,type:input.src===path?'jpeg':'png'});
  if(mode==='read')fs.readFile=input=>input.success({data:new ArrayBuffer(1)});
  if(mode==='cancel-compress'){const compress=native.compressImage;native.compressImage=input=>{current=false;compress(input);};}
  if(mode==='cancel-read'){const read=fs.readFile;fs.readFile=input=>{current=false;read(input);};}
  const request=async route=>{
   if(mode==='chunk'&&route.endsWith('/chunks'))throw Error('HTTP_503');
   return route==='/v1/uploads'?(mode==='create'?null:{uploadId:'upload',nextOffset:0,chunkBytes:5242880}):route.endsWith('/chunks')?{nextOffset:bytes.length}:route.endsWith('/complete')?{uploadId:'upload',assetId:'asset',state:mode==='complete'?'scanning':'available'}:{cancelled:true};
  };
  const pending=load(native)(request,'cleanup-'+mode,()=>current);
  if(mode==='success')assert.equal((await pending).assetId,'asset');else await assert.rejects(pending);
  assert.equal(existsSync(path+'.compressed.jpg'),false,mode);assert.deepEqual(readFileSync(path),bytes,mode);
 }
});

test('XHS cleanup failure prevents asset delivery and blocks new selection until the owned copy is removed',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'xhs-cleanup-retry-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const path=join(directory,'original.jpg'),bytes=Buffer.from([255,216,255,224,1,2,255,217]);writeFileSync(path,bytes);
 const native=platform(path),fs=native.getFileSystemManager();native.getFileSystemManager=()=>fs;
 let fail=true,picks=0;const choose=native.chooseImage;native.chooseImage=input=>{picks++;choose(input);};
 fs.unlinkSync=path=>{if(fail)throw Error('synthetic cleanup failure');unlinkSync(path);};
 const request=async route=>route==='/v1/uploads'?{uploadId:'upload',nextOffset:0,chunkBytes:5242880}:route.endsWith('/chunks')?{nextOffset:bytes.length}:route.endsWith('/complete')?{uploadId:'upload',assetId:'asset',state:'available'}:{cancelled:true};
 const upload=load(native);
 await assert.rejects(upload(request,'cleanup-first',()=>true),{message:'PHOTO_UPLOAD_CLEANUP_FAILED'});
 assert.equal(existsSync(path+'.compressed.jpg'),true);assert.equal(picks,1);
 await assert.rejects(upload(request,'cleanup-blocked',()=>true),{message:'PHOTO_UPLOAD_CLEANUP_FAILED'});assert.equal(picks,1);
 fail=false;assert.equal((await upload(request,'cleanup-recovered',()=>true)).assetId,'asset');
 assert.equal(picks,2);assert.equal(existsSync(path+'.compressed.jpg'),false);assert.deepEqual(readFileSync(path),bytes);
});

test('XHS uploader serializes native copies until the pending upload and cleanup finish',async t=>{
 const directory=mkdtempSync(join(tmpdir(),'xhs-upload-serial-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const path=join(directory,'original.jpg'),bytes=Buffer.from([255,216,255,224,1,2,255,217]);writeFileSync(path,bytes);
 const native=platform(path);let release,started,picks=0;const ready=new Promise(resolve=>{started=resolve;}),choose=native.chooseImage,compress=native.compressImage;
 native.chooseImage=input=>{picks++;choose(input);};native.compressImage=input=>{if(!release){release=()=>compress(input);started();}else compress(input);};
 const upload=load(native),request=async route=>route==='/v1/uploads'?{uploadId:'upload',nextOffset:0,chunkBytes:5242880}:route.endsWith('/chunks')?{nextOffset:bytes.length}:{uploadId:'upload',assetId:'asset',state:'available'};
 const first=upload(request,'serial-first',()=>true);await ready;
 // Attach both outcomes before releasing native work, including on the old implementation.
 const second=assert.rejects(upload(request,'serial-second',()=>true),{message:'PHOTO_UPLOAD_BUSY'});
 const firstRelease=release;firstRelease();await second;
 assert.equal((await first).assetId,'asset');assert.equal(picks,1);assert.equal(existsSync(path+'.compressed.jpg'),false);assert.equal(existsSync(path),true);
});

function loadGeneration() {
  const generationSource = readFileSync(new URL('../src/services/real-photo-generation.ts', import.meta.url), 'utf8');
  const output = ts.transpileModule(generationSource, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  runInNewContext(output, { exports });
  return exports;
}

function loadExporter(xhs) {
  const source = readFileSync(new URL('../src/services/real-photo-export.ts', import.meta.url), 'utf8');
  const program = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  runInNewContext(program, { exports, xhs, ArrayBuffer, Uint8Array, setTimeout, clearTimeout,
    require(path) { assert.equal(path, './real-photo-generation'); return loadGeneration(); } });
  return exports;
}

const loadExport = xhs => loadExporter(xhs).saveXhsPhotoResult;

test('XHS terminal photo orders remain readable but never expose or export retained media', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'ltm-xhs-terminal-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const purchaseId = 'photo-' + '0'.repeat(64), commandId = purchaseId + ':age';
  const downloadPath = `/v1/timelines/${encodeURIComponent(commandId)}/nodes/62/image`;
  let state = 'refunded';
  const calls = [];
  const server = createServer((req, res) => {
    calls.push([req.method, req.url]); res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ data: { ...selectedAgeFields(), schemaVersion: 'ltm.photo-purchase.v1', purchaseId,
      sku: 'selected-age', currency: 'CNY', amountMinor: 590, state, paymentState: state, readyCount: 1,
      items: [{ itemId: 'age-62', targetAge: 62, status: 'ready', commandId, downloadPath,
        asset: { id: 'retained-image', sha256: 'a'.repeat(64), mimeType: 'image/jpeg', width: 600, height: 600, byteLength: 512 } }] } }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options) => (await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method: options.method })).json();
  const fs = { mkdirSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync,
    getFileInfo() { assert.fail('terminal order read private bytes'); } };
  const native = { env: { USER_DATA_PATH: dir }, getFileSystemManager: () => fs,
    saveImageToPhotosAlbum() { assert.fail('terminal order exported retained media'); } };
  const journey = loadGeneration(), quote = { purchaseId, amountMinor: 590 }, save = loadExport(native);
  for (state of ['refunded', 'closed', 'failed']) {
    const order = await journey.refreshXhsPhotoPurchase(request, purchaseId);
    assert.equal(order.paymentState, state);
    assert.equal(order.result, undefined);
    await assert.rejects(journey.fulfillXhsPhotoPurchase(request, purchaseId, quote), { message: 'PHOTO_PAYMENT_NOT_CONFIRMED' });
    await assert.rejects(save(request, quote, 'terminal-' + state, () => true), { message: 'PHOTO_RESULT_NOT_READY' });
  }
  assert.ok(calls.every(([method, path]) => method === 'GET' && path === '/v1/photo-purchases/' + purchaseId));
  assert.deepEqual(readdirSync(dir), []);
});

test('XHS studio restores real HTTP history without local media caching or payment; hidden and stale replies are discarded', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'ltm-xhs-studio-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ids = ['a', 'b', 'c'].map(c => 'photo-' + c.repeat(64));
  const summary = (purchaseId, sku = 'selected-age') => ({ purchaseId, sku, title: '合成照片订单',
    priceVersion: 'photo-retail-cny.v3', amountMinor: 590, currency: 'CNY', expectedCount: sku === 'selected-age' ? 1 : 21,
    paymentState: 'pending', createdAt: '2026-12-03T00:00:00.000Z' });
  let mode = '', release, entered, current = true;
  const calls = [];
  const firstPage = { items: [summary(ids[0]), summary(ids[1], 'lifespan-21')], nextCursor: ids[1] };
  const server = createServer((req, res) => {
    calls.push([req.method, req.url]); res.setHeader('Content-Type', 'application/json');
    const send = data => res.end(JSON.stringify(data));
    if (req.url === '/v1/session') return send({ session: { authenticationState: 'server_verified',
      purpose: 'age_transformation', actorId: 'fixture-consumer', roles: ['consumer'] } });
    if (req.url === '/v1/photo-purchases') {
      if (mode === 'pending-list') { release = () => send({ data: firstPage }); entered(); return; }
      return send({ data: firstPage });
    }
    if (req.url.includes('?cursor=')) return send({ data: {
      items: [summary(mode === 'duplicate' ? ids[0] : ids[2])], nextCursor: mode === 'cycle' ? ids[1] : null,
    } });
    const detail = { data: { ...selectedAgeFields(), schemaVersion: 'ltm.photo-purchase.v1', purchaseId: ids[0],
      sku: 'selected-age', currency: 'CNY', amountMinor: mode === 'price-change' ? 591 : 590,
      paymentState: 'pending', state: 'awaiting_payment', readyCount: 0 } };
    if (mode === 'pending-detail') { release = () => send(detail); entered(); return; }
    send(detail);
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options = {}) => {
    if (!current) throw new Error('MINI_PROGRAM_SESSION_CHANGED');
    const result = await (await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method: options.method ?? 'POST' })).json();
    if (!current) throw new Error('MINI_PROGRAM_SESSION_CHANGED');
    return result;
  };
  const hooks = {}, props = { active: true };
  const fs = { mkdirSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync,
    getFileInfo() { assert.fail('history must not read private image files'); } };
  const native = { env: { USER_DATA_PATH: dir }, getFileSystemManager: () => fs,
    saveImageToPhotosAlbum() { assert.fail('history must never save a photo implicitly'); } };
  const ports = {
    vue: { defineComponent: c => c, ref: value => ({ value }),
      watch: (_, handler) => { hooks.change = handler; }, onMounted: handler => { hooks.mount = handler; },
      onBeforeUnmount: handler => { hooks.unmount = handler; } },
    '../services/api': { photoRequestForCurrentSession: () => request, createIdempotencyKey: prefix => prefix + '-fixture' },
    '../services/real-photo-upload': {}, '../services/real-photo-generation': loadGeneration(),
    '../services/real-photo-export': loadExporter(native),
    '../utils/xhs-platform': { exchangePlatformSession() { assert.fail('history must not exchange a new platform identity'); } },
  };
  const compiler = require('vue/compiler-sfc');
  const descriptor = compiler.parse(readFileSync(new URL('../src/components/LivePhotoStudio.vue', import.meta.url), 'utf8')).descriptor;
  const compiled = ts.transpileModule(compiler.compileScript(descriptor, { id: 'xhs-history-unit' }).content,
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const exports = {};
  runInNewContext(compiled, { exports, require(path) { assert.ok(ports[path], path); return ports[path]; } });
  const ui = exports.default.setup(props, { expose() {} }); hooks.mount();
  await ui.loadHistory();
  assert.equal(ui.history.value.length, 2);
  assert.equal(ui.history.value[1].sku, 'lifespan-21');
  const beforeUnsupported = calls.length;
  await ui.restoreHistory(ui.history.value[1]);
  assert.equal(calls.length, beforeUnsupported);
  await ui.loadHistory(false);
  assert.equal(ui.history.value.length, 3);
  await ui.restoreHistory(ui.history.value[0]);
  assert.equal(ui.purchase.value.purchaseId, ids[0]);
  assert.equal(ui.purchase.value.targetAge, 62);
  ui.newPhoto(); assert.equal(ui.purchase.value, null); assert.equal(ui.asset.value, null); assert.equal(ui.accepted.value, false);
  await ui.loadHistory(); mode = 'price-change';
  await ui.restoreHistory(ui.history.value[0]);
  assert.equal(ui.purchase.value, null);
  assert.ok(ui.message.value.includes('无法恢复'));
  for (const fault of ['cycle', 'duplicate']) {
    mode = ''; await ui.loadHistory(); mode = fault;
    await ui.loadHistory(false);
    assert.equal(ui.history.value.length, 0);
    assert.ok(ui.message.value.includes('历史订单'));
  }
  mode = ''; await ui.loadHistory(); current = false;
  await ui.loadHistory(false);
  assert.equal(ui.history.value.length, 0);
  current = true;
  for (const fault of ['pending-list', 'pending-detail']) {
    mode = ''; if (fault === 'pending-detail') await ui.loadHistory();
    const ready = new Promise(resolve => { entered = resolve; }); mode = fault;
    const pending = fault === 'pending-list' ? ui.loadHistory() : ui.restoreHistory(ui.history.value[0]);
    await ready; props.active = false; hooks.change(false); release(); await pending;
    assert.equal(ui.history.value.length, 0); assert.equal(ui.purchase.value, null);
    props.active = true; hooks.change(true);
  }
  hooks.unmount();
  assert.ok(calls.every(([method]) => method === 'GET'));
  assert.deepEqual(readdirSync(dir), []);
});

test('XHS reads authenticated paginated photo history without hiding unsupported products', async t => {
  const journey = loadGeneration();
  const purchaseId = 'photo-' + '6'.repeat(64), nextId = 'photo-' + '7'.repeat(64);
  const row = { purchaseId, title: '停在某一岁', sku: 'selected-age', priceVersion: 'photo-retail-cny.v3',
    currency: 'CNY', amountMinor: 590, expectedCount: 1, paymentState: 'paid', createdAt: '2026-12-03T00:00:00.000Z' };
  let response = { items: [row], nextCursor: purchaseId };
  const calls = [];
  const server = createServer((req, res) => {
    calls.push(req.url); res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ data: response }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options) => {
    assert.equal(options.method, 'GET');
    return (await fetch(`http://127.0.0.1:${server.address().port}${path}`)).json();
  };
  const first = await journey.listXhsPhotoPurchases(request);
  assert.equal(first.items[0].purchaseId, purchaseId);
  assert.equal(first.nextCursor, purchaseId);
  response = { items: [{ ...row, purchaseId: nextId, sku: 'lifespan-21', amountMinor: 4990, expectedCount: 21 }], nextCursor: null };
  const second = await journey.listXhsPhotoPurchases(request, purchaseId);
  assert.equal(second.items.length, 1);
  assert.equal(second.items[0].sku, 'lifespan-21');
  assert.deepEqual(calls, ['/v1/photo-purchases', '/v1/photo-purchases?cursor=' + purchaseId]);
  const count = calls.length;
  await assert.rejects(journey.listXhsPhotoPurchases(request, '../../other'), { message: 'PHOTO_HISTORY_INVALID' });
  assert.equal(calls.length, count);
  for (response of [
    { items: [row, row], nextCursor: null }, { items: Array(26).fill(row), nextCursor: null },
    { items: [{ ...row, currency: 'USD' }], nextCursor: null },
    { items: [{ ...row, amountMinor: 1.5 }], nextCursor: null },
    { items: [{ ...row, createdAt: 'invalid' }], nextCursor: null },
    { items: [{ ...row, sku: 'selected-age', expectedCount: 2 }], nextCursor: null },
    { items: [], nextCursor: '../../next' }, { items: [], nextCursor: purchaseId },
  ]) await assert.rejects(journey.listXhsPhotoPurchases(request, purchaseId), { message: 'PHOTO_HISTORY_INVALID' });
});

test('XHS HTTP quote recovery binds scope hash, price version and requested age through fulfillment', async t => {
  const journey = loadGeneration(), purchaseId = 'photo-' + '5'.repeat(64);
  let patch = {};
  const server = createServer((req, res) => {
    res.setHeader('Content-Type', 'application/json');
    if (req.url === '/v1/capabilities/B07') res.end(JSON.stringify({ data: { state: 'persisted' } }));
    else res.end(JSON.stringify({ data: { ...selectedAgeFields(), schemaVersion: 'ltm.photo-purchase.v1', purchaseId,
      sku: 'selected-age', currency: 'CNY', amountMinor: 590, state: 'processing', paymentState: 'paid', readyCount: 0, ...patch } }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options = {}) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: options.method ?? 'POST', body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    return response.json();
  };
  const quote = await journey.refreshXhsPhotoPurchase(request, purchaseId);
  assert.equal(quote.targetAge, 62);
  assert.equal(quote.scopeSha256, '9'.repeat(64));
  assert.equal(quote.priceVersion, 'photo-retail-cny.v3');
  for (patch of [{ scopeSha256: 'a'.repeat(64) }, { priceVersion: 'photo-retail-cny.v2' }, selectedAgeFields(63)]) {
    await assert.rejects(journey.refreshXhsPhotoPurchase(request, purchaseId, quote), { message: 'PHOTO_QUOTE_CHANGED' });
    await assert.rejects(journey.fulfillXhsPhotoPurchase(request, purchaseId, quote), { message: 'PHOTO_QUOTE_CHANGED' });
  }
  patch = {};
  await assert.rejects(journey.createXhsPhotoPurchase(request,
    { assetId: 'available-asset', actorId: 'fixture-actor', currentAge: 34, targetAge: 61 }, 'wrong-age', () => true),
  { message: 'PHOTO_QUOTE_CHANGED' });
  for (patch of [{ scopeSha256: 'bad' }, { priceVersion: '' }, { state: 'invented' }, { paymentState: 'invented' },
    { expectedCount: 2 }, { items: [] }]) {
    await assert.rejects(journey.refreshXhsPhotoPurchase(request, purchaseId), { message: 'PHOTO_PURCHASE_INVALID' });
  }
});

test('XHS reconciles only marked owned export remnants before allowing more private writes', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'ltm-xhs-recover-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const owned = join(dir, 'ltm-export-crashed');
  const foreign = join(dir, 'ltm-export-other');
  mkdirSync(owned); mkdirSync(foreign);
  writeFileSync(join(owned, '.owner'), 'ltm.private-photo-export.v1\n');
  writeFileSync(join(owned, 'result.jpg'), 'synthetic-private-media');
  writeFileSync(join(foreign, 'photo.jpg'), 'unrelated');
  const fs = { mkdirSync, readdirSync, readFileSync, rmdirSync, unlinkSync, writeFileSync, getFileInfo() {} };
  const native = { env: { USER_DATA_PATH: dir }, getFileSystemManager: () => fs, saveImageToPhotosAlbum() {} };
  const exporter = loadExporter(native);
  fs.unlinkSync = () => { throw new Error('DENIED'); };
  assert.throws(() => exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  await assert.rejects(exporter.saveXhsPhotoResult(() => assert.fail('cleanup failure must block network'),
    { purchaseId: 'photo-' + '3'.repeat(64), amountMinor: 590 }, 'new-export', () => true),
  { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  assert.equal(readFileSync(join(owned, 'result.jpg'), 'utf8'), 'synthetic-private-media');
  fs.unlinkSync = unlinkSync;
  exporter.reconcileXhsPhotoExports();
  assert.deepEqual(readdirSync(dir), ['ltm-export-other']);
  assert.equal(readFileSync(join(foreign, 'photo.jpg'), 'utf8'), 'unrelated');
  exporter.reconcileXhsPhotoExports();
  let release;
  const pending = exporter.saveXhsPhotoResult(() => new Promise(resolve => { release = resolve; }),
    { purchaseId: 'photo-' + '3'.repeat(64), amountMinor: 590 }, 'pending-export', () => true);
  assert.throws(() => exporter.reconcileXhsPhotoExports(), { message: 'PHOTO_EXPORT_BUSY' });
  await assert.rejects(exporter.saveXhsPhotoResult(() => assert.fail('concurrent operation'),
    { purchaseId: 'photo-' + '3'.repeat(64), amountMinor: 590 }, 'other-export', () => true),
  { message: 'PHOTO_EXPORT_BUSY' });
  release({ data: {} });
  await assert.rejects(pending, { message: 'PHOTO_PURCHASE_INVALID' });
  exporter.reconcileXhsPhotoExports();
});

test('XHS export reads fresh authorized bytes, verifies disk SHA256, saves explicitly and removes private files', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'ltm-xhs-export-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const bytes = Buffer.from([255, 216, 255, 224, 1, 2, 3, 4, 255, 217]);
  const purchaseId = 'photo-' + '3'.repeat(64), commandId = purchaseId + ':age';
  const downloadPath = `/v1/timelines/${encodeURIComponent(commandId)}/nodes/62/image`;
  const image = { id: 'image-result', sha256: createHash('sha256').update(bytes).digest('hex'),
    mimeType: 'image/jpeg', byteLength: bytes.length, width: 600, height: 600 };
  let mode = '', visible = true, reads = 0, downloads = 0, saved = 0;
  const order = () => ({ data: { ...selectedAgeFields(), schemaVersion: 'ltm.photo-purchase.v1', sku: 'selected-age', currency: 'CNY',
    purchaseId, amountMinor: 590, state: 'ready', paymentState: 'paid', readyCount: 1,
    items: [{ itemId: 'age-62', commandId, targetAge: 62, status: 'ready', asset: image, downloadPath }] } });
  const server = createServer((req, res) => {
    if (req.url === downloadPath) { downloads++; res.end(mode === 'corrupt' ? Buffer.alloc(bytes.length) : bytes); }
    else { reads++; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(order())); }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options) => {
    assert.equal(options.method, 'GET');
    if (mode === 'revoke' && reads === 1) throw new Error('API_HTTP_403');
    const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`);
    if (options.responseType === 'arraybuffer') {
      assert.equal(path, downloadPath);
      const result = await res.arrayBuffer();
      if (mode === 'hidden') visible = false;
      return mode === 'not-binary' ? {} : result;
    }
    const data = await res.json();
    if (mode === 'not-ready') {
      data.data.readyCount = 0; data.data.state = 'processing'; data.data.items[0].status = 'pending';
    }
    if (mode === 'changed' && reads === 2) data.data.items[0].asset.sha256 = 'f'.repeat(64);
    return data;
  };
  const fs = {
    mkdirSync, rmdirSync, unlinkSync, readdirSync, readFileSync,
    writeFileSync(path, data) {
      writeFileSync(path, Buffer.from(data));
      if (mode === 'write-failure') throw new Error('DISK_FULL');
    },
    getFileInfo({ filePath, digestAlgorithm, success }) {
      assert.equal(digestAlgorithm, 'sha256');
      const data = readFileSync(filePath);
      if (mode === 'verify-hidden') visible = false;
      success({ size: data.length, digest: createHash('sha256').update(data).digest('hex') });
    },
  };
  const native = { env: { USER_DATA_PATH: dir }, getFileSystemManager: () => fs,
    saveImageToPhotosAlbum({ filePath, success, fail }) {
      assert.deepEqual(readFileSync(filePath), bytes);
      if (mode === 'permission') fail();
      else { saved++; success({}); }
    } };
  const save = loadExport(native);
  const quote = { purchaseId, amountMinor: 590 };
  await save(request, quote, 'export-success', () => visible);
  assert.equal(saved, 1);
  assert.equal(reads, 2);
  assert.equal(downloads, 1);
  assert.deepEqual(readdirSync(dir), []);
  for (const [scenario, message] of [
    ['corrupt', 'PHOTO_RESULT_INTEGRITY_FAILED'], ['hidden', 'PHOTO_EXPORT_CANCELLED'],
    ['verify-hidden', 'PHOTO_EXPORT_CANCELLED'], ['not-binary', 'PHOTO_RESULT_INTEGRITY_FAILED'],
    ['not-ready', 'PHOTO_RESULT_NOT_READY'], ['permission', 'PHOTO_ALBUM_SAVE_FAILED'],
    ['revoke', 'API_HTTP_403'], ['changed', 'PHOTO_RESULT_CHANGED'], ['write-failure', 'DISK_FULL'],
  ]) await t.test(scenario, async () => {
    mode = scenario; visible = true; reads = 0;
    await assert.rejects(save(request, quote, `export-${scenario}`, () => visible), { message });
    assert.equal(saved, 1);
    assert.deepEqual(readdirSync(dir), []);
  });
  mode = ''; reads = 0;
  const occupied = join(dir, 'ltm-export-collision');
  mkdirSync(occupied);
  writeFileSync(join(occupied, 'foreign.jpg'), bytes);
  await assert.rejects(save(request, quote, 'collision', () => true));
  assert.deepEqual(readFileSync(join(occupied, 'foreign.jpg')), bytes);
  rmSync(occupied, { recursive: true });
  fs.unlinkSync = () => { throw new Error('PHOTO_EXPORT_CLEANUP_FAILED'); };
  reads = 0;
  await assert.rejects(save(request, quote, 'cleanup-failed', () => true), { message: 'PHOTO_EXPORT_CLEANUP_FAILED' });
  assert.equal(saved, 2);
  assert.ok(readdirSync(dir).includes('ltm-export-cleanup-failed'));
  await assert.rejects(save(request, quote, '../unsafe', () => true), { message: 'PHOTO_EXPORT_KEY_INVALID' });
  await assert.rejects(loadExport(undefined)(request, quote, 'unavailable', () => true), { message: 'XHS_EXPORT_UNAVAILABLE' });
});

test('XHS ready result is bound to the purchased command, age and verified image metadata', async () => {
  const journey = loadGeneration();
  const purchaseId = 'photo-' + '2'.repeat(64);
  const commandId = purchaseId + ':age';
  const downloadPath = `/v1/timelines/${encodeURIComponent(commandId)}/nodes/62/image`;
  const asset = { id: 'image-result', sha256: 'a'.repeat(64), mimeType: 'image/jpeg', byteLength: 512,
    width: 600, height: 600 };
  const item = { itemId: 'age-62', commandId, targetAge: 62, status: 'ready', asset, downloadPath };
  const data = { ...selectedAgeFields(), schemaVersion: 'ltm.photo-purchase.v1', purchaseId, sku: 'selected-age', currency: 'CNY',
    amountMinor: 590, state: 'ready', paymentState: 'paid', readyCount: 1, items: [item] };
  const read = patch => journey.refreshXhsPhotoPurchase(async () => ({ data: { ...data, ...patch } }), purchaseId);
  const result = await read({});
  assert.equal(result.result.downloadPath, downloadPath);
  assert.equal(result.result.sha256, asset.sha256);
  assert.equal(result.result.mimeType, 'image/jpeg');
  assert.equal(result.result.byteLength, 512);
  for (const patch of [
    { items: undefined }, { items: [item, item] }, { items: [{ ...item, commandId: 'other:age' }] },
    { items: [{ ...item, targetAge: 63 }] }, { items: [{ ...item, status: 'processing' }] },
    { items: [{ ...item, downloadPath: 'https://untrusted.invalid/image.jpg' }] },
    { items: [{ ...item, asset: { ...asset, sha256: 'bad' } }] },
    { items: [{ ...item, asset: { ...asset, mimeType: 'text/html' } }] },
    { items: [{ ...item, asset: { ...asset, byteLength: 25 * 1024 * 1024 + 1 } }] },
    { items: [{ ...item, asset: { ...asset, width: 0 } }] },
    { paymentState: 'pending' },
  ]) await assert.rejects(read(patch), { message: 'PHOTO_RESULT_INVALID' });
  assert.equal((await read({ readyCount: 0, state: 'processing', items: [{ ...item, status: 'pending' }] })).result, undefined);
});

test('XHS file bytes, checksum and range reach a real HTTP receiver; loss of visibility cancels', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'ltm-xhs-upload-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'fixture.jpg');
  const bytes = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3, 4, 0xff, 0xd9]);
  writeFileSync(path, bytes);
  const digest = createHash('sha256').update(bytes).digest('hex');
  const requests = [];
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    requests.push({ route: req.url, headers: req.headers, body: Buffer.concat(chunks) });
    const result = req.url === '/v1/uploads' ? { uploadId: 'upload_fixture', chunkBytes: 5242880, nextOffset: 0 }
      : req.url.endsWith('/chunks') ? { nextOffset: bytes.length }
      : req.url.endsWith('/complete') ? { uploadId: 'upload_fixture', assetId: 'asset_fixture', state: 'available' }
      : { cancelled: true };
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(result));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  let visible = true;
  let cancelOnChunk = false;
  const request = async (route, options) => {
    const binary = options.body instanceof ArrayBuffer;
    const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...options.headers },
      body: binary ? options.body : JSON.stringify(options.body),
    });
    if (cancelOnChunk && route.endsWith('/chunks')) visible = false;
    return response.json();
  };
  const upload = load(platform(path));
  assert.deepEqual({ ...await upload(request, 'xhs-upload-unique-key', () => visible) }, { assetId: 'asset_fixture' });
  assert.equal(JSON.parse(requests[0].body).fileDigest, digest);
  assert.deepEqual(requests[1].body, bytes);
  assert.equal(requests[1].headers['content-type'], 'application/octet-stream');
  assert.equal(requests[1].headers['content-range'], `bytes 0-${bytes.length - 1}/${bytes.length}`);
  assert.equal(requests[1].headers['x-chunk-sha256'], digest);
  assert.equal(JSON.parse(requests[2].body).fileDigest, digest);
  cancelOnChunk = true;
  await assert.rejects(upload(request, 'xhs-upload-cancel-key', () => visible), { message: 'PHOTO_UPLOAD_CANCELLED' });
  assert.deepEqual(requests.slice(3).map(row => row.route), [
    '/v1/uploads', '/v1/uploads/upload_fixture/chunks', '/v1/uploads/upload_fixture/cancel',
  ]);
  const oversized = load(platform(path, 4 * 1024 * 1024 + 1));
  await assert.rejects(oversized(() => assert.fail('oversized data reached network'), 'large-key', () => true),
    { message: 'PHOTO_SIZE_OR_DIGEST_INVALID' });
});

test('XHS sends self-consent, media intake and server quote over HTTP, and fulfills only a paid order', async t => {
  const journey = loadGeneration();
  const purchaseId = 'photo-' + '1'.repeat(64);
  const orderPath = '/v1/photo-purchases/' + purchaseId;
  const calls = [];
  let paymentState = 'pending';
  const server = createServer(async (req, res) => {
    const parts = [];
    for await (const part of req) parts.push(part);
    const bytes = Buffer.concat(parts);
    calls.push({ path: req.url, method: req.method, idempotency: req.headers['idempotency-key'],
      body: bytes.length ? JSON.parse(bytes) : null });
    const data = { ...selectedAgeFields(), schemaVersion: 'ltm.photo-purchase.v1', purchaseId, sku: 'selected-age', currency: 'CNY',
      amountMinor: 590, state: paymentState === 'paid' ? 'processing' : 'awaiting_payment', paymentState, readyCount: 0 };
    const response = req.url === '/v1/session' ? { session: {
      authenticationState: 'server_verified', roles: ['consumer'], actorId: 'fixture-consumer', purpose: 'age_transformation',
    } } : req.url === '/v1/capabilities/B07' ? { data: { state: 'persisted' } } : { data };
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(response));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options = {}) => {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: options.method ?? 'POST',
      headers: { 'Content-Type': 'application/json', ...options.headers },
      body: options.body === undefined ? undefined : JSON.stringify(options.body),
    });
    return response.json();
  };
  const actorId = await journey.verifiedPhotoActor(request);
  const input = { actorId, assetId: 'available-asset', currentAge: 34, targetAge: 62 };
  await assert.rejects(journey.createXhsPhotoPurchase(request, { ...input, currentAge: 16 }, 'quote-key', () => true),
    { message: 'PHOTO_INPUT_INVALID' });
  const order = await journey.createXhsPhotoPurchase(request, input, 'quote-key', () => true);
  assert.equal(order.amountMinor, 590);
  assert.deepEqual(calls.map(call => call.path), ['/v1/session', '/v1/commands', '/v1/capabilities/B07',
    '/v1/capabilities/B08', '/v1/photo-purchases']);
  assert.deepEqual(calls[1].body.input.scope, { resource: 'media.asset:available-asset', actions: ['ingest', 'transform'] });
  assert.equal(calls[1].body.input.participantId, actorId);
  assert.deepEqual(calls[4].body.generation.targetAges, [62]);
  assert.equal(calls[4].body.amountMinor, undefined);
  assert.equal(calls[4].idempotency, 'quote-key-purchase');
  await assert.rejects(journey.fulfillXhsPhotoPurchase(request, purchaseId), { message: 'PHOTO_PAYMENT_NOT_CONFIRMED' });
  assert.equal(calls.at(-1).path, orderPath);
  assert.ok(calls.every(call => !call.path.endsWith('/fulfill')));
  paymentState = 'paid';
  assert.equal((await journey.fulfillXhsPhotoPurchase(request, purchaseId)).state, 'processing');
  assert.deepEqual(calls.slice(-2).map(call => [call.method, call.path]), [
    ['GET', orderPath], ['POST', orderPath + '/fulfill'],
  ]);
});

test('XHS order recovery and fulfillment retain the quoted amount and order', async t => {
  const journey = loadGeneration();
  const purchaseId = 'photo-' + '1'.repeat(64);
  const snapshot = { purchaseId, amountMinor: 590 };
  let amountMinor = 590;
  let returnedId = purchaseId;
  let fulfillCalls = 0;
  let fulfilledAmount = 590;
  const server = createServer((req, res) => {
    const fulfilling = req.url.endsWith('/fulfill');
    if (fulfilling) fulfillCalls++;
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ data: { ...selectedAgeFields(), schemaVersion: 'ltm.photo-purchase.v1', purchaseId: returnedId,
      sku: 'selected-age', currency: 'CNY', amountMinor: fulfilling ? fulfilledAmount : amountMinor,
      state: 'processing', paymentState: 'paid', readyCount: 0 } }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options = {}) =>
    (await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method: options.method ?? 'POST' })).json();
  amountMinor = 690;
  await assert.rejects(journey.refreshXhsPhotoPurchase(request, purchaseId, snapshot), { message: 'PHOTO_QUOTE_CHANGED' });
  await assert.rejects(journey.fulfillXhsPhotoPurchase(request, purchaseId, snapshot), { message: 'PHOTO_QUOTE_CHANGED' });
  assert.equal(fulfillCalls, 0);
  amountMinor = 590;
  returnedId = 'photo-' + '2'.repeat(64);
  await assert.rejects(journey.refreshXhsPhotoPurchase(request, purchaseId, snapshot), { message: 'PHOTO_PURCHASE_INVALID' });
  returnedId = purchaseId;
  fulfilledAmount = 690;
  await assert.rejects(journey.fulfillXhsPhotoPurchase(request, purchaseId, snapshot), { message: 'PHOTO_QUOTE_CHANGED' });
  fulfilledAmount = 590;
  assert.equal((await journey.fulfillXhsPhotoPurchase(request, purchaseId, snapshot)).amountMinor, 590);
});

// Real owned HTTP/file operations with native boundary adapters. These cases
// qualify the shipped TS/Vue code; they do not claim official-device acceptance.
const apiSource = readFileSync(new URL('../src/services/api.ts', import.meta.url), 'utf8');
const apiTree = ts.createSourceFile('api.ts', apiSource, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
const sessionFunctions = new Set(['setAccessToken', 'captureSessionContinuity', 'photoRequestForCurrentSession']);
const sessionDeclarations = apiTree.statements.filter(node => sessionFunctions.has(node.name?.text));
assert.equal(sessionDeclarations.length, sessionFunctions.size);
const sessionApiCode = ts.transpileModule(sessionDeclarations.map(node => node.getText(apiTree)).join('\n'), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

async function uploadOutcomeFixture(t, timers = { setTimeout, clearTimeout }) {
  const directory = mkdtempSync(join(tmpdir(), 'xhs-upload-outcome-'));
  const original = join(directory, 'synthetic.jpg');
  const jpeg = createRequire(new URL('../../../services/client-integration-broker/package.json', import.meta.url))('jpeg-js');
  const bytes = jpeg.encode({ data: Buffer.alloc(512 * 512 * 4, 127), width: 512, height: 512 }, 80).data;
  writeFileSync(original, bytes);
  const native = platform(original), rows = [], hooks = {}, props = { active: true };
  const state = { create: 'ok', chunk: 'ok', complete: 'ok', cancel: 'ok', hidden: '', current: true,
    changedSession: false, selected: original, reads: 0 };
  let requestedKeys = 0;
  let completionPause;
  native.chooseImage = ({ success }) => success({ tempFilePaths: [state.selected] });
  native.compressImage = ({ src, success }) => {
    const copy = src + '.compressed.jpg';
    copyFileSync(src, copy);
    success({ tempFilePath: copy });
  };
  const filesystem = native.getFileSystemManager();
  const readFile = filesystem.readFile;
  filesystem.readFile = input => { state.reads++; readFile(input); };
  native.getFileSystemManager = () => filesystem;
  const server = createServer(async (req, res) => {
    const parts = []; for await (const part of req) parts.push(part);
    const body = Buffer.concat(parts); rows.push({ path: req.url, body, key: req.headers['idempotency-key'] });
    if (req.url.endsWith('/cancel') && state.cancel === 'network') { req.socket.destroy(); return; }
    const stage = req.url === '/v1/uploads' ? 'create' : req.url.split('/').at(-1) === 'chunks' ? 'chunk' : req.url.split('/').at(-1);
    if (stage === 'complete' && completionPause) {
      const { entered, resume } = completionPause;
      completionPause = undefined;
      entered();
      await resume;
    }
    res.setHeader('content-type', 'application/json');
    if (state[stage] === 'reject') { res.statusCode = 503; res.end(JSON.stringify({ error: stage })); return; }
    const data = stage === 'create' ? state.create === 'null' ? null : {
      uploadId: state.create === 'id' ? '../foreign' : 'owned-upload',
      nextOffset: state.create === 'offset' ? 1 : 0, chunkBytes: 5242880,
    } : stage === 'chunk' ? { nextOffset: body.length }
      : stage === 'complete' ? { uploadId: state.complete === 'id' ? 'other-upload' : 'owned-upload',
        assetId: 'synthetic-asset', state: state.complete === 'invalid' ? 'scanning' : 'available' }
      : state.cancel === 'null' ? null : state.cancel === 'empty' ? {} : { cancelled: state.cancel !== 'false', requestId: 'synthetic-request' };
    res.end(JSON.stringify(data));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(async () => { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); rmSync(directory, { recursive: true, force: true }); });
  const request = async (path, options = {}) => {
    if (state.changedSession) throw new Error('MINI_PROGRAM_SESSION_CHANGED');
    const res = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method: 'POST', headers: { 'content-type': 'application/json', ...options.headers },
      body: options.body instanceof ArrayBuffer ? options.body : JSON.stringify(options.body),
    });
    const result = await res.json();
    const stage = path === '/v1/uploads' ? 'create' : path.endsWith('/chunks') ? 'chunk' : path.endsWith('/complete') ? 'complete' : 'cancel';
    if (state.hidden === stage) state.current = false;
    if (!res.ok) throw new Error(`HTTP_${stage}_${res.status}`);
    if (stage === 'chunk' && state.chunk === 'session') { state.changedSession = true; throw new Error('MINI_PROGRAM_SESSION_CHANGED'); }
    return result;
  };
  const upload = {};
  runInNewContext(program, { exports: upload, xhs: native, Error, ArrayBuffer, Uint8Array, ...timers });
  const sessionApi = {};
  runInNewContext(sessionApiCode, { exports: sessionApi, Error, currentAccessToken: null, currentSessionGeneration: {},
    requestForCapturedMiniSession: () => request });
  sessionApi.setAccessToken('synthetic-consumer');
  const generation = loadGeneration();
  const ports = {
    vue: { defineComponent: c => c, ref: value => ({ value }), watch: (_, handler) => { hooks.watch = handler; },
      onMounted: handler => { hooks.mount = handler; }, onBeforeUnmount: handler => { hooks.unmount = handler; } },
    '../services/api': {
      ...sessionApi,
      createIdempotencyKey: prefix => `${prefix}-outcome-${++requestedKeys}`,
    },
    '../services/real-photo-upload': upload,
    '../services/real-photo-generation': {
      ...generation,
      async verifiedPhotoActor() {
        state.onActorVerified?.();
        return 'synthetic-consumer';
      },
    },
    '../services/real-photo-export': { reconcileXhsPhotoExports() {} },
    '../utils/xhs-platform': {},
  };
  const compiler = require('vue/compiler-sfc');
  const descriptor = compiler.parse(readFileSync(new URL('../src/components/LivePhotoStudio.vue', import.meta.url), 'utf8')).descriptor;
  const compiled = ts.transpileModule(compiler.compileScript(descriptor, { id: 'xhs-upload-outcome' }).content,
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const component = {};
  runInNewContext(compiled, { exports: component, Error, require(path) { assert.ok(ports[path], path); return ports[path]; } });
  const mountStudio = () => {
    const studio = component.default.setup(props, { expose() {} });
    hooks.mount();
    return studio;
  };
  const ui = mountStudio();
  return { state, rows, ui, props, hooks, bytes, original,
    run: () => upload.chooseAndUploadXhsPhoto(request, 'owned-operation', () => state.current),
    remountStudio() { hooks.unmount(); return mountStudio(); },
    holdNativeRead(stage) {
      const imageInfo = stage === 'source-info' || stage === 'compressed-info';
      const port = imageInfo ? native : filesystem;
      const name = imageInfo ? 'getImageInfo' : stage === 'file-info' ? 'getFileInfo' : 'readFile';
      const normal = port[name];
      return new Promise(entered => {
        port[name] = input => {
          if (imageInfo && (input.src === original) !== (stage === 'source-info')) {
            normal.call(port, input);
            return;
          }
          port[name] = normal;
          normal.call(port, { ...input, success: value => entered(() => input.success(value)) });
        };
      });
    },
    holdCompletion() {
      let entered, release;
      const ready = new Promise(resolve => { entered = resolve; });
      const resume = new Promise(resolve => { release = resolve; });
      completionPause = { entered, resume };
      return { ready, release };
    },
    selectDifferentPhoto() {
      const path = join(directory, 'alternate.jpg');
      writeFileSync(path, jpeg.encode({ data: Buffer.alloc(512 * 512 * 4, 63), width: 512, height: 512 }, 80).data);
      state.selected = path;
    },
    reinstallSession() { sessionApi.setAccessToken('synthetic-consumer'); },
    assertLocalCleanup() { assert.deepEqual(readdirSync(directory), ['synthetic.jpg']); assert.deepEqual(readFileSync(original), bytes); },
  };
}

for (const stage of ['source-info', 'compressed-info', 'file-info', 'read-bytes']) {
  test(`XHS ${stage} deadline releases upload and ignores the late native read`, async t => {
    const deadlines = new Map();
    const f = await uploadOutcomeFixture(t, {
      setTimeout(callback, delay) {
        const token = Symbol();
        deadlines.set(token, { callback, delay });
        return token;
      },
      clearTimeout(token) { deadlines.delete(token); },
    });
    const entered = f.holdNativeRead(stage);
    const pending = f.run();
    const releaseLate = await entered;
    await new Promise(setImmediate);
    assert.equal(deadlines.size, 1, 'the stalled read must have a bounded callback deadline');
    const [[token, { callback, delay }]] = deadlines;
    assert.equal(delay, 30_000);
    const rejection = assert.rejects(pending, { message: 'PHOTO_NATIVE_READ_TIMEOUT' });
    deadlines.delete(token);
    callback();
    await rejection;
    f.assertLocalCleanup();
    assert.equal(f.rows.length, 0, 'timeout must precede any broker request');
    releaseLate();
    assert.equal((await f.run()).assetId, 'synthetic-asset');
    assert.deepEqual(f.rows.map(row => row.path), ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/complete']);
    f.assertLocalCleanup();
    assert.equal(deadlines.size, 0);
  });
}

function assertUnknownUpload(error, message, uploadId) {
  assert.equal(error.message, message); assert.equal(error.requiresReconciliation, true);
  assert.equal(error.uploadId, uploadId); return true;
}

for (const cancel of ['reject', 'network', 'null', 'empty', 'false']) {
  test(`XHS unknown abort ${cancel} retains primary failure and validated upload binding`, async t => {
    const f = await uploadOutcomeFixture(t); f.state.chunk = 'reject'; f.state.cancel = cancel;
    await assert.rejects(f.run(), e => assertUnknownUpload(e, 'HTTP_chunk_503', 'owned-upload'));
    assert.deepEqual(f.rows.map(r => r.path), ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/cancel']);
    assert.equal(f.rows.at(-1).key, 'owned-operation-cancel'); f.assertLocalCleanup();
  });
}
for (const complete of ['reject', 'invalid', 'id', 'hidden']) {
  test(`XHS completion ${complete} is pending without aborting possibly available media`, async t => {
    const f = await uploadOutcomeFixture(t);
    if (complete === 'hidden') f.state.hidden = 'complete'; else f.state.complete = complete;
    const message = complete === 'reject' ? 'HTTP_complete_503' : complete === 'hidden' ? 'PHOTO_UPLOAD_CANCELLED' : 'PHOTO_UPLOAD_RESULT_INVALID';
    await assert.rejects(f.run(), e => assertUnknownUpload(e, message, 'owned-upload'));
    assert.deepEqual(f.rows.map(r => r.path), ['/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/complete']);
    f.assertLocalCleanup();
  });
}
for (const create of ['reject', 'id', 'null']) {
  test(`XHS creation ${create} remains unknown without using an untrusted upload ID`, async t => {
    const f = await uploadOutcomeFixture(t); f.state.create = create;
    await assert.rejects(f.run(), e => assertUnknownUpload(e, create === 'reject' ? 'HTTP_create_503' : 'PHOTO_UPLOAD_SESSION_INVALID', undefined));
    assert.deepEqual(f.rows.map(r => r.path), ['/v1/uploads']); f.assertLocalCleanup();
  });
}
for (const scenario of ['chunk', 'grant', 'hidden']) {
  test(`XHS confirmed abort after ${scenario} retains a recoverable original error`, async t => {
    const f = await uploadOutcomeFixture(t);
    if (scenario === 'chunk') f.state.chunk = 'reject';
    if (scenario === 'grant') f.state.create = 'offset';
    if (scenario === 'hidden') f.state.hidden = 'create';
    const message = scenario === 'chunk' ? 'HTTP_chunk_503' : scenario === 'grant' ? 'PHOTO_UPLOAD_SESSION_INVALID' : 'PHOTO_UPLOAD_CANCELLED';
    await assert.rejects(f.run(), e => { assert.equal(e.message, message); assert.notEqual(e.requiresReconciliation, true); return true; });
    assert.equal(f.rows.filter(r => r.path.endsWith('/cancel')).length, 1);
    assert.equal(f.rows.filter(r => r.path.endsWith('/complete')).length, 0); f.assertLocalCleanup();
  });
}
test('XHS session change cannot switch identity to clean an original upload', async t => {
  const f = await uploadOutcomeFixture(t); f.state.chunk = 'session';
  await assert.rejects(f.run(), e => assertUnknownUpload(e, 'MINI_PROGRAM_SESSION_CHANGED', 'owned-upload'));
  assert.equal(f.rows.length, 2); f.assertLocalCleanup();
});
for (const scenario of ['create', 'cancel', 'complete', 'session']) {
  test(`XHS studio shows pending guidance for unknown ${scenario} outcome`, async t => {
    const f = await uploadOutcomeFixture(t);
    if (scenario === 'create') f.state.create = 'reject';
    if (scenario === 'cancel') { f.state.chunk = 'reject'; f.state.cancel = 'reject'; }
    if (scenario === 'complete') f.state.complete = 'reject';
    if (scenario === 'session') f.state.chunk = 'session';
    f.ui.acceptConsent({ detail: { value: ['self'] } }); await f.ui.uploadPhoto();
    assert.equal(f.ui.message.value, '上传状态尚未确认，请先核对作品或联系客服，暂勿重复上传。');
    assert.equal(f.ui.asset.value, null); assert.equal(f.ui.busy.value, false); f.assertLocalCleanup();
  });
}
test('XHS studio keeps ordinary confirmed-abort failure guidance', async t => {
  const f = await uploadOutcomeFixture(t); f.state.chunk = 'reject';
  f.ui.acceptConsent({ detail: { value: ['self'] } }); await f.ui.uploadPhoto();
  assert.ok(f.ui.message.value.startsWith('暂时无法上传。')); f.assertLocalCleanup();
});

import { chmodSync as cleanupChmod } from 'node:fs';
import { dirname as cleanupDirectory } from 'node:path';

// Deny unlink on the real owned directory at the HTTP response boundary.
// Restoring this permission is mandatory even when a RED assertion fails.
function denyLocalCleanup(f, stage, value) {
  const directory = cleanupDirectory(f.original);
  Object.defineProperty(f.state, stage, { configurable: true,
    get() { cleanupChmod(directory, 0o555); return value; } });
  return () => {
    cleanupChmod(directory, 0o755);
    Object.defineProperty(f.state, stage, { configurable: true, writable: true, value: 'ok' });
  };
}
function assertPendingCopy(f) {
  assert.deepEqual(readdirSync(cleanupDirectory(f.original)).sort(), ['synthetic.jpg', 'synthetic.jpg.compressed.jpg']);
  assert.deepEqual(readFileSync(f.original), f.bytes);
}
for (const [scenario, stage, value, message, uploadId] of [
  ['create', 'create', 'reject', 'HTTP_create_503', undefined],
  ['abort', 'cancel', 'reject', 'HTTP_chunk_503', 'owned-upload'],
  ['complete', 'complete', 'reject', 'HTTP_complete_503', 'owned-upload'],
  ['invalid-complete', 'complete', 'invalid', 'PHOTO_UPLOAD_RESULT_INVALID', 'owned-upload'],
  ['session', 'chunk', 'session', 'MINI_PROGRAM_SESSION_CHANGED', 'owned-upload'],
]) {
  test(`XHS remote ${scenario} uncertainty survives actual unlink denial and another cleanup refusal`, async t => {
    const f = await uploadOutcomeFixture(t); if (scenario === 'abort') f.state.chunk = 'reject';
    const recover = denyLocalCleanup(f, stage, value);
    try {
      const pending = e => {
        assertUnknownUpload(e, message, uploadId); assert.equal(e.cleanupRequired, true);
        assert.equal(e.cause.message, 'PHOTO_UPLOAD_CLEANUP_FAILED');
        assert.ok(['EACCES', 'EPERM'].includes(e.cause.cause.code)); return true;
      };
      await assert.rejects(f.run(), pending); assertPendingCopy(f);
      const before = f.rows.length;
      await assert.rejects(f.run(), pending); assert.equal(f.rows.length, before); assertPendingCopy(f);
    } finally { recover(); }
  });
}
test('XHS available upload with denied local unlink is pending until the owned copy is cleaned', async t => {
  const f = await uploadOutcomeFixture(t), recover = denyLocalCleanup(f, 'complete', 'ok');
  try {
    const pending = e => {
      assertUnknownUpload(e, 'PHOTO_UPLOAD_CLEANUP_FAILED', 'owned-upload');
      assert.equal(e.cleanupRequired, true);
      return true;
    };
    await assert.rejects(f.run(), pending);
    assertPendingCopy(f); assert.equal(f.rows.filter(r => r.path.endsWith('/complete')).length, 1);
    const before = f.rows.length;
    await assert.rejects(f.run(), pending);
    assert.equal(f.rows.length, before);
  } finally { recover(); }
  assert.deepEqual({ ...(await f.run()) }, { assetId: 'synthetic-asset' });
  f.assertLocalCleanup();
});
test('XHS confirmed remote abort plus denied unlink stays a local cleanup error', async t => {
  const f = await uploadOutcomeFixture(t); f.state.chunk = 'reject';
  const recover = denyLocalCleanup(f, 'cancel', 'ok');
  try {
    await assert.rejects(f.run(), e => {
      assert.equal(e.message, 'PHOTO_UPLOAD_CLEANUP_FAILED'); assert.equal(e.cleanupRequired, true);
      assert.notEqual(e.requiresReconciliation, true); return true;
    });
    assertPendingCopy(f); assert.equal(f.rows.filter(r => r.path.endsWith('/cancel')).length, 1);
  } finally { recover(); }
});
for (const mode of ['unknown', 'available', 'confirmed-abort']) {
  test(`XHS studio retains ${mode} cleanup guidance across a blocked second click`, async t => {
    const f = await uploadOutcomeFixture(t);
    if (mode === 'confirmed-abort') f.state.chunk = 'reject';
    const recover = denyLocalCleanup(f, mode === 'unknown' ? 'create' : mode === 'available' ? 'complete' : 'cancel', mode === 'unknown' ? 'reject' : 'ok');
    const expected = mode === 'confirmed-abort' ? '本地照片清理未完成，请稍后重试；暂勿重新选择照片。'
      : '上传状态尚未确认，请先核对作品或联系客服，暂勿重复上传。';
    try {
      f.ui.acceptConsent({ detail: { value: ['self'] } }); await f.ui.uploadPhoto();
      assert.equal(f.ui.message.value, expected); assert.equal(f.ui.asset.value, null); assert.equal(f.ui.busy.value, false);
      assertPendingCopy(f); const before = f.rows.length;
      await f.ui.uploadPhoto(); assert.equal(f.ui.message.value, expected); assert.equal(f.rows.length, before); assertPendingCopy(f);
    } finally { recover(); }
  });
}

for (const outcome of ['create', 'cancel', 'complete', 'local-cleanup']) {
  test(`XHS unresolved ${outcome} fences the same photo but allows another photo`, async t => {
    const f = await uploadOutcomeFixture(t);
    if (outcome === 'cancel') f.state.chunk = 'reject';
    const restoreCleanup = outcome === 'local-cleanup' ? denyLocalCleanup(f, 'complete', 'ok') : undefined;
    if (!restoreCleanup) f.state[outcome] = 'reject';
    f.ui.acceptConsent({ detail: { value: ['self'] } });
    try {
      await f.ui.uploadPhoto();
      assert.match(f.ui.message.value, /上传状态尚未确认/);
      assert.equal(f.ui.asset.value, null);
      if (restoreCleanup) assertPendingCopy(f);
      else f.assertLocalCleanup();
    } finally { restoreCleanup?.(); }
    Object.assign(f.state, { create: 'ok', chunk: 'ok', cancel: 'ok', complete: 'ok' });
    const priorRequests = f.rows.length;
    const priorReads = f.state.reads;
    assert.ok(priorRequests > 0);
    await f.ui.uploadPhoto();
    assert.equal(f.rows.length, priorRequests, 'the same photo must not make another upload request');
    assert.equal(f.state.reads, priorReads);
    assert.equal(f.ui.asset.value, null);
    assert.match(f.ui.message.value, /上传状态尚未确认/);
    f.assertLocalCleanup();
    f.selectDifferentPhoto();
    await f.ui.uploadPhoto();
    assert.deepEqual(f.rows.slice(priorRequests).map(row => row.path), [
      '/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/complete',
    ]);
    assert.equal(f.ui.asset.value?.assetId, 'synthetic-asset');
    assert.deepEqual(readFileSync(f.original), f.bytes);
    assert.equal(existsSync(f.state.selected + '.compressed.jpg'), false);
  });
}

test('XHS confirmed abort allows the same photo to retry', async t => {
  const f = await uploadOutcomeFixture(t);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  f.state.chunk = 'reject';
  await f.ui.uploadPhoto();
  assert.equal(f.ui.asset.value, null);
  assert.doesNotMatch(f.ui.message.value, /上传状态尚未确认/);
  f.state.chunk = 'ok';
  await f.ui.uploadPhoto();
  const creates = f.rows.filter(row => row.path === '/v1/uploads');
  assert.equal(creates.length, 2);
  assert.notEqual(creates[0].key, creates[1].key);
  assert.equal(f.ui.asset.value?.assetId, 'synthetic-asset');
  f.assertLocalCleanup();
});

test('XHS retains an unresolved upload when completion arrives while the studio is hidden', async t => {
  const f = await uploadOutcomeFixture(t), held = f.holdCompletion();
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  const pending = f.ui.uploadPhoto();
  await held.ready;
  try {
    f.props.active = false;
    f.hooks.watch(false);
  } finally { held.release(); }
  await pending;
  assert.deepEqual(f.rows.map(row => row.path), [
    '/v1/uploads', '/v1/uploads/owned-upload/chunks', '/v1/uploads/owned-upload/complete',
  ]);
  assert.equal(f.ui.asset.value, null);
  f.assertLocalCleanup();

  f.props.active = true;
  f.hooks.watch(true);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  const reads = f.state.reads;
  await f.ui.uploadPhoto();
  assert.equal(f.rows.length, 3);
  assert.equal(f.state.reads, reads);
  assert.equal(f.ui.asset.value, null);
  assert.match(f.ui.message.value, /上传状态尚未确认/);
  f.assertLocalCleanup();

  f.selectDifferentPhoto();
  await f.ui.uploadPhoto();
  assert.equal(f.rows.filter(row => row.path === '/v1/uploads').length, 2);
  assert.equal(f.ui.asset.value?.assetId, 'synthetic-asset');
  assert.deepEqual(readFileSync(f.original), f.bytes);
  assert.equal(existsSync(f.state.selected + '.compressed.jpg'), false);
});

test('XHS consent reset keeps an unresolved upload fenced until the login session changes', async t => {
  const f = await uploadOutcomeFixture(t);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  f.state.create = 'reject';
  await f.ui.uploadPhoto();
  f.ui.acceptConsent({ detail: { value: [] } });
  assert.equal(f.ui.accepted.value, false);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  f.state.create = 'ok';
  const reads = f.state.reads;
  await f.ui.uploadPhoto();
  assert.deepEqual(f.rows.map(row => row.path), ['/v1/uploads']);
  assert.equal(f.state.reads, reads);
  assert.match(f.ui.message.value, /上传状态尚未确认/);
  f.assertLocalCleanup();

  f.reinstallSession();
  f.props.active = false;
  f.hooks.watch(false);
  f.props.active = true;
  f.hooks.watch(true);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  await f.ui.uploadPhoto();
  assert.equal(f.rows.filter(row => row.path === '/v1/uploads').length, 2);
  assert.equal(f.ui.asset.value?.assetId, 'synthetic-asset');
  f.assertLocalCleanup();
});

test('XHS unresolved upload digests do not cross a replaced login session', async t => {
  const f = await uploadOutcomeFixture(t);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  f.state.create = 'reject';
  await f.ui.uploadPhoto();
  f.reinstallSession();
  f.state.create = 'ok';
  await f.ui.uploadPhoto();
  assert.equal(f.rows.filter(row => row.path === '/v1/uploads').length, 2);
  assert.equal(f.ui.asset.value?.assetId, 'synthetic-asset');
  f.assertLocalCleanup();
});

test('XHS studio remount keeps a prior unresolved upload fenced in the same installed session', async t => {
  const f = await uploadOutcomeFixture(t);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  f.state.create = 'reject';
  await f.ui.uploadPhoto();
  assert.match(f.ui.message.value, /上传状态尚未确认/);
  f.assertLocalCleanup();

  const reopened = f.remountStudio();
  assert.equal(reopened.accepted.value, false);
  reopened.acceptConsent({ detail: { value: ['self'] } });
  f.state.create = 'ok';
  const reads = f.state.reads;
  await reopened.uploadPhoto();
  assert.deepEqual(f.rows.map(row => row.path), ['/v1/uploads']);
  assert.equal(f.state.reads, reads);
  assert.equal(reopened.asset.value, null);
  assert.match(reopened.message.value, /上传状态尚未确认/);
  f.assertLocalCleanup();
});

test('XHS rejects a replaced session before reading the selected photo', async t => {
  const f = await uploadOutcomeFixture(t);
  f.ui.acceptConsent({ detail: { value: ['self'] } });
  f.state.onActorVerified = f.reinstallSession;
  await f.ui.uploadPhoto();
  assert.deepEqual(f.rows, []);
  assert.equal(f.state.reads, 0);
  assert.equal(f.ui.asset.value, null);
  assert.equal(f.ui.accepted.value, false);
  assert.match(f.ui.message.value, /登录或授权已变化/);
  f.assertLocalCleanup();
});

for (const replaceSession of [false, true]) {
  test(`XHS studio remount handles late completion with session replacement=${replaceSession}`, async t => {
    const f = await uploadOutcomeFixture(t);
    const held = f.holdCompletion();
    f.ui.acceptConsent({ detail: { value: ['self'] } });
    const pending = f.ui.uploadPhoto();
    await held.ready;
    let reopened;
    try {
      reopened = f.remountStudio();
      if (replaceSession) f.reinstallSession();
    } finally {
      held.release();
    }
    await pending;
    assert.equal(f.ui.asset.value, null);
    f.assertLocalCleanup();
    const reads = f.state.reads;

    reopened.acceptConsent({ detail: { value: ['self'] } });
    await reopened.uploadPhoto();
    const creates = f.rows.filter(row => row.path === '/v1/uploads');
    if (replaceSession) {
      assert.equal(creates.length, 2);
      assert.notEqual(creates[0].key, creates[1].key);
      assert.equal(reopened.asset.value?.assetId, 'synthetic-asset');
    } else {
      assert.equal(creates.length, 1);
      assert.equal(f.state.reads, reads);
      assert.equal(reopened.asset.value, null);
      assert.match(reopened.message.value, /上传状态尚未确认/);
    }
    f.assertLocalCleanup();
  });
}
