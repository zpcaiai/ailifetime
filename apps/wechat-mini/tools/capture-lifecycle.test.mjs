import assert from 'node:assert/strict';import test from 'node:test';import{readFileSync}from'node:fs';import{runInNewContext}from'node:vm';
import * as fs from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';

const jpeg = createRequire(new URL('../../../services/client-integration-broker/package.json', import.meta.url))('jpeg-js');
const syntheticPhoto = jpeg.encode({data: Buffer.alloc(512 * 512 * 4, 127), width: 512, height: 512}, 80).data;
function page(overrides={}){
 let p,seq=0;const removed=[],navigations=[],calls=[],app={globalData:{}};
 const wx={chooseMedia:({success})=>success({tempFiles:[{tempFilePath:'/original'}]}),getFileSystemManager:()=>({unlink:({filePath})=>removed.push(filePath),unlinkSync:filePath=>removed.push(filePath)}),navigateTo:({url,success})=>{navigations.push(url);success?.();},removeStorageSync(){}};
 const module={exports:{}};
 runInNewContext(readFileSync(new URL('../miniprogram/services/session.js',import.meta.url),'utf8'),{module,wx,getApp:()=>app,Error});
 const session=module.exports;
 session.set({actorId:'user',tenantId:'tenant',accessToken:'synthetic-capture-session-token',roles:['consumer'],purpose:'age_transformation',expiresAt:new Date(Date.now()+3600000).toISOString()});
 const upload={sanitize:async()=>'/clean-'+(++seq),preflight:async path=>({path,width:600,height:600,size:99}),resumableUpload:async(...args)=>{calls.push(args);return{assetId:'asset'};},...overrides};
 runInNewContext(readFileSync(new URL('../miniprogram/pages/capture/index.js',import.meta.url),'utf8'),{Page:v=>p=v,require:n=>n.endsWith('/session')?session:n.endsWith('/privacy')?{requireAuthorization:async()=>{}}:upload,wx});
 p.setData=v=>Object.assign(p.data,v);p.onShow();return{p,removed,navigations,calls};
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

test('capture reports closed size, resolution and format failures without losing the original or uploading',async()=>{
 const expected={MEDIA_SIZE_INVALID:'照片压缩后仍过大，请选择较小的照片后重试。',MEDIA_RESOLUTION_TOO_LOW:'照片清晰度不足，请选择宽高均不少于512像素的照片。',MEDIA_DIMENSIONS_INVALID:'无法读取照片尺寸，请重新选择有效照片。',SANITIZED_MEDIA_MUST_BE_JPEG:'暂不支持此照片格式，请选择JPEG照片。'};
 for(const[code,message]of Object.entries(expected)){
  const f=page({preflight:async()=>{throw Error(code);}});f.p.data.accepted=true;await f.p.choose();
  assert.equal(f.p.data.error,message);assert.equal(f.p.file,null);assert.equal(f.p.data.preview,'');
  assert.deepEqual(f.removed,['/clean-1']);assert.ok(!f.removed.includes('/original'));assert.equal(f.calls.length,0);assert.equal(f.navigations.length,0);
 }
 const f=page({preflight:async()=>{throw Error('private://photo?token=must-never-display');}});f.p.data.accepted=true;await f.p.choose();
 assert.equal(f.p.data.error,'未能选取清晰照片，请重新选择并确认使用授权。');assert.ok(!f.p.data.error.includes('token='));
});

function nativeCapture(t) {
 const directory=fs.mkdtempSync(join(tmpdir(),'capture-compression-')),original=join(directory,'original.jpg'),clean=join(directory,'clean.jpg');
 fs.writeFileSync(original,Buffer.from([255,216,255,217]));t.after(()=>fs.rmSync(directory,{recursive:true,force:true}));
 const app={globalData:{}},removed=[],navigations=[];let p,release,started,compressed=0;
 const ready=new Promise(resolve=>{started=resolve;});
 const wx={
  chooseMedia:input=>input.success({tempFiles:[{tempFilePath:original}]}),
  getImageInfo:input=>{if(input.src===original){release=input.success;started();}else input.success({width:600,height:600,type:'jpeg'});},
  compressImage:input=>{compressed++;fs.copyFileSync(original,clean);input.success({tempFilePath:clean});},
  getFileSystemManager:()=>({
   stat:input=>input.success({stats:fs.statSync(input.path)}),
   readFile:input=>{const part=fs.readFileSync(input.filePath).subarray(input.position,input.position+input.length);input.success({data:Uint8Array.from(part).buffer});},
   unlink:input=>{removed.push(input.filePath);fs.unlinkSync(input.filePath);},
   unlinkSync:filePath=>{removed.push(filePath);fs.unlinkSync(filePath);},
  }),navigateTo:input=>navigations.push(input.url),removeStorageSync(){},
 };
 const sessionModule={exports:{}},shaModule={exports:{}},uploadModule={exports:{}};
 runInNewContext(readFileSync(new URL('../miniprogram/services/session.js',import.meta.url),'utf8'),{module:sessionModule,wx,getApp:()=>app,Error});
 const session=sessionModule.exports;
 const owner={actorId:'owner',tenantId:'tenant',accessToken:'synthetic-capture-session-token',roles:['consumer'],purpose:'age_transformation',expiresAt:new Date(Date.now()+3600000).toISOString()};session.set(owner);
 runInNewContext(readFileSync(new URL('../miniprogram/services/sha256.js',import.meta.url),'utf8'),{module:shaModule,ArrayBuffer,Uint8Array});
 runInNewContext(readFileSync(new URL('../miniprogram/services/upload.js',import.meta.url),'utf8'),{module:uploadModule,wx,ArrayBuffer,Uint8Array,require:name=>{
  if(name==='./sha256')return shaModule.exports;
  assert.equal(name,'./api');return{boundRequestForPurpose:()=>{assert.fail('selection must not start an upload');}};
 }});
 runInNewContext(readFileSync(new URL('../miniprogram/pages/capture/index.js',import.meta.url),'utf8'),{wx,Page:value=>{p=value;},require:name=>name.endsWith('/session')?session:name.endsWith('/privacy')?{requireAuthorization:async()=>{}}:uploadModule.exports});
 p.setData=value=>Object.assign(p.data,value);p.onShow();p.data.accepted=true;
 return{p,ready,original,clean,removed,navigations,reinstall:()=>session.set(owner),release:()=>release({width:600,height:600,type:'jpeg'}),get compressed(){return compressed;}};
}

for(const transition of ['hide','revoke','reinstall'])test(`real capture and upload modules stop late native compression after ${transition}`,async t=>{
 const f=nativeCapture(t),pending=f.p.choose();await f.ready;
 if(transition==='hide')f.p.onHide();else if(transition==='revoke')f.p.consentChanged({detail:{value:[]}});else f.reinstall();
 f.release();await pending;
 assert.equal(f.compressed,0);assert.equal(fs.existsSync(f.clean),false);assert.equal(fs.existsSync(f.original),true);
 assert.equal(f.p.file,null);assert.equal(f.p.data.preview,'');assert.equal(f.p.data.choosing,false);assert.equal(f.p.data.accepted,false);
 assert.deepEqual(f.navigations,[]);assert.ok(!f.removed.includes(f.original));
});

test('real capture and upload modules retain current selection and clean only their compressed copy on hide',async t=>{
 const f=nativeCapture(t),pending=f.p.choose();await f.ready;f.release();await pending;
 assert.equal(f.compressed,1);assert.equal(f.p.file.path,f.clean);
 assert.equal(f.p.file.digest,createHash('sha256').update(fs.readFileSync(f.original)).digest('hex'));
 assert.equal(f.p.data.choosing,false);f.p.onHide();
 assert.equal(fs.existsSync(f.clean),false);assert.equal(fs.existsSync(f.original),true);assert.deepEqual(f.removed,[f.clean]);assert.deepEqual(f.navigations,[]);
});

async function cleanupCapture(t) {
 const [{createServer},{once},{webcrypto}]=await Promise.all([import('node:http'),import('node:events'),import('node:crypto')]);
 const directory=fs.mkdtempSync(join(tmpdir(),'capture-cleanup-')),original=join(directory,'original.jpg'),bytes=syntheticPhoto;
 fs.writeFileSync(original,bytes);const requests=[],attempts=[],navigations=[],routeAttempts=[],copies=[],app={globalData:{}},modules={};
 let p,readyResolve;const ready=new Promise(resolve=>readyResolve=resolve),state={mode:'ok',hold:false,release:null,choices:0,reads:0};
 const server=createServer(async(req,res)=>{const chunks=[];for await(const c of req)chunks.push(c);requests.push({path:req.url,purpose:req.headers['x-purpose'],bytes:Buffer.concat(chunks)});
  res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url==='/v1/uploads'?{uploadId:'synthetic-upload',nextOffset:0,chunkBytes:5242880}:req.url.endsWith('/chunks')?{nextOffset:bytes.length}:{uploadId:'synthetic-upload',assetId:'synthetic-asset',state:'available'}));});
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));fs.rmSync(directory,{recursive:true,force:true});});
 function unlink(path){attempts.push(path);if(state.mode==='throw')throw Error('synthetic-secret-delete-denied');if(state.mode==='false')return false;fs.unlinkSync(path);}
 const filesystem={stat:i=>i.success({stats:fs.statSync(i.path)}),readFile:i=>{state.reads++;const b=fs.readFileSync(i.filePath).subarray(i.position,i.position+i.length);i.success({data:Uint8Array.from(b).buffer});},unlinkSync:unlink,
  unlink:i=>{try{if(unlink(i.filePath)===false)i.fail?.({});else i.success?.({});}catch{i.fail?.({});}}};
 const wx={getExtConfigSync:()=>({apiBaseUrl:'http://127.0.0.1:'+server.address().port}),getAccountInfoSync:()=>({miniProgram:{envVersion:'develop'}}),getRandomValues:input=>queueMicrotask(()=>input.success({randomValues:webcrypto.getRandomValues(new Uint8Array(input.length)).buffer})),
  chooseMedia:i=>{state.choices++;i.success({tempFiles:[{tempFilePath:original}]});},getImageInfo:i=>i.success({type:'jpeg',width:600,height:600}),
  compressImage:i=>{const clean=join(directory,'clean-'+copies.length+'.jpg');fs.copyFileSync(original,clean);copies.push(clean);if(state.hold){state.release=()=>i.success({tempFilePath:clean});readyResolve();}else i.success({tempFilePath:clean});},
  getFileSystemManager:()=>filesystem,request:i=>{fetch(i.url,{method:i.method,headers:i.header,body:i.data instanceof ArrayBuffer?Buffer.from(i.data):JSON.stringify(i.data)}).then(async r=>i.success({statusCode:r.status,data:await r.json()}),i.fail);},
  navigateTo(input) {
   routeAttempts.push(input);
   if (state.route === 'throw') throw new Error('synthetic native route rejection');
   if (state.route === 'hold') return;
   navigations.push(input.url);
   input.success?.({});
  }, removeStorageSync(){}};
 for(const name of ['session','sha256','api','upload']){const module={exports:{}};runInNewContext(readFileSync(new URL('../miniprogram/services/'+name+'.js',import.meta.url),'utf8'),{module,wx,ArrayBuffer,Uint8Array,Error,setTimeout,clearTimeout,getApp:()=>app,require:n=>{assert.ok(modules[n.slice(2)]);return modules[n.slice(2)];}});modules[name]=module.exports;}
 const install=()=>modules.session.set({actorId:'owner',tenantId:'tenant',accessToken:'synthetic-capture-cleanup-token',roles:['consumer'],purpose:'age_transformation',expiresAt:new Date(Date.now()+3600000).toISOString()});install();
 runInNewContext(readFileSync(new URL('../miniprogram/pages/capture/index.js',import.meta.url),'utf8'),{wx,Page:value=>p=value,require:n=>n.endsWith('/privacy')?{requireAuthorization:async()=>{}}:modules[n.split('/').at(-1)]});
 p.setData=value=>Object.assign(p.data,value);p.onShow();p.data.accepted=true;
 return {p,state,requests,attempts,navigations,routeAttempts,copies,original,bytes,ready,install,session:modules.session};
}
for(const mode of ['throw','false'])test('capture retains failed '+mode+' deletion and blocks new copies until actual cleanup',async t=>{
 const f=await cleanupCapture(t);await f.p.choose();const first=f.copies[0];f.state.mode=mode;f.p.onHide();
 assert.equal(f.p.data.preview,'');assert.ok(fs.existsSync(first));f.p.onShow();f.p.data.accepted=true;await f.p.choose();
 assert.equal(f.state.choices,1);assert.equal(f.copies.length,1);assert.equal(f.requests.length,0);assert.ok(f.p.data.error);assert.ok(!f.p.data.error.includes('synthetic-secret'));
 f.state.mode='ok';await f.p.choose();assert.equal(fs.existsSync(first),false);assert.equal(f.state.choices,2);assert.ok(fs.existsSync(f.copies[1]));
 assert.deepEqual(fs.readFileSync(f.original),f.bytes);assert.ok(!f.attempts.includes(f.original));
});
test('capture cleanup retry delivers the actual completed upload once without repeating HTTP or file reads',async t=>{
 const f=await cleanupCapture(t);await f.p.choose();f.state.mode='throw';await f.p.upload();
 assert.equal(f.requests.length,3);assert.ok(f.requests.every(r=>r.purpose==='age_transformation'));assert.deepEqual(f.requests[1].bytes,f.bytes);
 assert.equal(f.navigations.length,0);assert.ok(fs.existsSync(f.copies[0]));const reads=f.state.reads;
 f.state.mode='ok';await f.p.upload();assert.equal(f.requests.length,3);assert.equal(f.state.reads,reads);assert.equal(f.navigations.length,1);assert.match(f.navigations[0],/assetId=synthetic-asset/);
 assert.equal(fs.existsSync(f.copies[0]),false);assert.equal(f.p.file,null);assert.deepEqual(fs.readFileSync(f.original),f.bytes);
});

test('capture editor navigation retries the same completed upload after an asynchronous failure', async t => {
 const f = await cleanupCapture(t);
 f.state.route = 'hold';
 await f.p.choose();
 const digest = f.p.file.digest;
 await f.p.upload();
 const [first] = f.routeAttempts;
 assert.equal(f.p.file, null);
 assert.ok(!fs.existsSync(f.copies[0]));
 assert.deepEqual(fs.readFileSync(f.original), f.bytes);
 assert.equal(f.p.data.openingEditor, true);
 assert.equal(f.session.pendingPhotoUploadDigests().has(digest), true);
 f.p.openEditor();
 await f.p.choose();
 assert.equal(f.routeAttempts.length, 1);
 assert.equal(f.state.choices, 1);
 first.fail({errMsg: 'private implementation detail'});
 first.success({});
 assert.equal(f.p.data.editorReady, true);
 assert.equal(f.p.data.openingEditor, false);
 assert.match(f.p.data.error, /照片已上传/);
 assert.doesNotMatch(f.p.data.error, /implementation detail/);
 assert.equal(f.session.pendingPhotoUploadDigests().has(digest), true);
 const wxml = readFileSync(new URL('../miniprogram/pages/capture/index.wxml', import.meta.url), 'utf8');
 assert.match(wxml, /wx:if="\{\{editorReady \|\| openingEditor\}\}"[^>]+bindtap="openEditor"/);

 const reads = f.state.reads;
 f.state.route = 'ok';
 f.p.openEditor();
 assert.equal(f.routeAttempts[1].url, first.url);
 assert.deepEqual(f.navigations, ['/pages/editor/index?assetId=synthetic-asset']);
 assert.equal(f.requests.length, 3);
 assert.equal(f.state.reads, reads);
 assert.equal(f.session.pendingPhotoUploadDigests().has(digest), false);
 assert.equal(f.p.data.editorReady, false);
 assert.equal(f.p.data.error, '');
});

test('capture editor navigation recovers from a synchronous native exception', async t => {
 const f = await cleanupCapture(t);
 f.state.route = 'throw';
 await f.p.choose();
 await f.p.upload();
 assert.equal(f.p.data.editorReady, true);
 assert.equal(f.p.data.openingEditor, false);
 assert.equal(f.p.file, null);
 assert.ok(!fs.existsSync(f.copies[0]));
 const reads = f.state.reads;
 f.state.route = 'ok';
 f.p.openEditor();
 assert.equal(f.requests.length, 3);
 assert.equal(f.state.reads, reads);
 assert.deepEqual(f.navigations, ['/pages/editor/index?assetId=synthetic-asset']);
});

for (const transition of ['hide', 'revoke', 'reinstall']) {
 test(`capture editor navigation discards stale failure after ${transition}`, async t => {
  const f = await cleanupCapture(t);
  f.state.route = 'hold';
  await f.p.choose();
  const digest = f.p.file.digest;
  const originalDigests = f.session.pendingPhotoUploadDigests();
  await f.p.upload();
  assert.equal(f.p.data.openingEditor, true);
  if (transition === 'hide') { f.p.onHide(); f.p.onShow(); }
  else if (transition === 'revoke') f.p.consentChanged({detail: {value: []}});
  else f.install();
  f.routeAttempts[0].fail({});
  assert.equal(f.p.data.editorReady, false);
  assert.equal(f.p.data.openingEditor, false);
  f.p.consentChanged({detail: {value: ['accepted']}});
  f.p.openEditor();
  assert.equal(f.routeAttempts.length, 1);
  assert.equal(f.requests.length, 3);
  assert.equal(originalDigests.has(digest), true);
  if (transition === 'reinstall') assert.equal(f.session.pendingPhotoUploadDigests().has(digest), false);
 });
}

test('capture editor navigation accepts success after the editor hides the capture page', async t => {
 const f = await cleanupCapture(t);
 f.state.route = 'hold';
 await f.p.choose();
 const digest = f.p.file.digest;
 await f.p.upload();
 assert.equal(f.session.pendingPhotoUploadDigests().has(digest), true);
 f.p.onHide();
 f.routeAttempts[0].success({});
 assert.equal(f.session.pendingPhotoUploadDigests().has(digest), false);
 assert.equal(f.p.data.editorReady, false);
 assert.equal(f.p.data.openingEditor, false);
 assert.deepEqual(fs.readFileSync(f.original), f.bytes);
});
test('capture refuses a held completion whose owner binding no longer matches the selected file',async t=>{
 const f=await cleanupCapture(t);await f.p.choose();f.state.mode='throw';await f.p.upload();assert.equal(f.navigations.length,0);
 f.p.fileOwner={...f.p.fileOwner};f.state.mode='ok';await f.p.upload();
 assert.equal(f.requests.length,3);assert.equal(f.navigations.length,0);assert.equal(f.p.file,null);assert.equal(f.p.completedUpload,null);assert.equal(f.p.data.accepted,false);
});
for(const transition of ['hide','revoke','reinstall'])test('capture cannot deliver a cleanup-held completion after '+transition,async t=>{
 const f=await cleanupCapture(t);await f.p.choose();f.state.mode='throw';await f.p.upload();assert.equal(f.navigations.length,0);
 if(transition==='hide')f.p.onHide();else if(transition==='revoke')f.p.consentChanged({detail:{value:[]}});else f.install();
 f.state.mode='ok';f.p.onShow();f.p.data.accepted=true;await f.p.upload();assert.equal(f.requests.length,3);assert.equal(f.navigations.length,0);assert.equal(f.p.file,null);assert.equal(f.p.completedUpload,null);
});
test('replacement cleanup failures retain both owned copies and clear them before another compression',async t=>{
 const f=await cleanupCapture(t);await f.p.choose();f.state.mode='throw';await f.p.choose();assert.equal(f.copies.length,2);assert.equal(f.p.file,null);assert.equal(f.p.data.preview,'');
 f.state.mode='ok';await f.p.choose();assert.equal(fs.existsSync(f.copies[0]),false);assert.equal(fs.existsSync(f.copies[1]),false);assert.ok(fs.existsSync(f.copies[2]));assert.ok(fs.existsSync(f.original));
});
test('late compression cleanup failure survives hide and blocks a new native selection until recovery',async t=>{
 const f=await cleanupCapture(t);f.state.hold=true;const pending=f.p.choose();await f.ready;f.state.mode='throw';f.p.onHide();f.state.release();await pending;
 assert.ok(fs.existsSync(f.copies[0]));f.state.hold=false;f.p.onShow();f.p.data.accepted=true;await f.p.choose();assert.equal(f.state.choices,1);
 f.state.mode='ok';await f.p.choose();assert.equal(f.state.choices,2);assert.equal(fs.existsSync(f.copies[0]),false);assert.ok(fs.existsSync(f.original));assert.equal(f.requests.length,0);
});
for(const candidate of [42,{},[]])test('capture refuses non-string compression path '+typeof candidate,async()=>{
 const f=page({sanitize:async()=>candidate});f.p.data.accepted=true;await f.p.choose();assert.equal(f.p.file,null);assert.equal(f.p.data.preview,'');assert.deepEqual(f.removed,[]);assert.equal(f.calls.length,0);
});
