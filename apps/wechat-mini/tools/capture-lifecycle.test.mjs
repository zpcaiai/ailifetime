import assert from 'node:assert/strict';import test from 'node:test';import{readFileSync}from'node:fs';import{runInNewContext}from'node:vm';
import * as fs from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
function page(overrides={}){
 let p,seq=0;const removed=[],navigations=[],calls=[],app={globalData:{}};
 const wx={chooseMedia:({success})=>success({tempFiles:[{tempFilePath:'/original'}]}),getFileSystemManager:()=>({unlink:({filePath})=>removed.push(filePath)}),navigateTo:({url})=>navigations.push(url),removeStorageSync(){}};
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
