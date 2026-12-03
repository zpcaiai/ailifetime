import assert from 'node:assert/strict';import test from 'node:test';import{readFileSync}from'node:fs';import{runInNewContext}from'node:vm';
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
