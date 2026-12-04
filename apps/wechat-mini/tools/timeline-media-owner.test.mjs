import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {createHash,randomFillSync} from 'node:crypto';
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,copyFileSync,statSync,unlinkSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';

const image=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=','base64');
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const kinds=['accessToken','actorId','tenantId','purpose','logout'];
function gate(){let release;const ready=new Promise(resolve=>{release=resolve;});return {ready,release};}
function observe(promise){return promise.then(value=>({ok:true,value}),error=>({ok:false,error}));}

// Actual media, hashing, API configuration, session and privacy modules. Only
// native platform callbacks use adapters; HTTP/PNG/file effects are owned,
// synthetic local fixtures and never physical WeChat album/device evidence.
async function fixture(t,{status=200,holdDownload=false,holdPrivacy=false,holdRandom=false,holdInfo=false,holdSettings=false,privacyFailure=false,albumFailure=false,settingsFailure=false}={}) {
  const directory=mkdtempSync(join(tmpdir(),'ltm-native-media-owner-')),album=join(directory,'album');mkdirSync(album);
  const downloadGate=gate(),privacyGate=gate(),randomGate=gate(),infoGate=gate(),settingsGate=gate();
  const received=gate(),privacyStarted=gate(),randomStarted=gate(),infoStarted=gate(),settingsStarted=gate();
  const requests=[],saved=[],removed=[],downloadPaths=[],cache=new Map(),app={globalData:{session:null}};let saveHook=()=>{},afterInfoHook=()=>{},settingsAllowed=true,albumCalls=0;
  if(!holdDownload)downloadGate.release();if(!holdPrivacy)privacyGate.release();if(!holdRandom)randomGate.release();if(!holdInfo)infoGate.release();if(!holdSettings)settingsGate.release();
  const server=createServer(async(request,response)=>{
    requests.push({path:request.url,authorization:request.headers.authorization,purpose:request.headers['x-purpose']});received.release();await downloadGate.ready;
    if(status==='network'){response.destroy();return;}
    response.writeHead(status,{'content-type':'image/png'});response.end(image);
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const port=server.address().port,baseUrl=`http://127.0.0.1:${port}`;
  const filesystem={stat({path,success,fail}){try{success({stats:statSync(path)});}catch(error){fail(error);}},readFile({filePath,position,length,success,fail}){try{success({data:Uint8Array.from(readFileSync(filePath).subarray(position,position+length)).buffer});}catch(error){fail(error);}},unlink({filePath,success,fail}){try{unlinkSync(filePath);success();}catch(error){fail(error);}}};
  const wx={env:{USER_DATA_PATH:directory},getExtConfigSync:()=>({apiBaseUrl:baseUrl}),getAccountInfoSync:()=>({miniProgram:{envVersion:'develop',appId:'wx0123456789abcdef'}}),removeStorageSync:key=>removed.push(key),getFileSystemManager:()=>filesystem,
    getRandomValues(options){randomStarted.release();randomGate.ready.then(()=>options.success({randomValues:randomFillSync(new Uint8Array(16)).buffer}));},
    requirePrivacyAuthorize({success,fail}){privacyStarted.release();privacyGate.ready.then(()=>privacyFailure?fail({errMsg:'requirePrivacyAuthorize:fail fixture denied'}):success());},
    downloadFile(options){downloadPaths.push(options.filePath);fetch(options.url,{headers:options.header,signal:AbortSignal.timeout(5000)}).then(async response=>{writeFileSync(options.filePath,Buffer.from(await response.arrayBuffer()));options.success({statusCode:response.status,filePath:options.filePath});}).catch(()=>options.fail({errMsg:'downloadFile:fail fixture network closed'}));},
    getImageInfo({src,success}){const bytes=readFileSync(src);assert.equal(digest(bytes),digest(image));infoStarted.release();infoGate.ready.then(()=>{success({width:bytes.readUInt32BE(16),height:bytes.readUInt32BE(20)});queueMicrotask(()=>afterInfoHook());});},
    saveImageToPhotosAlbum({filePath,success,fail}){albumCalls++;if(albumFailure){saveHook();fail({errMsg:'saveImageToPhotosAlbum:fail auth denied'});return;}const path=join(album,String(saved.length)+'.png');copyFileSync(filePath,path);saved.push(path);saveHook();success();},
    openSetting({success,fail}){settingsStarted.release();settingsGate.ready.then(()=>settingsFailure?fail({errMsg:'openSetting:fail fixture'}):success({authSetting:{'scope.writePhotosAlbum':settingsAllowed}}));},
  };
  function load(name){if(cache.has(name))return cache.get(name).exports;const module={exports:{}};cache.set(name,module);runInNewContext(readFileSync(new URL('../miniprogram/'+name+'.js',import.meta.url),'utf8'),{module,wx,URL,Error,ArrayBuffer,Uint8Array,getApp:()=>app,require:relative=>load(new URL(relative,'https://mini/'+name).pathname.slice(1))},{filename:name+'.js'});return module.exports;}
  const session=load('services/session'),media=load('services/timeline-media');
  const initial={accessToken:'owner-token-'+'a'.repeat(32),actorId:'actor-a',tenantId:'tenant-a',purpose:'age_transformation',roles:['consumer'],expiresAt:new Date(Date.now()+3600000).toISOString()};session.set(initial);
  const node={status:'ready',targetAge:37,downloadPath:'/v1/timelines/root/nodes/37/image',asset:{sha256:digest(image),byteLength:image.length,width:1,height:1}};
  t.after(async()=>{for(const g of [downloadGate,privacyGate,randomGate,infoGate,settingsGate])g.release();await media.clearAll();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.equal(server.listening,false);assert.equal(readdirSync(directory).filter(name=>name.startsWith('ltm-timeline-')).length,0);t.diagnostic(JSON.stringify({profile:'synthetic-native-media-owner-http-files',pid:process.pid,port,requests:requests.length,saved:saved.length,listener_closed:!server.listening}));rmSync(directory,{recursive:true});});
  return {media,session,initial,node,requests,saved,removed,directory,downloadPaths,received:received.ready,privacyStarted:privacyStarted.ready,randomStarted:randomStarted.ready,infoStarted:infoStarted.ready,settingsStarted:settingsStarted.ready,releaseDownload:downloadGate.release,releasePrivacy:privacyGate.release,releaseRandom:randomGate.release,releaseInfo:infoGate.release,releaseSettings:settingsGate.release,
    change(kind){if(kind==='logout'){session.clear();return null;}return session.set({...initial,[kind]:kind==='accessToken'?'owner-token-'+'b'.repeat(32):kind==='purpose'?'sharing':'other'});},
    onSave(hook){saveHook=hook;},afterInfo(hook){afterInfoHook=hook;},settings(value){settingsAllowed=value;},get albumCalls(){return albumCalls;}};
}
function currentIs(f,expected){const actual=f.session.get();for(const key of ['accessToken','actorId','tenantId','purpose'])assert.equal(actual?.[key]??null,expected?.[key]??null);}
function noPrivateFiles(f){assert.equal(readdirSync(f.directory).filter(name=>name.startsWith('ltm-timeline-')).length,0);}
function rejectedContext(result){assert.equal(result.ok,false,'a callback cannot become a new-account success');assert.equal(result.error.message,'AUTHENTICATION_CONTEXT_CHANGED');}

for(const status of [200,401,'network'])for(const kind of kinds)test(`binary ${status} callback rejects changed ${kind} without clearing replacement session`,async t=>{
  const f=await fixture(t,{status,holdDownload:true}),pending=observe(f.media.download(f.node));await f.received;const expected=f.change(kind);f.releaseDownload();const result=await pending;
  currentIs(f,expected);rejectedContext(result);assert.deepEqual(f.removed,kind==='logout'?['ltm-session','ltm-token']:[]);assert.equal(f.requests.length,1);assert.equal(f.requests[0].authorization,'Bearer '+f.initial.accessToken);assert.equal(f.requests[0].purpose,'age_transformation');noPrivateFiles(f);
});
for(const status of [200,401,503,'network'])test(`current owner keeps native ${status} semantics and original image verification`,async t=>{
  const f=await fixture(t,{status}),result=await observe(f.media.download(f.node));
  if(status===200){assert.equal(result.ok,true);assert.equal(digest(readFileSync(result.value)),f.node.asset.sha256);await f.media.remove(result.value);}
  else{assert.equal(result.ok,false);if(status==='network')assert.match(result.error.errMsg,/fixture network closed/);else assert.equal(result.error.message,'TIMELINE_DOWNLOAD_HTTP_'+status);}
  currentIs(f,status===401?null:f.initial);assert.deepEqual(f.removed,status===401?['ltm-session','ltm-token']:[]);noPrivateFiles(f);
});
for(const kind of kinds)test(`save rejects ${kind} change during native privacy confirmation before download`,async t=>{
  const f=await fixture(t,{holdPrivacy:true}),pending=observe(f.media.save(f.node));await f.privacyStarted;const expected=f.change(kind);f.releasePrivacy();const result=await pending;
  rejectedContext(result);currentIs(f,expected);assert.equal(f.requests.length,0);assert.equal(f.saved.length,0);noPrivateFiles(f);
});
for(const kind of kinds)test(`native random callback rejects ${kind} change before private HTTP`,async t=>{
  const f=await fixture(t,{holdRandom:true}),pending=observe(f.media.download(f.node));await f.randomStarted;const expected=f.change(kind);f.releaseRandom();const result=await pending;
  rejectedContext(result);currentIs(f,expected);assert.equal(f.requests.length,0);assert.equal(f.saved.length,0);noPrivateFiles(f);
});
for(const kind of kinds)test(`verified image metadata callback rejects changed ${kind} before album dispatch`,async t=>{
  const f=await fixture(t,{holdInfo:true}),pending=observe(f.media.save(f.node));await f.infoStarted;const expected=f.change(kind);f.releaseInfo();const result=await pending;
  rejectedContext(result);currentIs(f,expected);assert.equal(f.saved.length,0);noPrivateFiles(f);
});
for(const kind of kinds)test(`download-only metadata callback cannot expose a private path after ${kind} change`,async t=>{
  const f=await fixture(t,{holdInfo:true}),pending=observe(f.media.download(f.node));await f.infoStarted;const expected=f.change(kind);f.releaseInfo();const result=await pending;
  rejectedContext(result);currentIs(f,expected);assert.equal(f.saved.length,0);noPrivateFiles(f);
});
for(const kind of kinds)test(`save rechecks ${kind} between verified download and native album dispatch`,async t=>{
  const f=await fixture(t);let expected;f.afterInfo(()=>{expected=f.change(kind);});const result=await observe(f.media.save(f.node));
  rejectedContext(result);currentIs(f,expected);assert.equal(f.saved.length,0);noPrivateFiles(f);
});
for(const kind of kinds)test(`already dispatched album callback cannot report success after ${kind} change`,async t=>{
  const f=await fixture(t);let expected;f.onSave(()=>{expected=f.change(kind);});const result=await observe(f.media.save(f.node));
  rejectedContext(result);currentIs(f,expected);assert.equal(f.saved.length,1,'an already dispatched platform effect cannot be undone');assert.equal(digest(readFileSync(f.saved[0])),f.node.asset.sha256);noPrivateFiles(f);
});
for(const kind of kinds)test(`album settings rejects late result after ${kind} change`,async t=>{
  const f=await fixture(t,{holdSettings:true}),pending=observe(f.media.openAlbumSettings());await f.settingsStarted;const expected=f.change(kind);f.releaseSettings();const result=await pending;
  rejectedContext(result);currentIs(f,expected);assert.equal(f.requests.length,0);assert.equal(f.saved.length,0);
});
for(const allowed of [true,false])test(`same-owner album settings preserves ${allowed} result without implicit save`,async t=>{
  const f=await fixture(t);f.settings(allowed);assert.equal(await f.media.openAlbumSettings(),allowed);assert.equal(f.requests.length,0);assert.equal(f.saved.length,0);currentIs(f,f.initial);
});
test('same-owner save keeps privacy, fresh authorized HTTP, verified original and cleanup',async t=>{
  const f=await fixture(t);await f.media.save(f.node);assert.equal(f.requests.length,1);assert.equal(f.saved.length,1);assert.equal(digest(readFileSync(f.saved[0])),f.node.asset.sha256);currentIs(f,f.initial);noPrivateFiles(f);
});
test('explicit cancellation still stops before privacy or HTTP',async t=>{
  const f=await fixture(t);f.session.clear();await assert.rejects(f.media.save(f.node,{cancelled:true}),/MEDIA_REQUEST_CANCELLED/);assert.equal(f.requests.length,0);assert.equal(f.saved.length,0);currentIs(f,null);
});
test('media clear during privacy confirmation still cancels without HTTP',async t=>{
  const f=await fixture(t,{holdPrivacy:true}),pending=observe(f.media.save(f.node));await f.privacyStarted;await f.media.clearAll();f.releasePrivacy();const result=await pending;
  assert.equal(result.ok,false);assert.equal(result.error.message,'MEDIA_REQUEST_CANCELLED');assert.equal(f.requests.length,0);assert.equal(f.saved.length,0);currentIs(f,f.initial);
});
test('media clear during an actual download cancels and removes late native bytes',async t=>{
  const f=await fixture(t,{holdDownload:true}),pending=observe(f.media.download(f.node));await f.received;await f.media.clearAll();f.releaseDownload();const result=await pending;
  assert.equal(result.ok,false);assert.equal(result.error.message,'MEDIA_REQUEST_CANCELLED');assert.equal(f.saved.length,0);currentIs(f,f.initial);noPrivateFiles(f);
});
test('media clear during album settings cannot expose a stale allowed result',async t=>{
  const f=await fixture(t,{holdSettings:true}),pending=observe(f.media.openAlbumSettings());await f.settingsStarted;await f.media.clearAll();f.releaseSettings();const result=await pending;
  assert.equal(result.ok,false);assert.equal(result.error.message,'MEDIA_REQUEST_CANCELLED');assert.equal(f.saved.length,0);currentIs(f,f.initial);
});
for(const kind of kinds)test(`late privacy denial belongs to initiating context after ${kind} change`,async t=>{
  const f=await fixture(t,{holdPrivacy:true,privacyFailure:true}),pending=observe(f.media.save(f.node));await f.privacyStarted;const expected=f.change(kind);f.releasePrivacy();const result=await pending;
  rejectedContext(result);currentIs(f,expected);assert.equal(f.requests.length,0);assert.equal(f.albumCalls,0);noPrivateFiles(f);
});
for(const kind of kinds)test(`late album denial cannot be attributed to replacement ${kind} context`,async t=>{
  const f=await fixture(t,{albumFailure:true});let expected;f.onSave(()=>{expected=f.change(kind);});const result=await observe(f.media.save(f.node));
  rejectedContext(result);currentIs(f,expected);assert.equal(f.albumCalls,1);assert.equal(f.saved.length,0);noPrivateFiles(f);
});
for(const kind of kinds)test(`late settings failure cannot be attributed to replacement ${kind} context`,async t=>{
  const f=await fixture(t,{holdSettings:true,settingsFailure:true}),pending=observe(f.media.openAlbumSettings());await f.settingsStarted;const expected=f.change(kind);f.releaseSettings();const result=await pending;
  rejectedContext(result);currentIs(f,expected);assert.equal(f.requests.length,0);assert.equal(f.albumCalls,0);
});
for(const failure of ['privacy','album','settings'])test(`same-owner ${failure} denial keeps original error and no album bytes`,async t=>{
  const f=await fixture(t,{privacyFailure:failure==='privacy',albumFailure:failure==='album',settingsFailure:failure==='settings'}),result=await observe(failure==='settings'?f.media.openAlbumSettings():f.media.save(f.node));
  assert.equal(result.ok,false);if(failure==='settings')assert.equal(result.error.errMsg,'openSetting:fail fixture');else assert.equal(result.error.message,failure==='privacy'?'PRIVACY_AUTHORIZATION_DENIED':'ALBUM_PERMISSION_REQUIRED');currentIs(f,f.initial);assert.equal(f.saved.length,0);noPrivateFiles(f);
});
