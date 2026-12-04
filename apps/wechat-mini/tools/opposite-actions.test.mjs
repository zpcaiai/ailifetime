import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {createHash,randomFillSync} from 'node:crypto';
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,copyFileSync,statSync,unlinkSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {wardrobeStylesForCatalog,wardrobeSeriesForCatalog,OPPOSITE_SELF_HAIRSTYLES} from '../../../packages/capabilities/dist/wardrobe-plan.js';

const image=Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+aX1sAAAAASUVORK5CYII=','base64');
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const clone=value=>JSON.parse(JSON.stringify(value));
const version='lifetime-wardrobe.v3',purchaseId='photo-'+'a'.repeat(64);
const source=name=>readFileSync(new URL('../miniprogram/'+name+'.js',import.meta.url),'utf8');
const actionItem=page=>({currentTarget:{dataset:{item:page.data.seriesItems[0].itemId}}});

// Only the platform boundary is adapted. Page, session, API, purchase validation,
// privacy, hashing and media lifecycle run their actual production modules.
// HTTP resources and PNG files are synthetic local fixtures, never device proof.
async function fixture(t,{mode='source',ready=false,authorized=true}={}) {
  const directory=mkdtempSync(join(tmpdir(),'ltm-action-owner-')),album=join(directory,'album');mkdirSync(album);
  const requests=[],effects=[],saved=[],errors=[],timers=new Map(),cache=new Map();let timer=0,settingsHook=()=>{},saveHook=()=>{};
  const app={globalData:{session:null}};
  const asset={sha256:digest(image),byteLength:image.length,width:1,height:1};
  const node=command=>({status:'ready',targetAge:37,asset,downloadPath:`/v1/timelines/${command}/nodes/37/image`,attempts:1,canRetry:true});
  const styles=wardrobeStylesForCatalog(version).map(s=>({...s,description:s.description??s.label,seriesId:s.seriesId??'legacy',seriesLabel:s.seriesLabel??'原有基础款',minAge:s.minAge??0,maxAge:s.maxAge??100,minPeople:s.minPeople??1,available:37>=(s.minAge??0)&&37<=(s.maxAge??100)&&1>=(s.minPeople??1),unavailableReason:'适用范围',legacy:!s.seriesId}));
  const series=wardrobeSeriesForCatalog(version),group=series.find(g=>styles.filter(s=>s.seriesId===g.id&&s.available).length===9);
  assert.ok(group);const ids=styles.filter(s=>s.seriesId===group.id&&s.available).map(s=>s.id);
  const context={sourceAssetId:'source',sourceRootCommandId:'root',sourceCommandId:'root',targetAge:37,policyVersion:'',catalogVersion:version,series,styles,sourceNode:node('root'),participants:[{participantId:'actor-a',position:'single',authorized}],oppositeSelf:{schemaVersion:'ltm.opposite-self-options.v1',policyVersion:'',available:true,authorized,hairstyles:OPPOSITE_SELF_HAIRSTYLES.map(({id,label})=>({id,label}))}};
  let order={schemaVersion:'ltm.photo-purchase.v1',purchaseId,sku:'wardrobe-series',title:'异性版自己',catalogVersion:version,priceVersion:'photo-retail-cny.v4',amountMinor:1990,currency:'CNY',expectedCount:9,seriesId:group.id,seriesTitle:group.label,sourceRootCommandId:'root',scopeSha256:'b'.repeat(64),checkout:null,paymentState:'paid',state:'processing',readyCount:0,oppositeSelf:{sourceGender:'male',targetGender:'female',hairstyleId:'bob-v1'},selectedStyleIds:ids,items:ids.map(itemId=>({itemId,targetAge:37,status:'pending',attempts:1,canRetry:true}))};
  const result={commandId:'wardrobe-result',creationKind:'wardrobe',wardrobeSource:{sourceRootCommandId:'root',targetAge:37,selections:[{participantId:'actor-a',styleId:ids[0]}]},expectedCount:1,nodes:[node('wardrobe-result')]};
  const server=createServer(async(request,response)=>{
    try {
      let raw='';for await(const chunk of request)raw+=chunk;
      const body=raw?JSON.parse(raw):undefined;requests.push({path:request.url,method:request.method,authorization:request.headers.authorization,purpose:request.headers['x-purpose'],body});
      assert.equal(request.headers['x-purpose'],'age_transformation');assert.match(request.headers.authorization,/^Bearer owner-token-/);
      if(request.url.endsWith('/image')){response.writeHead(200,{'content-type':'image/png'});response.end(image);return;}
      let data;
      if(request.url===`/v1/timelines/root/nodes/37/wardrobe?catalogVersion=${version}`)data=context;
      else if(request.url==='/v1/timelines/wardrobe-result')data=result;
      else if(request.url===`/v1/photo-purchases/${purchaseId}`&&request.method==='GET')data=order;
      else if(request.url==='/v1/queries'){assert.equal(body.query,'consent.list');data=[{id:'grant-a',version:1,participantId:body.input.participantId,purpose:'age_transformation',status:'active',scope:{resource:'media.asset:source',actions:['wardrobe','opposite_self']}}];}
      else if(request.url==='/v1/commands'){assert.ok(['consent.grant','consent.withdraw'].includes(body.command));effects.push(body);data={id:body.input.id||body.input.consentId};}
      else if(request.url==='/v1/photo-purchases'){effects.push(body);assert.equal(body.sourceRootCommandId,'root');data=order;}
      else if(request.url.startsWith(`/v1/photo-purchases/${purchaseId}/`)||request.url==='/v1/timelines/wardrobe-result/retry'){effects.push({path:request.url,...body});data=order;}
      else throw Error('UNEXPECTED_HTTP '+request.url);
      response.writeHead(200,{'content-type':'application/json'});response.end(JSON.stringify({data}));
    } catch(error){errors.push(error);response.writeHead(500,{'content-type':'application/json'});response.end(JSON.stringify({error:{code:'FIXTURE_FAILURE'}}));}
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const port=server.address().port,origin=`http://127.0.0.1:${port}`;
  const filesystem={stat({path,success,fail}){try{success({stats:statSync(path)});}catch(error){fail(error);}},readFile({filePath,position,length,success,fail}){try{const bytes=readFileSync(filePath).subarray(position,position+length);success({data:Uint8Array.from(bytes).buffer});}catch(error){fail(error);}},unlink({filePath,success,fail}){try{unlinkSync(filePath);success();}catch(error){fail(error);}}};
  const wx={env:{USER_DATA_PATH:directory},getExtConfigSync:()=>({apiBaseUrl:origin}),getAccountInfoSync:()=>({miniProgram:{envVersion:'develop',appId:'wx0123456789abcdef'}}),removeStorageSync(){},navigateTo(){effects.push({platform:'auth-route'});},redirectTo(){throw Error('UNEXPECTED_REDIRECT');},
    getRandomValues(options){if(ArrayBuffer.isView(options)){randomFillSync(options);return;}assert.equal(options.length,16);queueMicrotask(()=>options.success({randomValues:randomFillSync(new Uint8Array(16)).buffer}));},
    request(options){fetch(options.url,{method:options.method,headers:options.header,body:options.data===undefined?undefined:JSON.stringify(options.data),signal:AbortSignal.timeout(5000)}).then(async response=>options.success({statusCode:response.status,data:await response.json()})).catch(error=>options.fail({errMsg:String(error)}));},
    getFileSystemManager:()=>filesystem,requirePrivacyAuthorize:({success})=>success(),
    downloadFile(options){fetch(options.url,{headers:options.header,signal:AbortSignal.timeout(5000)}).then(async response=>{writeFileSync(options.filePath,Buffer.from(await response.arrayBuffer()));options.success({statusCode:response.status,filePath:options.filePath});}).catch(options.fail);},
    getImageInfo({src,success}){const bytes=readFileSync(src);assert.equal(digest(bytes),asset.sha256);success({width:bytes.readUInt32BE(16),height:bytes.readUInt32BE(20)});},
    saveImageToPhotosAlbum({filePath,success}){const path=join(album,String(saved.length)+'.png');copyFileSync(filePath,path);saved.push(path);effects.push({platform:'save'});saveHook();success();},
    openSetting({success}){effects.push({platform:'settings'});settingsHook();success({authSetting:{'scope.writePhotosAlbum':true}});},
  };
  function load(name){if(cache.has(name))return cache.get(name).exports;const module={exports:{}};cache.set(name,module);runInNewContext(source(name),{module,wx,URL,Error,Uint8Array,ArrayBuffer,getApp:()=>app,setTimeout:fn=>{timers.set(++timer,fn);return timer;},clearTimeout:id=>timers.delete(id),require:relative=>load(new URL(relative,'https://mini/'+name).pathname.slice(1))},{filename:name+'.js'});return module.exports;}
  const session=load('services/session'),initial={accessToken:'owner-token-'+'a'.repeat(32),actorId:'actor-a',tenantId:'tenant-a',roles:['consumer'],purpose:'age_transformation',expiresAt:new Date(Date.now()+3600000).toISOString()};session.set(initial);
  context.policyVersion=load('policies/wardrobe').version;context.oppositeSelf.policyVersion=load('policies/opposite-self').version;
  const page=load('services/wardrobe-page')(version),observedErrors=[];page.setData=(patch,rendered)=>{Object.assign(page.data,patch);rendered?.();};
  const showError=page.showError;page.showError=async function(error,...options){observedErrors.push(error.message);return showError.call(this,error,...options);};
  t.after(async()=>{page.onUnload();await load('services/timeline-media').clearAll();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.equal(server.listening,false);assert.equal(timers.size,0);assert.deepEqual(errors,[]);t.diagnostic(JSON.stringify({profile:'synthetic-owned-action-http-files',pid:process.pid,port,requests:requests.length,effects:effects.length,saved:saved.length,listener_closed:!server.listening}));rmSync(directory,{recursive:true});});
  await page.onLoad(mode==='series'?{purchaseId}:{rootId:'root',age:'37',...(mode==='single'?{commandId:'wardrobe-result'}:{})});
  assert.deepEqual(observedErrors,[]);assert.ok(page.data.context);assert.equal(digest(readFileSync(page.data.sourcePath)),asset.sha256);
  if(mode==='source'){page.setData({selectedSeriesId:group.id});page.updateBundle();await page.chooseMode({currentTarget:{dataset:{mode:'opposite'}}});await page.chooseSourceGender({currentTarget:{dataset:{gender:'male'}}});await page.chooseHairstyle({currentTarget:{dataset:{hair:'bob-v1'}}});}
  if(ready&&mode==='series'){order={...order,state:'partial',readyCount:2,items:order.items.map((item,index)=>index<2?{...item,...node('generated-'+index)}:item)};page.stop();await page.loadSeries(page.epoch);assert.equal(page.data.seriesItems.filter(item=>item.localPath).length,2);}
  page.setData({accepted:true});
  return {page,session,initial,requests,effects,saved,observedErrors,asset,order,change(kind){if(kind==='logout')session.clear();else session.set({...initial,[kind]:'other'});},onSave(hook){saveHook=hook;},onSettings(hook){settingsHook=hook;}};
}

const actions={
  submit:{mode:'source',authorized:false,invoke:f=>f.page.submit()},
  saveSeries:{mode:'series',ready:true,invoke:f=>f.page.saveSeries()},
  retrySeries:{mode:'series',invoke:f=>f.page.retrySeries(actionItem(f.page))},
  revoke:{mode:'source',invoke:f=>f.page.revoke()},
  save:{mode:'single',invoke:f=>f.page.save()},
  retry:{mode:'single',invoke:f=>f.page.retry()},
  albumSettings:{mode:'source',invoke:f=>f.page.albumSettings()},
};
for(const [name,action] of Object.entries(actions))for(const kind of ['actorId','tenantId','logout'])test(`${name} rejects ${kind} change before any private effect`,async t=>{
  const f=await fixture(t,action),requests=f.requests.length,effects=f.effects.length;f.change(kind);await action.invoke(f);
  assert.equal(f.requests.length,requests,'no stale-source HTTP under a replacement account');assert.equal(f.effects.length,effects,'no consent/order/album/settings side effect');
  assert.equal(f.page.data.rootId,'');assert.equal(f.page.data.context,null);assert.equal(f.page.purchaseBinding,null);assert.equal(f.page.viewOwner??null,null);assert.equal(f.saved.length,0);
  assert.ok(f.observedErrors.includes(kind==='logout'?'AUTHENTICATION_REQUIRED':'PHOTO_ACCOUNT_CHANGED'));
});
for(const [name,action] of Object.entries(actions))test(`${name} preserves same-owner actual module flow`,async t=>{
  const f=await fixture(t,action);await action.invoke(f);assert.deepEqual(f.observedErrors,[]);
  if(name==='submit'){assert.deepEqual(f.effects.filter(e=>e.command==='consent.grant').map(e=>e.input.scope.actions[0]),['wardrobe','opposite_self']);assert.equal(f.page.data.purchaseId,purchaseId);assert.equal(f.page.purchaseBinding.purchase.scopeSha256,f.order.scopeSha256);assert.equal(f.effects.filter(e=>e.sku==='wardrobe-series').length,1);}
  else if(name==='saveSeries'||name==='save'){assert.equal(f.saved.length,name==='saveSeries'?2:1);for(const path of f.saved)assert.equal(digest(readFileSync(path)),f.asset.sha256);if(name==='saveSeries')assert.equal(f.page.data.seriesSaved,2);}
  else if(name==='revoke'){assert.equal(f.effects.filter(e=>e.command==='consent.withdraw').length,1);assert.equal(f.page.data.context,null);}
  else if(name==='albumSettings')assert.equal(f.effects.filter(e=>e.platform==='settings').length,1);
  else assert.equal(f.effects.filter(e=>e.path?.endsWith('/retry')).length,1);
});
for(const kind of ['actorId','tenantId','logout'])test(`source-only foreground rejects ${kind} before stale source refresh`,async t=>{
  const f=await fixture(t);f.page.onHide();const requests=f.requests.length;f.change(kind);f.page.onShow();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(f.requests.length,requests);assert.equal(f.page.data.rootId,'');assert.equal(f.page.data.context,null);assert.equal(f.observedErrors.length,1);
});
test('reselection preserves source owner fence before first purchase',async t=>{
  const f=await fixture(t,{authorized:false});await f.page.chooseHairstyle({currentTarget:{dataset:{hair:'soft-waves-v1'}}});f.page.setData({accepted:true});
  const requests=f.requests.length;f.change('tenantId');await f.page.submit();assert.equal(f.requests.length,requests);assert.equal(f.page.data.context,null);
});
test('series save stops after an in-flight album callback changes owner',async t=>{
  const f=await fixture(t,{mode:'series',ready:true});f.onSave(()=>f.change('tenantId'));await f.page.saveSeries();
  assert.equal(f.saved.length,1,'already dispatched platform save cannot be undone');assert.equal(digest(readFileSync(f.saved[0])),f.asset.sha256);
  assert.equal(f.page.seriesSavedKeys.size,0,'late save is not attributed to the replacement account');assert.equal(f.page.data.context,null);assert.equal(f.page.data.seriesSaved,0);
});
test('single save does not attribute a late platform callback to a new actor',async t=>{
  const f=await fixture(t,{mode:'single'});f.onSave(()=>f.change('actorId'));await f.page.save();assert.equal(f.saved.length,1);assert.equal(f.page.data.context,null);assert.doesNotMatch(f.page.data.message,/已保存/);
});
test('settings callback cannot restore stale page after tenant switch',async t=>{
  const f=await fixture(t);f.onSettings(()=>f.change('tenantId'));await f.page.albumSettings();assert.equal(f.effects.filter(e=>e.platform==='settings').length,1);assert.equal(f.page.data.context,null);assert.doesNotMatch(f.page.data.message,/已允许/);
});
test('same owner recovers source page over hide and show before quote',async t=>{
  const f=await fixture(t);f.page.onHide();f.page.onShow();const deadline=performance.now()+5000;while(f.page.data.busy){assert.ok(performance.now()<deadline);await new Promise(resolve=>setTimeout(resolve,5));}
  assert.deepEqual(f.observedErrors,[]);assert.equal(f.page.data.rootId,'root');assert.ok(f.page.data.sourcePath);
});
for(const kind of ['actorId','tenantId'])test(`automatic refresh clears private views without HTTP after ${kind} change and can recover original owner`,async t=>{
  const f=await fixture(t),requests=f.requests.length;f.change(kind);await f.page.refresh();assert.equal(f.requests.length,requests);assert.equal(f.page.data.context,null);assert.equal(f.page.data.sourcePath,'');
  assert.equal(f.page.data.rootId,'root');assert.equal(f.page.viewOwner.actorId,f.initial.actorId);assert.equal(f.page.viewOwner.tenantId,f.initial.tenantId);
  f.session.set(f.initial);await f.page.refresh();assert.equal(f.page.data.context.sourceRootCommandId,'root');assert.equal(digest(readFileSync(f.page.data.sourcePath)),f.asset.sha256);
});
test('unload disposes source owner and all private preview files',async t=>{
  const f=await fixture(t),path=f.page.data.sourcePath;f.page.onUnload();await new Promise(resolve=>setImmediate(resolve));assert.equal(f.page.viewOwner??null,null);assert.equal(f.page.purchaseBinding,null);assert.equal(f.page.active,false);assert.throws(()=>statSync(path),{code:'ENOENT'});
});
