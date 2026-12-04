import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createServer} from 'node:http';
import {wardrobeStylesForCatalog,wardrobeSeriesForCatalog,OPPOSITE_SELF_HAIRSTYLES} from '../../../packages/capabilities/dist/wardrobe-plan.js';
const clone=value=>JSON.parse(JSON.stringify(value));
const sources={purchases:readFileSync(new URL('../miniprogram/services/photo-purchases.js',import.meta.url),'utf8'),page:readFileSync(new URL('../miniprogram/services/wardrobe-page.js',import.meta.url),'utf8')};
function moduleAt(path){const module={exports:{}};runInNewContext(readFileSync(new URL('../miniprogram/'+path,import.meta.url),'utf8'),{module},{filename:path});return module.exports;}
const catalog=moduleAt('services/wardrobe-catalog.js'),appearancePolicy=moduleAt('policies/opposite-self.js'),wardrobePolicy=moduleAt('policies/wardrobe.js');
const versions=['lifetime-wardrobe.v3','lifetime-wardrobe.v4','lifetime-wardrobe.v5'];
async function fixture(t,version=versions[0],mutate=value=>value,changeAt=2,{holdFirst=false}={}){
 let owner={actorId:'user',tenantId:'tenant'},reads=0,timerId=0,keyId=0,releaseFirst;
 const errors=[],calls=[],downloads=[],timers=new Map();
 const firstGate=holdFirst?new Promise(resolve=>releaseFirst=resolve):Promise.resolve();
 const age=37;
 const context={sourceAssetId:'source',sourceRootCommandId:'root',sourceCommandId:'root',targetAge:age,policyVersion:wardrobePolicy.version,catalogVersion:version,series:wardrobeSeriesForCatalog(version),
 sourceNode:{status:'ready',targetAge:age,asset:{sha256:'a'.repeat(64)}},participants:[{participantId:'user',position:'single',authorized:true}],
 styles:wardrobeStylesForCatalog(version).map(s=>({...s,description:s.description??s.label,seriesId:s.seriesId??'legacy',seriesLabel:s.seriesLabel??'原有基础款',minAge:s.minAge??0,maxAge:s.maxAge??100,minPeople:s.minPeople??1,available:age>=(s.minAge??0)&&age<=(s.maxAge??100)&&1>=(s.minPeople??1),unavailableReason:'适用范围',legacy:!s.seriesId})),
 oppositeSelf:{schemaVersion:'ltm.opposite-self-options.v1',policyVersion:appearancePolicy.version,available:true,authorized:true,hairstyles:OPPOSITE_SELF_HAIRSTYLES.map(({id,label})=>({id,label}))}};
 const series=context.series.find(group=>context.styles.filter(s=>s.seriesId===group.id&&s.available).length===9);
 assert.ok(series,'real catalog supplies full adult single-person series');
 const ids=context.styles.filter(s=>s.seriesId===series.id&&s.available).map(s=>s.id);
 const before={schemaVersion:'ltm.photo-purchase.v1',purchaseId:'photo-'+'a'.repeat(64),sku:'wardrobe-series',title:'异性版自己',catalogVersion:version,priceVersion:'photo-retail-cny.v4',amountMinor:1990,currency:'CNY',expectedCount:ids.length,seriesId:series.id,seriesTitle:series.label,sourceRootCommandId:'root',scopeSha256:'b'.repeat(64),checkout:null,paymentState:'paid',state:'processing',readyCount:0,oppositeSelf:{sourceGender:'male',targetGender:'female',hairstyleId:'bob-v1'},selectedStyleIds:ids,items:ids.map(itemId=>({itemId,targetAge:age,status:'pending',attempts:1}))};
 const server=createServer(async(request,response)=>{
  calls.push(request.url);
  if(request.method!=='GET'){response.writeHead(405);response.end();return;}
  let value;
  if(request.url===`/v1/photo-purchases/${before.purchaseId}`){const number=++reads;if(number===1)await firstGate;value=number>=changeAt?mutate(clone(before)):clone(before);}
  else if(request.url===`/v1/timelines/root/nodes/37/wardrobe?catalogVersion=${version}`)value=clone(context);
  else{response.writeHead(404);response.end();return;}
  response.writeHead(200,{'content-type':'application/json'});response.end(JSON.stringify({data:value}));
 });
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 t.after(async()=>{releaseFirst?.();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.equal(server.listening,false);t.diagnostic(JSON.stringify({profile:'owned-readback-http',pid:process.pid,port:localPort,reads,requests:calls.length,downloads:downloads.length,listener_closed:!server.listening}));});
 const localPort=server.address().port;
 const origin=`http://127.0.0.1:${server.address().port}`;
 const session={get:()=>owner,requireSession:()=>{if(!owner)throw Error('AUTHENTICATION_REQUIRED');return owner;}};
 const api={idempotencyKey:prefix=>prefix+'-readback-'+(++keyId),requestForPurpose:async(path,purpose,options)=>{
  assert.equal(purpose,'age_transformation');assert.equal(options.method,'GET');
  const initial=clone(session.requireSession());
  const response=await fetch(origin+path,{signal:AbortSignal.timeout(5000)});assert.equal(response.status,200);
  const body=await response.json(),current=session.get();
  if(!current||initial.actorId!==current.actorId||initial.tenantId!==current.tenantId)throw Error('PHOTO_ACCOUNT_CHANGED');return body;
 }};
 const purchaseModule={exports:{}};
 runInNewContext(sources.purchases,{module:purchaseModule,require:name=>{
  if(name==='./api')return api;if(name==='./session')return session;if(name==='./commerce')return{requestPayment:()=>{throw Error('UNEXPECTED_PAYMENT');}};
  if(name==='./wardrobe-catalog')return catalog;if(name==='../policies/opposite-self')return appearancePolicy;throw Error('UNEXPECTED_IMPORT '+name);
 }},{filename:'photo-purchases.js'});
 const purchases=purchaseModule.exports;
 assert.equal(purchases.validate(clone(before)).expectedCount,9);
 assert.equal(purchases.get.length,1,'one-argument entrypoint stays compatible');
 const pageModule={exports:{}};
 runInNewContext(sources.page,{module:pageModule,require:name=>{
  if(name==='./api')return api;if(name==='./session')return session;if(name==='./photo-purchases')return purchases;if(name==='./wardrobe-catalog')return catalog;
  if(name==='../policies/wardrobe')return wardrobePolicy;if(name==='../policies/opposite-self')return appearancePolicy;
  if(name==='./timeline-media')return{download:async value=>{downloads.push(value);throw Error('UNEXPECTED_MEDIA');},remove:async()=>undefined};throw Error('UNEXPECTED_IMPORT '+name);
 },wx:{navigateTo:()=>{throw Error('UNEXPECTED_AUTH_ROUTE');},redirectTo:()=>{throw Error('UNEXPECTED_CATALOG_ROUTE');}},setTimeout:fn=>{timers.set(++timerId,fn);return timerId;},clearTimeout:id=>timers.delete(id)},{filename:'wardrobe-page.js'});
 const page=pageModule.exports(version);page.setData=(patch,rendered)=>{Object.assign(page.data,patch);rendered?.();};
 const originalShowError=page.showError;page.showError=async function(error){errors.push(error.message);return originalShowError.call(this,error);};
 return{page,purchases,before,context,calls,errors,downloads,releaseFirst:()=>releaseFirst?.(),get reads(){return reads;},setOwner:value=>owner=value};
}
const changes={
 hairstyle:value=>({...value,oppositeSelf:{...value.oppositeSelf,hairstyleId:'soft-waves-v1'}}),
 direction:value=>({...value,oppositeSelf:{...value.oppositeSelf,sourceGender:'female',targetGender:'male'}}),
 subset:value=>({...value,expectedCount:value.expectedCount-1,selectedStyleIds:value.selectedStyleIds.slice(1),items:value.items.slice(1)}),
 order:value=>({...value,selectedStyleIds:value.selectedStyleIds.toReversed(),items:value.items.toReversed()}),
 digest:value=>({...value,scopeSha256:'c'.repeat(64)}),
 ordinary:value=>{delete value.oppositeSelf;delete value.selectedStyleIds;return value;},
};
for(const version of versions){
 for(const [field,mutate] of Object.entries(changes))test(`${version} consecutive readback rejects changed ${field}`,async t=>{
  const f=await fixture(t,version,mutate);
  assert.equal(f.purchases.validate(mutate(clone(f.before))).purchaseId,f.before.purchaseId,'changed response remains structurally valid');
  await f.page.onLoad({purchaseId:f.before.purchaseId});assert.equal(f.reads,2);
  assert.ok(f.errors.includes('PHOTO_PURCHASE_SCOPE_CHANGED'),'later response must match first accepted purchase');
  assert.equal(f.page.data.seriesPurchase,null);assert.equal(f.page.data.seriesItems.length,0);assert.equal(f.downloads.length,0);
 });
 test(`${version} readback allows reordered JSON members and generation progress`,async t=>{
  const f=await fixture(t,version,value=>({...value,oppositeSelf:{hairstyleId:value.oppositeSelf.hairstyleId,targetGender:value.oppositeSelf.targetGender,sourceGender:value.oppositeSelf.sourceGender},items:value.items.map(item=>({...item,status:'retrying',attempts:2,commandId:'generated'}))}));
  await f.page.onLoad({purchaseId:f.before.purchaseId});assert.deepEqual(f.errors,[]);assert.equal(f.reads,2);
  assert.equal(f.page.data.seriesPurchase.items[0].attempts,2);assert.equal(f.page.data.hairstyleId,'bob-v1');assert.equal(f.page.data.seriesItems.length,9);assert.equal(f.downloads.length,0);
 });
}
for(const field of ['actorId','tenantId'])test(`changed ${field} is rejected before old-order readback HTTP`,async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});const reads=f.reads;
 f.setOwner({actorId:'user',tenantId:'tenant',[field]:'other'});
 await assert.rejects(f.page.loadSeries(f.page.epoch),/PHOTO_ACCOUNT_CHANGED/);assert.equal(f.reads,reads,'old purchase is never fetched under new owner');
});
test('same-owner background recovery retains original purchase scope',async t=>{
 const f=await fixture(t,versions[0],changes.hairstyle,3);await f.page.onLoad({purchaseId:f.before.purchaseId});
 f.page.onHide();assert.equal(f.page.data.seriesPurchase,null);f.page.onShow();
 await waitUntil(()=>f.errors.length>0||f.reads>=3&&!f.page.data.busy);
 assert.ok(f.errors.includes('PHOTO_PURCHASE_SCOPE_CHANGED'));assert.equal(f.page.data.seriesPurchase,null);assert.equal(f.downloads.length,0);
});
test('unload disposes accepted purchase metadata',async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});f.page.onUnload();
 assert.equal(f.page.purchaseBinding??null,null);assert.equal(f.page.data.seriesPurchase,null);assert.equal(f.page.active,false);
});
test('late initial order response cannot repopulate unloaded page',async t=>{
 const f=await fixture(t,versions[0],value=>value,2,{holdFirst:true});const loading=f.page.onLoad({purchaseId:f.before.purchaseId});
 await waitUntil(()=>f.reads===1);f.page.onUnload();f.releaseFirst();await loading;
 assert.equal(f.page.purchaseBinding??null,null);assert.equal(f.page.data.purchaseId,'');assert.equal(f.page.data.seriesPurchase,null);assert.equal(f.page.active,false);
});
test('explicit hairstyle reselection clears the prior accepted purchase',async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});await f.page.chooseHairstyle({currentTarget:{dataset:{hair:'soft-waves-v1'}}});
 assert.equal(f.page.purchaseBinding??null,null);assert.equal(f.page.data.purchaseId,'');assert.equal(f.page.data.hairstyleId,'soft-waves-v1');
});
test('uncertain order blocks reselection and keeps accepted purchase',async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});const binding=clone(f.page.purchaseBinding??null);
 f.page.intent={uncertain:true,purchaseId:f.before.purchaseId};await f.page.chooseHairstyle({currentTarget:{dataset:{hair:'soft-waves-v1'}}});
 assert.equal(f.page.data.purchaseId,f.before.purchaseId);assert.equal(f.page.data.hairstyleId,'bob-v1');assert.deepEqual(clone(f.page.purchaseBinding??null),binding);assert.match(f.page.data.error,/尚待核对/);
});
async function waitUntil(predicate){const deadline=performance.now()+5000;while(!predicate()){if(performance.now()>=deadline)throw Error('READBACK_TEST_TIMEOUT');await new Promise(resolve=>setTimeout(resolve,5));}}
for(const field of ['actorId','tenantId','logout'])test(`foreground ${field} change clears binding before any old-source request`,async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});f.page.onHide();const calls=f.calls.length;
 f.setOwner(field==='logout'?null:{actorId:'user',tenantId:'tenant',[field]:'other'});f.page.onShow();
 await waitUntil(()=>f.errors.length>0);assert.equal(f.calls.length,calls);assert.equal(f.page.purchaseBinding,null);assert.equal(f.page.data.purchaseId,'');assert.equal(f.page.data.rootId,'');assert.equal(f.page.data.seriesPurchase,null);
});
test('submit recovery pins the accepted scope digest before payment or fulfillment',async t=>{
 const f=await fixture(t,versions[0],changes.digest,3);await f.page.onLoad({purchaseId:f.before.purchaseId});
 f.page.setData({accepted:true,sourcePath:'owned-metadata-test-preview'});await f.page.submit();
 assert.ok(f.errors.includes('PHOTO_PURCHASE_SCOPE_CHANGED'));assert.equal(f.reads,3);assert.equal(f.page.data.seriesPurchase,null);assert.equal(f.page.intent.uncertain,true);assert.equal(f.downloads.length,0);
});
test('inactive or stale polling does not issue an order GET',async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});const reads=f.reads;
 await f.page.loadSeries(f.page.epoch-1);f.page.onHide();await f.page.loadSeries(f.page.epoch);assert.equal(f.reads,reads);
});
test('visible quote mutation cannot change the accepted immutable snapshot',async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});f.page.data.seriesPurchase.oppositeSelf.hairstyleId='soft-waves-v1';
 await f.page.refresh();assert.deepEqual(f.errors,[]);assert.equal(f.page.data.hairstyleId,'bob-v1');assert.equal(f.page.purchaseBinding.purchase.oppositeSelf.hairstyleId,'bob-v1');
});
test('an unrelated purchase id is rejected before its HTTP request',async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});const reads=f.reads;f.page.data.purchaseId='photo-'+'d'.repeat(64);
 await assert.rejects(f.page.loadSeries(f.page.epoch),/PHOTO_PURCHASE_SCOPE_CHANGED/);assert.equal(f.reads,reads);
});
test('authorization invalidation clears accepted scope while consent-required preserves recovery',async t=>{
 const f=await fixture(t);await f.page.onLoad({purchaseId:f.before.purchaseId});await f.page.showError(new Error('CONSENT_REQUIRED'));
 assert.equal(f.page.purchaseBinding.purchase.purchaseId,f.before.purchaseId);assert.equal(f.page.data.purchaseId,f.before.purchaseId);
 await f.page.showError(new Error('AUTH_FORBIDDEN'));assert.equal(f.page.purchaseBinding,null);assert.equal(f.page.data.purchaseId,'');assert.equal(f.page.data.rootId,'');assert.equal(f.page.data.context,null);
});
