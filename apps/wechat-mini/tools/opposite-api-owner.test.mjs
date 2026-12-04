import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
const source = name => readFileSync(new URL('../miniprogram/' + name + '.js', import.meta.url), 'utf8');
const id='photo-'+'a'.repeat(64);
const order={schemaVersion:'ltm.photo-purchase.v1',purchaseId:id,sku:'wardrobe-series',catalogVersion:'lifetime-wardrobe.v3',title:'异性版自己',seriesId:'east',sourceRootCommandId:'root',priceVersion:'photo-retail-cny.v4',amountMinor:1990,currency:'CNY',scopeSha256:'b'.repeat(64),expectedCount:1,readyCount:0,paymentState:'paid',state:'processing',oppositeSelf:{sourceGender:'male',targetGender:'female',hairstyleId:'bob-v1'},selectedStyleIds:['east-song-v1'],items:[{itemId:'east-song-v1',targetAge:37,status:'pending'}]};
async function fixture(t,status=200){
 let releaseResponse,markReceived;
 const received=new Promise(resolve=>markReceived=resolve),released=new Promise(resolve=>releaseResponse=resolve),headers=[],removed=[];
 const server=createServer(async(request,response)=>{
  headers.push({authorization:request.headers.authorization,purpose:request.headers['x-purpose']});markReceived();await released;
  if(status==='network'){response.destroy();return;}
  response.writeHead(status,{'content-type':'application/json'});
  response.end(JSON.stringify(status===200?{data:order}:{error:{code:'FIXTURE_DENIED'}}));
 });
 await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
 const port=server.address().port,baseUrl=`http://127.0.0.1:${port}`,app={globalData:{session:null}};
 t.after(async()=>{releaseResponse();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));assert.equal(server.listening,false);t.diagnostic(JSON.stringify({profile:'owned-api-owner-http',pid:process.pid,port,requests:headers.length,listener_closed:!server.listening}));});
 const wx={getExtConfigSync:()=>({apiBaseUrl:baseUrl}),getAccountInfoSync:()=>({miniProgram:{envVersion:'develop',appId:'wx0123456789abcdef'}}),removeStorageSync:key=>removed.push(key),
  request(options){fetch(options.url,{method:options.method,headers:options.header,signal:AbortSignal.timeout(5000)}).then(async response=>options.success({statusCode:response.status,data:await response.json()})).catch(()=>options.fail({errMsg:'request:fail socket closed'}));}};
 const cache=new Map();
 function load(name){if(cache.has(name))return cache.get(name).exports;const module={exports:{}};cache.set(name,module);runInNewContext(source(name),{module,wx,URL,Error,getApp:()=>app,require:relative=>load(new URL(relative,'https://mini/services/').pathname.slice(1))},{filename:name+'.js'});return module.exports;}
 const session=load('services/session'),api=load('services/api');
 const initial={accessToken:'owner-token-'+'a'.repeat(32),actorId:'user',tenantId:'tenant',roles:['consumer'],purpose:'age_transformation',expiresAt:new Date(Date.now()+3600000).toISOString()};
 session.set(initial);
 const invoke=method=>method==='publicRequest'?api.publicRequest('/v1/photo-purchases/'+id,{method:'GET'}):method==='request'?api.request('/v1/photo-purchases/'+id,{method:'GET'}):api.requestForPurpose('/v1/photo-purchases/'+id,'age_transformation',{method:'GET'});
 return{api,session,initial,received,release:releaseResponse,headers,removed,load,invoke,app};
}
function observe(promise){return promise.then(value=>({ok:true,value}),error=>({ok:false,error}));}
function switchContext(f,kind){if(kind==='logout'){f.session.clear();return null;}return f.session.set({...f.initial,[kind]:kind==='accessToken'?'replacement-token-'+'b'.repeat(32):'other'});}
function verifyCurrent(f,expected){assert.equal(f.session.get()?.accessToken??null,expected?.accessToken??null);assert.equal(f.session.get()?.actorId??null,expected?.actorId??null);assert.equal(f.session.get()?.tenantId??null,expected?.tenantId??null);}
for(const method of ['request','requestForPurpose']){
 for(const status of [200,401,'network'])for(const kind of ['actorId','tenantId','accessToken','purpose','logout'])test(`${method} refuses late ${status} after ${kind} changes`,async t=>{
  const f=await fixture(t,status),pending=observe(f.invoke(method));await f.received;const expected=switchContext(f,kind);f.release();const result=await pending;
  assert.equal(result.ok,false,'old-account callback must not resolve into new context');assert.equal(result.error.message,'AUTHENTICATION_CONTEXT_CHANGED');verifyCurrent(f,expected);
  assert.equal(f.headers[0].authorization,'Bearer '+f.initial.accessToken);assert.equal(f.headers[0].purpose,'age_transformation');
  assert.deepEqual(f.removed,kind==='logout'?['ltm-session','ltm-token']:[],'old401 never clears replacement session');
 });
 for(const status of [200,400,401,'network'])test(`${method} preserves current-owner ${status} response semantics`,async t=>{
  const f=await fixture(t,status),pending=observe(f.invoke(method));await f.received;f.release();const result=await pending;
  if(status===200){assert.equal(result.ok,true);assert.equal(result.value.data.purchaseId,id);}
  else{assert.equal(result.ok,false);assert.equal(result.error.message,status==='network'?'NETWORK_UNAVAILABLE':'FIXTURE_DENIED');}
  verifyCurrent(f,status===401?null:f.initial);assert.deepEqual(f.removed,status===401?['ltm-session','ltm-token']:[]);
 });
}
for(const status of [200,401])for(const changed of ['actorId','logout'])test(`public ${status} stays unauthenticated and does not revoke ${changed} context`,async t=>{
 const f=await fixture(t,status),pending=observe(f.invoke('publicRequest'));await f.received;const expected=switchContext(f,changed);f.release();const result=await pending;
 assert.equal(result.ok,status===200);if(status===401)assert.equal(result.error.message,'FIXTURE_DENIED');verifyCurrent(f,expected);
 assert.equal(f.headers[0].authorization,undefined);assert.equal(f.headers[0].purpose,undefined);assert.deepEqual(f.removed,changed==='logout'?['ltm-session','ltm-token']:[]);
});
test('actual opposite-self purchase client rejects a late quote after tenant switch',async t=>{
 const f=await fixture(t),purchases=f.load('services/photo-purchases');assert.equal(purchases.validate(order).purchaseId,id);
 const pending=observe(purchases.get(id));await f.received;const expected=switchContext(f,'tenantId');f.release();const result=await pending;
 assert.equal(result.ok,false);assert.equal(result.error.message,'AUTHENTICATION_CONTEXT_CHANGED');verifyCurrent(f,expected);assert.deepEqual(f.removed,[]);
});
