import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync,statfsSync} from 'node:fs';
import {createHash,webcrypto} from 'node:crypto';
import {loadavg} from 'node:os';
import {createContext,runInContext} from 'node:vm';
import {fileURLToPath} from 'node:url';
const root=new URL('../miniprogram/services/',import.meta.url);
const sources=Object.fromEntries(['api','session','messaging'].map(n=>[n,readFileSync(new URL(n+'.js',root),'utf8')]));
const disk=statfsSync(new URL('../../../',import.meta.url),{bigint:true});
const admission={event:'wechat_service_url_native_admission',child_pid:process.pid,node:process.version,
 load1:loadavg()[0],max_load1:64,free_bytes:Number(disk.bavail*disk.bsize),min_free_bytes:536870912,
 source_sha256:createHash('sha256').update(sources.messaging).digest('hex')};
console.log(JSON.stringify(admission));assert.ok(admission.load1<=64&&admission.free_bytes>=admission.min_free_bytes);
const grant=(url='https://support.product.cn/chat?ticket=synthetic')=>({schemaVersion:'ltm.wechat.customer-service-grant.v1',
 corpId:'ww0123456789abcdef',extInfoUrl:url,ticketId:'synthetic-ticket',expiresAt:new Date(Date.now()+60000).toISOString()});
function client(){
 const requests=[],chat=[],app={globalData:{}},modules={};let enter;const requested=new Promise(resolve=>enter=resolve);
 const wx={getExtConfigSync:()=>({apiBaseUrl:'https://api.product.cn',apiAllowedOrigins:['https://api.product.cn']}),
  getAccountInfoSync:()=>({miniProgram:{envVersion:'release'}}),getRandomValues:input=>input.success({randomValues:webcrypto.getRandomValues(new Uint8Array(input.length)).buffer}),
  request:input=>{requests.push(input);enter();},openCustomerServiceChat:input=>chat.push(input),removeStorageSync(){}};
 for(const n of ['session','api','messaging']){const module={exports:{}};const require=path=>{
  assert.ok(path==='./api'||path==='./session');assert.ok(modules[path.slice(2)]);return modules[path.slice(2)];};
  const context=createContext({URL:undefined,URLSearchParams:undefined,Uint8Array,setTimeout,clearTimeout,wx,getApp:()=>app,module,require});
  assert.equal(runInContext('typeof URL',context),'undefined');
  runInContext(sources[n],context,{filename:fileURLToPath(new URL(n+'.js',root))});modules[n]=module.exports;}
 const install=()=>modules.session.set({accessToken:'synthetic-service-owner-token-0001',tenantId:'synthetic-tenant',actorId:'synthetic-owner',
  roles:['consumer'],purpose:'age_transformation',expiresAt:new Date(Date.now()+3600000).toISOString()});install();
 return {...modules,requests,chat,install,requested};
}
for(const url of ['https://support.product.cn','https://SUPPORT.PRODUCT.CN/chat','HTTPS://support.product.cn/chat',
 'https://support.product.cn:443/chat','https://support.product.cn:8443/chat?case=synthetic',
 'https://support.product.cn/'+('a'.repeat(510))])test('service grant works without browser URL: '+url,()=>{
 const c=client();assert.equal(c.messaging.validateCustomerServiceGrant(grant(url)).extInfoUrl,url);
});
test('actual session, API, grant and native chat callback complete without browser URL',async()=>{
 const c=client(),active=c.session.get(),pending=c.messaging.openCustomerService();
 let failure;pending.catch(error=>{failure=error;});
 await c.requested;
 assert.equal(c.requests.length,1);assert.equal(c.requests[0].url,'https://api.product.cn/v1/wechat/customer-service-grants');
 assert.equal(c.requests[0].header.Authorization,'Bearer synthetic-service-owner-token-0001');
 assert.equal(c.requests[0].header['X-Purpose'],'customer_support');
 c.requests[0].success({statusCode:200,data:{data:grant()}});await new Promise(resolve=>setImmediate(resolve));
 if(failure)throw failure;
 assert.equal(c.chat.length,1);assert.equal(c.chat[0].corpId,grant().corpId);assert.equal(c.chat[0].extInfo.url,grant().extInfoUrl);
 c.chat[0].success({});assert.equal((await pending).state,'customer_service_opened');assert.equal(c.session.get(),active);
});
test('same-credential reinstallation fences an old native customer-service callback without URL',async()=>{
 const c=client(),pending=c.messaging.openCustomerService();await c.requested;c.requests[0].success({statusCode:200,data:{data:grant()}});
 let failure;pending.catch(error=>{failure=error;});
 await new Promise(resolve=>setImmediate(resolve));if(failure)throw failure;assert.equal(c.chat.length,1);const replacement=c.install();
 const rejected=assert.rejects(pending,/MESSAGING_SESSION_CHANGED/);c.chat[0].success({});await rejected;assert.equal(c.session.get(),replacement);
});
const credentials=new URL('https://support.product.cn/chat');credentials.username='synthetic';credentials.password='synthetic';
for(const [name,url]of [['missing',''],['insecure','http://support.product.cn/chat'],['credentials',credentials.href],
 ['fragment','https://support.product.cn/chat#synthetic'],['IPv4','https://127.0.0.1/chat'],['IPv6','https://[::1]/chat'],
 ['zero port','https://support.product.cn:0/chat'],['overflow port','https://support.product.cn:65536/chat'],
 ['empty port','https://support.product.cn:/chat'],['long DNS label','https://'+('a'.repeat(64))+'.product.cn/chat'],
 ['bad DNS label','https://-support.product.cn/chat'],['long path','https://support.product.cn/'+('a'.repeat(511))],
 ['space',' https://support.product.cn/chat'],['control','https://support.\nproduct.cn/chat'],
 ['backslash','https://support.product.cn\\chat'],['encoded authority','https://%73upport.product.cn/chat']]){
 test('invalid service URL rejects '+name+' before native chat',async()=>{
  const c=client();assert.throws(()=>c.messaging.validateCustomerServiceGrant(grant(url)),/CUSTOMER_SERVICE_GRANT_INVALID/);
  const pending=c.messaging.openCustomerService(),rejected=assert.rejects(pending,/CUSTOMER_SERVICE_GRANT_INVALID/);
  await c.requested;c.requests[0].success({statusCode:200,data:{data:grant(url)}});await rejected;assert.equal(c.chat.length,0);
 });
}
