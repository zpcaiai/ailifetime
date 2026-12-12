import assert from 'node:assert/strict';
import test, {after} from 'node:test';
import {readFileSync,statfsSync} from 'node:fs';
import {loadavg} from 'node:os';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {Session} from 'node:inspector';
import {createContext,runInContext} from 'node:vm';
import {fileURLToPath} from 'node:url';

const apiFile=new URL('../miniprogram/services/api.js',import.meta.url);
const sessionFile=new URL('../miniprogram/services/session.js',import.meta.url);
const source=readFileSync(apiFile,'utf8'),sessionSource=readFileSync(sessionFile,'utf8');
const sourceHash=createHash('sha256').update(source).digest('hex');
const disk=statfsSync(new URL('../../../',import.meta.url),{bigint:true});
const admission={event:'wechat_origin_native_admission',child_pid:process.pid,node:process.version,
 free_bytes:Number(disk.bavail*disk.bsize),min_free_bytes:536870912,load1:loadavg()[0],max_load1:64,source_sha256:sourceHash};
console.log(JSON.stringify(admission));
assert.ok(admission.free_bytes>=admission.min_free_bytes&&admission.load1<=admission.max_load1,'native host admission required');

const inspector=new Session();inspector.connect();
const post=(method,params={})=>new Promise((resolve,reject)=>inspector.post(method,params,(error,result)=>error?reject(error):resolve(result)));
await post('Debugger.enable');await post('Profiler.enable');await post('Profiler.startPreciseCoverage',{callCount:true,detailed:true});
const contexts=[];
function client(base='https://api.product.cn',origins=['https://api.product.cn']){
 const app={globalData:{}},calls=[];
 const wx={getExtConfigSync:()=>({apiBaseUrl:base,apiAllowedOrigins:origins}),
  getAccountInfoSync:()=>({miniProgram:{envVersion:'release',appId:'wx0123456789abcdef'}}),
  request:input=>calls.push(input),removeStorageSync(){}};
 const context=createContext({wx,getApp:()=>app,URL:undefined,URLSearchParams:undefined});contexts.push(context);
 assert.equal(runInContext('typeof URL',context),'undefined');
 context.module={exports:{}};
 runInContext(sessionSource,context,{filename:fileURLToPath(sessionFile)});const session=context.module.exports;
 context.module={exports:{}};context.require=name=>{assert.equal(name,'./session');return session;};
 runInContext(source,context,{filename:fileURLToPath(apiFile)});
 return {api:context.module.exports,session,calls,context};
}

for(const [input,expected]of[
 ['https://api.product.cn','https://api.product.cn'],
 ['https://API.PRODUCT.CN/','https://api.product.cn'],
 ['HTTPS://api.product.cn:443','https://api.product.cn'],
 ['https://api.product.cn:8443','https://api.product.cn:8443'],
 ['https://'+('a'.repeat(63))+'.product.cn','https://'+('a'.repeat(63))+'.product.cn'],
])test('origin validation works without browser URL: '+input,()=>{
 const {api}=client();assert.equal(api.productionOrigin(input),expected);
});

test('release request keeps actual session and identity headers without a URL global',async()=>{
 const {api,session,calls}=client();
 assert.equal(api.configuration().baseUrl,'https://api.product.cn');
 session.set({accessToken:'synthetic-runtime-owner-token-00001',actorId:'synthetic-owner',tenantId:'synthetic-tenant',
  roles:['consumer'],purpose:'age_transformation',expiresAt:new Date(Date.now()+3600000).toISOString()});
 const active=session.get(),pending=api.request('/v1/session',{method:'GET'});
 assert.equal(calls.length,1);assert.equal(calls[0].url,'https://api.product.cn/v1/session');
 assert.equal(calls[0].header.Authorization,'Bearer synthetic-runtime-owner-token-00001');
 assert.equal(calls[0].header['X-Purpose'],'age_transformation');
 calls[0].success({statusCode:200,data:{state:'synthetic-current'}});
 assert.deepEqual(await pending,{state:'synthetic-current'});assert.equal(session.get(),active);
});

test('unregistered release origin cannot dispatch a public login request without URL',()=>{
 const {api,calls}=client('https://other.product.cn');
 assert.throws(()=>api.publicRequest('/v1/auth/wechat/session',{data:{code:'synthetic-code'}}),/PRODUCTION_API_ORIGIN_NOT_ENROLLED/);
 assert.equal(calls.length,0);
});

const credentials=new URL('https://api.product.cn');credentials.username='synthetic';credentials.password='synthetic';
for(const [label,input]of[
 ['missing',''],['insecure','http://api.product.cn'],['credentials',credentials.href],['path','https://api.product.cn/private'],
 ['query','https://api.product.cn?secret=synthetic'],['fragment','https://api.product.cn#part'],
 ['IPv4','https://127.0.0.1'],['IPv6','https://[::1]'],['localhost','https://localhost'],
 ['local domain','https://api.local'],['test domain','https://api.product.test'],
 ['example domain','https://api.example'],['invalid domain','https://api.invalid'],
 ['localhost suffix','https://api.localhost'],['zero port','https://api.product.cn:0'],
 ['out-of-range port','https://api.product.cn:65536'],['empty port','https://api.product.cn:'],
 ['long label','https://'+('a'.repeat(64))+'.product.cn'],['bad label','https://-api.product.cn'],
 ['leading space',' https://api.product.cn'],['embedded control','https://api.\nproduct.cn'],
 ['backslash','https://api.product.cn\\'],['encoded authority','https://%61pi.product.cn'],
 ['dot path','https://api.product.cn/.'],['numeric TLD','https://api.123'],
 ['oversized origin','https://'+('a'.repeat(270))+'.cn'],
])test('bounded release origin rejects '+label+' before dispatch',()=>{
 const {api,calls}=client(input,[input]);assert.throws(()=>api.publicRequest('/v1/auth/wechat/session'));
 assert.equal(calls.length,0);
});

test('noncanonical enrollment and unbounded enrollment lists remain closed',()=>{
 for(const origins of [[],['https://API.PRODUCT.CN'],['https://api.product.cn/'],['https://api.product.cn:443'],
  Array(17).fill('https://api.product.cn')]){
  const {api,calls}=client('https://api.product.cn',origins);assert.throws(()=>api.publicRequest('/v1/catalog'));
  assert.equal(calls.length,0);
 }
});

after(async()=>{
 try{
  const coverage=await post('Profiler.takePreciseCoverage');
  const scripts=coverage.result.filter(script=>[fileURLToPath(apiFile),apiFile.href].includes(script.url));assert.ok(scripts.length>0);
  for(const script of scripts){const observed=await post('Debugger.getScriptSource',{scriptId:script.scriptId});
   assert.equal(createHash('sha256').update(observed.scriptSource).digest('hex'),sourceHash);}
  const ts=createRequire(import.meta.url)('typescript');const ast=ts.createSourceFile('api.js',source,ts.ScriptTarget.ES2022,true,ts.ScriptKind.JS);
  const origin=ast.statements.find(n=>ts.isFunctionDeclaration(n)&&n.name?.text==='productionOrigin');assert.ok(origin);
  const lines=new Map();
  function visit(n){if(ts.isVariableDeclaration(n)||ts.isIfStatement(n)||ts.isReturnStatement(n)||ts.isThrowStatement(n)||ts.isExpressionStatement(n)){
   const offset=n.getStart(ast),line=ast.getLineAndCharacterOfPosition(offset).line+1;
   if(!lines.has(line))lines.set(line,[]);lines.get(line).push(offset);}
   ts.forEachChild(n,visit);
  }visit(origin);
  function hit(offset){return scripts.some(script=>{
   const ranges=script.functions.flatMap(fn=>fn.ranges).filter(r=>r.startOffset<=offset&&offset<r.endOffset)
    .sort((a,b)=>(a.endOffset-a.startOffset)-(b.endOffset-b.startOffset));return ranges[0]?.count>0;
  });}
  const rows=[...lines].map(([line,offsets])=>({line,covered:offsets.some(hit)}));
  const measured={event:'wechat_origin_runtime_coverage',child_pid:process.pid,node:process.version,source_sha256:sourceHash,
   compiler:ts.version,observations:scripts.length,lines:rows,total:rows.length,covered:rows.filter(r=>r.covered).length,
   scope:'Actual V8 source-matched function AST line coverage; no platform/device or independent certification'};
  console.log(JSON.stringify(measured));assert.ok(measured.total>0&&measured.covered/measured.total>=0.85);
 }finally{inspector.disconnect();contexts.length=0;}
});
