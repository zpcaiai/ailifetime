import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { runInNewContext } from 'node:vm';
const require=createRequire(new URL('../package.json',import.meta.url)),ts=require('typescript');
const source=readFileSync(new URL('../src/services/api.ts',import.meta.url),'utf8');
const tree=ts.createSourceFile('api.ts',source,99,true,3);
const names=['validateProductionApiOrigin','requestLive','setAccessToken','captureSessionContinuity','photoRequestForCurrentSession','privacyRequestForCurrentSession','requestForCapturedMiniSession'];
const nodes=tree.statements.filter(n=>names.includes(n.name?.text));assert.equal(nodes.length,names.length);
const program=ts.transpileModule(nodes.map(n=>n.getText(tree)).join('\n'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
async function fixture(t,purpose){
 const rows=[],nativeCalls=[],api={};
 const server=createServer((req,res)=>{rows.push({authorization:req.headers.authorization,purpose:req.headers['x-purpose'],idempotency:req.headers['idempotency-key'],range:req.headers.range});res.setHeader('content-type','application/json');res.end(JSON.stringify({ok:true}));});
 server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>new Promise(resolve=>server.close(resolve)));
 const origin='https://api.fixture.product.cn';
 runInNewContext(program,{exports:api,Error,currentAccessToken:'synthetic-captured-owner',currentSessionGeneration:{},IS_SANDBOX_MODE:false,DEFAULT_API_BASE_URL:origin,getCurrentPlatformChannel:()=> 'mp-xhs',
  uni:{request(input){nativeCalls.push(input);assert.equal(input.url,origin+'/v1/session');fetch(`http://127.0.0.1:${server.address().port}/v1/session`,{headers:input.header}).then(async r=>input.success({statusCode:r.status,data:await r.json()}),input.fail);}}},
  {filename:new URL('../src/services/api.ts',import.meta.url).href+'#captured-headers'});
 return{rows,nativeCalls,request:purpose==='privacy_rights'?api.privacyRequestForCurrentSession():api.photoRequestForCurrentSession()};
}
for(const purpose of ['age_transformation','privacy_rights']){
 for(const name of ['Authorization','authorization','AUTHORIZATION','aUtHoRiZaTiOn','X-Purpose','x-purpose','X-PURPOSE','x-PuRpOsE'])
  test(`XHS ${purpose} strips caller ${name} and keeps one fixed identity on actual HTTP`,async t=>{
   const f=await fixture(t,purpose);
   const headers={[name]:'synthetic-conflicting-owner-or-purpose'};
   await f.request('/v1/session',{method:'GET',headers});
   assert.deepEqual(headers,{[name]:'synthetic-conflicting-owner-or-purpose'});
   assert.equal(f.nativeCalls.length,1);assert.equal(f.rows.length,1);
   assert.equal(Object.keys(f.nativeCalls[0].header).filter(key=>key.toLowerCase()==='authorization').length,1);
   assert.equal(Object.keys(f.nativeCalls[0].header).filter(key=>key.toLowerCase()==='x-purpose').length,1);
   assert.equal(f.rows[0].authorization,'Bearer synthetic-captured-owner');assert.equal(f.rows[0].purpose,purpose);
   await f.request('/v1/session',{method:'GET'});
   assert.equal(f.rows.length,2);assert.equal(f.rows[1].authorization,'Bearer synthetic-captured-owner');assert.equal(f.rows[1].purpose,purpose);
  });
 test(`XHS ${purpose} preserves legitimate headers and the captured identity`,async t=>{
  const f=await fixture(t,purpose);
  await f.request('/v1/session',{method:'GET',headers:{'Idempotency-Key':'synthetic-operation','Content-Type':'application/json',Range:'bytes=0-7'}});
  assert.equal(f.nativeCalls.length,1);assert.equal(f.rows.length,1);
  assert.deepEqual(f.rows[0],{authorization:'Bearer synthetic-captured-owner',purpose,idempotency:'synthetic-operation',range:'bytes=0-7'});
 });
}
