import assert from 'node:assert/strict';
import test from 'node:test';
import {mkdtemp,readdir,readFile,symlink,rm} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {generateKeyPairSync,randomBytes,createHash} from 'node:crypto';
import {createServer as createTcpServer} from 'node:net';
import {packageWechatIdentity} from './vercel-identity-package.mjs';
test('actual isolated identity bundle serves real HTTP and refuses missing production credentials without private files',async t=>{
 const directory=await mkdtemp(join(tmpdir(),'identity-artifact-'));let server;
 try{
  const output=join(directory,'artifact'),result=await packageWechatIdentity(output);
  assert.equal(result.files.length,3);assert.ok(result.files.every(f=>f.bytes>0&&f.sha256.length===64));
  assert.deepEqual((await readdir(output)).sort(),['api','package.json','vercel.json']);
  const config=JSON.parse(await readFile(join(output,'vercel.json'),'utf8'));assert.equal(config.crons,undefined);assert.deepEqual(config.regions,['sin1']);assert.equal(config.functions['api/index.mjs'].maxDuration,30);
  const pkg=JSON.parse(await readFile(join(output,'package.json'),'utf8'));assert.deepEqual(Object.keys(pkg.dependencies).sort(),['jose','pg']);assert.equal(pkg.engines.node,'26.x');
  await symlink(fileURLToPath(new URL('../services/api/node_modules',import.meta.url)),join(output,'node_modules'));
  const {default:handler}=await import(pathToFileURL(join(output,'api/index.mjs')).href);
  server=createServer((req,res)=>void handler(req,res));server.listen(0,'127.0.0.1');await once(server,'listening');
  const response=await fetch('http://127.0.0.1:'+server.address().port+'/v1/wechat/sessions',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});
  assert.equal(response.status,503);assert.deepEqual(await response.json(),{error:{code:'IDENTITY_NOT_CONFIGURED'}});assert.equal(response.headers.get('cache-control'),'private, no-store');
  await t.test('XHS-only preview serves public JWKS and keeps login closed without an RMP access token',async()=>{
   const signingKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey.export({format:'jwk'});
   const configuration={
    APP_ENV:'test',DATABASE_URL:'postgresql://fixture@127.0.0.1:1/ltm_identity_test',
    LTM_XHS_APP_ID:'1234567890abcdef12345678',LTM_XHS_IDENTITY_CONSENT_VERSION:'xhs-privacy-v1',
    LTM_IDENTITY_ISSUER:'https://identity.preview.example.cn',LTM_IDENTITY_AUDIENCE:'ailifetime-api',
    LTM_IDENTITY_SIGNING_JWK:JSON.stringify(signingKey),
    LTM_IDENTITY_ENCRYPTION_KEY:randomBytes(32).toString('base64url'),
    LTM_IDENTITY_WORKLOAD_TOKEN_SHA256:randomBytes(32).toString('hex'),
    LTM_WECHAT_APP_ID:undefined,LTM_XHS_RMP_ACCESS_TOKEN:undefined,
   };
   const prior=Object.fromEntries(Object.keys(configuration).map(name=>[name,process.env[name]]));
   const apply=entries=>{for(const [name,value] of Object.entries(entries)){
    if(value===undefined)delete process.env[name];else process.env[name]=value;
   }};
   apply(configuration);
   try{
    const base='http://127.0.0.1:'+server.address().port;
    assert.equal((await fetch(base+'/health/live')).status,200);
    const keys=await fetch(base+'/.well-known/jwks.json');
    assert.equal(keys.status,200);
    const {keys:[key]}=await keys.json();
    assert.equal(key.alg,'ES256');assert.equal(key.x,signingKey.x);assert.equal(key.y,signingKey.y);
    assert.equal(key.d,undefined);assert.equal(typeof key.kid,'string');
    assert.equal((await fetch(base+'/health/ready')).status,401);
    const denied=await fetch(base+'/v1/mini-program/sessions',{method:'POST',
     headers:{'content-type':'application/json','idempotency-key':'synthetic-idempotency'},
     body:JSON.stringify({platform:'mp-xhs',js_code:'synthetic-code'})});
    assert.equal(denied.status,503);
    assert.deepEqual(await denied.json(),{error:{code:'XHS_APP_ACCESS_TOKEN_UNAVAILABLE'}});
   }finally{apply(prior);}
  });
  await assert.rejects(packageWechatIdentity(output),/EEXIST/);await assert.rejects(packageWechatIdentity(fileURLToPath(new URL('../new-artifact',import.meta.url))),/isolated/);
 }finally{if(server)await new Promise(r=>server.close(r));await rm(directory,{recursive:true,force:true});}
});

test('bundled identity Preview requires an isolated database and refuses production fallback before SQL', async t=>{
 const directory=await mkdtemp(join(tmpdir(),'identity-preview-boundary-'));
 const workload='synthetic-identity-workload-token';let productionConnections=0,previewConnections=0,server;
 const production=createTcpServer(socket=>{productionConnections++;socket.destroy();});
 const preview=createTcpServer(socket=>{previewConnections++;socket.destroy();});
 production.listen(0,'127.0.0.1');preview.listen(0,'127.0.0.1');
 await Promise.all([once(production,'listening'),once(preview,'listening')]);
 const signingKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey.export({format:'jwk'});
 const configuration={VERCEL_ENV:'preview',APP_ENV:'production',
  DATABASE_URL:`postgresql://synthetic:fixture@127.0.0.1:${production.address().port}/neondb?sslmode=verify-full`,
  LTM_MINIAPP_PREVIEW_DATABASE_URL:`postgresql://synthetic:fixture@127.0.0.1:${preview.address().port}/staging?sslmode=verify-full`,
  LTM_VERCEL_PREVIEW_PROFILE:'staging',LTM_XHS_APP_ID:'1234567890abcdef12345678',
  LTM_XHS_IDENTITY_CONSENT_VERSION:'xhs-privacy-v1',LTM_XHS_RMP_ACCESS_TOKEN:'synthetic-rmp-access-token',
  LTM_WECHAT_APP_ID:undefined,LTM_IDENTITY_ISSUER:'https://identity.preview.example.cn',
  LTM_IDENTITY_AUDIENCE:'ailifetime-api',LTM_IDENTITY_SIGNING_JWK:JSON.stringify(signingKey),
  LTM_IDENTITY_ENCRYPTION_KEY:randomBytes(32).toString('base64url'),
  LTM_IDENTITY_WORKLOAD_TOKEN_SHA256:createHash('sha256').update(workload).digest('hex')};
 const original=Object.fromEntries(Object.keys(configuration).map(name=>[name,process.env[name]]));
 const apply=entries=>{for(const[name,value]of Object.entries(entries)){if(value===undefined)delete process.env[name];else process.env[name]=value;}};
 try{
  const output=join(directory,'artifact');await packageWechatIdentity(output);
  await symlink(fileURLToPath(new URL('../services/api/node_modules',import.meta.url)),join(output,'node_modules'));
  let handler;server=createServer((req,res)=>void handler(req,res));server.listen(0,'127.0.0.1');await once(server,'listening');
  const base=`http://127.0.0.1:${server.address().port}`;
  const scenarios=[
   {name:'missing profile',profile:undefined},
   {name:'wrong profile',profile:'production'},
   {name:'missing preview DB',database:undefined},
   {name:'production alias',database:configuration.DATABASE_URL.replace('/neondb','/%6eeondb')},
   {name:'weak TLS',database:configuration.LTM_MINIAPP_PREVIEW_DATABASE_URL.replace('verify-full','require')},
   {name:'valid preview',valid:true}];
  for(const[index,scenario]of scenarios.entries()){
   apply(configuration);
   if('profile'in scenario)apply({LTM_VERCEL_PREVIEW_PROFILE:scenario.profile});
   if('database'in scenario)apply({LTM_MINIAPP_PREVIEW_DATABASE_URL:scenario.database});
   ({default:handler}=await import(pathToFileURL(join(output,'api/index.mjs')).href+'?scenario='+index));
   productionConnections=0;previewConnections=0;
   const response=await fetch(base+'/health/ready',{headers:{authorization:'Bearer '+workload}});
   assert.equal(response.status,503);await response.arrayBuffer();
   assert.equal(productionConnections,0,scenario.name+' must not contact production SQL');
   assert.equal(previewConnections,scenario.valid?1:0,scenario.name+' preview connection count');
  }
  process.env.LTM_XHS_RMP_ACCESS_TOKEN='';productionConnections=0;previewConnections=0;
  const rotated=await fetch(base+'/health/ready',{headers:{authorization:'Bearer '+workload}});
  assert.equal(rotated.status,503);assert.equal((await rotated.json()).error.code,'XHS_APP_ACCESS_TOKEN_UNAVAILABLE');
  assert.equal(productionConnections,0);assert.equal(previewConnections,0,'revoked provider credential must be reread before SQL');

  const fixtureOrigin = hostname => `postgresql://synthetic:fixture@${hostname}/fixture?sslmode=verify-full`;
  const direct = 'ep-example-fixture.us-east-2.aws.neon.tech';
  const pooled = 'ep-example-fixture-pooler.us-east-2.aws.neon.tech';
  const cases = [
   ['rejects a pooled reference to the same Neon database', direct, pooled, 503],
   ['rejects a direct reference to the same Neon database', pooled, direct, 503],
   ['rejects host case and root-dot variation of the same Neon database', direct, pooled.toUpperCase()+'.', 503],
   ['accepts a distinct Neon compute with the same database name', direct, 'ep-other-fixture-pooler.us-east-2.aws.neon.tech', 200],
   ['preserves a pooler-like name outside Neon', 'ep-fixture.database.example', 'ep-fixture-pooler.database.example', 200],
  ];
  for(const [index,[label,productionHost,previewHost,status]] of cases.entries()){
   await t.test(label,async()=>{
    apply({...configuration,DATABASE_URL:fixtureOrigin(productionHost),LTM_MINIAPP_PREVIEW_DATABASE_URL:fixtureOrigin(previewHost)});
    ({default:handler}=await import(pathToFileURL(join(output,'api/index.mjs')).href+'?alias='+index));
    // Liveness exercises bundled configuration admission without attempting a database connection.
    const response=await fetch(base+'/health/live');
    assert.equal(response.status,status);
    assert.deepEqual(await response.json(),status===503?{error:{code:'IDENTITY_NOT_CONFIGURED'}}:{status:'alive'});
    assert.equal(productionConnections,0);
    assert.equal(previewConnections,0);
   });
  }
 }finally{
  apply(original);if(server)await new Promise(resolve=>server.close(resolve));
  await Promise.all([new Promise(resolve=>production.close(resolve)),new Promise(resolve=>preview.close(resolve))]);
  await rm(directory,{recursive:true,force:true});
 }
});
