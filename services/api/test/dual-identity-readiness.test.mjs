import assert from 'node:assert/strict';
import test from 'node:test';
import {fork} from 'node:child_process';
import {createHash,generateKeyPairSync,randomBytes} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp,readFile,rm,symlink,writeFile,statfs} from 'node:fs/promises';
import {tmpdir,loadavg} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {Pool} from 'pg';
import {packageWechatIdentity} from '../../../tools/vercel-identity-package.mjs';

const root=fileURLToPath(new URL('../../../',import.meta.url));
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');

test('bundled shared identity readiness checks every enabled provider after authentication',async t=>{
 const disk=await statfs(tmpdir()),load=loadavg()[0];
 assert.ok(disk.bavail*disk.bsize>=512*1024*1024,'native host needs 512 MiB free');
 assert.ok(load<=64,'native host load exceeds existing 64 limit');
 const database=process.env.LTM_IDENTITY_TEST_POSTGRES_URL;
 const adminUrl=process.env.LTM_IDENTITY_TEST_POSTGRES_ADMIN_URL;
 for(const connection of [database,adminUrl]){
  const url=new URL(connection);
  assert.equal(url.hostname,'127.0.0.1');assert.equal(url.pathname,'/ltm_identity_test');
 }
 const sql=new Pool({connectionString:adminUrl});
 t.after(()=>sql.end());
 if(!(await sql.query("SELECT to_regclass('wechat_identity.users') AS relation")).rows[0].relation){
  await sql.query(await readFile(new URL('../../../infra/wechat-identity/001_identity.sql',import.meta.url),'utf8'));
  await sql.query('GRANT USAGE ON SCHEMA wechat_identity TO ltm_identity_test_runtime');
  await sql.query('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA wechat_identity TO ltm_identity_test_runtime');
 }
 const directory=await mkdtemp(join(tmpdir(),'dual-identity-ready-'));
 t.after(()=>rm(directory,{recursive:true,force:true}));
 const signingKey=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).privateKey.export({format:'jwk'});
 const workload=randomBytes(24).toString('hex'),xhsToken=randomBytes(24).toString('hex');
 const configuration={APP_ENV:'test',DATABASE_URL:database,
  LTM_WECHAT_APP_ID:'wx'+randomBytes(8).toString('hex'),LTM_WECHAT_APP_SECRET:'synthetic-wechat-app-secret',
  LTM_IDENTITY_CONSENT_VERSION:'wechat-privacy-v1',LTM_XHS_APP_ID:randomBytes(12).toString('hex'),
  LTM_XHS_IDENTITY_CONSENT_VERSION:'xhs-privacy-v1',LTM_XHS_RMP_ACCESS_TOKEN:xhsToken,
  LTM_IDENTITY_ISSUER:'https://identity.example.test',LTM_IDENTITY_AUDIENCE:'ailifetime-api',
  LTM_IDENTITY_SIGNING_JWK:JSON.stringify(signingKey),
  LTM_IDENTITY_ENCRYPTION_KEY:randomBytes(32).toString('base64url'),
  LTM_IDENTITY_WORKLOAD_TOKEN_SHA256:sha(workload)};
 const childPath=join(directory,'serve.mjs');
 await writeFile(childPath,`
import {createServer} from 'node:http';
import {once} from 'node:events';
const {default:handler}=await import(process.argv[2]);
const server=createServer((req,res)=>void handler(req,res));
server.listen(0,'127.0.0.1');await once(server,'listening');
process.send({kind:'listening',pid:process.pid,port:server.address().port});
process.on('message',message=>{
 if(message?.kind!=='credential'||!['LTM_XHS_RMP_ACCESS_TOKEN','LTM_XHS_IDENTITY_CONSENT_VERSION','LTM_WECHAT_APP_SECRET'].includes(message.key))process.exit(2);
 if(message.value===null)delete process.env[message.key];else process.env[message.key]=message.value;
 process.send({kind:'updated',pid:process.pid,key:message.key});
});
process.on('SIGTERM',()=>{server.closeAllConnections();server.close();process.exit(0);});
`);
 const sources={};
 for(const file of ['deploy/wechat-identity/index.mjs','services/api/src/wechat-identity.ts','services/api/test/dual-identity-readiness.test.mjs']){
  sources[file]=sha(await readFile(join(root,file)));
 }
 t.diagnostic(JSON.stringify({kind:'identity-native-admission',pid:process.pid,load1:load,
  freeBytes:disk.bavail*disk.bsize,sources}));
 const connections=async()=>{
  const result=await sql.query("SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND application_name='ltm-wechat-identity' ORDER BY pid");
  return result.rows.map(row=>row.pid);
 };
 const fixture=async(name,overrides={})=>{
  const output=join(directory,name);await packageWechatIdentity(output);
  await symlink(fileURLToPath(new URL('../node_modules',import.meta.url)),join(output,'node_modules'));
  const env={...process.env,...configuration,...overrides};
  delete env.VERCEL_ENV;delete env.LTM_VERCEL_PREVIEW_PROFILE;
  for(const key of Object.keys(env))if(env[key]===undefined)delete env[key];
  const child=fork(childPath,[pathToFileURL(join(output,'api/index.mjs')).href],
   {execArgv:[],env,detached:true,silent:true});
  const closed=once(child,'close');let errors='';child.stderr.on('data',bytes=>{errors+=bytes.toString();});
  const stop=async()=>{
   if(child.exitCode===null&&child.signalCode===null){
    process.kill(-child.pid,'SIGTERM');
    let deadline;
    try{await Promise.race([closed,new Promise((_,reject)=>{deadline=setTimeout(()=>reject(Error('identity child cleanup timed out')),5000);})]);}
    catch(error){try{process.kill(-child.pid,'SIGKILL');}catch(signalError){if(signalError.code!=='ESRCH')throw signalError;}await closed;throw error;}
    finally{clearTimeout(deadline);}
   }
   assert.equal(child.exitCode,0,errors);
   assert.throws(()=>process.kill(-child.pid,0),{code:'ESRCH'});
  };
  const message=await Promise.race([once(child,'message'),closed.then(()=>{throw Error('identity child exited before listening: '+errors);})]);
  assert.equal(message[0].kind,'listening');assert.equal(message[0].pid,child.pid);
  t.diagnostic(JSON.stringify({kind:'identity-native-child',pid:child.pid,
   bundleSha256:sha(await readFile(join(output,'api/index.mjs')))}));
  const base='http://127.0.0.1:'+message[0].port;
  const ready=async(auth=true)=>{
   const response=await fetch(base+'/health/ready',{headers:auth?{authorization:'Bearer '+workload}:{},signal:AbortSignal.timeout(10000)});
   return {status:response.status,body:await response.json(),cache:response.headers.get('cache-control')};
  };
  const set=async(key,value)=>{
   const changed=once(child,'message');child.send({kind:'credential',key,value});
   const [reply]=await changed;assert.equal(reply.kind,'updated');assert.equal(reply.key,key);
  };
  return {ready,set,stop};
 };
 const before=await connections();assert.deepEqual(before,[]);
 const both=await fixture('both',{LTM_XHS_RMP_ACCESS_TOKEN:undefined,LTM_XHS_IDENTITY_CONSENT_VERSION:undefined});
 try{
  await t.test('authentication precedes peer construction and SQL',async()=>{
   assert.deepEqual(await both.ready(false),{status:401,body:{error:{code:'AUTH_REQUIRED'}},cache:'private, no-store'});
   assert.deepEqual(await connections(),before);
  });
  await both.set('LTM_XHS_IDENTITY_CONSENT_VERSION','xhs-privacy-v1');
  await t.test('healthy WeChat cannot mask missing XHS credential',async()=>{
   const result=await both.ready();assert.equal(result.status,503);
   assert.deepEqual(result.body,{error:{code:'XHS_APP_ACCESS_TOKEN_UNAVAILABLE'}});assert.equal(result.cache,'private, no-store');
  });
  await t.test('both healthy providers reach actual restricted PostgreSQL',async()=>{
   await both.set('LTM_XHS_RMP_ACCESS_TOKEN',xhsToken);
   assert.deepEqual(await both.ready(),{status:200,body:{ready:true},cache:'private, no-store'});
   const pids=await connections();assert.equal(pids.length,2);assert.ok(pids.every(pid=>Number.isInteger(pid)&&pid>0));
   t.diagnostic(JSON.stringify({kind:'identity-native-postgres',backendPids:pids}));
  });
  await t.test('warm peer credential revocation closes readiness and restoration recovers',async()=>{
   await both.set('LTM_XHS_RMP_ACCESS_TOKEN',null);assert.equal((await both.ready()).status,503);
   await both.set('LTM_XHS_RMP_ACCESS_TOKEN',xhsToken);assert.equal((await both.ready()).status,200);
  });
  await t.test('primary credential revocation still closes readiness',async()=>{
   await both.set('LTM_WECHAT_APP_SECRET',null);
   const result=await both.ready();assert.equal(result.status,503);assert.deepEqual(result.body,{error:{code:'WECHAT_APP_SECRET_MISSING'}});
  });
 }finally{await both.stop();}
 for(const [name,overrides]of [['wechat-only',{LTM_XHS_APP_ID:undefined}],['xhs-only',{LTM_WECHAT_APP_ID:undefined}]]){
  await t.test(name+' keeps authenticated readiness',async()=>{
   const only=await fixture(name,overrides);
   try{assert.equal((await only.ready(false)).status,401);assert.deepEqual(await only.ready(),{status:200,body:{ready:true},cache:'private, no-store'});}
   finally{await only.stop();}
  });
 }
 assert.deepEqual(await connections(),before);
});
