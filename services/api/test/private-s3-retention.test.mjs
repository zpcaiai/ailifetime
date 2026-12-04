import assert from 'node:assert/strict';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { loadavg } from 'node:os';
import { statfsSync } from 'node:fs';
import { PrivateS3Images } from '../dist/private-s3.js';
import { loadVercelStartupConfiguration, vercelRuntimeEnvironment } from '../dist/vercel-handler.js';

const root=fileURLToPath(new URL('../../../',import.meta.url));
const disk=statfsSync(root,{bigint:true});
const admission={event:'storage_retention_native_admission',child_pid:process.pid,
  free_bytes:Number(disk.bavail*disk.bsize),min_free_bytes:512*1024*1024,load1:loadavg()[0],max_load1:64};
console.log(JSON.stringify(admission));
assert.ok(admission.free_bytes>=admission.min_free_bytes&&admission.load1<=admission.max_load1,'native host admission required');
const marker='synthetic-retention-private-marker';
const code='PHOTO_STORAGE_RETENTION_UNSUPPORTED';
const hosts=[
  'br-synthetic.storage.c-1.ap-southeast-1.aws.neon.tech',
  'neon.tech',
  'BR-SYNTHETIC.STORAGE.C-1.AP-SOUTHEAST-1.AWS.NEON.TECH',
  'br-synthetic.storage.c-1.ap-southeast-1.aws.neon.tech.',
  'neon.tech.',
];
function config(endpoint){return{endpoint,region:'ap-southeast-1',bucket:'synthetic-private-photos',accessKeyId:marker,secretAccessKey:marker};}
function staging(endpoint){
  const database=new URL('postgresql://db.example.test/miniapp-preview?sslmode=verify-full');
  database.username='fixture';database.password=marker;
  return{VERCEL_ENV:'preview',LTM_VERCEL_PREVIEW_PROFILE:'staging',LTM_AUTH_MODE:'oidc',
    LTM_MINIAPP_PREVIEW_DATABASE_URL:database.toString(),
    ...Object.fromEntries(Object.entries(config(endpoint)).filter(([name])=>name!=='endpoint').map(([name,value])=>[
      'LTM_MINIAPP_PREVIEW_PHOTO_S3_'+({region:'REGION',bucket:'BUCKET',accessKeyId:'ACCESS_KEY_ID',secretAccessKey:'SECRET_ACCESS_KEY'}[name]),value])),
    LTM_MINIAPP_PREVIEW_PHOTO_S3_ENDPOINT:endpoint};
}
function rejected(error){assert.equal(error.code,'CONFIGURATION_INVALID');assert.equal(error.message,code);assert.equal(JSON.stringify(error).includes(marker),false);return true;}

for(const host of hosts)test('known soft-delete provider is refused by constructor and staging configuration: '+host,()=>{
  const endpoint='https://'+host;
  assert.throws(()=>new PrivateS3Images({...config(endpoint),testLoopback:true}),rejected);
  const env=staging(endpoint);
  assert.throws(()=>loadVercelStartupConfiguration(vercelRuntimeEnvironment(env),root,env),rejected);
});

for(const [endpoint,region]of[
  ['https://s3.ap-southeast-1.amazonaws.com','ap-southeast-1'],
  ['https://tos-s3-cn-beijing.volces.com','cn-beijing'],
  ['https://notneon.tech','ap-southeast-1'],
  ['https://neon.tech.other.example.test','ap-southeast-1'],
])test('provider hostname fence preserves other endpoint construction without certifying it: '+endpoint,()=>{
  const objects=new PrivateS3Images({...config(endpoint),region});objects.close();
});

test('actual HTTP startup reports only the fixed retention incompatibility and keeps the public API closed',async()=>{
  const program=`
    import{createServer}from'node:http';import{once}from'node:events';
    import{createVercelHandler}from'./services/api/dist/vercel-handler.js';
    const app=createVercelHandler(${JSON.stringify(staging('https://'+hosts[0]))},process.cwd());
    const server=createServer(app.handler);server.listen(0,'127.0.0.1');await once(server,'listening');
    try{
      const base='http://127.0.0.1:'+server.address().port,results=[];
      for(const path of ['/health/ready','/v1/session']){const r=await fetch(base+path);results.push({status:r.status,cache:r.headers.get('cache-control'),body:await r.json()});}
      const live=await fetch(base+'/health/live'),catalog=await fetch(base+'/v1/photo-products');
      console.log(JSON.stringify({pid:process.pid,results,live:live.status,catalog:catalog.status}));
    }finally{await new Promise(resolve=>server.close(resolve));await app.close();}
  `;
  const child=spawn(process.execPath,['--input-type=module','-e',program],{cwd:root,stdio:['ignore','pipe','pipe']});
  let out='',err='',overflow=false;const timer=setTimeout(()=>child.kill('SIGKILL'),15_000);
  for(const [stream,append]of[[child.stdout,value=>{out+=value;}],[child.stderr,value=>{err+=value;}]]){
    stream.setEncoding('utf8');stream.on('data',value=>{append(value);if(out.length+err.length>256*1024){overflow=true;child.kill('SIGKILL');}});
  }
  const result=await new Promise((resolve,reject)=>{child.once('error',reject);child.once('close',(exit,signal)=>resolve({exit,signal}));}).finally(()=>clearTimeout(timer));
  assert.equal(overflow,false);assert.deepEqual(result,{exit:0,signal:null});
  const observed=JSON.parse(out);assert.equal(observed.pid,child.pid);assert.ok(observed.pid>0);
  for(const response of observed.results)assert.deepEqual(response,{status:503,cache:'private, no-store',body:{error:{code:'BACKEND_NOT_CONFIGURED'},status:'not_ready'}});
  assert.equal(observed.live,200);assert.equal(observed.catalog,200);
  assert.equal((out+err).includes(marker),false);assert.equal(err.includes(hosts[0]),false);
  const events=err.trim().split('\n').filter(Boolean).map(line=>JSON.parse(line));
  assert.deepEqual(events,[{event:'api_startup_failed',environment:'staging',code}]);
});
