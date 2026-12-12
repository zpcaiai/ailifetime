import assert from 'node:assert/strict';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../../../', import.meta.url));

const marker = 'synthetic-private-marker-do-not-log';
const previewDatabase = new URL('postgresql://db.example.test/preview?sslmode=verify-full');
previewDatabase.username = 'fixture';
previewDatabase.password = marker;
const isolated = {
  VERCEL_ENV: 'preview', LTM_VERCEL_PREVIEW_PROFILE: 'staging', LTM_AUTH_MODE: 'oidc',
  LTM_MINIAPP_PREVIEW_DATABASE_URL: previewDatabase.toString(),
  LTM_MINIAPP_PREVIEW_PHOTO_S3_ENDPOINT: 'https://objects.example.test',
  LTM_MINIAPP_PREVIEW_PHOTO_S3_REGION: 'ap-southeast-1',
  LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET: 'synthetic-preview',
  LTM_MINIAPP_PREVIEW_PHOTO_S3_ACCESS_KEY_ID: marker,
  LTM_MINIAPP_PREVIEW_PHOTO_S3_SECRET_ACCESS_KEY: marker,
  LTM_WECHAT_IDENTITY_BROKER_URL: 'https://identity.example.test',
  LTM_WECHAT_PLATFORM_BROKER_URL: 'https://platform.example.test',
  LTM_UPLOAD_BROKER_URL: 'https://upload.example.test',
};

async function observe(environment) {
  // A separate process preserves the actual console output and the production
  // handler. No injected logger, connection, configuration loader or HTTP mock.
  const program = `
    import {createServer} from 'node:http';
    import {once} from 'node:events';
    import {createVercelHandler} from './services/api/dist/vercel-handler.js';
    const app=createVercelHandler(${JSON.stringify(environment)},process.cwd());
    const server=createServer(app.handler);
    try {
      server.listen(0,'127.0.0.1');await once(server,'listening');
      const base='http://127.0.0.1:'+server.address().port;
      const results=await Promise.all(Array.from({length:5},async()=>{
        const r=await fetch(base+'/health/ready');
        return {status:r.status,cache:r.headers.get('cache-control'),body:await r.json()};
      }));
      const repeat=await fetch(base+'/v1/session');
      const live=await fetch(base+'/health/live');const liveBody=await live.json();
      const catalog=await fetch(base+'/v1/photo-products');const catalogBody=await catalog.json();
      console.log(JSON.stringify({pid:process.pid,results,repeat:{status:repeat.status,body:await repeat.json()},
        live:{status:live.status,body:liveBody},catalog:{status:catalog.status,count:catalogBody.data.products.length}}));
    } finally {await new Promise(resolve=>server.close(resolve));await app.close();}
  `;
  const child=spawn(process.execPath,['--input-type=module','-e',program],{cwd:root,stdio:['ignore','pipe','pipe']});
  let stdout='',stderr='',overflow=false;
  const timer=setTimeout(()=>child.kill('SIGKILL'),15_000);
  for(const [stream,append] of [[child.stdout,v=>{stdout+=v;}],[child.stderr,v=>{stderr+=v;}]]) {
    stream.setEncoding('utf8');stream.on('data',value=>{
      append(value);if(stdout.length+stderr.length>256*1024){overflow=true;child.kill('SIGKILL');}
    });
  }
  const result=await new Promise((resolve,reject)=>{
    child.once('error',reject);child.once('close',(code,signal)=>resolve({code,signal}));
  }).finally(()=>clearTimeout(timer));
  assert.equal(overflow,false);assert.deepEqual(result,{code:0,signal:null});
  const observed=JSON.parse(stdout);
  assert.equal(observed.pid,child.pid);assert.ok(observed.pid>0);
  for(const r of observed.results){
    assert.deepEqual(r,{status:503,cache:'private, no-store',body:{error:{code:'BACKEND_NOT_CONFIGURED'},status:'not_ready'}});
  }
  assert.deepEqual(observed.repeat,{status:503,body:{error:{code:'BACKEND_NOT_CONFIGURED'},status:'not_ready'}});
  assert.equal(observed.live.status,200);assert.equal(observed.live.body.status,'alive');
  assert.deepEqual(observed.catalog,{status:200,count:6});
  assert.equal((stdout+stderr).includes(marker),false,'credentials and parser input must never appear in either output');
  const events=stderr.trim().split('\n').filter(Boolean).map(line=>JSON.parse(line));
  assert.equal(events.length,1,'concurrent and later requests must reuse the failed cold start');
  return events[0];
}

for(const field of ['DATABASE_URL',...['ENDPOINT','REGION','BUCKET','ACCESS_KEY_ID','SECRET_ACCESS_KEY'].map(s=>'PHOTO_S3_'+s)]) {
  test(`real HTTP startup identifies only the dedicated Preview field: ${field}`,async()=>{
    const env={...isolated};delete env['LTM_MINIAPP_PREVIEW_'+field];
    // Generic production values must not satisfy a missing Preview input.
    env[field==='DATABASE_URL'?field:'LTM_'+field]=marker;
    assert.deepEqual(await observe(env),{event:'api_startup_failed',environment:'staging',
      code:'CONFIGURATION_INVALID',field:'LTM_MINIAPP_PREVIEW_'+field});
  });
}

for(const field of ['LTM_WECHAT_IDENTITY_BROKER_URL','LTM_WECHAT_PLATFORM_BROKER_URL','LTM_UPLOAD_BROKER_URL']) {
  test(`real HTTP startup identifies the missing broker without credentials: ${field}`,async()=>{
    const env={...isolated};delete env[field];env.LTM_UPLOAD_BROKER_TOKEN=marker;
    assert.deepEqual(await observe(env),{event:'api_startup_failed',environment:'staging',code:'CONFIGURATION_INVALID',field});
  });
}

test('real HTTP startup logs only an allowlisted profile error',async()=>{
  assert.deepEqual(await observe({...isolated,LTM_VERCEL_PREVIEW_PROFILE:marker}),{
    event:'api_startup_failed',environment:'production',code:'STAGING_PREVIEW_CONFIGURATION_INVALID'});
});

test('real HTTP URL parser errors cannot reflect credentials, input, stack or arbitrary codes',async()=>{
  assert.deepEqual(await observe({...isolated,LTM_MINIAPP_PREVIEW_DATABASE_URL:marker}),{
    event:'api_startup_failed',environment:'staging',code:'STARTUP_FAILED'});
});

test('real HTTP materialization failure never logs malformed private document bytes',async()=>{
  assert.deepEqual(await observe({...isolated,LTM_CONSENT_POLICY_CATALOG_JSON:marker}),{
    event:'api_startup_failed',environment:'staging',code:'CONFIGURATION_INVALID'});
});

test('production startup does not print configuration loader messages or credentials',async()=>{
  assert.deepEqual(await observe({LTM_AUTH_MODE:marker}),{
    event:'api_startup_failed',environment:'production',code:'STARTUP_FAILED'});
});
