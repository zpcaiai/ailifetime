import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp,readFile,writeFile,symlink,rm,readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath,pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { spawnSync } from 'node:child_process';
import { packageVercelApi } from './vercel-photo-package.mjs';
import { parse, stringify } from 'yaml';

test('production upload locks the exact external dependency graph and installs it offline',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'vercel-locked-install-'));let server;
 try{
  const output=join(dir,'artifact'),receipt=await packageVercelApi(output,{preview:false});
  assert.equal(receipt.files.length,4);
  assert.deepEqual((await readdir(output)).sort(),['api','package.json','pnpm-lock.yaml','vercel.json']);
  const lock=parse(await readFile(join(output,'pnpm-lock.yaml'),'utf8'));
  const source=parse(await readFile(new URL('../pnpm-lock.yaml',import.meta.url),'utf8'));
  const manifest=JSON.parse(await readFile(join(output,'package.json'),'utf8'));
  assert.deepEqual(Object.keys(lock.importers),['.']);
  assert.deepEqual(Object.keys(lock.importers['.'].dependencies).sort(),Object.keys(manifest.dependencies).sort());
  assert.equal(manifest.packageManager,'pnpm@10.12.4');
  assert.equal(JSON.parse(await readFile(join(output,'vercel.json'),'utf8')).installCommand,'pnpm install --frozen-lockfile --ignore-scripts');
  for(const [name,record] of Object.entries(lock.packages))assert.deepEqual(record,source.packages[name]);
  for(const [name,record] of Object.entries(lock.snapshots))assert.deepEqual(record,source.snapshots[name]);
  assert.ok(!Object.keys(lock.packages).some(name=>name.startsWith('yaml@')||name.startsWith('typescript@')));
  const args=['install','--offline','--frozen-lockfile','--ignore-scripts','--ignore-workspace'];
  if(process.env.LTM_VERCEL_TEST_STORE)args.push('--store-dir='+process.env.LTM_VERCEL_TEST_STORE);
  const installed=spawnSync('pnpm',args,{cwd:output,encoding:'utf8',timeout:60000});
  assert.equal(installed.status,0,installed.stdout+installed.stderr);
  const {default:handler}=await import(pathToFileURL(join(output,'api/index.mjs')).href);
  server=createServer((req,res)=>void handler(req,res));server.listen(0,'127.0.0.1');await once(server,'listening');
  const base='http://127.0.0.1:'+server.address().port;
  assert.equal((await fetch(base+'/health/live')).status,200);
  const catalog=await(await fetch(base+'/v1/photo-products')).json();assert.equal(catalog.data.products.find(p=>p.sku==='wardrobe-series').amountMinor,1990);
  assert.equal((await fetch(base+'/health/ready')).status,503);
  assert.equal((await fetch(base+'/internal/media-cleanup')).status,401);
  await writeFile(join(output,'package.json'),JSON.stringify({...manifest,dependencies:{...manifest.dependencies,pg:'0.0.1'}}));
  const drift=spawnSync('pnpm',args,{cwd:output,encoding:'utf8',timeout:30000});
  assert.notEqual(drift.status,0);assert.match(drift.stdout+drift.stderr,/OUTDATED_LOCKFILE/);
 }finally{if(server)await new Promise(r=>server.close(r));await rm(dir,{recursive:true,force:true});}
});

test('dependency lock projection rejects ambiguous or unbound source data',async t=>{
 const {projectVercelDependencyLock,validateVercelDependencyLock}=await import('./vercel-dependency-lock.mjs');
 const source=await readFile(new URL('../pnpm-lock.yaml',import.meta.url),'utf8');
 const manifest={pg:'8.16.3',jose:'6.2.9','@aws-sdk/client-s3':'3.1114.0'};
 const projected=projectVercelDependencyLock(source,manifest);
 assert.equal(validateVercelDependencyLock(projected,manifest),undefined);
 const cases=[
  ['missing snapshot',lock=>{delete lock.snapshots['pg@8.16.3'];}],
  ['missing integrity',lock=>{delete lock.packages['pg@8.16.3'].resolution.integrity;}],
  ['manifest binding mismatch',lock=>{lock.importers['services/api'].dependencies.pg.specifier='*';}],
  ['workspace reference',lock=>{lock.snapshots['pg@8.16.3'].dependencies.pgpass='link:../private';}],
  ['missing optional dependency',lock=>{delete lock.snapshots['pg-cloudflare@1.4.0'];}],
  ['external tarball',lock=>{lock.packages['pg@8.16.3'].resolution.tarball='https://private.example/secret';}],
 ];
 for(const [name,mutate] of cases)await t.test(name,()=>{const lock=parse(source);mutate(lock);assert.throws(()=>projectVercelDependencyLock(stringify(lock),manifest),/dependency lock/);});
 await t.test('duplicate YAML keys',()=>assert.throws(()=>projectVercelDependencyLock(source+'\nlockfileVersion: 9.0\n',manifest),/dependency lock/));
 await t.test('portable lock rejects manifest drift',()=>assert.throws(()=>validateVercelDependencyLock(projected,{...manifest,pg:'0.0.1'}),/dependency lock/));
 await t.test('portable lock rejects unrelated extra packages',()=>{const lock=parse(projected);lock.packages['yaml@2.9.1']=parse(source).packages['yaml@2.9.1'];assert.throws(()=>validateVercelDependencyLock(stringify(lock),manifest),/dependency lock/);});
});

test('isolated bundled API imports and serves real HTTP without shipping private files or enabling preview cron',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'vercel-package-'));let server;
 try{
  const output=join(dir,'artifact'),receipt=await packageVercelApi(output);
  assert.equal(receipt.files.length,4);assert.equal(receipt.preview,true);assert.ok(receipt.files.every(f=>f.sha256.length===64&&f.size>0));
  assert.deepEqual((await readdir(output)).sort(),['api','package.json','pnpm-lock.yaml','vercel.json']);
  const config=JSON.parse(await readFile(join(output,'vercel.json'),'utf8'));assert.equal(config.crons,undefined);assert.deepEqual(config.regions,['sin1']);
  const manifest=JSON.parse(await readFile(join(output,'package.json'),'utf8'));assert.equal(manifest.engines.node,'26.x');assert.deepEqual(Object.keys(manifest.dependencies).sort(),['@aws-sdk/client-s3','jose','pg']);
  // Reuse exact already-installed dependencies for the local artifact test.
  await symlink(fileURLToPath(new URL('../services/api/node_modules',import.meta.url)),join(output,'node_modules'));
  const {default:handler}=await import(pathToFileURL(join(output,'api/index.mjs')).href);
  server=createServer((req,res)=>void handler(req,res));server.listen(0,'127.0.0.1');await once(server,'listening');const base='http://127.0.0.1:'+server.address().port;
  assert.equal((await fetch(base+'/health/live')).status,200);const catalog=await(await fetch(base+'/v1/photo-products')).json();assert.equal(catalog.data.priceVersion,'photo-retail-cny.v4');assert.deepEqual(catalog.data.products.map(p=>p.amountMinor),[1990,2990,2990,4990,590,1990]);
  assert.equal((await fetch(base+'/health/ready')).status,503);assert.equal((await fetch(base+'/internal/media-cleanup')).status,401);
  await assert.rejects(packageVercelApi(output),/EEXIST/);
 }finally{if(server)await new Promise(r=>server.close(r));await rm(dir,{recursive:true,force:true});}
});

test('explicit production CLI retains authenticated cleanup schedule in an isolated deployable artifact',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'vercel-production-package-'));
 try{
  const output=join(dir,'production');
  const result=spawnSync(process.execPath,['tools/vercel-photo-package.mjs','--production',output],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);const receipt=JSON.parse(result.stdout);assert.equal(receipt.preview,false);
  const config=JSON.parse(await readFile(join(output,'vercel.json'),'utf8'));
  assert.deepEqual(config.crons,[{path:'/internal/media-cleanup',schedule:'15 11 * * *'}]);
  assert.deepEqual(config.functions,{'api/index.mjs':{maxDuration:300,installCommand:'pnpm install --frozen-lockfile --ignore-scripts'}});
  assert.deepEqual(config.rewrites,[{source:'/(.*)',destination:'/api/index'}]);
  assert.deepEqual((await readdir(output)).sort(),['api','package.json','pnpm-lock.yaml','vercel.json']);
  const repeated=spawnSync(process.execPath,['tools/vercel-photo-package.mjs','--production',output],{encoding:'utf8'});assert.notEqual(repeated.status,0);assert.match(repeated.stderr,/EEXIST/);
  const bad=spawnSync(process.execPath,['tools/vercel-photo-package.mjs','--production',join(dir,'bad'),'--preview'],{encoding:'utf8'});assert.notEqual(bad.status,0);assert.match(bad.stderr,/usage:/);
 }finally{await rm(dir,{recursive:true,force:true});}
});
