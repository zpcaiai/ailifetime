import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtemp,writeFile,rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspectSeedreamLaunch } from './seedream-launch-check.mjs';

const requirements=inspectSeedreamLaunch({names:[]}).missing;
const names=requirements.map(r=>r.oneOf[0]);
test('launch inventory enumerates missing dependency groups without pretending names establish readiness',()=>{
 const report=inspectSeedreamLaunch({names:['DATABASE_URL','ARK_API_KEY']});assert.equal(report.status,'BLOCKED_INCOMPLETE');
 assert.deepEqual([...new Set(report.missing.map(r=>r.group))].sort(),['brokers','consent','generation','quality','runtime','storage']);
 assert.equal(report.missing.some(r=>r.oneOf.includes('ARK_API_KEY')),false);
 const complete=inspectSeedreamLaunch({names});assert.equal(complete.status,'NAMES_PRESENT_RUNTIME_UNVERIFIED');assert.equal(complete.runtimeVerification,'NOT_RUN');assert.equal(complete.realGeneration,'NOT_RUN');assert.equal(complete.publishable,false);
 const conflict=inspectSeedreamLaunch({names:[...names,'LTM_SEEDREAM_API_KEY_FILE']});assert.equal(conflict.status,'BLOCKED_INCOMPLETE');assert.deepEqual(conflict.conflicts,[{group:'generation',oneOf:['ARK_API_KEY','LTM_SEEDREAM_API_KEY_FILE']}]);
});
test('environment checks enforce production flags/TLS/HTTPS and never return secrets or foreign names',()=>{
 const secret='synthetic-private-marker';const env=Object.fromEntries(names.map(n=>[n,secret]));
 Object.assign(env,{DATABASE_URL:'postgres://synthetic@db.invalid/app?sslmode=verify-full',LTM_AUTH_MODE:'oidc',LTM_SEEDREAM_ENABLED:'true',CRON_SECRET:secret.repeat(3)});
 for(const n of names.filter(n=>n.endsWith('_URL')||n==='LTM_PHOTO_S3_ENDPOINT'))if(n!=='DATABASE_URL')env[n]='https://approved.invalid';
 assert.equal(inspectSeedreamLaunch({environment:env}).status,'STATIC_CONFIGURATION_PRESENT_RUNTIME_UNVERIFIED');
 Object.assign(env,{DATABASE_URL:'postgres://synthetic@db.invalid/app?sslmode=require',LTM_UPLOAD_BROKER_URL:'http://127.0.0.1',LTM_SEEDREAM_ENABLED:'false',LTM_AUTH_MODE:'configured-tokens',CRON_SECRET:'short',FOREIGN_SECRET:secret});
 const report=inspectSeedreamLaunch({environment:env});assert.deepEqual(report.invalid.sort(),['CRON_SECRET','DATABASE_URL','LTM_AUTH_MODE','LTM_SEEDREAM_ENABLED','LTM_UPLOAD_BROKER_URL']);
 const text=JSON.stringify(report);assert.equal(text.includes(secret),false);assert.equal(text.includes('FOREIGN_SECRET'),false);
});
test('actual CLI validates names-only files, returns nonzero for blockers and hides malformed input',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'seedream-inventory-'));const path=join(dir,'names.json');
 try{
  await writeFile(path,JSON.stringify(names));let p=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--names-json',path],{encoding:'utf8'});
  assert.equal(p.status,0);assert.equal(JSON.parse(p.stdout).realGeneration,'NOT_RUN');
  await writeFile(path,'[]');p=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--names-json',path],{encoding:'utf8'});assert.equal(p.status,1);assert.equal(JSON.parse(p.stdout).status,'BLOCKED_INCOMPLETE');
  await writeFile(path,'["synthetic-private-value"]');p=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--names-json',path],{encoding:'utf8'});assert.equal(p.status,2);assert.equal((p.stdout+p.stderr).includes('synthetic-private-value'),false);
 }finally{await rm(dir,{recursive:true,force:true});}
});

const stagingProfile='miniapp-staging-api';
const isolatedFields=['LTM_MINIAPP_PREVIEW_DATABASE_URL','LTM_MINIAPP_PREVIEW_PHOTO_S3_ENDPOINT','LTM_MINIAPP_PREVIEW_PHOTO_S3_REGION',
 'LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET','LTM_MINIAPP_PREVIEW_PHOTO_S3_ACCESS_KEY_ID','LTM_MINIAPP_PREVIEW_PHOTO_S3_SECRET_ACCESS_KEY'];
const stagingNames=[...names.filter(n=>n!=='DATABASE_URL'&&!n.startsWith('LTM_PHOTO_S3_')&&n!=='CRON_SECRET'),...isolatedFields,'LTM_VERCEL_PREVIEW_PROFILE'];
test('production names cannot satisfy the isolated Preview database and storage contract',()=>{
 const report=inspectSeedreamLaunch({names,profile:stagingProfile});
 assert.equal(report.profile,stagingProfile);assert.equal(report.status,'BLOCKED_INCOMPLETE');
 assert.deepEqual(report.missing.flatMap(r=>r.oneOf).sort(),[...isolatedFields,'LTM_VERCEL_PREVIEW_PROFILE'].sort());
 assert.equal(report.startupInventory.missing.length,7);assert.equal(report.generationInventory.missing.length,0);
});
for(const key of [...isolatedFields,'LTM_VERCEL_PREVIEW_PROFILE'])test('staging inventory requires '+key,()=>{
 const report=inspectSeedreamLaunch({names:stagingNames.filter(n=>n!==key),profile:stagingProfile});
 assert.equal(report.status,'BLOCKED_INCOMPLETE');assert.deepEqual(report.missing.map(r=>r.oneOf),[[key]]);
 assert.deepEqual(report.startupInventory.missing.map(r=>r.oneOf),[[key]]);assert.equal(report.generationInventory.missing.length,0);
});
test('staging names only enumerate dependencies and never establish runtime, isolation or publication',()=>{
 const report=inspectSeedreamLaunch({names:[...stagingNames,...names,'FOREIGN_PRIVATE_NAME'],profile:stagingProfile});
 assert.equal(report.status,'NAMES_PRESENT_RUNTIME_UNVERIFIED');assert.equal(report.runtimeVerification,'NOT_RUN');
 assert.equal(report.realGeneration,'NOT_RUN');assert.equal(report.isolationVerification,'NOT_RUN');assert.equal(report.deploymentVerification,'NOT_RUN');
 assert.equal(report.publishable,false);assert.deepEqual(report.startupInventory,{missing:[],conflicts:[]});assert.deepEqual(report.generationInventory,{missing:[],conflicts:[]});
 assert.equal(JSON.stringify(report).includes('FOREIGN_PRIVATE_NAME'),false);
});
test('staging separates missing generation and scorer inputs from startup and preserves secret-reference conflicts',()=>{
 const report=inspectSeedreamLaunch({names:stagingNames.filter(n=>n!=='ARK_API_KEY'&&n!=='LTM_PHOTO_SCORER_URL'),profile:stagingProfile});
 assert.deepEqual(report.startupInventory,{missing:[],conflicts:[]});assert.deepEqual(report.generationInventory.missing.map(r=>r.group),['generation','quality']);
 const conflict=inspectSeedreamLaunch({names:[...stagingNames,'LTM_UPLOAD_BROKER_TOKEN_FILE'],profile:stagingProfile});
 assert.equal(conflict.status,'BLOCKED_INCOMPLETE');assert.deepEqual(conflict.startupInventory.conflicts,[{group:'brokers',oneOf:['LTM_UPLOAD_BROKER_TOKEN','LTM_UPLOAD_BROKER_TOKEN_FILE']}]);
});
for(const profile of ['staging','preview','production-secret',''])test('launch inventory rejects unknown profile '+JSON.stringify(profile),()=>{
 assert.throws(()=>inspectSeedreamLaunch({names:stagingNames,profile}));
});
test('staging profile accepts names only and rejects environment values',()=>{
 assert.throws(()=>inspectSeedreamLaunch({environment:{FOREIGN_SECRET:'do-not-disclose'},profile:stagingProfile}));
});
for(const profile of ['production',stagingProfile])test('caller cannot mutate later inventory requirements through '+profile+' reports',()=>{
 const report=inspectSeedreamLaunch({names:[],profile}),first=report.missing[0],original=[...first.oneOf];
 try{first.oneOf[0]='FOREIGN_MUTATION';assert.deepEqual(inspectSeedreamLaunch({names:[],profile}).missing[0].oneOf,original);}
 finally{first.oneOf.splice(0,first.oneOf.length,...original);}
});
for(const profile of ['production',stagingProfile])test('caller cannot mutate conflict alternatives through '+profile+' reports',()=>{
 const input={names:[...(profile==='production'?names:stagingNames),'LTM_SEEDREAM_API_KEY_FILE'],profile};
 const report=inspectSeedreamLaunch(input),first=report.conflicts[0],original=[...first.oneOf];
 try{first.oneOf[0]='FOREIGN_MUTATION';assert.deepEqual(inspectSeedreamLaunch(input).conflicts,[{group:'generation',oneOf:original}]);}
 finally{first.oneOf.splice(0,first.oneOf.length,...original);}
});
test('staging CLI runs the fixed names-only profile and hides invalid or unsupported input',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'staging-inventory-')),path=join(dir,'names.json');
 try{
  await writeFile(path,JSON.stringify(stagingNames));
  let child=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--profile',stagingProfile,'--names-json',path],{encoding:'utf8'});
  assert.equal(child.status,0);assert.equal(JSON.parse(child.stdout).profile,stagingProfile);assert.equal(JSON.parse(child.stdout).runtimeVerification,'NOT_RUN');
  await writeFile(path,JSON.stringify(names));child=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--profile',stagingProfile,'--names-json',path],{encoding:'utf8'});
  assert.equal(child.status,1);assert.equal(JSON.parse(child.stdout).startupInventory.missing.length,7);
  child=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--profile','production','--names-json',path],{encoding:'utf8'});
  assert.equal(child.status,0);assert.equal(JSON.parse(child.stdout).profile,undefined);
  for(const args of [['--profile',stagingProfile],['--profile','unknown-profile','--names-json',path],['--profile',stagingProfile,'--names-json',join(dir,'do-not-disclose')]]){
   child=spawnSync(process.execPath,['tools/seedream-launch-check.mjs',...args],{encoding:'utf8'});assert.equal(child.status,2);
   assert.equal((child.stdout+child.stderr).includes('do-not-disclose'),false);
  }
  await writeFile(path,'["do-not-disclose"]');child=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--profile',stagingProfile,'--names-json',path],{encoding:'utf8'});
  assert.equal(child.status,2);assert.equal((child.stdout+child.stderr).includes('do-not-disclose'),false);
  await writeFile(path,' '.repeat(256*1024+1));child=spawnSync(process.execPath,['tools/seedream-launch-check.mjs','--profile',stagingProfile,'--names-json',path],{encoding:'utf8'});assert.equal(child.status,2);
 }finally{await rm(dir,{recursive:true,force:true});}
});
