import assert from 'node:assert/strict';
import test from 'node:test';
import { execFileSync,spawnSync } from 'node:child_process';
import { mkdtemp,symlink,writeFile,rm } from 'node:fs/promises';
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

const identityProfile='miniapp-staging-identity';
const identityNames=[
 'LTM_VERCEL_PREVIEW_PROFILE','LTM_MINIAPP_PREVIEW_DATABASE_URL',
 'LTM_IDENTITY_ISSUER','LTM_IDENTITY_AUDIENCE','LTM_IDENTITY_SIGNING_JWK',
 'LTM_IDENTITY_ENCRYPTION_KEY','LTM_IDENTITY_WORKLOAD_TOKEN_SHA256',
 'LTM_WECHAT_APP_ID','LTM_WECHAT_APP_SECRET','LTM_IDENTITY_CONSENT_VERSION',
 'LTM_XHS_APP_ID','LTM_XHS_RMP_ACCESS_TOKEN','LTM_XHS_IDENTITY_CONSENT_VERSION',
];
test('identity inventory freezes all thirteen dual-platform Preview requirements without live-readiness claims',()=>{
 const empty=inspectSeedreamLaunch({names:[],profile:identityProfile});
 assert.equal(empty.requiredNameCount,13);assert.equal(empty.presentRequiredNameCount,0);
 assert.deepEqual(empty.missing.flatMap(row=>row.oneOf),identityNames);
 const report=inspectSeedreamLaunch({names:identityNames,profile:identityProfile});
 assert.equal(report.status,'NAMES_PRESENT_RUNTIME_UNVERIFIED');assert.equal(report.mode,'names-only');
 assert.equal(report.profile,identityProfile);assert.equal(report.deploymentRole,'identity-authority');
 assert.equal(report.requiredNameCount,13);assert.equal(report.presentRequiredNameCount,13);
 assert.equal(report.identityVerification,'NOT_RUN');assert.equal(report.runtimeVerification,'NOT_RUN');
 assert.equal(report.isolationVerification,'NOT_RUN');assert.equal(report.deploymentVerification,'NOT_RUN');
 assert.equal(report.realGeneration,'NOT_RUN');assert.equal(report.publishable,false);
 assert.deepEqual(report.startupInventory,{missing:[],conflicts:[]});
 assert.equal(report.remainingVerification.some(value=>value.includes('fresh native login codes')),true);
});
for(const field of identityNames)test('identity inventory requires '+field,()=>{
 const report=inspectSeedreamLaunch({names:identityNames.filter(name=>name!==field),profile:identityProfile});
 assert.equal(report.status,'BLOCKED_INCOMPLETE');assert.equal(report.requiredNameCount,13);
 assert.equal(report.presentRequiredNameCount,12);assert.deepEqual(report.missing.map(row=>row.oneOf),[[field]]);
 assert.deepEqual(report.startupInventory.missing,report.missing);assert.equal(report.identityVerification,'NOT_RUN');
});
test('identity inventory cannot substitute production DB or other-platform credentials',()=>{
 const input=identityNames.filter(name=>!['LTM_MINIAPP_PREVIEW_DATABASE_URL','LTM_XHS_RMP_ACCESS_TOKEN'].includes(name));
 const report=inspectSeedreamLaunch({names:[...input,'DATABASE_URL','ARK_API_KEY'],profile:identityProfile});
 assert.deepEqual(report.missing.map(row=>row.oneOf),[['LTM_MINIAPP_PREVIEW_DATABASE_URL'],['LTM_XHS_RMP_ACCESS_TOKEN']]);
 assert.equal(report.presentRequiredNameCount,11);assert.equal(report.publishable,false);
});
test('identity inventory rejects environment values and has isolated immutable reports',()=>{
 const marker='synthetic-private-identity-marker';
 assert.throws(()=>inspectSeedreamLaunch({profile:identityProfile,environment:{LTM_IDENTITY_SIGNING_JWK:marker}}));
 const report=inspectSeedreamLaunch({names:[...identityNames,...identityNames,'FOREIGN_SECRET_NAME'],profile:identityProfile});
 assert.equal(report.presentRequiredNameCount,13);assert.equal(JSON.stringify(report).includes('FOREIGN_SECRET_NAME'),false);
 const missing=inspectSeedreamLaunch({names:[],profile:identityProfile});missing.missing[0].oneOf[0]='FOREIGN_MUTATION';
 assert.deepEqual(inspectSeedreamLaunch({names:[],profile:identityProfile}).missing.flatMap(row=>row.oneOf),identityNames);
 assert.throws(()=>inspectSeedreamLaunch({names:[...identityNames,marker],profile:identityProfile}));
});
test('identity inventory CLI returns actual names-only results and bounded non-secret failures',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'identity-inventory-')),path=join(dir,'names.json');
 const args=['tools/seedream-launch-check.mjs','--profile',identityProfile,'--names-json',path];
 try{
  await writeFile(path,JSON.stringify(identityNames));let child=spawnSync(process.execPath,args,{encoding:'utf8'});
  assert.equal(child.status,0);let report=JSON.parse(child.stdout);assert.equal(report.requiredNameCount,13);
  assert.equal(report.identityVerification,'NOT_RUN');assert.equal(report.publishable,false);
  await writeFile(path,JSON.stringify(identityNames.filter(name=>name!=='LTM_WECHAT_APP_SECRET')));
  child=spawnSync(process.execPath,args,{encoding:'utf8'});assert.equal(child.status,1);
  report=JSON.parse(child.stdout);assert.deepEqual(report.missing.map(row=>row.oneOf),[['LTM_WECHAT_APP_SECRET']]);
  for(const body of ['{"LTM_IDENTITY_SIGNING_JWK":"synthetic-private-identity-marker"}',
   '["synthetic-private-identity-marker"]',' '.repeat(256*1024+1)]){
   await writeFile(path,body);child=spawnSync(process.execPath,args,{encoding:'utf8'});assert.equal(child.status,2);
   assert.equal((child.stdout+child.stderr).includes('synthetic-private-identity-marker'),false);
  }
 }finally{await rm(dir,{recursive:true,force:true});}
});

test('scoped Preview inventory checks only standard Preview names for the requested branch', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'scoped-preview-inventory-'));
  const path = join(dir, 'metadata.json');
  const branch = 'codex/miniapp-launch';
  const bucket = 'LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET';
  const row = (key, targets = ['preview'], git_branch = null, custom_environment_ids = []) =>
    ({ key, targets, git_branch, custom_environment_ids });
  const args = ['tools/seedream-launch-check.mjs', '--profile', stagingProfile,
    '--preview-inventory', path, '--git-branch', branch];
  const run = async (entries, command = args) => {
    await writeFile(path, JSON.stringify(entries));
    return spawnSync(process.execPath, command, { encoding: 'utf8' });
  };
  const metadata = stagingNames.filter(key => key !== bucket).map(key => row(key));
  try {
    const excluded = [row(bucket, ['production']), row(bucket, ['preview'], 'other'),
      row(bucket, ['preview'], branch, ['env_custom'])];
    const blocked = await run([...metadata, ...excluded]);
    assert.equal(blocked.status, 1, blocked.stderr);
    assert.deepEqual(JSON.parse(blocked.stdout).startupInventory.missing, [{ group: 'storage', oneOf: [bucket] }]);

    const scoped = await run([...metadata, ...excluded, row(bucket, ['production', 'preview'], branch), row(bucket)]);
    assert.equal(scoped.status, 0, scoped.stderr);
    const report = JSON.parse(scoped.stdout);
    assert.equal(report.profile, stagingProfile);
    assert.deepEqual(report.startupInventory, { missing: [], conflicts: [] });
    assert.equal(report.runtimeVerification, 'NOT_RUN');
    assert.equal(report.publishable, false);

    const identityArgs = args.map(arg => arg === stagingProfile ? identityProfile : arg);
    const identity = await run(identityNames.map(key => row(key)), identityArgs);
    assert.equal(identity.status, 0, identity.stderr);
    assert.equal(JSON.parse(identity.stdout).presentRequiredNameCount, 13);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('scoped Preview inventory refuses values, malformed scopes and unsupported CLI inputs', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'invalid-preview-inventory-'));
  const path = join(dir, 'metadata.json');
  const branch = 'codex/miniapp-launch';
  const args = ['tools/seedream-launch-check.mjs', '--profile', stagingProfile,
    '--preview-inventory', path, '--git-branch', branch];
  const row = { key: 'LTM_AUTH_MODE', targets: ['preview'], git_branch: branch, custom_environment_ids: [] };
  const marker = 'synthetic-value-never-emit';
  const invalid = [{ ...row, value: marker }, { ...row, targets: 'preview' },
    { ...row, targets: ['staging'] }, { ...row, key: 'wrong-name' },
    { ...row, git_branch: 1 }, { ...row, git_branch: 'a..b' }, { ...row, custom_environment_ids: null },
    { ...row, custom_environment_ids: [1] }, null];
  function check(command) {
    const result = spawnSync(process.execPath, command, { encoding: 'utf8' });
    assert.equal(result.status, 2, result.stderr);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr.includes(marker), false);
  }
  try {
    for (const entry of invalid) {
      await writeFile(path, JSON.stringify([entry]));
      check(args);
    }
    await writeFile(path, JSON.stringify([row]));
    check(args.map(value => value === stagingProfile ? 'production' : value));
    check(args.slice(0, -1));
    check([...args.slice(0, -1), 'bad branch']);
    await writeFile(path, ' '.repeat(256 * 1024 + 1));
    check(args);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

for(const [label,inventoryArgs] of [
 ['production names',path=>['--names-json',path]],
 ['profile names',path=>['--profile',identityProfile,'--names-json',path]],
 ['branch metadata',path=>['--profile',stagingProfile,'--preview-inventory',path,'--git-branch','codex/miniapp-launch']],
]){
 test(`inventory CLI rejects a pipe without waiting for a writer: ${label}`,async t=>{
  const dir=await mkdtemp(join(tmpdir(),'preview-inventory-nonregular-'));
  t.after(()=>rm(dir,{recursive:true,force:true}));
  const path=join(dir,'synthetic-private-inventory-marker');
  execFileSync('mkfifo',[path]);
  const input=join(dir,'inventory-alias');
  await symlink(path,input);
  const child=spawnSync(process.execPath,['tools/seedream-launch-check.mjs',...inventoryArgs(input)],
   {encoding:'utf8',timeout:3000});
  assert.ifError(child.error);
  assert.equal(child.status,2);
  assert.equal(child.stdout,'');
  assert.match(child.stderr,/^Launch inventory invalid\./);
  assert.equal(child.stderr.includes(dir),false);
  assert.equal(child.stderr.includes('synthetic-private-inventory-marker'),false);
 });
}

test('branch inventory accepts the exact byte limit through a regular-file alias',async t=>{
 const dir=await mkdtemp(join(tmpdir(),'preview-inventory-size-'));
 t.after(()=>rm(dir,{recursive:true,force:true}));
 const path=join(dir,'metadata.json'),alias=join(dir,'metadata-alias');
 const metadata=JSON.stringify(stagingNames.map(key=>({
  key,targets:['preview'],git_branch:'codex/miniapp-launch',custom_environment_ids:[],
 })));
 await writeFile(path,metadata+' '.repeat(256*1024-Buffer.byteLength(metadata)));
 await symlink(path,alias);
 const args=['tools/seedream-launch-check.mjs','--profile',stagingProfile,'--preview-inventory',alias,'--git-branch','codex/miniapp-launch'];
 const complete=spawnSync(process.execPath,args,{encoding:'utf8',timeout:3000});
 assert.ifError(complete.error);
 assert.equal(complete.status,0,complete.stderr);
 assert.equal(JSON.parse(complete.stdout).deploymentVerification,'NOT_RUN');
 await writeFile(path,metadata+' '.repeat(256*1024+1-Buffer.byteLength(metadata)));
 const oversized=spawnSync(process.execPath,args,{encoding:'utf8',timeout:3000});
 assert.ifError(oversized.error);
 assert.equal(oversized.status,2);
 assert.equal(oversized.stdout,'');
});
