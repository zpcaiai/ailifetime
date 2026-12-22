import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {chmodSync,copyFileSync,mkdirSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {execFileSync,spawnSync} from 'node:child_process';
import {test} from 'node:test';
import {runRelease} from './upload.mjs';
import {configureApi} from '../tools/configure-api.mjs';

async function readyResponse(_url, request) {
 const requestId = request.headers['x-request-id'] ?? 'fixture-ready';
 return new Response(JSON.stringify({ready:true,requestId}), {
  headers:{'content-type':'application/json','cache-control':'no-store','x-request-id':requestId},
 });
}

function fixture(t) {
 const base=mkdtempSync(join(tmpdir(),'release-source-')),root=join(base,'project');
 t.after(()=>rmSync(base,{recursive:true,force:true}));mkdirSync(join(root,'miniprogram/pages/home'),{recursive:true});
 writeFileSync(join(root,'package.json'),JSON.stringify({type:'module'}));
 writeFileSync(join(root,'.gitignore'),'node_modules/\n');
 writeFileSync(join(root,'project.config.json'),JSON.stringify({appid:'wx0123456789abcdef',compileType:'miniprogram',miniprogramRoot:'miniprogram/',setting:{urlCheck:true},__usePrivacyCheck__:true}));
 const page=join(root,'miniprogram/pages/home/index.js');writeFileSync(page,'Page({})\n');
 configureApi({project:root,apiBaseUrl:'https://api.product.cn'});
 const git=args=>execFileSync('git',['-C',root,...args],{encoding:'utf8',timeout:10_000}).trim();
 git(['init','--quiet']);git(['add','.']);git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','synthetic source']);
 const key=join(base,'private.key');writeFileSync(key,'synthetic-test-key-'.repeat(20),{mode:0o600});chmodSync(key,0o600);
 const env={LTM_WECHAT_APP_ID:'wx0123456789abcdef',LTM_WECHAT_PRIVATE_KEY_PATH:key,LTM_WECHAT_VERSION:'2.0.0',LTM_WECHAT_RELEASE_DESCRIPTION:'synthetic release boundary test'};
 return {base,root,page,git,env,commit:git(['rev-parse','HEAD'])};
}
function mutate(f,kind){
 if(kind==='api'){const path=join(f.root,'miniprogram/ext.json');const value=JSON.parse(readFileSync(path,'utf8'));value.ext.apiBaseUrl='https://other.product.cn';value.ext.apiAllowedOrigins=['https://other.product.cn'];writeFileSync(path,JSON.stringify(value));}
 else{writeFileSync(f.page,'Page({changed:true})\n');if(kind==='commit'){f.git(['add','.']);f.git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','changed synthetic source']);}}
}
function provider(f,stage,kind){
 const calls={project:0,operation:0};
 class Project{constructor(config){calls.project++;this.config=config;if(stage==='constructor')mutate(f,kind);}}
 const operate=async()=>{calls.operation++;if(stage==='provider')mutate(f,kind);};
 return{calls,ci:{Project,preview:operate,upload:operate}};
}
for(const kind of ['dirty','commit'])test(`readiness cannot release ${kind} source through the SDK boundary`,async t=>{
 const f=fixture(t),p=provider(f);
 await assert.rejects(runRelease('preview',f.env,{projectRoot:f.root,ci:p.ci,fetch:async(...args)=>{
  mutate(f,kind);return readyResponse(...args);
 }}),{message:'RELEASE_CHECKOUT_CHANGED'});
 assert.equal(p.calls.project,0);assert.equal(p.calls.operation,0);
});
for(const mode of ['preview','upload'])for(const kind of ['dirty','api'])test(`${mode} refuses ${kind} mutation during SDK project construction`,async t=>{
 const f=fixture(t),p=provider(f,'constructor',kind);
 await assert.rejects(runRelease(mode,f.env,{projectRoot:f.root,ci:p.ci,fetch:readyResponse}),
  {message:kind==='api'?'RELEASE_API_CONFIGURATION_CHANGED':'RELEASE_CHECKOUT_CHANGED'});
 assert.equal(p.calls.project,1);assert.equal(p.calls.operation,0);
});
for(const mode of ['preview','upload'])for(const kind of ['dirty','api'])test(`${mode} returned with ${kind} source requires reconciliation and cannot mint a completed receipt`,async t=>{
 const f=fixture(t),p=provider(f,'provider',kind);
 await assert.rejects(runRelease(mode,f.env,{projectRoot:f.root,ci:p.ci,fetch:readyResponse}),error=>{
  assert.equal(error.message,'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');
  assert.equal(error.requiresReconciliation,true);assert.equal(error.providerOperation,mode+'_returned_unverified');
  assert.equal(error.commit,f.commit);assert.equal(error.mode,mode);assert.equal(error.appid,f.env.LTM_WECHAT_APP_ID);assert.equal(error.version,f.env.LTM_WECHAT_VERSION);
  if(mode==='preview'){
   assert.match(error.apiReadiness?.requestId??'',/^miniapp-ready-[a-f0-9-]{36}$/);
   const body=JSON.stringify({ready:true,requestId:error.apiReadiness.requestId});
   assert.equal(error.apiReadiness.responseSha256,createHash('sha256').update(body).digest('hex'));
  }else assert.equal(Object.hasOwn(error,'apiReadiness'),false);
  return true;
 });
 assert.equal(p.calls.operation,1);
});
for(const mode of ['preview','upload'])test(`stable real Git checkout retains ${mode} path and exact receipt binding`,async t=>{
 const f=fixture(t),p=provider(f);
 const r=await runRelease(mode,f.env,{projectRoot:f.root,ci:p.ci,fetch:readyResponse});
 assert.equal(r.commit,f.commit);assert.equal(r.providerOperation,mode+'_completed');assert.equal(r.externalCertification,'NOT_CERTIFIED');assert.equal(p.calls.operation,1);
});
test('CLI reports post-dispatch uncertainty as bounded reconciliation metadata without signing material',t=>{
 const f=fixture(t);mkdirSync(join(f.root,'release'));mkdirSync(join(f.root,'tools'));
 copyFileSync(new URL('./upload.mjs',import.meta.url),join(f.root,'release/upload.mjs'));
 copyFileSync(new URL('../tools/configure-api.mjs',import.meta.url),join(f.root,'tools/configure-api.mjs'));
 mkdirSync(join(f.root,'node_modules/miniprogram-ci'),{recursive:true});
 writeFileSync(join(f.root,'node_modules/miniprogram-ci/package.json'),JSON.stringify({type:'module',exports:'./index.js'}));
 writeFileSync(join(f.root,'node_modules/miniprogram-ci/index.js'),"import{writeFileSync}from'node:fs';import{join}from'node:path';export default{Project:class{constructor(config){this.config=config;}},async upload({project}){writeFileSync(join(project.config.projectPath,'miniprogram/pages/home/index.js'),'Page({changed:true})');}};");
 f.git(['add','.']);f.git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','fixture adapter and fixed provider boundary']);
 const actual=f.git(['rev-parse','HEAD']);
 const child=spawnSync(process.execPath,[join(f.root,'release/upload.mjs'),'upload'],{env:{...process.env,...f.env},encoding:'utf8',timeout:10_000});
 assert.equal(child.signal,null);assert.equal(child.status,1);assert.equal(child.stdout,'');
 const error=JSON.parse(child.stderr.trim());assert.equal(error.code,'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');assert.equal(error.requiresReconciliation,true);assert.equal(error.commit,actual);assert.equal(error.providerOperation,'upload_returned_unverified');
 assert.equal(error.appid,f.env.LTM_WECHAT_APP_ID);assert.equal(error.version,f.env.LTM_WECHAT_VERSION);assert.equal(child.stderr.includes(f.env.LTM_WECHAT_PRIVATE_KEY_PATH),false);assert.equal(child.stderr.includes('synthetic-test-key'),false);
});
