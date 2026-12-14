import assert from 'node:assert/strict';
import{mkdirSync,mkdtempSync,writeFileSync,readFileSync,copyFileSync,chmodSync,rmSync}from'node:fs';
import{tmpdir}from'node:os';import{join}from'node:path';import{execFileSync,spawnSync}from'node:child_process';import{test}from'node:test';
import{runRelease}from'./upload.mjs';import{configureApi}from'../tools/configure-api.mjs';
const material='synthetic-signing-material-do-not-log';
function fixture(t){
 const base=mkdtempSync(join(tmpdir(),'release-uncertain-')),root=join(base,'project');t.after(()=>rmSync(base,{recursive:true,force:true}));
 mkdirSync(join(root,'miniprogram/pages/home'),{recursive:true});writeFileSync(join(root,'package.json'),'{"type":"module"}');writeFileSync(join(root,'.gitignore'),'node_modules/\n');
 writeFileSync(join(root,'project.config.json'),JSON.stringify({appid:'wx0123456789abcdef',compileType:'miniprogram',miniprogramRoot:'miniprogram/',setting:{urlCheck:true},__usePrivacyCheck__:true}));
 const page=join(root,'miniprogram/pages/home/index.js');writeFileSync(page,'Page({})\n');configureApi({project:root,apiBaseUrl:'https://api.product.cn'});
 const git=args=>execFileSync('git',['-C',root,...args],{encoding:'utf8',timeout:10_000}).trim();git(['init','--quiet']);git(['add','.']);git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','synthetic release source']);
 const key=join(base,'private.key');writeFileSync(key,'synthetic-key-material-'.repeat(16));chmodSync(key,0o600);
 const env={LTM_WECHAT_APP_ID:'wx0123456789abcdef',LTM_WECHAT_PRIVATE_KEY_PATH:key,LTM_WECHAT_VERSION:'2.0.0',LTM_WECHAT_RELEASE_DESCRIPTION:'synthetic rejection boundary test'};
 return{base,root,page,git,env,commit:git(['rev-parse','HEAD']),marker:join(base,'observed')};
}
for(const mode of['preview','upload'])for(const changeSource of[false,true])test(`${mode} rejected after dispatch change=${changeSource} requires reconciliation without signing text or retries`,async t=>{
 const f=fixture(t);let calls=0;
 const operation=async()=>{calls++;writeFileSync(f.marker,'synthetic provider attempt');if(changeSource)writeFileSync(f.page,'Page({effect:true})');throw Object.assign(new Error(material),{privateKey:material,apiToken:material});};
 const ci={Project:class{},preview:operation,upload:operation};
 const fetch = async (_url, request) => {
  const requestId = request.headers['x-request-id'] ?? 'fixture-ready';
  return new Response(JSON.stringify({ready:true,requestId}),{headers:{'content-type':'application/json','cache-control':'no-store','x-request-id':requestId}});
 };
 await assert.rejects(runRelease(mode,f.env,{projectRoot:f.root,ci,fetch}),error=>{
  assert.equal(error.message,'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');assert.equal(error.code,error.message);assert.equal(error.requiresReconciliation,true);
  assert.equal(error.providerOperation,mode+'_failed_unverified');assert.equal(error.mode,mode);assert.equal(error.commit,f.commit);assert.equal(error.appid,f.env.LTM_WECHAT_APP_ID);assert.equal(error.version,f.env.LTM_WECHAT_VERSION);
  assert.match(error.apiConfigurationSha256,/^[0-9a-f]{64}$/);assert.equal(JSON.stringify(error).includes(material),false);assert.equal(JSON.stringify(error).includes(f.env.LTM_WECHAT_PRIVATE_KEY_PATH),false);return true;
 });
 assert.equal(calls,1);assert.equal(readFileSync(f.marker,'utf8'),'synthetic provider attempt');
 assert.equal(f.git(['status','--porcelain'])!=='',changeSource);
});
test('CLI SDK rejection retains a bounded unknown-operation record and omits raw signing failure',t=>{
 const f=fixture(t);mkdirSync(join(f.root,'release'));mkdirSync(join(f.root,'tools'));
 copyFileSync(new URL('./upload.mjs',import.meta.url),join(f.root,'release/upload.mjs'));copyFileSync(new URL('../tools/configure-api.mjs',import.meta.url),join(f.root,'tools/configure-api.mjs'));
 mkdirSync(join(f.root,'node_modules/miniprogram-ci'),{recursive:true});writeFileSync(join(f.root,'node_modules/miniprogram-ci/package.json'),'{"type":"module","exports":"./index.js"}');
 writeFileSync(join(f.root,'node_modules/miniprogram-ci/index.js'),"import{writeFileSync}from'node:fs';import{join}from'node:path';export default{Project:class{constructor(config){this.config=config;}},async upload({project}){writeFileSync(join(project.config.projectPath,'..','observed'),'synthetic provider attempt');throw Error('synthetic-signing-material-do-not-log');}};");
 f.git(['add','.']);f.git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','fixture fixed provider']);
 const commit=f.git(['rev-parse','HEAD']),child=spawnSync(process.execPath,[join(f.root,'release/upload.mjs'),'upload'],{env:{...process.env,...f.env},encoding:'utf8',timeout:10_000});
 assert.equal(child.signal,null);assert.equal(child.status,1);assert.equal(child.stdout,'');assert.equal(readFileSync(f.marker,'utf8'),'synthetic provider attempt');
 assert.equal(child.stderr.includes(material),false);assert.equal(child.stderr.includes(f.env.LTM_WECHAT_PRIVATE_KEY_PATH),false);
 const error=JSON.parse(child.stderr.trim());assert.equal(error.code,'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');assert.equal(error.requiresReconciliation,true);assert.equal(error.providerOperation,'upload_failed_unverified');assert.equal(error.commit,commit);
});
