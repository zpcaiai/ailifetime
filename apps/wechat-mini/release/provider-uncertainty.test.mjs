import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import{mkdirSync,mkdtempSync,writeFileSync,readFileSync,copyFileSync,chmodSync,rmSync,readdirSync,statSync}from'node:fs';
import{tmpdir}from'node:os';import{dirname,join}from'node:path';import{execFileSync,spawnSync}from'node:child_process';import{test}from'node:test';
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
 let observed;
 const fetch = async (_url, request) => {
  const requestId = request.headers['x-request-id'] ?? 'fixture-ready';
  const body = JSON.stringify({ready:true,requestId,note:material});
  observed = {requestId,responseSha256:createHash('sha256').update(body).digest('hex')};
  return new Response(body,{headers:{'content-type':'application/json','cache-control':'no-store','x-request-id':requestId}});
 };
 await assert.rejects(runRelease(mode,f.env,{projectRoot:f.root,ci,fetch}),error=>{
  assert.equal(error.message,'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');assert.equal(error.code,error.message);assert.equal(error.requiresReconciliation,true);
  assert.equal(error.providerOperation,mode+'_failed_unverified');assert.equal(error.mode,mode);assert.equal(error.commit,f.commit);assert.equal(error.appid,f.env.LTM_WECHAT_APP_ID);assert.equal(error.version,f.env.LTM_WECHAT_VERSION);
  if(mode==='preview'){
   assert.equal(error.apiReadiness?.requestId,observed.requestId);
   assert.equal(error.apiReadiness.responseSha256,observed.responseSha256);
   assert.equal(error.apiReadiness.httpStatus,200);
   assert.equal(error.apiReadiness.apiOrigin,'https://api.product.cn');
  }else assert.equal(Object.hasOwn(error,'apiReadiness'),false);
  assert.match(error.apiConfigurationSha256,/^[0-9a-f]{64}$/);assert.equal(JSON.stringify(error).includes(material),false);assert.equal(JSON.stringify(error).includes(f.env.LTM_WECHAT_PRIVATE_KEY_PATH),false);return true;
 });
 assert.equal(calls,1);assert.equal(readFileSync(f.marker,'utf8'),'synthetic provider attempt');
 assert.equal(f.git(['status','--porcelain'])!=='',changeSource);
});
for(const mode of ['preview','upload'])test('CLI '+mode+' SDK rejection retains a bounded unknown-operation record',t=>{
 const f=fixture(t);mkdirSync(join(f.root,'release'));mkdirSync(join(f.root,'tools'));
 copyFileSync(new URL('./upload.mjs',import.meta.url),join(f.root,'release/upload.mjs'));copyFileSync(new URL('../tools/configure-api.mjs',import.meta.url),join(f.root,'tools/configure-api.mjs'));
 mkdirSync(join(f.root,'node_modules/miniprogram-ci'),{recursive:true});writeFileSync(join(f.root,'node_modules/miniprogram-ci/package.json'),'{"type":"module","exports":"./index.js"}');
 writeFileSync(join(f.root,'node_modules/miniprogram-ci/index.js'),"import{writeFileSync}from'node:fs';import{join}from'node:path';async function operate({project}){writeFileSync(join(project.config.projectPath,'..','observed'),'synthetic provider attempt');throw Error('synthetic-signing-material-do-not-log');}export default{Project:class{constructor(config){this.config=config;}},preview:operate,upload:operate};");
 f.git(['add','.']);f.git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','fixture fixed provider']);
 const preload="globalThis.fetch=async(_url,request)=>{const requestId=request.headers['x-request-id'];return new Response(JSON.stringify({ready:true,requestId}),{headers:{'content-type':'application/json','cache-control':'no-store','x-request-id':requestId}});};";
 const commit=f.git(['rev-parse','HEAD']);
 const child=spawnSync(process.execPath,['--import','data:text/javascript,'+encodeURIComponent(preload),join(f.root,'release/upload.mjs'),mode],{env:{...process.env,...f.env},encoding:'utf8',timeout:10_000});
 assert.equal(child.signal,null);assert.equal(child.status,1);assert.equal(child.stdout,'');assert.equal(readFileSync(f.marker,'utf8'),'synthetic provider attempt');
 assert.equal(child.stderr.includes(material),false);assert.equal(child.stderr.includes(f.env.LTM_WECHAT_PRIVATE_KEY_PATH),false);
 const error=JSON.parse(child.stderr.trim());assert.equal(error.code,'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');assert.equal(error.requiresReconciliation,true);assert.equal(error.providerOperation,mode+'_failed_unverified');assert.equal(error.commit,commit);
 if(mode==='preview'){
  assert.match(error.apiReadiness?.requestId??'',/^miniapp-ready-[a-f0-9-]{36}$/);
  const body=JSON.stringify({ready:true,requestId:error.apiReadiness.requestId});
  assert.equal(error.apiReadiness.responseSha256,createHash('sha256').update(body).digest('hex'));
 }else assert.equal(Object.hasOwn(error,'apiReadiness'),false);
});

const previewImage = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a3ZcAAAAASUVORK5CYII=', 'base64');

function runPreviewFixture(t, scenario) {
 const f = fixture(t);
 mkdirSync(join(f.root,'release')); mkdirSync(join(f.root,'tools'));
 copyFileSync(new URL('./upload.mjs',import.meta.url),join(f.root,'release/upload.mjs'));
 copyFileSync(new URL('../tools/configure-api.mjs',import.meta.url),join(f.root,'tools/configure-api.mjs'));
 const sdk=join(f.root,'node_modules/miniprogram-ci');
 mkdirSync(sdk,{recursive:true});
 writeFileSync(join(sdk,'package.json'),'{"type":"module","exports":"./index.js"}');
 writeFileSync(join(sdk,'index.js'),[
  "import {symlinkSync,writeFileSync} from 'node:fs';",
  "import {join} from 'node:path';",
  "export default {Project:class{constructor(config){this.config=config;}},async preview(options){",
  "const root=options.project.config.projectPath;",
  "writeFileSync(join(root,'..','observed'),'dispatch',{flag:'wx'});",
  "console.log('synthetic SDK output must stay private',options.qrcodeOutputDest);",
  "if(process.env.FIXTURE_SCENARIO==='worker-exit')process.exit(7);",
  "if(options.qrcodeFormat==='image'&&process.env.FIXTURE_SCENARIO!=='missing'){",
  "if(process.env.FIXTURE_SCENARIO==='linked')symlinkSync(join(root,'..','private.key'),options.qrcodeOutputDest);",
  "else writeFileSync(options.qrcodeOutputDest,process.env.FIXTURE_SCENARIO==='malformed'?'invalid image':Buffer.from("+JSON.stringify(previewImage.toString('base64'))+",'base64'));",
  "}",
  "if(process.env.FIXTURE_SCENARIO==='drift')writeFileSync(join(root,'miniprogram/pages/home/index.js'),'Page({changed:true})');",
  "}};",
 ].join('\n'));
 f.git(['add','.']);
 f.git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','preview CLI fixture']);
 const preload="globalThis.fetch=async(_url,request)=>{const requestId=request.headers['x-request-id'],ready=process.env.FIXTURE_SCENARIO!=='not-ready';return new Response(JSON.stringify({ready,requestId}),{status:ready?200:503,headers:{'content-type':'application/json','cache-control':'no-store','x-request-id':requestId}});};";
 const child=spawnSync(process.execPath,['--import','data:text/javascript,'+encodeURIComponent(preload),join(f.root,'release/upload.mjs'),'preview'],{
  env:{...process.env,...f.env,TMPDIR:f.base,FIXTURE_SCENARIO:scenario},encoding:'utf8',timeout:15_000,
 });
 assert.equal(child.signal,null);
 return {child,f};
}

test('CLI returns a private image and exact byte receipt after a verified preview',t=>{
 const {child,f}=runPreviewFixture(t,'stable');
 assert.equal(child.status,0,child.stderr);
 assert.equal(child.stderr,'');
 const receipt=JSON.parse(child.stdout);
 assert.equal(receipt.providerOperation,'preview_completed');
 assert.equal(receipt.apiReadiness.httpStatus,200);
 assert.equal(receipt.previewImage.mediaType,'image/png');
 assert.equal(receipt.previewImage.sha256,createHash('sha256').update(previewImage).digest('hex'));
 assert.equal(receipt.previewImage.byteLength,previewImage.length);
 assert.deepEqual(readFileSync(receipt.previewImage.path),previewImage);
 assert.equal(statSync(receipt.previewImage.path).mode&0o777,0o600);
 const directory=dirname(receipt.previewImage.path);
 assert.equal(statSync(directory).mode&0o777,0o700);
 assert.deepEqual(readdirSync(directory),['preview.png']);
 assert.equal(readFileSync(f.marker,'utf8'),'dispatch');
});

for(const scenario of ['drift','missing','malformed','linked','worker-exit'])test('CLI withholds an unverified image on '+scenario,t=>{
 const {child,f}=runPreviewFixture(t,scenario);
 assert.equal(child.status,1);
 assert.equal(child.stdout,'');
 const error=JSON.parse(child.stderr.trim());
 assert.equal(error.code,'RELEASE_CONTEXT_REQUIRES_RECONCILIATION');
 assert.equal(error.requiresReconciliation,true);
 assert.equal(error.apiReadiness?.httpStatus,200);
 assert.equal(error.providerOperation,scenario==='worker-exit'?'preview_interrupted_unverified':'preview_returned_unverified');
 assert.equal(Object.hasOwn(error,'previewImage'),false);
 assert.deepEqual(readdirSync(f.base).sort(),['observed','private.key','project']);
 assert.equal(readFileSync(f.marker,'utf8'),'dispatch');
});

test('CLI withholds its image and provider dispatch when readiness fails',t=>{
 const {child,f}=runPreviewFixture(t,'not-ready');
 assert.equal(child.status,1);
 assert.equal(child.stdout,'');
 assert.equal(child.stderr.trim(),'EXPERIENCE_API_NOT_READY');
 assert.deepEqual(readdirSync(f.base).sort(),['private.key','project']);
});
