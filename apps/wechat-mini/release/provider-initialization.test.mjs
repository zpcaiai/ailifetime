import assert from'node:assert/strict';import{mkdirSync,mkdtempSync,writeFileSync,readFileSync,copyFileSync,chmodSync,rmSync,existsSync}from'node:fs';import{tmpdir}from'node:os';import{join}from'node:path';import{execFileSync,spawnSync}from'node:child_process';import{test}from'node:test';import{configureApi}from'../tools/configure-api.mjs';
const material='synthetic-init-signing-material-do-not-log';
function fixture(t,phase){
 const base=mkdtempSync(join(tmpdir(),'release-init-')),root=join(base,'project');t.after(()=>rmSync(base,{recursive:true,force:true}));
 mkdirSync(join(root,'miniprogram'),{recursive:true});mkdirSync(join(root,'release'));mkdirSync(join(root,'tools'));
 writeFileSync(join(root,'package.json'),'{"type":"module"}');writeFileSync(join(root,'.gitignore'),'node_modules/\n');writeFileSync(join(root,'project.config.json'),JSON.stringify({appid:'wx0123456789abcdef',compileType:'miniprogram',miniprogramRoot:'miniprogram/',setting:{urlCheck:true},__usePrivacyCheck__:true}));
 configureApi({project:root,apiBaseUrl:'https://api.product.cn'});copyFileSync(new URL('./upload.mjs',import.meta.url),join(root,'release/upload.mjs'));copyFileSync(new URL('../tools/configure-api.mjs',import.meta.url),join(root,'tools/configure-api.mjs'));
 mkdirSync(join(root,'node_modules/miniprogram-ci'),{recursive:true});writeFileSync(join(root,'node_modules/miniprogram-ci/package.json'),'{"type":"module","exports":"./index.js"}');
 const startup=phase==='import'?"writeFileSync(new URL('../../../init-observed',import.meta.url),'import');throw Error('synthetic-init-signing-material-do-not-log');":"";
 writeFileSync(join(root,'node_modules/miniprogram-ci/index.js'),"import{writeFileSync}from'node:fs';import{join}from'node:path';"+startup+"export default{Project:class{constructor(config){writeFileSync(join(config.projectPath,'..','init-observed'),'constructor');throw Error('synthetic-init-signing-material-do-not-log');}},async upload(){writeFileSync(new URL('../../../dispatch-observed',import.meta.url),'unexpected');}};");
 const git=args=>execFileSync('git',['-C',root,...args],{encoding:'utf8',timeout:10_000}).trim();git(['init','--quiet']);git(['add','.']);git(['-c','user.name=Synthetic Release Test','-c','user.email=synthetic@example.invalid','commit','--quiet','-m','synthetic initialization case']);
 const key=join(base,'private.key');writeFileSync(key,'synthetic-init-key-'.repeat(20));chmodSync(key,0o600);
 const env={LTM_WECHAT_APP_ID:'wx0123456789abcdef',LTM_WECHAT_PRIVATE_KEY_PATH:key,LTM_WECHAT_VERSION:'2.0.0',LTM_WECHAT_RELEASE_DESCRIPTION:'synthetic initialization test'};
 return{base,root,env};
}
for(const phase of['import','constructor'])test(`CLI ${phase} failure never echoes signing text or dispatches an operation`,t=>{
 const f=fixture(t,phase),c=spawnSync(process.execPath,[join(f.root,'release/upload.mjs'),'upload'],{env:{...process.env,...f.env},encoding:'utf8',timeout:10_000});
 assert.equal(c.signal,null);assert.equal(c.status,1);assert.equal(c.stdout,'');assert.equal(readFileSync(join(f.base,'init-observed'),'utf8'),phase);
 assert.equal(existsSync(join(f.base,'dispatch-observed')),false);
 assert.equal(c.stderr.trim(),'RELEASE_PROVIDER_INITIALIZATION_FAILED');assert.equal(c.stderr.includes(material),false);assert.equal(c.stderr.includes(f.env.LTM_WECHAT_PRIVATE_KEY_PATH),false);
});
test('CLI preserves its known invalid-mode error without loading the SDK',t=>{
 const f=fixture(t,'import'),c=spawnSync(process.execPath,[join(f.root,'release/upload.mjs'),'invalid'],{env:{...process.env,...f.env},encoding:'utf8',timeout:10_000});
 assert.equal(c.signal,null);assert.equal(c.status,1);assert.equal(c.stdout,'');assert.equal(c.stderr.trim(),'RELEASE_MODE_INVALID');assert.equal(existsSync(join(f.base,'init-observed')),false);
});
test('CLI preserves its known AppID validation error before SDK initialization',t=>{
 const f=fixture(t,'import'),c=spawnSync(process.execPath,[join(f.root,'release/upload.mjs'),'upload'],{env:{...process.env,...f.env,LTM_WECHAT_APP_ID:'touristappid'},encoding:'utf8',timeout:10_000});
 assert.equal(c.signal,null);assert.equal(c.status,1);assert.equal(c.stdout,'');assert.equal(c.stderr.trim(),'PRODUCTION_APP_ID_REQUIRED');assert.equal(existsSync(join(f.base,'init-observed')),false);
});
