import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {runInNewContext} from 'node:vm';
const require=createRequire(new URL('../package.json',import.meta.url)),ts=require('typescript'),compiler=require('vue/compiler-sfc');
function fixture(hold){
 const descriptor=compiler.parse(readFileSync(new URL('../src/pages/index/index.vue',import.meta.url),'utf8')).descriptor;
 const raw=compiler.compileScript(descriptor,{id:'home-login-continuity'}).content;
 const tree=ts.createSourceFile('home.ts',raw,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
 const buildFlag=ts.transform(tree,[context=>{
  const visit=node=>ts.isPropertyAccessExpression(node)&&node.name.text==='VITE_SANDBOX_MODE'&&ts.isPropertyAccessExpression(node.expression)&&node.expression.name.text==='env'&&ts.isMetaProperty(node.expression.expression)
   ?ts.factory.createStringLiteral('false'):ts.visitEachChild(node,visit,context);
  return node=>ts.visitNode(node,visit);
 }]);
 const transformed=ts.transpileModule(ts.createPrinter().printFile(buildFlag.transformed[0]),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;buildFlag.dispose();
 const apiTree=ts.createSourceFile('api.ts',readFileSync(new URL('../src/services/api.ts',import.meta.url),'utf8'),ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
 const predicates=apiTree.statements.filter(n=>['setAccessToken','captureSessionContinuity'].includes(n.name?.text));
 const tokenContext={currentAccessToken:'synthetic-old-token',currentSessionGeneration:{},exports:{}};
 runInNewContext(ts.transpileModule(predicates.map(n=>n.getText(apiTree)).join('\n'),{compilerOptions:{module:ts.ModuleKind.CommonJS}}).outputText,tokenContext);
 const hooks={},calls=[],exports={},releases=[];let entered,held=false;
 const ready=new Promise(resolve=>entered=resolve);
 async function step(stage,value){calls.push(stage);if(stage===hold&&!held){held=true;entered();await new Promise(resolve=>releases.push(resolve));}return value;}
 const api={IS_SANDBOX_MODE:false,getCurrentPlatformChannel:()=> 'mp-xhs',captureSessionContinuity:()=>tokenContext.exports.captureSessionContinuity(),
  setAccessToken:value=>{tokenContext.exports.setAccessToken(value);calls.push(value===null?'clear':'install');},
  apiClient:{exchangeMiniProgramSession:()=>step('exchange',{access_token:'synthetic-candidate'}),createGuestSession:()=>step('guest')},
  BUILTIN_PORTRAIT_TEMPLATES:[],TIMECAPSULE_CATEGORIES:[],TIMECAPSULE_STYLES:[],TIMECAPSULE_TEMPLATES:[],WORLD_LANDMARK_50_TEMPLATES:[],WORLD_LANDMARK_REGIONS:[]};
 const ports={vue:{defineComponent:c=>c,ref:value=>({value}),computed:fn=>({get value(){return fn();}}),onMounted:f=>hooks.mount=f},
  '@dcloudio/uni-app':Object.fromEntries(['onShow','onHide','onUnload'].map(k=>[k,f=>hooks[k]=f])),
  '@ailifetime/contracts':{AI_SIMULATION_DISCLOSURE:'synthetic artistic disclosure'},'../../services/api':api,
  '../../utils/xhs-platform':{async exchangePlatformSession(exchange){await step('native');return exchange({platform:'mp-xhs',js_code:'synthetic-code'});}}};
 runInNewContext(transformed,{exports,Error,require:name=>{assert.ok(ports[name],name);return ports[name];}});
 const ui=exports.default.setup({},{expose(){}});hooks.onShow?.();
 return {ui,hooks,calls,ready,releases,token:()=>tokenContext.currentAccessToken,change:()=>tokenContext.exports.setAccessToken('synthetic-newer-token'),clear:()=>tokenContext.exports.setAccessToken(null)};
}
for(const stage of ['native','exchange'])for(const mode of ['hide','unload','hide-show','session'])test(`XHS home rejects ${stage} result after ${mode}`,async()=>{
 const f=fixture(stage),pending=f.ui.handleInitSession();await f.ready;
 if(mode==='session')f.change();else{f.hooks[mode==='unload'?'onUnload':'onHide']?.();if(mode==='hide-show')f.hooks.onShow?.();}
 f.releases[0]();await pending;assert.equal(f.calls.filter(s=>s==='install').length,0);
 if(stage==='native')assert.equal(f.calls.filter(s=>s==='exchange').length,0);
 if(mode==='session')assert.equal(f.token(),'synthetic-newer-token');
});
test('XHS home retains explicit foreground login and suppresses concurrent taps',async()=>{
 const f=fixture('native'),pending=f.ui.handleInitSession();await f.ready;await f.ui.handleInitSession();assert.equal(f.calls.filter(s=>s==='native').length,1);
 f.releases[0]();await pending;assert.equal(f.token(),'synthetic-candidate');assert.equal(f.ui.sessionStatus.value,'已登录');assert.equal(f.ui.sessionPending.value,false);
});
test('XHS home native login cannot revive after another session logs in and out',async()=>{
 const f=fixture('native'),pending=f.ui.handleInitSession();await f.ready;f.change();f.clear();f.releases[0]();await pending;
 assert.equal(f.calls.filter(s=>s==='exchange').length,0);assert.equal(f.token(),null);
});
