import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {runInNewContext} from 'node:vm';
const require=createRequire(new URL('../package.json',import.meta.url)),ts=require('typescript'),compiler=require('vue/compiler-sfc');
const descriptor=compiler.parse(readFileSync(new URL('../src/pages/profile/index.vue',import.meta.url),'utf8')).descriptor;
const code=ts.transpileModule(compiler.compileScript(descriptor,{id:'profile-operation-continuity'}).content,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
const apiTree=ts.createSourceFile('api.ts',readFileSync(new URL('../src/services/api.ts',import.meta.url),'utf8'),ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
const sessionCode=ts.transpileModule(apiTree.statements.filter(n=>['captureSessionContinuity','setAccessToken'].includes(n.name?.text)).map(n=>n.getText(apiTree)).join('\n'),{compilerOptions:{module:ts.ModuleKind.CommonJS}}).outputText;
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(hold,login=false){
 const hooks={},calls=[],releases=[],exports={};let entered,held=false,installs=0,gets=0;
 const identity={currentAccessToken:null,currentSessionGeneration:{},exports:{}};runInNewContext(sessionCode,identity);
 const ready=new Promise(resolve=>entered=resolve);
 async function step(stage,value){calls.push(stage);if((stage===hold&&!held)||(hold==='two-gets'&&stage==='get'&&releases.length<2)){held=true;entered();await new Promise(resolve=>releases.push(resolve));}return value;}
 const order=()=>({id:'order_1',state:'awaiting-payment',amount_minor:590+gets,currency:'CNY',xhs_custom_checkout:{bound:'synthetic-checkout'}});
 const api={IS_SANDBOX_MODE:false,getCurrentPlatformChannel:()=> 'mp-xhs',getLatestShareId:()=>'',getTrackedShare:()=>null,purgeEphemeralMediaCache(){},
  captureSessionContinuity:identity.exports.captureSessionContinuity,setAccessToken(value){installs++;identity.exports.setAccessToken(value);},apiClient:{async getOrder(){gets++;if(login&&gets===1)throw Error('MINI_PROGRAM_LOGIN_REQUIRED');return step('get',order());},
   exchangeMiniProgramSession:()=>step('exchange',{platform:'mp-xhs',access_token:'synthetic-new-session'})}};
 const ports={vue:{defineComponent:c=>c,ref:value=>({value})},'@dcloudio/uni-app':Object.fromEntries(['onLoad','onShow','onHide','onUnload'].map(k=>[k,f=>hooks[k]=f])),
  '../../services/api':api,'../../services/real-privacy-rights':{},'../../utils/xhs-platform':{isXhsOrderId:id=>id==='order_1',
   async exchangePlatformSession(exchange){await step('native');return exchange({platform:'mp-xhs',js_code:'synthetic-code'});},
   requestXhsCustomPayment:()=>step('cashier','returned')}};
 runInNewContext(code,{exports,Error,require:name=>{assert.ok(ports[name],name);return ports[name];},uni:{showToast(){}}});
 const ui=exports.default.setup({},{expose(){}});hooks.onShow();hooks.onLoad({order_id:'order_1'});
 return {ui,hooks,calls,ready,releases,installs:()=>installs,change:()=>{identity.exports.setAccessToken('synthetic-other-session');identity.exports.setAccessToken(null);}};
}
for(const stage of ['native','exchange','get']){
 test(`XHS order page refuses late ${stage} after hide or unload`,async()=>{
  for(const action of ['onHide','onUnload']){
   const f=fixture(stage,stage!=='get'),pending=f.ui.handleQueryOrder();await f.ready;f.hooks[action]();f.releases[0]();await pending;
   assert.equal(f.installs(),0);assert.equal(f.ui.currentOrder.value,null);assert.equal(f.ui.canPay.value,false);
   if(stage==='native')assert.equal(f.calls.filter(s=>s==='exchange').length,0);
   if(stage==='exchange')assert.equal(f.calls.filter(s=>s==='get').length,0);
  }
 });
}
test('XHS foreground query supersedes old callbacks without releasing the new busy state',async()=>{
 const f=fixture('two-gets'),pending=f.ui.handleQueryOrder();await f.ready;f.hooks.onHide();f.hooks.onShow();await tick();
 f.releases[0]();await pending;assert.equal(f.ui.orderBusy.value,true);assert.equal(f.ui.currentOrder.value,null);
 assert.equal(f.releases.length,2);f.releases[1]();await tick();assert.equal(f.ui.orderBusy.value,false);assert.equal(f.ui.currentOrder.value.amount_minor,592);
});
test('XHS active order query can authenticate once and display the authoritative order',async()=>{
 const f=fixture(undefined,true);await f.ui.handleQueryOrder();assert.equal(f.installs(),1);assert.equal(f.ui.currentOrder.value.id,'order_1');
 assert.equal(f.ui.currentOrder.value.xhs_custom_checkout,undefined);assert.equal(f.ui.canPay.value,true);assert.equal(f.ui.orderBusy.value,false);
});
test('XHS cashier return in a hidden page does not start a background order query or claim payment',async()=>{
 const f=fixture('cashier');await f.ui.handleQueryOrder();const before=f.calls.length,pending=f.ui.handlePayOrder();await f.ready;
 f.hooks.onHide();f.releases[0]();await pending;assert.equal(f.calls.length,before+2);assert.equal(f.ui.currentOrder.value,null);assert.equal(f.ui.canPay.value,false);
});
test('XHS order login cannot install or exchange after an intervening login and logout',async()=>{
 for(const stage of ['native','exchange']){const f=fixture(stage,true),pending=f.ui.handleQueryOrder();await f.ready;f.change();f.releases[0]();await pending;
  assert.equal(f.installs(),0);assert.equal(f.ui.currentOrder.value,null);if(stage==='native')assert.equal(f.calls.filter(s=>s==='exchange').length,0);
 }
});
