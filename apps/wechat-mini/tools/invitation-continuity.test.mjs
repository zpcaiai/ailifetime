import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
function fixture(){
 let page,release,entered,held=false,id=0,actor={actorId:'partner',tenantId:'tenant',accessToken:'synthetic-token'};const calls=[],decisions=[],ready=new Promise(resolve=>entered=resolve);
 const api={idempotencyKey:()=> 'synthetic-consent-'+ ++id,async requestForPurpose(...args){calls.push(args);if(!held){held=true;entered();await new Promise(resolve=>release=resolve);}}};
 runInNewContext(readFileSync(new URL('../miniprogram/pages/privacy/index.js',import.meta.url),'utf8'),{Page:p=>page=p,Error,getApp:()=>({globalData:{}}),
  require:name=>name.endsWith('/api')?api:name.endsWith('/session')?{get:()=>actor}:name.endsWith('/privacy')?{decide:choice=>decisions.push(choice)}:{version:'synthetic-policy'},wx:{navigateTo(){},navigateBack(){}}});
 page.setData=value=>Object.assign(page.data,value);page.onLoad({assetId:'source',participantId:'partner'});
 return {page,calls,decisions,ready,release:()=>release(),change(mode){
  if(['hide','hide-show','unload'].includes(mode)){page[mode==='unload'?'onUnload':'onHide']?.();if(mode==='hide-show')page.onShow?.();}
  else if(mode==='scope')page.onLoad({assetId:'another-source',participantId:'partner'});
  else actor=mode==='logout'?null:{...actor,[mode]:'other'};
 }};
}
for(const mode of ['hide','hide-show','unload','actorId','tenantId','accessToken','logout','scope'])test(`invitation refuses stale ${mode} authorization results`,async()=>{
 const f=fixture(),pending=f.page.agree();await f.ready;f.change(mode);f.release();await pending;assert.equal(f.page.data.agreed,false);assert.equal(f.page.data.busy,false);assert.equal(f.decisions.length,0);
});
test('same-recipient foreground retry keeps the original consent command and admits no concurrent tap',async()=>{
 const f=fixture(),pending=f.page.agree();await f.ready;await f.page.agree();assert.equal(f.calls.length,1);
 f.page.onHide?.();f.page.onShow?.();f.release();await pending;await f.page.agree();
 assert.equal(f.calls.length,2);assert.equal(f.calls[0][2].headers['Idempotency-Key'],f.calls[1][2].headers['Idempotency-Key']);assert.equal(f.page.data.agreed,true);
});
