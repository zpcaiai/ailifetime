import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
function fixture(hold){
 let page,release,entered,held=false,actor={actorId:'self',tenantId:'tenant',accessToken:'synthetic-original-token',roles:['consumer']};
 const ready=new Promise(resolve=>entered=resolve),calls=[],installs=[],modals=[],app={globalData:{policy:{old:true}}};
 const snapshot=()=>({...actor}),session={get:()=>actor,requireSession:()=>{if(!actor)throw Error('AUTHENTICATION_REQUIRED');return actor;},
  set(value){actor=value;installs.push(value);},bindServerProjection(){},clear(){actor=null;},clearPrivateUrls(){}};
 let id=0,failed=false,bad=false;
 const api={idempotencyKey:p=>p+'-'+ ++id,async request(path,options){
  const stage=path.includes('/refresh')?'refresh':path.includes('/logout')?'logout':path==='/v1/session'?'verify':path.endsWith('/B80')?'support':'catalog';
  calls.push({stage,options});if(stage===hold&&!held){held=true;entered();await new Promise(resolve=>release=resolve);}
  if(failed)throw Error('NETWORK_TIMEOUT');
  if(stage==='refresh')return {session:{...snapshot(),...(bad?{tenantId:'wrong-tenant'}:{}),accessToken:'synthetic-refreshed-token'}};
  if(stage==='support')return {data:{batchId:'B80',recordId:'synthetic-ticket'}};
  return stage==='catalog'?{new:true}:{};
 }};
 runInNewContext(readFileSync(new URL('../miniprogram/pages/account/index.js',import.meta.url),'utf8'),{Page:value=>page=value,
  require:name=>name.endsWith('/api')?api:name.endsWith('/session')?session:name.endsWith('/policy')?{requireCapabilities(){}}:{},
  getApp:()=>app,wx:{showModal:value=>modals.push(value),navigateTo(){}},Error});
 page.setData=value=>Object.assign(page.data,value);page.onShow();
 return {page,ready,calls,installs,modals,app,release:()=>release(),actor:()=>actor,fail:()=>failed=true,bad:()=>bad=true,change(mode){
  if(mode==='hide'||mode==='hide-show'){page.onHide();if(mode==='hide-show')page.onShow();}
  else actor={...actor,accessToken:'synthetic-other-token',actorId:'other'};
 }};
}
for(const mode of ['hide','hide-show','account'])test(`account refresh cannot install or continue a stale ${mode} operation`,async()=>{
 for(const [index,stage] of ['refresh','verify','catalog'].entries()){
  const f=fixture(stage),pending=f.page.refresh();await f.ready;f.change(mode);f.release();await pending;
  assert.equal(f.calls.length,index+1);if(stage==='refresh')assert.equal(f.installs.length,0);
  if(mode==='account')assert.equal(f.actor().accessToken,'synthetic-other-token');
  else if(stage!=='refresh')assert.equal(f.actor(),null,'unverified/interrupted own candidate must be removed');
  assert.ok(!f.app.globalData.policy?.new);
 }
});
test('account successful refresh verifies projection and policy, duplicate taps do not rotate twice',async()=>{
 const f=fixture('refresh'),pending=f.page.refresh();await f.ready;await f.page.refresh();assert.equal(f.calls.length,1);f.release();await pending;
 assert.equal(f.installs.length,1);assert.equal(f.app.globalData.policy.new,true);assert.equal(f.page.data.actorId,'self');
});
test('account refresh rejects a response for another tenant before installing its token',async()=>{
 const f=fixture();f.bad();await f.page.refresh();assert.equal(f.installs.length,0);assert.equal(f.actor().tenantId,'tenant');assert.equal(f.page.data.error,'SESSION_REFRESH_SCOPE_CHANGED');
});
test('late logout cannot erase a replacement session and late support cannot show a private modal',async()=>{
 for(const stage of ['logout','support'])for(const mode of ['hide-show','account']){
  const f=fixture(stage),pending=f.page[stage]();await f.ready;f.change(mode);f.release();await pending;
  if(mode==='account')assert.equal(f.actor().accessToken,'synthetic-other-token');assert.equal(f.modals.length,0);
 }
});
test('support duplicate taps and uncertain retry use one stable ticket intent',async()=>{
 const f=fixture('support'),pending=f.page.support();await f.ready;await f.page.support();assert.equal(f.calls.length,1);
 f.fail();f.release();await pending;await f.page.support();assert.equal(f.calls.length,2);
 assert.equal(f.calls[0].options.headers['Idempotency-Key'],f.calls[1].options.headers['Idempotency-Key']);assert.equal(f.modals.length,0);
});
