import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
function fixture(){
 let page,release,entered,hold=true,held=false,actor={actorId:'self',tenantId:'tenant',accessToken:'synthetic-token'};
 const calls=[],ready=new Promise(resolve=>entered=resolve),offer={offerId:'synthetic-private-offer'};
 async function step(method,options,value){calls.push({method,options});if(hold&&!held){held=true;entered();await new Promise(resolve=>release=resolve);}return value;}
 const messaging={loadSubscriptionOffer:options=>step('loadOffer',options,offer),requestSubscriptions:(_offer,options)=>step('subscribe',options,{state:'server_recorded'}),openCustomerService:options=>step('customerService',options,{ticketId:'synthetic-ticket'})};
 runInNewContext(readFileSync(new URL('../miniprogram/pages/service/index.js',import.meta.url),'utf8'),{Page:p=>page=p,Error,
  require:name=>name.endsWith('/messaging')?messaging:{get:()=>actor},wx:{navigateTo(){}}});
 page.setData=value=>Object.assign(page.data,value);page.onShow();
 return {page,calls,ready,offer,release:()=>release(),unhold:()=>hold=false,change(mode){
  if(['hide','hide-show','unload'].includes(mode)){page[mode==='unload'?'onUnload':'onHide']?.();if(mode==='hide-show')page.onShow();}
  else actor=mode==='logout'?null:{...actor,[mode]:'other'};
 }};
}
for(const mode of ['hide','hide-show','unload','actorId','tenantId','accessToken','logout'])test(`service page discards private ${mode} callbacks`,async()=>{
 for(const action of ['loadOffer','subscribe','customerService']){
  const f=fixture();f.page.setData({offer:f.offer});const pending=f.page[action]();await f.ready;f.change(mode);f.release();await pending;
  assert.equal(typeof f.calls[0].options?.isCurrent,'function');assert.equal(f.calls[0].options.isCurrent(),false);
  assert.equal(f.page.data.offer,null);assert.equal(f.page.data.stateText,'');assert.equal(f.page.data.busy,false);
 }
});
test('service page serializes operations and retains the same-owner offer, subscription and chat flow',async()=>{
 const f=fixture(),pending=f.page.loadOffer();await f.ready;await f.page.loadOffer();const count=f.calls.length;f.release();await pending;assert.equal(count,1);
 f.unhold();assert.equal(f.page.data.offer.offerId,f.offer.offerId);await f.page.subscribe();assert.match(f.page.data.stateText,/服务端记录/);
 await f.page.customerService();assert.match(f.page.data.stateText,/synthetic-ticket/);assert.equal(f.page.data.busy,false);
});
