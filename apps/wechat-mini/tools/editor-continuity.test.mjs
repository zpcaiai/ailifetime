import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const stages=['consent','intake','draft','quote','execute'];
function fixture(hold) {
 let page,sequence=0,release,entered,held=false;
 let actor={actorId:'self',tenantId:'tenant',accessToken:'synthetic-owner-token',roles:['consumer']};
 const ready=new Promise(resolve=>entered=resolve),calls=[],redirects=[];
 async function step(stage,result){calls.push({stage,token:actor?.accessToken});if(stage===hold&&!held){held=true;entered();await new Promise(resolve=>release=resolve);}return result;}
 const session={get:()=>actor,requireSession:()=>{if(!actor)throw Error('AUTHENTICATION_REQUIRED');return actor;}};
 const ports={
  '../../services/api':{idempotencyKey:p=>p+'-'+ ++sequence,async requestForPurpose(path,purpose,options){
   assert.equal(purpose,'age_transformation');
   const stage=path==='/v1/commands'?'consent':path.endsWith('/B07')?'intake':'draft';
   return step(stage,{data:stage==='intake'?{state:'persisted'}:{}});
  }},
  '../../services/session':session,'../../services/policy':{requireCapabilities(){}},'../../policies/age-transformation':{version:'synthetic-policy'},
  '../../services/photo-purchases':{PRICES:{'lifespan-21':4990,'selected-age':590},money:n=>String(n),
   album:()=>({sku:'lifespan-21',count:21,quality:'hd',size:2048,amountMinor:4990}),errorText:e=>e.message,
   create:()=>step('quote',{purchaseId:'synthetic-order'}),get:()=>step('quote',{purchaseId:'synthetic-order'}),
   execute:(_quote,options)=>step('execute',{commandId:'synthetic-command'}).then(value=>{calls.at(-1).current=options.isCurrent();return value;})},
 };
 runInNewContext(readFileSync(new URL('../miniprogram/pages/editor/index.js',import.meta.url),'utf8'),{
  Page:value=>page=value,require:name=>{assert.ok(ports[name],name);return ports[name];},Error,
  wx:{navigateTo(){},redirectTo:input=>redirects.push(input)},
 });
 page.setData=value=>Object.assign(page.data,value);page.onLoad({assetId:'private-source'});
 page.setData({currentAge:'35',consentAccepted:true});
 return {page,calls,redirects,ready,release:()=>release(),change(mode){
  if(mode==='hide'||mode==='hide-show'){page.onHide();if(mode==='hide-show')page.onShow();}
  else if(mode==='consent')page.consentChanged({detail:{value:[]}});
  else actor=mode==='logout'?null:{...actor,[mode]:mode==='accessToken'?'synthetic-replacement-token':'other'};
 }};
}

for(const mode of ['hide','hide-show','actorId','tenantId','accessToken','logout','consent']) {
 test(`editor stops the original generation operation after ${mode} at each await`,async()=>{
  for(const [index,stage] of stages.entries()){
   const f=fixture(stage),pending=f.page.generate();await f.ready;f.change(mode);f.release();await pending;
   assert.equal(f.calls.length,index+1,stage+': next step must not run');
   assert.equal(f.redirects.length,0,stage+': stale completion must not navigate');
   if(stage==='execute')assert.equal(f.calls.at(-1).current,false);
   assert.equal(f.page.data.busy,false);
  }
 });
}
test('editor never reuses a loaded private asset after an account or token change',async()=>{
 for(const mode of ['actorId','tenantId','accessToken','logout']){
  const f=fixture();f.change(mode);await f.page.generate();assert.equal(f.calls.length,0);assert.equal(f.redirects.length,0);
  assert.equal(f.page.data.assetId,'');assert.equal(f.page.data.consentAccepted,false);
 }
});
test('editor cannot share an invitation containing the previous account private asset',()=>{
 const f=fixture();f.page.setData({subjectMode:'couple',partnerParticipantId:'partner'});f.change('actorId');
 assert.equal(f.page.onShareAppMessage().path,'/pages/home/index');assert.equal(f.page.data.assetId,'');
});
test('editor retains an observed quote for same-owner foreground recovery and reuses its original keys',async()=>{
 const f=fixture('quote'),pending=f.page.generate();await f.ready;const original=f.page.submission;
 f.page.onHide();f.release();await pending;assert.equal(f.redirects.length,0);assert.equal(original.purchaseId,'synthetic-order');
 f.page.onShow();await f.page.generate();assert.equal(f.page.submission,original);assert.equal(f.redirects.length,1);
});
