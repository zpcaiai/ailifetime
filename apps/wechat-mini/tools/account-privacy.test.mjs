import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
function pageFixture(){
 let page,confirm=true,fail=true,current={actorId:'self',tenantId:'tenant',accessToken:'synthetic-private-session'},release,entered;
 const calls=[],row={requestId:'native-account-request-0001',requestType:'withdraw',status:'propagation_pending',dueAt:'2026-12-05',
  progress:{total:8,succeeded:0,pending:8,blocked:0,failed:0},review:{approvals:0,denials:0}};
 const session={get:()=>current,clearPrivateUrls(){},requireSession:()=>{if(!current)throw new Error('AUTHENTICATION_REQUIRED');return current;}};
 const rights={async submit(input){calls.push(input);if(fail)throw new Error('NETWORK_TIMEOUT');return row;},async list(){if(entered){entered();await new Promise(r=>{release=r;});}return[row];}};
 runInNewContext(readFileSync(new URL('../miniprogram/pages/account/index.js',import.meta.url),'utf8'),{
  Page:p=>{page=p;},require:p=>({'../../services/api':{idempotencyKey:()=>row.requestId},'../../services/session':session,'../../services/policy':{},'../../services/rights':rights}[p]),
  wx:{showModal:input=>input.success({confirm})},Error});
 page.setData=values=>Object.assign(page.data,values);current.roles=['consumer'];page.onShow();
 return{page,calls,set confirm(v){confirm=v;},set fail(v){fail=v;},set current(v){current=v;},
  async pending(scenario){const ready=new Promise(r=>{entered=r;});const p=page.queryPrivacy();await ready;
   if(scenario==='hide')page.onHide();else current={...current,accessToken:'other-synthetic-session'};
   release();await p;entered=null;}};
}
test('account privacy controls are reachable and use confirmed self, stable replay and truthful pending text',async()=>{
 const f=pageFixture();const wxml=readFileSync(new URL('../miniprogram/pages/account/index.wxml',import.meta.url),'utf8');
 for(const method of ['withdrawPrivacy','deletePrivacy','queryPrivacy']){assert.equal(typeof f.page[method],'function');assert.ok(wxml.includes('bindtap="'+method+'"'));}
 f.confirm=false;await f.page.withdrawPrivacy();assert.equal(f.calls.length,0);
 f.confirm=true;await f.page.withdrawPrivacy();assert.equal(f.calls.length,1);
 await f.page.deletePrivacy();assert.equal(f.calls.length,1);
 f.fail=false;await f.page.withdrawPrivacy();assert.equal(f.calls.length,2);
 assert.deepEqual(f.calls[0],f.calls[1]);assert.equal(f.calls[0].participantId,'self');assert.equal(f.calls[0].requestedProcessingPurpose,'all');
 assert.equal(f.page.data.privacyCases[0].status,'propagation_pending');assert.match(f.page.data.privacyMessage,/尚未完成/);
 await f.page.queryPrivacy();assert.equal(f.page.data.privacyCases.length,1);
});
test('account ignores hidden and switched-session replies and never writes on resume',async()=>{
 const f=pageFixture();f.fail=false;await f.page.withdrawPrivacy();
 await f.pending('hide');assert.equal(f.page.data.privacyCases.length,0);
 f.page.onShow();await f.pending('session');assert.equal(f.page.data.privacyCases.length,0);
 f.page.onUnload();assert.equal(f.page.data.privacyCases.length,0);assert.equal(f.calls.length,1);
});
test('failed logout clears old receipts and preserves visible privacy access for the still-authenticated owner',async()=>{
 const f=pageFixture();f.fail=false;await f.page.withdrawPrivacy();assert.equal(f.page.data.privacyCases.length,1);
 await f.page.logout();assert.equal(f.page.data.privacyCases.length,0);
 await f.page.withdrawPrivacy();assert.equal(f.calls.length,2);
});
