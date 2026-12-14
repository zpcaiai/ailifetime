import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
const view=()=>({commandId:'root',commandState:'succeeded',state:'ready',readyCount:1,expectedCount:1,reconciliationState:'clear',nodes:[{targetAge:30,status:'ready',downloadPath:'/v1/timelines/root/nodes/30/image',asset:{sha256:'a'.repeat(64)}}]});
function fixture(hold){
 let page,release,entered,held=false,actor={actorId:'self',tenantId:'tenant',accessToken:'synthetic-owner-token'};
 const ready=new Promise(resolve=>entered=resolve),calls=[],timers=new Map();let sequence=0;
 async function step(stage,value){calls.push(stage);if(stage===hold&&!held){held=true;entered();await new Promise(resolve=>release=resolve);}return value;}
 const session={requireSession(){if(!actor)throw Error('AUTHENTICATION_REQUIRED');return actor;}};
 const api={requestForPurpose:()=>step('request',{data:view()})};
 const media={save:()=>step('save'),openAlbumSettings:()=>step('settings',true)};
 runInNewContext(readFileSync(new URL('../miniprogram/pages/job/index.js',import.meta.url),'utf8'),{
  Page:value=>page=value,require:name=>name.endsWith('/api')?api:name.endsWith('/session')?session:media,
  setTimeout:fn=>{timers.set(++sequence,fn);return sequence;},clearTimeout:id=>timers.delete(id),Error,wx:{switchTab(){}},
 });
 page.setData=value=>Object.assign(page.data,value);page.setData({commandId:'root'});
 return {page,calls,timers,ready,release:()=>release(),switch(mode){actor=mode==='logout'?null:{...actor,[mode]:'other'};}};
}
for(const mode of ['actorId','tenantId','accessToken','logout']){
 test(`job clears old results and schedules no retry after ${mode} during refresh`,async()=>{
  const f=fixture('request'),pending=f.page.refresh();await f.ready;f.switch(mode);f.release();await pending;
  assert.equal(f.page.data.readyCount,0);assert.equal(f.page.data.canOpenLibrary,false);assert.equal(f.page.data.refreshing,false);
  assert.equal(f.timers.size,0);await f.page.refresh();assert.equal(f.calls.length,1);
 });
 test(`job never attributes a late native album callback or settings to ${mode}`,async()=>{
  for(const stage of ['save','settings']){
   const f=fixture(stage),pending=stage==='save'?f.page.saveAll():f.page.albumSettings();await f.ready;
   f.switch(mode);f.release();await pending;
   assert.equal(f.page.data.savedCount,0);assert.equal(f.page.data.saveTotal,0);assert.equal(f.page.data.albumPermissionDenied,false);
   assert.equal(f.timers.size,0);assert.equal(f.page.data.saving,false);
  }
 });
}
test('job hides private progress immediately and a foreground return cannot revive old refreshes',async()=>{
 const f=fixture('request');f.page.setData({readyCount:21,canOpenLibrary:true,savedCount:5,saveTotal:21,saveMessage:'private progress'});
 const pending=f.page.refresh();await f.ready;f.page.onHide();
 assert.equal(f.page.data.readyCount,0);assert.equal(f.page.data.savedCount,0);assert.equal(f.page.data.saveTotal,0);assert.equal(f.page.data.saveMessage,'');
 f.switch('actorId');f.page.onShow();f.release();await pending;
 assert.equal(f.calls.length,1);assert.equal(f.page.data.canOpenLibrary,false);assert.equal(f.timers.size,0);
});
test('job checks its original owner before a fresh action and retains same-owner refresh and save',async()=>{
 const f=fixture();await f.page.refresh();assert.equal(f.page.data.readyCount,1);await f.page.saveAll();assert.equal(f.page.data.savedCount,1);
 f.switch('actorId');await f.page.refresh();assert.equal(f.calls.filter(s=>s==='request').length,2);assert.equal(f.page.data.readyCount,0);
});
test('same-owner background return retains an already successful native save without repeating its side effect',async()=>{
 const f=fixture('save'),pending=f.page.saveAll();await f.ready;f.page.onHide();f.page.onShow();f.release();await pending;
 assert.equal(f.page.data.savedCount,0);await f.page.saveAll();assert.equal(f.calls.filter(s=>s==='save').length,1);assert.equal(f.page.data.savedCount,1);
});
