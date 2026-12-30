import {test} from "node:test";
import assert from "node:assert/strict";
import {drive,plan} from "../skills/spring-film-orchestrator/scripts/plan.mjs";
function fixture(){
  const records=new Map(), calls=[];
  let reserved=0;
  const ctx={tenant:"test",actor:"adult",job:"job",photo:"synthetic",consent:"v1",modelRevision:"fake",approvedPlan:plan().planDigest,capMinor:20};
  const store={
    async claim(ctx,key,cost){
      if(records.has(key))return records.get(key);
      if(reserved+cost>ctx.capMinor)throw Error("BUDGET");
      reserved+=cost;records.set(key,{state:"pending"});return {state:"new"};
    },
    async complete(ctx,key,asset){records.set(key,{state:"complete",asset});},
    async hold(ctx,key){records.set(key,{state:"unknown"});}
  };
  const gate={authorized:async()=>true,accept:async()=>true};
  const adapter={quote:async()=>1,async generate({task,refs}){calls.push({id:task.id,refs});return "asset-"+task.id;}};
  return {ctx,store,adapter,gate,calls};
}
test("layout, references, frame budget and 2 optional tails",()=>{
  assert.equal(plan().tasks.length,20);
  assert.equal(plan("portrait",false).tasks.length,18);
  assert.notEqual(plan().planDigest,plan("portrait").planDigest);
  assert.deepEqual(plan().tasks.slice(-7).map(t=>t.seconds),[4,4,4,4,4,4,6]);
  assert.deepEqual(plan().tasks.filter(t=>t.depends.includes("photo")).map(t=>t.id),["A"]);
  assert.deepEqual(plan().tasks.at(-1).depends,["F7","T7"]);
});
test("approved output order and replay",async()=>{
  const f=fixture(); const a=await drive(f);
  assert.deepEqual(a.clips,[1,2,3,4,5,6,7].map(i=>"asset-V"+i));
  assert.deepEqual(await drive(f),a);assert.equal(f.calls.length,20);
});
test("denied or revised plan cannot submit",async()=>{
  const f=fixture();await assert.rejects(drive({...f,layout:"portrait"}),/AUTHORITY/);
  f.gate.authorized=async()=>false;await assert.rejects(drive(f),/AUTHORITY/);assert.equal(f.calls.length,0);
});
test("prepaid cap enforced before next task",async()=>{
  const f=fixture();f.ctx.capMinor=4;
  await assert.rejects(drive(f),/BUDGET/);assert.equal(f.calls.length,4);
});
test("ambiguous image submission is never blindly repeated",async()=>{
  const f=fixture();let n=0;f.adapter.generate=async()=>{n++;throw Error("network")};
  await assert.rejects(drive(f),/network/);await assert.rejects(drive(f),/RECONCILE_FIRST/);assert.equal(n,1);
});
test("review pause can resume without recharging",async()=>{
  const f=fixture();f.gate.accept=async(c,t)=>t.id!=="C";
  await assert.rejects(drive(f),/REVIEW_C/);assert.equal(f.calls.length,3);
  f.gate.accept=async()=>true;await drive(f);assert.equal(f.calls.length,20);
});
test("concurrent duplicate blocked",async()=>{
  const f=fixture(); const runs=await Promise.allSettled([drive(f),drive(f)]);
  assert.equal(runs.filter(r=>r.status==="fulfilled").length,1);assert.equal(f.calls.length,20);
});
test("withdrawal at result time prevents delivery",async()=>{
  const f=fixture();f.gate.authorized=async()=>f.calls.length<1;
  await assert.rejects(drive(f),/OUTPUT_HELD/);assert.equal(f.calls.length,1);
});
