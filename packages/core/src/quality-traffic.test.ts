import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync,rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {LifeTimeMachineRuntime} from "./runtime.js";
import {assertQualityTrafficAllowed,B15_QUALITY_TRAFFIC_CONTROLS,QUALITY_CONTROLS,qualityTemplate} from "./quality-traffic.js";
test("SQL persisted quality latch survives restart and isolates template, operation and tenant",async()=>{
 const dir=mkdtempSync(join(tmpdir(),"quality-traffic-")),options={databasePath:join(dir,"state.sqlite"),allowLegacyConsentPolicy:true};
 let runtime=new LifeTimeMachineRuntime(options);
 const actor={tenantId:"tenant",actorId:"worker",roles:["platform_admin" as const],purpose:"age_transformation",requestId:"quality"};
 const qaActor={...actor,purpose:"quality_assurance"};
 const plan={templateId:"template",participantIds:["user"]};
 try{
  await assertQualityTrafficAllowed(runtime,actor,plan);
  runtime.createRecord(actor,{collection:QUALITY_CONTROLS,id:"control",ownerActorId:null,idempotencyKey:"control",data:{state:"stopped",context:{provider:"generation-engine",templateId:"template",subjectMode:"single",operation:"age"}}});
  await assert.rejects(assertQualityTrafficAllowed(runtime,actor,plan),{code:"PROCESSING_RESTRICTED"});
  await assertQualityTrafficAllowed(runtime,actor,{...plan,templateId:"other"});await assertQualityTrafficAllowed(runtime,{...actor,tenantId:"other"},plan);
  runtime.close();runtime=new LifeTimeMachineRuntime(options);await assert.rejects(assertQualityTrafficAllowed(runtime,actor,plan),{code:"PROCESSING_RESTRICTED"});
  const old=runtime.getRecord(actor,QUALITY_CONTROLS,"control");runtime.updateRecord(actor,{collection:QUALITY_CONTROLS,id:"control",expectedVersion:old.version,idempotencyKey:"unknown",data:{...old.data,state:"unknown"}});
  await assert.rejects(assertQualityTrafficAllowed(runtime,actor,plan),{code:"DEPENDENCY_UNAVAILABLE"});
  runtime.updateRecord(actor,{collection:QUALITY_CONTROLS,id:"control",expectedVersion:old.version+1,idempotencyKey:"resume",data:{...old.data,state:"active"}});
  await assertQualityTrafficAllowed(runtime,actor,plan);
  // B15 stratified regression stop stored under quality_assurance purpose blocks provider-neutral B14 plans AND explicit matching provider plans while allowing explicit alternate providers
  const b15Single=runtime.createRecord(qaActor,{collection:B15_QUALITY_TRAFFIC_CONTROLS,id:"b15-single",processingPurpose:"quality_assurance",ownerActorId:null,idempotencyKey:"b15-single",data:{state:"stopped",provider:"provider-primary",templateId:"template",subjectMode:"single",modelVersion:"scorer-v2"}}).value;
  await assert.rejects(assertQualityTrafficAllowed(runtime,actor,plan),{code:"PROCESSING_RESTRICTED"});
  await assertQualityTrafficAllowed(runtime,actor,{...plan,provider:"provider-backup-a"});
  await assertQualityTrafficAllowed(runtime,actor,{...plan,participantIds:["u1","u2","u3"]});
  runtime.createRecord(qaActor,{collection:B15_QUALITY_TRAFFIC_CONTROLS,id:"b15-multi",processingPurpose:"quality_assurance",ownerActorId:null,idempotencyKey:"b15-multi",data:{state:"stopped",provider:"generation-engine",templateId:"template",subjectMode:"multi",modelVersion:"scorer-v2"}});
  await assert.rejects(assertQualityTrafficAllowed(runtime,actor,{...plan,participantIds:["u1","u2","u3"]}),{code:"PROCESSING_RESTRICTED"});
  runtime.updateRecord(qaActor,{collection:B15_QUALITY_TRAFFIC_CONTROLS,id:"b15-single",expectedVersion:b15Single.version,idempotencyKey:"b15-resume",data:{...b15Single.data,state:"active"}});
  await assertQualityTrafficAllowed(runtime,actor,plan);
  assert.notEqual(qualityTemplate({wardrobePolicy:{selections:[{styleId:"a"}]}}),qualityTemplate({wardrobePolicy:{selections:[{styleId:"b"}]}}));
 }finally{runtime.close();rmSync(dir,{recursive:true,force:true});}
});
