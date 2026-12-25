import {createHash} from "node:crypto";
import {canonicalJson} from "./canonical.js";
import {DomainError} from "./errors.js";
import type {ActorContext,JsonObject,LifeTimeMachineRuntimePort,RecordEnvelope} from "./types.js";
export const QUALITY_CONTROLS="media.quality-controls",QUALITY_REVIEWS="media.quality-reviews",QUALITY_INDEX="media.quality-sample-index",QUALITY_SAMPLES="media.qsample.",B15_QUALITY_TRAFFIC_CONTROLS="media.quality-b15-traffic-controls";
export const qualityDigest=(v:unknown)=>createHash("sha256").update(canonicalJson(v)).digest("hex");
export const qualityReviewId=(id:string)=>"review-"+qualityDigest(id);
export const qualityControlId=(policy:JsonObject)=>"quality-control-"+qualityDigest({context:policy.context,modelVersion:policy.modelVersion,modelSha256:policy.modelSha256});
export function qualityMeasurementFingerprint(report:RecordEnvelope):string {
 return qualityDigest({participants:report.participantIds,modelVersion:report.data.modelVersion,scores:report.data.scores,thresholds:report.data.thresholds,artifactBinding:report.data.artifactBinding,photoScoreEvidence:report.data.photoScoreEvidence,participantAssessments:report.data.participantAssessments??null});
}
export function qualityTemplate(plan:JsonObject):string {
 if(plan.wardrobePolicy!==undefined){
  const policy=plan.wardrobePolicy as JsonObject,selections=policy.selections;
  if(!Array.isArray(selections)||selections.length<1)throw new DomainError("VALIDATION_FAILED","wardrobe quality selection is missing");
  if(selections.some(s=>(s as JsonObject).oppositeSelf!==undefined)){
   if(policy.version!=="opposite-self.v1"||selections.length!==1)throw new DomainError("VALIDATION_FAILED","opposite self quality policy is invalid");
   return "opposite-self:"+qualityDigest({version:policy.version,selections:selections.map(s=>{const v=s as JsonObject;return {styleId:v.styleId,oppositeSelf:v.oppositeSelf};})});
  }
  return "wardrobe:"+createHash("sha256").update(JSON.stringify(selections.map(s=>(s as JsonObject).styleId))).digest("hex");
 }
 if(typeof plan.templateId!=="string")throw new DomainError("VALIDATION_FAILED","quality template is missing");
 return plan.templateId;
}
export async function listQualityRecords(runtime:LifeTimeMachineRuntimePort,actor:ActorContext,collection:string):Promise<RecordEnvelope[]> {
 const rows:RecordEnvelope[]=[];let cursor:string|undefined;
 for(let page=0;page<6;page++){
  const next=await runtime.listRecords(actor,{collection,limit:200,...(cursor?{cursor}:{})});rows.push(...next);
  if(rows.length>1000)throw new DomainError("DEPENDENCY_UNAVAILABLE","quality history exceeds bounded page limit");
  if(next.length<200)return rows;
  cursor=next.at(-1)!.id;
 }
 throw new DomainError("DEPENDENCY_UNAVAILABLE","quality history cannot be truncated");
}
/** The persisted latch is checked before a provider side effect; no in-memory fallback. */
export async function assertQualityTrafficAllowed(runtime:LifeTimeMachineRuntimePort,actor:ActorContext,plan:JsonObject):Promise<void> {
 const template=qualityTemplate(plan),people=plan.participantIds;
 if(!Array.isArray(people)||people.length<1||people.length>8)throw new DomainError("VALIDATION_FAILED","quality traffic participant plan is invalid");
 const explicitProvider=typeof plan.provider==="string"&&plan.provider.trim()!==""?plan.provider:undefined;
 const coreProvider=explicitProvider??"generation-engine";
 const modelVersion=typeof plan.modelVersion==="string"&&plan.modelVersion.trim()!==""?plan.modelVersion:undefined;
 const ageActor:ActorContext=actor.purpose==="quality_assurance"?{...actor,purpose:"age_transformation"}:actor;
 for(const record of await listQualityRecords(runtime,ageActor,QUALITY_CONTROLS)){
  const context=record.data.context as JsonObject|undefined;
  if(!context||context.provider!==coreProvider||context.templateId!==template||context.subjectMode!==(people.length===2?"couple":people.length===1?"single":"multi")||context.operation!==(plan.wardrobePolicy?"wardrobe":"age"))continue;
  if(modelVersion!==undefined&&typeof record.data.modelVersion==="string"&&record.data.modelVersion!==modelVersion)continue;
  if(record.data.state==="stopped")throw new DomainError("PROCESSING_RESTRICTED","quality regression stopped this model/template traffic");
  if(record.data.state!=="active")throw new DomainError("DEPENDENCY_UNAVAILABLE","unknown quality traffic state");
 }
 const qaActor:ActorContext={...actor,purpose:"quality_assurance"};
 const b15SubjectMode=people.length===1?"single":"multi";
 for(const record of await listQualityRecords(runtime,qaActor,B15_QUALITY_TRAFFIC_CONTROLS)){
  const d=record.data;
  if(d.templateId!==template)continue;
  if(explicitProvider!==undefined&&typeof d.provider==="string"&&d.provider!==explicitProvider)continue;
  if(typeof d.subjectMode==="string"&&d.subjectMode!==b15SubjectMode)continue;
  if(modelVersion!==undefined&&typeof d.modelVersion==="string"&&d.modelVersion!==modelVersion)continue;
  if(d.state==="stopped")throw new DomainError("PROCESSING_RESTRICTED","quality regression stopped this model/template traffic");
  if(d.state!=="active")throw new DomainError("DEPENDENCY_UNAVAILABLE","unknown quality traffic state");
 }
}
