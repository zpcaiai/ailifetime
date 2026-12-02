import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { LifeTimeMachineRuntime } from "./runtime.js";
import { assertQualityTrafficAllowed, QUALITY_CONTROLS, qualityTemplate } from "./quality-traffic.js";
import type { JsonObject } from "./types.js";

const selection = {styleId:"daily-white-v1",participantId:"user",oppositeSelf:{sourceGender:"male",targetGender:"female",hairstyleId:"bob-v1"},instruction:"approved instruction"};
const plan = (value: JsonObject = selection): JsonObject => ({participantIds:["user"],wardrobePolicy:{version:"opposite-self.v1",selections:[value]}});
test("opposite quality fingerprints bind direction, hair and garment, independently of participant identity", () => {
  const original = qualityTemplate(plan());
  assert.ok(original.startsWith("opposite-self:"));
  assert.equal(original,qualityTemplate(plan({...selection,participantId:"another",instruction:"same version, serialized separately"})));
  assert.notEqual(original,qualityTemplate(plan({...selection,styleId:"east-song-v1"})));
  assert.notEqual(original,qualityTemplate(plan({...selection,oppositeSelf:{...selection.oppositeSelf,hairstyleId:"side-part-v1"}})));
  assert.notEqual(original,qualityTemplate(plan({...selection,oppositeSelf:{...selection.oppositeSelf,sourceGender:"female",targetGender:"male"}})));
  assert.throws(() => qualityTemplate({wardrobePolicy:{selections:[selection]}}),/policy/);
  const legacy={wardrobePolicy:{version:"wardrobe-only.v1",selections:[{styleId:"daily-white-v1"}]}};
  assert.equal(qualityTemplate(legacy),"wardrobe:"+createHash("sha256").update(JSON.stringify(["daily-white-v1"])).digest("hex"));
});
test("real SQL stopped variant blocks only its exact hairstyle and direction", async () => {
  const runtime = new LifeTimeMachineRuntime({databasePath:":memory:",allowLegacyConsentPolicy:true});
  const actor={tenantId:"tenant",actorId:"worker",roles:["platform_admin" as const],purpose:"age_transformation",requestId:"variant-quality"};
  try {
    runtime.createRecord(actor,{collection:QUALITY_CONTROLS,id:"stop",ownerActorId:null,idempotencyKey:"stop",data:{state:"stopped",context:{provider:"generation-engine",templateId:qualityTemplate(plan()),subjectMode:"single",operation:"wardrobe"}}});
    await assert.rejects(assertQualityTrafficAllowed(runtime,actor,plan()),{code:"PROCESSING_RESTRICTED"});
    await assertQualityTrafficAllowed(runtime,actor,plan({...selection,oppositeSelf:{...selection.oppositeSelf,hairstyleId:"natural-short-v1"}}));
    await assertQualityTrafficAllowed(runtime,actor,{participantIds:["user"],wardrobePolicy:{selections:[{styleId:"daily-white-v1"}]}});
  } finally {runtime.close();}
});
