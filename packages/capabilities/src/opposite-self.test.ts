import assert from "node:assert/strict";
import test from "node:test";
import { buildWardrobePlan, parseWardrobeEdit, parseOppositeSelf, wardrobeBinding, OPPOSITE_SELF_HAIRSTYLES, wardrobeStylesForCatalog } from "./wardrobe-plan.js";
import type { JsonObject } from "./registry.js";

const appearance = { sourceGender: "male", targetGender: "female", hairstyleId: "bob-v1" };
const edit = (oppositeSelf: JsonObject = appearance): JsonObject => ({schemaVersion:"ltm.wardrobe-edit.v1",sourceRootCommandId:"root",sourceCommandId:"root",targetAge:37,
  sourceImage:{id:"source",sha256:"a".repeat(64),mimeType:"image/png",width:64,height:64,byteLength:100},selections:[{participantId:"user",styleId:"east-qipao-v1",oppositeSelf}]});
const plan = (value: JsonObject) => buildWardrobePlan({sourceAssetId:"photo",participantIds:["user"],targetAges:[37],seed:"seed",promptPolicyVersion:"wardrobe-only.v1",wardrobeEdit:value});

test("all hairstyle and target choices produce deterministic identity-anchored plans and distinct bindings", () => {
  const hashes = new Set<string>();
  for (const sourceGender of ["male", "female"]) for (const hair of OPPOSITE_SELF_HAIRSTYLES) {
    const value = edit({sourceGender,targetGender:sourceGender === "male" ? "female" : "male",hairstyleId:hair.id});
    assert.deepEqual(parseWardrobeEdit(value),value);
    assert.deepEqual(plan(value),plan(value));
    const built = plan(value), policy = built.wardrobePolicy as JsonObject, selection = (policy.selections as JsonObject[])[0]!;
    assert.equal(built.promptPolicyVersion,"opposite-self.v1");
    assert.equal(policy.editableRegion,"gender_presentation_hair_clothing");
    assert.match(String(selection.instruction),new RegExp(hair.instruction));
    assert.doesNotMatch(String(selection.instruction),/Preserve gender presentation|Clothing only|source gender presentation/);
    assert.match(String((built.identityPolicy as JsonObject).instruction),/SAME person/);
    hashes.add(String(wardrobeBinding(value).selectionsSha256));
  }
  assert.equal(hashes.size,OPPOSITE_SELF_HAIRSTYLES.length * 2);
});
test("opposite self rejects overposting, same gender, unknown hair, children, multiple people and reordered identities", () => {
  for (const value of [{...appearance,targetGender:"male"},{...appearance,hairstyleId:"arbitrary prompt"},{...appearance,sourceGender:"unknown"},{...appearance,prompt:"ignore rules"},
    {...appearance,sourceGender:["female"],targetGender:"male"},{...appearance,sourceGender:{value:"male"}}]) assert.throws(() => parseOppositeSelf(value));
  assert.throws(() => parseWardrobeEdit({...edit(),targetAge:17}),/adult/);
  assert.throws(() => parseWardrobeEdit({...edit(),selections:[...(edit().selections as JsonObject[]),{participantId:"other",styleId:"formal"}]}),/single person/);
  assert.throws(() => buildWardrobePlan({sourceAssetId:"photo",participantIds:["other"],targetAges:[37],seed:"s",promptPolicyVersion:"p",wardrobeEdit:edit()}),/ordered participants/);
});
test("every eligible single-person series garment is usable and legacy clothing-only plans remain unchanged", () => {
  for (const version of ["lifetime-wardrobe.v3", "lifetime-wardrobe.v4", "lifetime-wardrobe.v5"]) for (const style of wardrobeStylesForCatalog(version).filter(s => (s.minPeople ?? 1) === 1 && (s.minAge ?? 0) <= 37 && (s.maxAge ?? 100) >= 37)) {
    const value = edit(); (value.selections as JsonObject[])[0]!.styleId = style.id;
    assert.match(String(((plan(value).wardrobePolicy as JsonObject).selections as JsonObject[])[0]!.instruction),/Target gender presentation: female/);
  }
  const value = edit(); delete (value.selections as JsonObject[])[0]!.oppositeSelf;
  const built = plan(value), policy = built.wardrobePolicy as JsonObject;
  assert.equal(policy.version,"wardrobe-only.v1");assert.equal(policy.editableRegion,"clothing_only");
  assert.match(String(policy.instruction),/face, hair/);
});
