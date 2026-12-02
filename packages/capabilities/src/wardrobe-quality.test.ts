import assert from "node:assert/strict";
import test from "node:test";
import { createCapabilityRegistry } from "./index.js";
import { createCapabilityValidInputFixtures } from "./valid-fixtures.js";
import type { CapabilityInvocation, JsonObject } from "./registry.js";
import { buildWardrobePlan, CUSTOM_WARDROBE_STYLE_ID, parseWardrobeBinding, parseWardrobeEdit, wardrobeBinding } from "./wardrobe-plan.js";

test("custom wardrobe plan hashes and validates the distinct template and portrait", () => {
  const sourceImage = { id: "portrait", sha256: "1".repeat(64), mimeType: "image/png", width: 640, height: 640, byteLength: 1000 };
  const templateImage = { ...sourceImage, id: "garment", sha256: "2".repeat(64), mimeType: "image/jpeg" };
  const edit = {
    schemaVersion: "ltm.wardrobe-edit.v2", targetAge: 30, sourceRootCommandId: "root", sourceCommandId: "root",
    sourceImage, templateImage, selections: [{ participantId: "owner", styleId: CUSTOM_WARDROBE_STYLE_ID }],
  };
  const input = { sourceAssetId: "source", participantIds: ["owner"], targetAges: [30], seed: "seed", promptPolicyVersion: "wardrobe-only.v1" };
  const plan = buildWardrobePlan({ ...input, wardrobeEdit: edit });
  const binding = wardrobeBinding(edit);
  assert.deepEqual(plan.editSource, sourceImage);
  assert.deepEqual(plan.templateReference, templateImage);
  assert.deepEqual(parseWardrobeBinding(binding), binding);
  assert.equal(binding.schemaVersion, "ltm.wardrobe-binding.v2");
  assert.equal(binding.templateImageSha256, templateImage.sha256);
  assert.equal(binding.sourceImageSha256, sourceImage.sha256);
  const changed = buildWardrobePlan({ ...input, wardrobeEdit: { ...edit, templateImage: { ...templateImage, sha256: "3".repeat(64) } } });
  assert.notDeepEqual(plan.nodes, changed.nodes);
  assert.notDeepEqual(plan.wardrobeBinding, changed.wardrobeBinding);
  assert.throws(() => parseWardrobeEdit({ ...edit, templateImage: { ...templateImage, sha256: sourceImage.sha256 } }), /separate/);
  assert.throws(() => parseWardrobeEdit({ ...edit, selections: [{ participantId: "owner", styleId: "formal" }] }), /template selection/);
  const { templateImage: _templateImage, ...withoutTemplate } = edit;
  assert.throws(() => parseWardrobeEdit(withoutTemplate), /closed wardrobe edit/);
  assert.throws(() => parseWardrobeEdit({ ...withoutTemplate, schemaVersion: "ltm.wardrobe-edit.v1" }), /unknown wardrobe style/);
  assert.throws(() => parseWardrobeBinding({ ...binding, templateImageSha256: [sourceImage.sha256] }), /template binding/);
});

test("wardrobe quality requires each person's garment match plus unedited-region preservation", () => {
  for (const participantIds of [["left"], ["left","right"]]) {
    const dimensions = ["identity","ageRange","facialDrift","pose","artifacts","clarity","background","handsTeethEyes","photorealism","garmentMatch","regionPreservation"];
    const binding = wardrobeBinding({ schemaVersion: "ltm.wardrobe-edit.v1", sourceRootCommandId: "root", sourceCommandId: "root", targetAge: 5,
      sourceImage: { id: "source-image", sha256: "a".repeat(64), mimeType: "image/png", width: 64, height: 64, byteLength: 100 }, selections: participantIds.map(participantId => ({participantId,styleId:"formal"})) });
    const input: JsonObject = { ...createCapabilityValidInputFixtures().B15!, participantIds,
      artifactBinding: { sourceAssetId: "source", assetId: "new-image", outputSha256: "b".repeat(64), targetAge: 5, wardrobeBinding: binding },
      scores: Object.fromEntries(dimensions.map(d => [d,.9])), thresholds: Object.fromEntries(dimensions.map(d => [d,.8])),
      participantAssessments: participantIds.map(participantId => ({ participantId, scores: { identity:.9,ageRange:.9,facialDrift:.9,garmentMatch:.9 }, thresholds: { identity:.8,ageRange:.8,facialDrift:.8,garmentMatch:.8 } })) };
    const invocation = (data: JsonObject): CapabilityInvocation => ({ actor: { actorId: "service", tenantId: "tenant", roles: ["service_account"], purpose: "quality_assurance", requestId: "wardrobe-quality" }, idempotencyKey: "quality", input: data });
    const b15 = createCapabilityRegistry().get("B15")!;
    assert.equal(b15.parseInput(invocation(input)).decision,"pass");
    const customBinding = { ...binding, schemaVersion: "ltm.wardrobe-binding.v2", templateImageId: "custom-template", templateImageSha256: "c".repeat(64) };
    assert.throws(() => b15.parseInput(invocation({ ...input,
      artifactBinding: { ...input.artifactBinding as JsonObject, wardrobeBinding: customBinding },
    })), /calibrated v2 photo evidence/);
    for (const dimension of ["garmentMatch","regionPreservation","identity","ageRange"]) {
      assert.throws(() => b15.parseInput(invocation({ ...input, scores: { ...input.scores as JsonObject, [dimension]: .1 }, overrideReason: "paid user requested override" })),/cannot be overridden/);
      const missing = { ...input.scores as JsonObject }; delete missing[dimension];
      assert.throws(() => b15.parseInput(invocation({ ...input, scores: missing })));
    }
    assert.throws(() => b15.parseInput(invocation({ ...input, participantAssessments: [] })),/participant/);
    const assessments = structuredClone(input.participantAssessments) as JsonObject[];
    (assessments[0]!.scores as JsonObject).garmentMatch = .1;
    assert.throws(() => b15.parseInput(invocation({ ...input, participantAssessments: assessments, overrideReason: "image average passed" })),/cannot be overridden/);
    const b17 = createCapabilityRegistry().get("B17")!;
    assert.throws(() => b17.parseInput(invocation({ ...createCapabilityValidInputFixtures().B17!, artifactBinding: { ...input.artifactBinding as JsonObject, assetId: "source-image" } })),/new image/);
  }
});
