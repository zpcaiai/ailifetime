import assert from "node:assert/strict";
import test from "node:test";

import {
  B37DomainError,
  assertB37NoRegulatedDataLeak,
  evaluateB37EducationSession,
  validateB37ApprovalEvidence,
} from "../dist/b37-retirement-education-engine.js";

test("B37 allows anonymous generic retirement education and rejects forced photo upload", () => {
  const ok = evaluateB37EducationSession({
    sessionId: "edu-1",
    scenario: "retirement_vision",
    anonymous: true,
    uploadedPhoto: false,
    photoRequiredBySales: false,
    coreServiceBlockedWithoutPhoto: false,
    copyText: "This illustrative AI transformation helps you reflect on long-term retirement goals.",
    isLabeledEducationalOnly: true,
  });
  assert.equal(ok.allowed, true);
  assert.equal(ok.aiLabelRequired, true);

  assert.throws(
    () =>
      evaluateB37EducationSession({
        sessionId: "edu-2",
        scenario: "retirement_vision",
        anonymous: false,
        uploadedPhoto: false,
        photoRequiredBySales: true,
        coreServiceBlockedWithoutPhoto: true,
        copyText: "Reflect on retirement goals.",
        isLabeledEducationalOnly: true,
      }),
    (err) => err instanceof B37DomainError && err.code === "B37_FORCED_PHOTO_FORBIDDEN",
  );
});

test("B37 blocks emotion score leak to underwriting and rejects guaranteed return copy", () => {
  assert.throws(
    () =>
      assertB37NoRegulatedDataLeak({
        target: "underwriting",
        payload: { emotionScore: 0.82 },
      }),
    (err) => err instanceof B37DomainError && err.code === "B37_REGULATED_LEAK_FORBIDDEN",
  );

  assert.throws(
    () =>
      evaluateB37EducationSession({
        sessionId: "edu-3",
        scenario: "savings_reflection",
        anonymous: true,
        uploadedPhoto: false,
        photoRequiredBySales: false,
        coreServiceBlockedWithoutPhoto: false,
        copyText: "Buy now for guaranteed return of 8%!",
        isLabeledEducationalOnly: true,
      }),
    (err) => err instanceof B37DomainError && err.code === "B37_REGULATED_COPY_FORBIDDEN",
  );
});

test("B37 requires all 6 joint approvals before launch", () => {
  assert.throws(
    () =>
      validateB37ApprovalEvidence({
        content: true,
        legal: true,
        privacy: true,
        model: false,
        accessibility: true,
        complaints: true,
        version: "v1.0.0",
      }),
    (err) => err instanceof B37DomainError && err.code === "B37_MISSING_JOINT_APPROVAL",
  );

  const ok = validateB37ApprovalEvidence({
    content: true,
    legal: true,
    privacy: true,
    model: true,
    accessibility: true,
    complaints: true,
    version: "v1.0.0",
  });
  assert.equal(ok.approved, true);
});
