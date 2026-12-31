import assert from "node:assert/strict";
import test from "node:test";

import {
  B40DomainError,
  evaluateB40MessageEligibility,
  renderB40TemplateSafely,
  validateB40AnnualReminderSource,
} from "../dist/b40-lifecycle-reminders-engine.js";

test("B40 enforces timezone quiet hours, deceased suppression, and no hidden marketing", () => {
  assert.throws(
    () =>
      evaluateB40MessageEligibility({
        category: "marketing",
        localHour: 2,
        globalUnsubscribed: false,
        partnerAttemptsOverride: false,
        categoryConsented: true,
        hasHiddenMarketing: false,
        inCrisisOrDisputeOrDeletion: false,
        recipientDeceased: false,
        isMinorRestricted: false,
      }),
    (err) => err instanceof B40DomainError && err.code === "B40_QUIET_HOURS_BLOCKED",
  );

  assert.throws(
    () =>
      evaluateB40MessageEligibility({
        category: "family_invite",
        localHour: 14,
        globalUnsubscribed: false,
        partnerAttemptsOverride: false,
        categoryConsented: true,
        hasHiddenMarketing: false,
        inCrisisOrDisputeOrDeletion: false,
        recipientDeceased: true,
        isMinorRestricted: false,
      }),
    (err) => err instanceof B40DomainError && err.code === "B40_DECEASED_MEMBER_SUPPRESSED",
  );

  assert.throws(
    () =>
      evaluateB40MessageEligibility({
        category: "service",
        localHour: 14,
        globalUnsubscribed: false,
        partnerAttemptsOverride: false,
        categoryConsented: true,
        hasHiddenMarketing: true,
        inCrisisOrDisputeOrDeletion: false,
        recipientDeceased: false,
        isMinorRestricted: false,
      }),
    (err) => err instanceof B40DomainError && err.code === "B40_HIDDEN_MARKETING_FORBIDDEN",
  );
});

test("B40 blocks implicit annual reminders and cross-family template variable leaks", () => {
  assert.throws(
    () => validateB40AnnualReminderSource({ sourceType: "inferred_from_photo", dateIso: "2027-05-01" }),
    (err) => err instanceof B40DomainError && err.code === "B40_IMPLICIT_REMINDER_FORBIDDEN",
  );
  assert.equal(validateB40AnnualReminderSource({ sourceType: "explicit_user_date", dateIso: "2027-05-01" }).accepted, true);

  assert.throws(
    () =>
      renderB40TemplateSafely({
        template: "Hello {{name}}",
        aiDisclosure: "Illustrative AI transformation.",
        expectedTenantId: "t1",
        expectedFamilyId: "fam-a",
        vars: { tenantId: "t1", familyId: "fam-b", values: { name: "OtherFamily" } },
      }),
    (err) => err instanceof B40DomainError && err.code === "B40_CROSS_FAMILY_TEMPLATE_LEAK",
  );

  const out = renderB40TemplateSafely({
    template: "Hello {{name}}",
    aiDisclosure: "Illustrative AI transformation.",
    expectedTenantId: "t1",
    expectedFamilyId: "fam-a",
    vars: { tenantId: "t1", familyId: "fam-a", values: { name: "Sato" } },
  });
  assert.ok(out.includes("Hello Sato"));
  assert.ok(out.includes("Illustrative AI transformation."));
});
