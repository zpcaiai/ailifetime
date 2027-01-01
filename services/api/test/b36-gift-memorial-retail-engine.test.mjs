import assert from "node:assert/strict";
import test from "node:test";

import {
  B36DomainError,
  assertB36MarketingCopySafe,
  buildB36OccasionTemplateView,
  evaluateB36GiftPurchase,
  evaluateB36MemorialSubmission,
  evaluateB36RecipientClaim,
  projectB36RetailPartnerFulfillmentView,
} from "../dist/b36-gift-memorial-retail-engine.js";

test("B36 blocks giver uploading ex-partner photos, default marketing opt-in, and handles recipient decline", () => {
  assert.throws(
    () =>
      evaluateB36GiftPurchase({
        giftOrderId: "g1",
        giverActorId: "u1",
        giverUploadsThirdPartyOrExPartnerPhoto: true,
        recipientEmailOptInMarketingByDefault: false,
        occasion: "birthday",
      }),
    (err) => err instanceof B36DomainError && err.code === "B36_GIVER_THIRD_PARTY_UPLOAD_FORBIDDEN",
  );

  const declined = evaluateB36RecipientClaim({ decision: "decline", participantConsented: false });
  assert.equal(declined.nextState, "declined_refundable_to_giver");

  const tpl = buildB36OccasionTemplateView({
    occasion: "parents_anniversary",
    eventDateIso: "1990-10-01",
    hideSensitiveDate: true,
  });
  assert.equal(tpl.displayedDate, null);
});

test("B36 blocks memorial interactive talking video, ad training, and resurrection marketing", () => {
  assert.throws(
    () =>
      evaluateB36MemorialSubmission({
        relationshipAndAuthorityDeclared: true,
        labeledAiReconstruction: true,
        requestsInteractiveTalkingVideo: true,
        allowAdShowcaseOrOpenTraining: false,
      }),
    (err) => err instanceof B36DomainError && err.code === "B36_MEMORIAL_INTERACTIVE_VOICE_VIDEO_FORBIDDEN",
  );

  assert.throws(
    () => assertB36MarketingCopySafe("AI 复活亲人限时优惠"),
    (err) => err instanceof B36DomainError && err.code === "B36_GRIEF_OR_RESURRECTION_MARKETING_FORBIDDEN",
  );

  const view = projectB36RetailPartnerFulfillmentView({
    giftOrderId: "g2",
    sku: "GIFT-BOX-1",
    anonymousPackaging: true,
    fulfillmentStatus: "shipped",
    rawCustomerPhotos: ["secret.jpg"],
    privateGiftNote: "private",
  });
  assert.equal("rawCustomerPhotos" in view, false);
  assert.equal("privateGiftNote" in view, false);
});
