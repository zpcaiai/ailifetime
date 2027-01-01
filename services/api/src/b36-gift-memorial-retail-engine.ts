export type B36Occasion =
  | "birthday"
  | "wedding"
  | "graduation"
  | "parents_anniversary"
  | "retirement"
  | "family_yearbook"
  | "memorial";

export class B36DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B36DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

const FORBIDDEN_GIFT_MARKETING = [
  /复活亲人/,
  /resurrect/i,
  /bring\s+them\s+back\s+to\s+life/i,
  /寿命暗示/,
  /years\s+left\s+to\s+live/i,
];

export function evaluateB36GiftPurchase(params: {
  giftOrderId: string;
  giverActorId: string;
  giverUploadsThirdPartyOrExPartnerPhoto: boolean;
  recipientEmailOptInMarketingByDefault: boolean;
  occasion: B36Occasion;
}): {
  giftOrderId: string;
  state: "unbound_purchased";
  requiresRecipientSelfClaimAndConsent: true;
} {
  if (params.giverUploadsThirdPartyOrExPartnerPhoto) {
    throw new B36DomainError(
      "B36_GIVER_THIRD_PARTY_UPLOAD_FORBIDDEN",
      "Giver cannot upload third-party or ex-partner photos; purchase an unbound gift for recipient self-upload/consent.",
      403,
    );
  }
  if (params.recipientEmailOptInMarketingByDefault) {
    throw new B36DomainError(
      "B36_DEFAULT_MARKETING_OPTIN_FORBIDDEN",
      "Recipient email must never be added to marketing lists by default.",
      400,
    );
  }
  return {
    giftOrderId: params.giftOrderId,
    state: "unbound_purchased",
    requiresRecipientSelfClaimAndConsent: true,
  };
}

export function evaluateB36RecipientClaim(params: {
  decision: "accept" | "decline";
  participantConsented: boolean;
}): {
  nextState: "claimed_and_consented" | "declined_refundable_to_giver";
} {
  if (params.decision === "decline") {
    return { nextState: "declined_refundable_to_giver" };
  }
  if (!params.participantConsented) {
    throw new B36DomainError(
      "B36_PARTICIPANT_CONSENT_REQUIRED",
      "Surprise gifts cannot bypass identifiable participant consent.",
      403,
    );
  }
  return { nextState: "claimed_and_consented" };
}

export function buildB36OccasionTemplateView(params: {
  occasion: B36Occasion;
  eventDateIso: string;
  hideSensitiveDate: boolean;
}): {
  occasion: B36Occasion;
  displayedDate: string | null;
} {
  return {
    occasion: params.occasion,
    displayedDate: params.hideSensitiveDate ? null : params.eventDateIso,
  };
}

export function evaluateB36MemorialSubmission(params: {
  relationshipAndAuthorityDeclared: boolean;
  labeledAiReconstruction: boolean;
  requestsInteractiveTalkingVideo: boolean;
  allowAdShowcaseOrOpenTraining: boolean;
}): {
  status: "pending_human_review";
  revocable: true;
  aiReconstructionLabelRequired: true;
} {
  if (!params.relationshipAndAuthorityDeclared || !params.labeledAiReconstruction) {
    throw new B36DomainError(
      "B36_MEMORIAL_DECLARATION_REQUIRED",
      "Memorial submissions require relationship/authority declaration and explicit AI reconstruction labeling.",
      400,
    );
  }
  if (params.requestsInteractiveTalkingVideo) {
    throw new B36DomainError(
      "B36_MEMORIAL_INTERACTIVE_VOICE_VIDEO_FORBIDDEN",
      "Memorial templates forbid interactive talking/speaking video impersonation of deceased individuals.",
      403,
    );
  }
  if (params.allowAdShowcaseOrOpenTraining) {
    throw new B36DomainError(
      "B36_MEMORIAL_AD_OR_TRAINING_FORBIDDEN",
      "Deceased individuals' images must never be used for ad showcases or open template training.",
      403,
    );
  }
  return {
    status: "pending_human_review",
    revocable: true,
    aiReconstructionLabelRequired: true,
  };
}

export function projectB36RetailPartnerFulfillmentView(params: {
  giftOrderId: string;
  sku: string;
  anonymousPackaging: boolean;
  fulfillmentStatus: string;
  rawCustomerPhotos?: unknown;
  privateGiftNote?: string;
}) {
  return {
    giftOrderId: params.giftOrderId,
    sku: params.sku,
    anonymousPackaging: params.anonymousPackaging,
    fulfillmentStatus: params.fulfillmentStatus,
  };
}

export function assertB36MarketingCopySafe(copy: string): void {
  for (const rx of FORBIDDEN_GIFT_MARKETING) {
    if (rx.test(copy)) {
      throw new B36DomainError(
        "B36_GRIEF_OR_RESURRECTION_MARKETING_FORBIDDEN",
        "Marketing copy cannot exploit bereavement fear, longevity hints, or resurrection claims.",
        400,
      );
    }
  }
}
