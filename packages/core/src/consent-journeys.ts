import { canonicalJson, sha256 } from "./canonical.js";
import { consentScopeAllows, normalizeConsentRequirementScope, normalizeConsentScope } from "./consent-scope.js";
import { DomainError } from "./errors.js";
import { validateContext } from "./policy.js";
import type {
  ActorContext,
  ConsentRecord,
  ConsentRequirementScope,
  ConsentScope,
  GrantorCapacity,
  JsonObject,
  LifeTimeMachineRuntimePort,
} from "./types.js";

export const CONSENT_JOURNEY_RECEIPTS_COLLECTION = "consent.journey-receipts";
export const CONSENT_JOURNEY_RECEIPT_SCHEMA = "ltm.consent-journey-receipt.v1";

export const CONSENT_JOURNEY_KINDS = [
  "uploader_self",
  "other_adult",
  "minor_with_guardian",
  "studio_customer",
  "partner_agent",
] as const;
export type ConsentJourneyKind = typeof CONSENT_JOURNEY_KINDS[number];

export const CONSENT_CHANNELS = [
  "web",
  "ios",
  "android",
  "wechat_mini",
  "studio_workstation",
  "partner_api",
] as const;
export type ConsentChannel = typeof CONSENT_CHANNELS[number];

export const CONSENT_PRODUCT_FEATURES = [
  "age_timeline",
  "hd_upgrade",
  "age_video",
  "family_scene",
  "future_self_letter",
  "future_self_dialogue",
  "public_sharing",
  "print_fulfillment",
  "marketing_showcase",
] as const;
export type ConsentProductFeature = typeof CONSENT_PRODUCT_FEATURES[number];

export const MINOR_DEFAULT_OFF_FEATURES = [
  "public_sharing",
  "future_self_dialogue",
  "marketing_showcase",
] as const;

export const MINOR_PROHIBITED_PURPOSES = [
  "marketing",
  "marketing_promotion",
  "public_discovery",
  "voice_cloning",
  "model_training",
] as const;

export type ConsentRevocationStatus =
  | "active"
  | "withdrawn"
  | "expired"
  | "disputed"
  | "statutory_retention_only";

export interface ConsentUiDarkPatternAttestation {
  readonly separateFromGeneralTos: boolean;
  readonly generalTosBundledOnly?: boolean;
  readonly precheckedBoxes: boolean;
  readonly equalRejectProminence: boolean;
  readonly bundledUnrelatedPurposes: boolean;
  readonly confirmShamingUsed: boolean;
}

export interface MinorConsentToggleState {
  readonly publicSharingEnabled?: boolean;
  readonly futureSelfDialogueEnabled?: boolean;
  readonly marketingEnabled?: boolean;
  readonly defaultOnFeatures?: readonly string[];
}

export interface RecordConsentJourneyInput {
  readonly receiptId?: string;
  readonly consentId?: string;
  readonly journeyKind: ConsentJourneyKind;
  readonly participantId: string;
  readonly assetId: string;
  readonly scope: JsonObject;
  readonly processingPurpose: string;
  readonly productFeature: ConsentProductFeature;
  readonly channel: ConsentChannel;
  readonly privacyPolicyVersion: string;
  readonly generalTermsVersion?: string;
  readonly generalTermsSha256?: string;
  readonly portraitDisclosureSha256: string;
  readonly evidenceSha256: string;
  readonly expiresAt?: string | null;
  readonly uiAttestation: ConsentUiDarkPatternAttestation;
  /** Required for other_adult when acted on via agent or direct invite. */
  readonly otherAdultVerification?: {
    readonly mode: "direct_subject_session" | "signed_agent_mandate";
    readonly invitationOrMandateSha256: string;
    readonly unilateralUploaderAssertion?: boolean;
  };
  /** Required for minor_with_guardian (B04-R01, B04-R04). */
  readonly guardianVerification?: {
    readonly verifiedRelationship: boolean;
    readonly verificationEvidenceId: string;
    readonly guardianIndependentDisclosureSha256: string;
    readonly minorToggles?: MinorConsentToggleState;
  };
  /** Required for studio_customer (B04-R01). */
  readonly studioIntakeVerification?: {
    readonly studioPartnerId: string;
    readonly method: "in_store_qr_signed" | "counter_pad_signed";
    readonly intakeReceiptSha256: string;
  };
  /** Required for partner_agent (B04-R01). */
  readonly partnerAgentVerification?: {
    readonly partnerId: string;
    readonly partnerAgreementId: string;
    readonly customerConsentArtifactSha256: string;
  };
  readonly idempotencyKey: string;
}

export interface StatutoryRetentionMarker extends JsonObject {
  readonly retained: boolean;
  readonly legalBasisCode: string | null;
  readonly markedAt: string | null;
  readonly blockedOperations: string[];
}

export interface MinorSafeguardSnapshot extends JsonObject {
  readonly isMinor: boolean;
  readonly publicSharingEnabled: boolean;
  readonly futureSelfDialogueEnabled: boolean;
  readonly marketingEnabled: boolean;
  readonly guardianIndependentFromTos: boolean;
}

export interface UnsignedConsentJourneyReceipt extends JsonObject {
  readonly schemaVersion: typeof CONSENT_JOURNEY_RECEIPT_SCHEMA;
  readonly receiptId: string;
  readonly consentId: string;
  readonly tenantId: string;
  readonly journeyKind: ConsentJourneyKind;
  readonly grantorActorId: string;
  readonly grantorCapacity: GrantorCapacity;
  readonly participantId: string;
  readonly assetId: string;
  readonly scope: ConsentScope & JsonObject;
  readonly processingPurpose: string;
  readonly productFeature: ConsentProductFeature;
  readonly channel: ConsentChannel;
  readonly privacyPolicyVersion: string;
  readonly portraitDisclosureSha256: string;
  readonly evidenceSha256: string;
  readonly grantedAt: string;
  readonly expiresAt: string | null;
  readonly revocationStatus: ConsentRevocationStatus;
  readonly withdrawnAt: string | null;
  readonly withdrawalReason: string | null;
  readonly statutoryRetention: StatutoryRetentionMarker;
  readonly minorSafeguards: MinorSafeguardSnapshot;
}

export interface ConsentJourneyReceipt extends UnsignedConsentJourneyReceipt {
  readonly receiptSha256: string;
}

export interface WithdrawConsentJourneyInput {
  readonly receiptId: string;
  readonly reason: string;
  /** Optional statutory obligation basis (e.g. TAX_INVOICE_ARCHIVE_LAW); still blocks all new generation/marketing. */
  readonly statutoryRetentionBasisCode?: string;
  readonly idempotencyKey: string;
}

export type SupportConsentReasonCode =
  | "ACTIVE_CONSENT_VERIFIED"
  | "CONSENT_MISSING"
  | "CONSENT_EXPIRED"
  | "SCOPE_OR_FEATURE_MISMATCH"
  | "CONSENT_WITHDRAWN"
  | "STATUTORY_RETENTION_ONLY_NO_PROCESSING"
  | "DISPUTE_PROCESSING_RESTRICTED"
  | "MINOR_DEFAULT_OFF_SAFEGUARD"
  | "GUARDIAN_VERIFICATION_MISSING";

export interface SupportConsentExplanation {
  readonly schemaVersion: "ltm.support-consent-explanation.v1";
  readonly subjectReference: string;
  readonly assetReference: string;
  readonly requestedPurpose: string;
  readonly requestedFeature: ConsentProductFeature | null;
  readonly requestedAction: string;
  readonly decision: "ALLOW" | "DENY";
  readonly reasonCode: SupportConsentReasonCode;
  readonly journeyKind: ConsentJourneyKind | null;
  readonly privacyPolicyVersion: string | null;
  readonly statutoryRetentionMarked: boolean;
  readonly minorSafeguardsActive: boolean;
  readonly evaluatedAt: string;
  readonly supportGuidance: string;
}

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const PURPOSE = /^[a-z][a-z0-9_:-]{0,119}$/;
const SHA256_HEX = /^[a-f0-9]{64}$/;
const LEGAL_BASIS_CODE = /^[A-Z][A-Z0-9_]{2,63}$/;
const MAX_STUDIO_RETENTION_MS = 90 * 24 * 60 * 60_000;

function requireIdentifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !IDENTIFIER.test(value.trim()) || value !== value.trim()) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a canonical identifier`);
  }
  return value;
}

function requireSha256(value: unknown, label: string): string {
  if (typeof value !== "string" || !SHA256_HEX.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a lowercase 64-char SHA-256 hex digest`);
  }
  return value;
}

export function assertAntiDarkPatternConsentUi(
  ui: ConsentUiDarkPatternAttestation,
  generalTermsSha256?: string,
  portraitDisclosureSha256?: string,
): void {
  if (!ui || typeof ui !== "object") {
    throw new DomainError("VALIDATION_FAILED", "uiAttestation is required for consent collection");
  }
  if (ui.generalTosBundledOnly === true || ui.separateFromGeneralTos !== true) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "Accepting general Terms of Service cannot substitute for separate portrait and sensitive biometric consent",
    );
  }
  if (
    generalTermsSha256 !== undefined &&
    portraitDisclosureSha256 !== undefined &&
    generalTermsSha256 === portraitDisclosureSha256
  ) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "Portrait authorization disclosure must be distinct from general Terms of Service",
    );
  }
  if (
    ui.precheckedBoxes ||
    !ui.equalRejectProminence ||
    ui.bundledUnrelatedPurposes ||
    ui.confirmShamingUsed
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Dark-pattern consent UI (prechecked boxes, hidden reject, bundled purposes, or confirm-shaming) is forbidden",
    );
  }
}

export function resolveMinorSafeguards(
  isMinor: boolean,
  purpose: string,
  feature: ConsentProductFeature,
  guardianIndependentFromTos: boolean,
  toggles?: MinorConsentToggleState,
): MinorSafeguardSnapshot {
  if (!isMinor) {
    return {
      isMinor: false,
      publicSharingEnabled: feature === "public_sharing",
      futureSelfDialogueEnabled: feature === "future_self_dialogue",
      marketingEnabled: feature === "marketing_showcase",
      guardianIndependentFromTos: false,
    };
  }
  if (!guardianIndependentFromTos) {
    throw new DomainError(
      "GUARDIAN_VERIFICATION_REQUIRED",
      "Minor guardian consent must be independent from general Terms of Service",
    );
  }
  if (toggles?.defaultOnFeatures !== undefined && toggles.defaultOnFeatures.length > 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Minor scenarios must default-close public sharing, future-self dialogue, and marketing toggles",
    );
  }
  if ((MINOR_PROHIBITED_PURPOSES as readonly string[]).includes(purpose)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Minor participant data cannot be authorized for ${purpose}`,
    );
  }
  if (
    toggles?.publicSharingEnabled === true ||
    toggles?.marketingEnabled === true ||
    feature === "public_sharing" ||
    feature === "marketing_showcase"
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Minor scenarios keep public sharing and marketing closed",
    );
  }
  const futureSelfDialogueEnabled =
    feature === "future_self_dialogue" && toggles?.futureSelfDialogueEnabled === true;
  if (feature === "future_self_dialogue" && !futureSelfDialogueEnabled) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "Minor future-self dialogue is default-closed and requires explicit independent guardian opt-in",
    );
  }
  if (feature !== "future_self_dialogue" && toggles?.futureSelfDialogueEnabled === true) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Minor future-self dialogue cannot be bundled into another product feature consent",
    );
  }
  return {
    isMinor: true,
    publicSharingEnabled: false,
    futureSelfDialogueEnabled,
    marketingEnabled: false,
    guardianIndependentFromTos: true,
  };
}

function computeReceiptSha256(unsignedReceipt: UnsignedConsentJourneyReceipt): string {
  return sha256(canonicalJson(unsignedReceipt));
}

function redactReference(prefix: "subject" | "asset", tenantId: string, rawId: string): string {
  return `${prefix}_${sha256(`${tenantId}\n${rawId}`).slice(0, 16)}`;
}

/**
 * Durable B04 authority for the 5 participant consent journeys, receipt binding,
 * post-withdrawal statutory retention vs. new-processing ban, and redacted support explanations.
 */
export class ConsentJourneyAuthority {
  readonly #runtime: LifeTimeMachineRuntimePort;

  constructor(runtime: LifeTimeMachineRuntimePort) {
    this.#runtime = runtime;
  }

  #systemContext(tenantId: string, purpose: string, operation: string, key: string): ActorContext {
    return {
      actorId: "system:consent-journey-authority",
      tenantId,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin", "privacy_officer"],
      permissions: [
        "record:create",
        "record:read",
        "record:update",
        "consent:read",
        "audit:append",
      ],
      purpose,
      requestId: `b04:${operation}:${key}`,
      operationId: sha256(`${tenantId}\n${operation}\n${key}`),
      stepUp: true,
      guardianVerified: true,
    };
  }

  async recordJourneyConsent(
    actor: ActorContext,
    input: RecordConsentJourneyInput,
  ): Promise<ConsentJourneyReceipt> {
    validateContext(actor);
    if (!CONSENT_JOURNEY_KINDS.includes(input.journeyKind)) {
      throw new DomainError("VALIDATION_FAILED", "Unsupported consent journey kind");
    }
    if (!CONSENT_CHANNELS.includes(input.channel)) {
      throw new DomainError("VALIDATION_FAILED", "Unsupported consent collection channel");
    }
    if (!CONSENT_PRODUCT_FEATURES.includes(input.productFeature)) {
      throw new DomainError("VALIDATION_FAILED", "Unsupported consent product feature");
    }
    const participantId = requireIdentifier(input.participantId, "participantId");
    const assetId = requireIdentifier(input.assetId, "assetId");
    const processingPurpose = input.processingPurpose.trim();
    if (!PURPOSE.test(processingPurpose)) {
      throw new DomainError("VALIDATION_FAILED", "processingPurpose has an invalid format");
    }
    if (actor.purpose !== processingPurpose) {
      throw new DomainError("PURPOSE_REQUIRED", "Actor request purpose must match consent processingPurpose");
    }
    const privacyPolicyVersion = requireIdentifier(input.privacyPolicyVersion, "privacyPolicyVersion");
    const portraitDisclosureSha256 = requireSha256(input.portraitDisclosureSha256, "portraitDisclosureSha256");
    const evidenceSha256 = requireSha256(input.evidenceSha256, "evidenceSha256");
    const generalTermsSha256 =
      input.generalTermsSha256 === undefined
        ? undefined
        : requireSha256(input.generalTermsSha256, "generalTermsSha256");
    const idempotencyKey = requireIdentifier(input.idempotencyKey, "idempotencyKey");
    const scope = normalizeConsentScope(input.scope);

    assertAntiDarkPatternConsentUi(input.uiAttestation, generalTermsSha256, portraitDisclosureSha256);

    const nowMs = this.#runtime.currentTime().getTime();
    const nowIso = new Date(nowMs).toISOString();
    const grantorCapacity = this.#validateJourneyEvidence(actor, input, nowMs, portraitDisclosureSha256, generalTermsSha256);

    const isMinorJourney = input.journeyKind === "minor_with_guardian";
    const minorSafeguards = resolveMinorSafeguards(
      isMinorJourney,
      processingPurpose,
      input.productFeature,
      isMinorJourney &&
        input.guardianVerification !== undefined &&
        input.guardianVerification.guardianIndependentDisclosureSha256 !== generalTermsSha256 &&
        input.uiAttestation.separateFromGeneralTos,
      input.guardianVerification?.minorToggles,
    );

    const receiptId =
      input.receiptId !== undefined
        ? requireIdentifier(input.receiptId, "receiptId")
        : `cjr_${sha256(`${actor.tenantId}\n${participantId}\n${idempotencyKey}`).slice(0, 24)}`;
    const consentId =
      input.consentId !== undefined
        ? requireIdentifier(input.consentId, "consentId")
        : `consent_${sha256(`${receiptId}\n${processingPurpose}`).slice(0, 24)}`;

    let grantedConsent: ConsentRecord;
    try {
      const grantResult = await this.#runtime.grantConsent(actor, {
        id: consentId,
        participantId,
        grantorCapacity,
        purpose: processingPurpose,
        scope: scope as unknown as JsonObject,
        policyVersion: privacyPolicyVersion,
        evidenceHash: evidenceSha256,
        isMinor: isMinorJourney,
        ...(input.expiresAt === undefined ? {} : { expiresAt: input.expiresAt }),
        idempotencyKey: `${idempotencyKey}:core-consent`,
      });
      grantedConsent = grantResult.value;
    } catch (error) {
      if (isMinorJourney && error instanceof DomainError && error.code === "AUTH_FORBIDDEN") {
        throw new DomainError(
          "GUARDIAN_VERIFICATION_REQUIRED",
          "Guardian authority over the minor participant could not be verified in the participant registry",
        );
      }
      if (input.journeyKind === "other_adult" && error instanceof DomainError && error.code === "AUTH_FORBIDDEN") {
        throw new DomainError(
          "CONSENT_REQUIRED",
          "Uploading or processing another identifiable adult requires their own verified consent or signed mandate",
        );
      }
      throw error;
    }

    const unsignedReceipt: UnsignedConsentJourneyReceipt = {
      schemaVersion: CONSENT_JOURNEY_RECEIPT_SCHEMA,
      receiptId,
      consentId: grantedConsent.id,
      tenantId: actor.tenantId,
      journeyKind: input.journeyKind,
      grantorActorId: actor.actorId,
      grantorCapacity,
      participantId,
      assetId,
      scope: grantedConsent.scope as ConsentScope & JsonObject,
      processingPurpose,
      productFeature: input.productFeature,
      channel: input.channel,
      privacyPolicyVersion: grantedConsent.policyVersion,
      portraitDisclosureSha256,
      evidenceSha256: grantedConsent.evidenceHash,
      grantedAt: grantedConsent.grantedAt ?? nowIso,
      expiresAt: grantedConsent.expiresAt,
      revocationStatus: "active",
      withdrawnAt: null,
      withdrawalReason: null,
      statutoryRetention: {
        retained: false,
        legalBasisCode: null,
        markedAt: null,
        blockedOperations: [],
      },
      minorSafeguards,
    };
    const receipt: ConsentJourneyReceipt = {
      ...unsignedReceipt,
      receiptSha256: computeReceiptSha256(unsignedReceipt),
    };

    const sys = this.#systemContext(actor.tenantId, processingPurpose, "record-journey", idempotencyKey);
    const created = await this.#runtime.createRecord<ConsentJourneyReceipt>(sys, {
      id: receiptId,
      collection: CONSENT_JOURNEY_RECEIPTS_COLLECTION,
      processingPurpose,
      ownerActorId: actor.actorId,
      participantIds: [],
      containsMinor: grantedConsent.isMinor,
      data: receipt,
      idempotencyKey: `${idempotencyKey}:journey-receipt`,
    });
    return created.value.data;
  }

  async withdrawJourneyConsent(
    actor: ActorContext,
    input: WithdrawConsentJourneyInput,
  ): Promise<ConsentJourneyReceipt> {
    validateContext(actor);
    const receiptId = requireIdentifier(input.receiptId, "receiptId");
    const idempotencyKey = requireIdentifier(input.idempotencyKey, "idempotencyKey");
    const reason = input.reason.trim();
    if (reason.length < 3 || reason.length > 500) {
      throw new DomainError("VALIDATION_FAILED", "withdrawal reason must be 3 to 500 characters");
    }
    const basisCode =
      input.statutoryRetentionBasisCode === undefined
        ? null
        : input.statutoryRetentionBasisCode.trim();
    if (basisCode !== null && !LEGAL_BASIS_CODE.test(basisCode)) {
      throw new DomainError("VALIDATION_FAILED", "statutoryRetentionBasisCode must be an uppercase canonical code");
    }

    const sysRead = this.#systemContext(actor.tenantId, actor.purpose, "read-journey", idempotencyKey);
    const record = await this.#runtime.getRecord<ConsentJourneyReceipt>(
      sysRead,
      CONSENT_JOURNEY_RECEIPTS_COLLECTION,
      receiptId,
    );
    const current = record.data;
    if (current.revocationStatus === "withdrawn" || current.revocationStatus === "statutory_retention_only") {
      return current;
    }

    const sysPurpose = this.#systemContext(actor.tenantId, current.processingPurpose, "update-journey", idempotencyKey);
    const storedConsents = await this.#runtime.listConsents(sysPurpose, current.participantId);
    const matchingConsent = storedConsents.find((entry) => entry.id === current.consentId);
    if (matchingConsent !== undefined && matchingConsent.status === "active") {
      await this.#runtime.withdrawConsent(
        { ...actor, purpose: current.processingPurpose },
        {
          consentId: matchingConsent.id,
          expectedVersion: matchingConsent.version,
          reason,
          idempotencyKey: `${idempotencyKey}:withdraw-core`,
        },
      );
    }

    const nowIso = this.#runtime.currentTime().toISOString();
    const revocationStatus: ConsentRevocationStatus =
      basisCode !== null ? "statutory_retention_only" : "withdrawn";
    const statutoryRetention: StatutoryRetentionMarker =
      basisCode !== null
        ? {
            retained: true,
            legalBasisCode: basisCode,
            markedAt: nowIso,
            blockedOperations: ["generation", "retry", "marketing", "public_sharing", "export"],
          }
        : {
            retained: false,
            legalBasisCode: null,
            markedAt: null,
            blockedOperations: ["generation", "retry", "marketing", "public_sharing", "export"],
          };

    const { receiptSha256: _priorReceiptSha256, ...currentUnsigned } = current;
    const unsignedNext: UnsignedConsentJourneyReceipt = {
      ...currentUnsigned,
      revocationStatus,
      withdrawnAt: nowIso,
      withdrawalReason: reason,
      statutoryRetention,
    };
    const nextReceipt: ConsentJourneyReceipt = {
      ...unsignedNext,
      receiptSha256: computeReceiptSha256(unsignedNext),
    };
    const updated = await this.#runtime.updateRecord<ConsentJourneyReceipt>(sysPurpose, {
      collection: CONSENT_JOURNEY_RECEIPTS_COLLECTION,
      id: receiptId,
      expectedVersion: record.version,
      ownerActorId: record.ownerActorId,
      data: nextReceipt,
      idempotencyKey: `${idempotencyKey}:update-receipt`,
    });
    await this.#runtime.appendAudit(
      { ...sysPurpose, purpose: "audit" },
      {
        action: "consent.journey.withdrawn",
        resourceType: CONSENT_JOURNEY_RECEIPTS_COLLECTION,
        resourceId: receiptId,
        details: {
          consentId: current.consentId,
          revocationStatus,
          statutoryRetentionMarked: statutoryRetention.retained,
          legalBasisCode: statutoryRetention.legalBasisCode,
        },
      },
    );
    return updated.value.data;
  }

  /**
   * Fail-closed runtime enforcement gate before executing or retrying any task
   * (including old queued generation tasks or marketing jobs after withdrawal).
   */
  async assertTaskConsentActive(
    actor: ActorContext,
    requirement: {
      readonly participantIds: readonly string[];
      readonly assetId: string;
      readonly purpose: string;
      readonly productFeature: ConsentProductFeature;
      readonly scope: ConsentRequirementScope;
    },
  ): Promise<readonly ConsentJourneyReceipt[]> {
    validateContext(actor);
    if (requirement.participantIds.length === 0) {
      throw new DomainError("CONSENT_REQUIRED", "At least one identifiable participant is required");
    }
    const assetId = requireIdentifier(requirement.assetId, "assetId");
    const normalizedScope = normalizeConsentRequirementScope(requirement.scope);
    const nowIso = this.#runtime.currentTime().toISOString();
    const sys = this.#systemContext(actor.tenantId, requirement.purpose, "verify-task-consent", actor.requestId);
    const records = await this.#runtime.listRecords<ConsentJourneyReceipt>(sys, {
      collection: CONSENT_JOURNEY_RECEIPTS_COLLECTION,
      limit: 200,
    });

    const verifiedReceipts: ConsentJourneyReceipt[] = [];
    for (const rawParticipantId of requirement.participantIds) {
      const participantId = requireIdentifier(rawParticipantId, "participantId");
      const participantReceipts = records
        .map((envelope) => envelope.data)
        .filter(
          (entry) =>
            entry.participantId === participantId &&
            entry.assetId === assetId &&
            entry.processingPurpose === requirement.purpose,
        );
      if (participantReceipts.length === 0) {
        throw new DomainError("CONSENT_REQUIRED", "No matching consent journey receipt exists for participant and asset");
      }
      const statutoryOrWithdrawn = participantReceipts.find(
        (entry) =>
          entry.revocationStatus === "withdrawn" || entry.revocationStatus === "statutory_retention_only",
      );
      const activeMatching = participantReceipts.find(
        (entry) =>
          entry.revocationStatus === "active" &&
          entry.productFeature === requirement.productFeature &&
          (entry.expiresAt === null || entry.expiresAt > nowIso) &&
          consentScopeAllows(entry.scope, normalizedScope),
      );
      if (activeMatching === undefined) {
        if (statutoryOrWithdrawn !== undefined) {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            statutoryOrWithdrawn.statutoryRetention.retained
              ? "Consent was withdrawn; statutory retention permits archival compliance only and blocks new generation, retry, or marketing"
              : "Consent was withdrawn; retrying old tasks or starting new generation is forbidden",
          );
        }
        const expired = participantReceipts.find(
          (entry) => entry.expiresAt !== null && entry.expiresAt <= nowIso,
        );
        if (expired !== undefined) {
          throw new DomainError("CONSENT_REQUIRED", "Participant consent receipt has expired");
        }
        throw new DomainError(
          "CONSENT_REQUIRED",
          "Participant consent does not cover the requested product feature or resource action",
        );
      }
      if (
        activeMatching.minorSafeguards.isMinor &&
        (requirement.productFeature === "public_sharing" ||
          requirement.productFeature === "marketing_showcase" ||
          (requirement.productFeature === "future_self_dialogue" &&
            !activeMatching.minorSafeguards.futureSelfDialogueEnabled))
      ) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Minor default-off safeguard blocks the requested feature",
        );
      }
      verifiedReceipts.push(activeMatching);
    }

    // Re-verify against core runtime consents table so rights-request withdraw/delete/restrict_processing
    // atomically blocks task retries even before receipt synchronization.
    await this.#runtime.assertConsent(
      { ...actor, purpose: requirement.purpose },
      {
        participantIds: requirement.participantIds,
        purpose: requirement.purpose,
        scope: normalizedScope,
      },
    );
    return verifiedReceipts;
  }

  /**
   * B04-R05 minimized, PII-redacted consent status explanation view for customer support.
   * Never exposes raw participant IDs, asset IDs, media URLs, or cryptographic evidence digests.
   */
  async explainConsentForSupport(
    supportActor: ActorContext,
    query: {
      readonly participantId: string;
      readonly assetId: string;
      readonly purpose: string;
      readonly requiredAction: string;
      readonly productFeature?: ConsentProductFeature;
    },
  ): Promise<SupportConsentExplanation> {
    validateContext(supportActor);
    const allowedRoles = new Set(["support_agent", "privacy_officer", "platform_admin", "operations_admin"]);
    if (!supportActor.roles.some((role) => allowedRoles.has(role))) {
      throw new DomainError("AUTH_FORBIDDEN", "Minimized consent explanation is restricted to authorized support or privacy roles");
    }
    const participantId = requireIdentifier(query.participantId, "participantId");
    const assetId = requireIdentifier(query.assetId, "assetId");
    const purpose = query.purpose.trim();
    if (!PURPOSE.test(purpose)) {
      throw new DomainError("VALIDATION_FAILED", "purpose is invalid");
    }
    const requiredAction = query.requiredAction.trim();
    const requirementScope = normalizeConsentRequirementScope({
      resource: `media.asset:${assetId}`,
      action: requiredAction,
    });
    const nowIso = this.#runtime.currentTime().toISOString();

    const sysConsents = this.#systemContext(supportActor.tenantId, purpose, "support-explain-consents", supportActor.requestId);
    const coreConsents = await this.#runtime.listConsents(sysConsents, participantId);
    const journeyRecords = await this.#runtime.listRecords<ConsentJourneyReceipt>(sysConsents, {
      collection: CONSENT_JOURNEY_RECEIPTS_COLLECTION,
      limit: 200,
    });
    const matchingJourneys = journeyRecords
      .map((envelope) => envelope.data)
      .filter((entry) => entry.participantId === participantId && entry.assetId === assetId);

    const purposeConsents = coreConsents.filter((entry) => entry.purpose === purpose);
    const disputed = purposeConsents.find((entry) => entry.status === "disputed");
    const purposeJourneys = matchingJourneys.filter((entry) => entry.processingPurpose === purpose);
    const latestJourney = purposeJourneys[0] ?? matchingJourneys[0] ?? null;

    let decision: "ALLOW" | "DENY" = "DENY";
    let reasonCode: SupportConsentReasonCode = "CONSENT_MISSING";
    let supportGuidance = "No active consent covers this participant and asset; guide customer to complete an explicit portrait authorization flow.";

    if (disputed !== undefined) {
      reasonCode = "DISPUTE_PROCESSING_RESTRICTED";
      supportGuidance = "Processing is frozen due to an active data-subject restriction or dispute; escalate to privacy operations and do not retry jobs.";
    } else if (
      latestJourney?.minorSafeguards.isMinor === true &&
      query.productFeature !== undefined &&
      (query.productFeature === "public_sharing" ||
        query.productFeature === "marketing_showcase" ||
        (query.productFeature === "future_self_dialogue" &&
          !latestJourney.minorSafeguards.futureSelfDialogueEnabled))
    ) {
      reasonCode = "MINOR_DEFAULT_OFF_SAFEGUARD";
      supportGuidance = "Minor protection policy keeps public sharing, marketing, and unapproved future-self dialogue disabled by default.";
    } else if (purposeJourneys.some((entry) => entry.revocationStatus === "statutory_retention_only")) {
      reasonCode = "STATUTORY_RETENTION_ONLY_NO_PROCESSING";
      supportGuidance = "Customer withdrew consent; record is retained strictly for statutory compliance and cannot be used for generation, retry, or marketing.";
    } else if (
      purposeJourneys.some((entry) => entry.revocationStatus === "withdrawn") ||
      purposeConsents.some((entry) => entry.status === "withdrawn")
    ) {
      reasonCode = "CONSENT_WITHDRAWN";
      supportGuidance = "Consent was withdrawn by the data subject or guardian; old tasks cannot be retried without a new consent grant.";
    } else if (
      purposeJourneys.some((entry) => entry.expiresAt !== null && entry.expiresAt <= nowIso) ||
      purposeConsents.some((entry) => entry.expiresAt !== null && entry.expiresAt <= nowIso)
    ) {
      reasonCode = "CONSENT_EXPIRED";
      supportGuidance = "Consent validity period has expired; request a renewed authorization receipt before resuming.";
    } else {
      const validCore = purposeConsents.find(
        (entry) =>
          entry.status === "active" &&
          (entry.expiresAt === null || entry.expiresAt > nowIso) &&
          consentScopeAllows(entry.scope, requirementScope),
      );
      const validJourney =
        purposeJourneys.length === 0
          ? undefined
          : purposeJourneys.find(
              (entry) =>
                entry.revocationStatus === "active" &&
                (entry.expiresAt === null || entry.expiresAt > nowIso) &&
                consentScopeAllows(entry.scope, requirementScope) &&
                (query.productFeature === undefined || entry.productFeature === query.productFeature),
            );
      if (validCore !== undefined && (purposeJourneys.length === 0 || validJourney !== undefined)) {
        decision = "ALLOW";
        reasonCode = "ACTIVE_CONSENT_VERIFIED";
        supportGuidance = "Active purpose-bound consent verified within validity window.";
      } else if (purposeConsents.length > 0 || matchingJourneys.length > 0) {
        reasonCode = "SCOPE_OR_FEATURE_MISMATCH";
        supportGuidance = "Existing consent covers a different asset, action, or product feature; separate authorization is required for the new scope.";
      }
    }

    return {
      schemaVersion: "ltm.support-consent-explanation.v1",
      subjectReference: redactReference("subject", supportActor.tenantId, participantId),
      assetReference: redactReference("asset", supportActor.tenantId, assetId),
      requestedPurpose: purpose,
      requestedFeature: query.productFeature ?? null,
      requestedAction: requiredAction,
      decision,
      reasonCode,
      journeyKind: latestJourney?.journeyKind ?? null,
      privacyPolicyVersion: latestJourney?.privacyPolicyVersion ?? purposeConsents[0]?.policyVersion ?? null,
      statutoryRetentionMarked: purposeJourneys.some((entry) => entry.statutoryRetention.retained),
      minorSafeguardsActive:
        latestJourney?.minorSafeguards.isMinor === true || purposeConsents.some((entry) => entry.isMinor),
      evaluatedAt: nowIso,
      supportGuidance,
    };
  }

  #validateJourneyEvidence(
    actor: ActorContext,
    input: RecordConsentJourneyInput,
    nowMs: number,
    portraitDisclosureSha256: string,
    generalTermsSha256?: string,
  ): GrantorCapacity {
    switch (input.journeyKind) {
      case "uploader_self": {
        return "self";
      }
      case "other_adult": {
        const verification = input.otherAdultVerification;
        if (
          verification === undefined ||
          verification.unilateralUploaderAssertion === true ||
          !SHA256_HEX.test(verification.invitationOrMandateSha256)
        ) {
          throw new DomainError(
            "CONSENT_REQUIRED",
            "Uploading another adult's photo (e.g. ex-partner or stranger) without verified subject authorization is forbidden",
          );
        }
        return verification.mode === "direct_subject_session" ? "self" : "authorized_agent";
      }
      case "minor_with_guardian": {
        const guardian = input.guardianVerification;
        if (
          guardian === undefined ||
          guardian.verifiedRelationship !== true ||
          !IDENTIFIER.test(guardian.verificationEvidenceId) ||
          !SHA256_HEX.test(guardian.guardianIndependentDisclosureSha256)
        ) {
          throw new DomainError(
            "GUARDIAN_VERIFICATION_REQUIRED",
            "Guardian relationship verification evidence and independent guardian disclosure are required for minor participants",
          );
        }
        if (
          (generalTermsSha256 !== undefined &&
            guardian.guardianIndependentDisclosureSha256 === generalTermsSha256) ||
          guardian.guardianIndependentDisclosureSha256 === ""
        ) {
          throw new DomainError(
            "GUARDIAN_VERIFICATION_REQUIRED",
            "Guardian authorization disclosure must be independent from general Terms of Service",
          );
        }
        return "guardian";
      }
      case "studio_customer": {
        const studio = input.studioIntakeVerification;
        if (
          studio === undefined ||
          !IDENTIFIER.test(studio.studioPartnerId) ||
          actor.partnerId === undefined ||
          actor.partnerId !== studio.studioPartnerId ||
          !["in_store_qr_signed", "counter_pad_signed"].includes(studio.method) ||
          !SHA256_HEX.test(studio.intakeReceiptSha256)
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Studio customer upload requires an authenticated studio partner context and a signed customer intake receipt",
          );
        }
        if (
          ["marketing", "marketing_promotion", "model_training", "public_discovery"].includes(
            input.processingPurpose,
          ) ||
          input.productFeature === "marketing_showcase" ||
          input.productFeature === "public_sharing"
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Studio proxy upload cannot grant marketing, public discovery, or model-training rights over customer portraits",
          );
        }
        if (input.expiresAt === undefined || input.expiresAt === null) {
          throw new DomainError("VALIDATION_FAILED", "Studio customer proxy consent requires a bounded expiresAt");
        }
        const expiryMs = Date.parse(input.expiresAt);
        if (!Number.isFinite(expiryMs) || expiryMs <= nowMs || expiryMs - nowMs > MAX_STUDIO_RETENTION_MS) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "Studio customer proxy consent expiry must be in the future and at most 90 days",
          );
        }
        return "authorized_agent";
      }
      case "partner_agent": {
        const partner = input.partnerAgentVerification;
        if (
          partner === undefined ||
          !IDENTIFIER.test(partner.partnerId) ||
          actor.partnerId === undefined ||
          actor.partnerId !== partner.partnerId ||
          !IDENTIFIER.test(partner.partnerAgreementId) ||
          !SHA256_HEX.test(partner.customerConsentArtifactSha256) ||
          partner.customerConsentArtifactSha256 === generalTermsSha256
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Partner agent consent requires matching authenticated partnerId, partnerAgreementId, and unbundled customer consent artifact",
          );
        }
        if (input.channel !== "partner_api") {
          throw new DomainError("VALIDATION_FAILED", "partner_agent consent journey must record channel partner_api");
        }
        if (
          ["marketing", "marketing_promotion", "model_training", "public_discovery"].includes(
            input.processingPurpose,
          ) ||
          portraitDisclosureSha256 === generalTermsSha256
        ) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Partner agent cannot self-authorize marketing, public discovery, or model training",
          );
        }
        return "authorized_agent";
      }
    }
  }
}
