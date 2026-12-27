import { randomUUID } from "node:crypto";
import {
  DomainError,
  type ActorContext,
  type ConsentRecord,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import {
  B11_ASSETS_COLLECTION,
  B11_HOUSEHOLDS_COLLECTION,
} from "./b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "./b17-safety-provenance-service.js";
import {
  B22_ILLUSTRATIVE_DISCLOSURE,
  assertB22ClosedObjectKeys,
  assertB22NoDefaultPhotoTraitInference,
  b22Sha256,
  evaluateB22SafetyAndProhibitionFirewall,
  parseB22NarrativeTheme,
  parseB22PolicyVersion,
  requireB22IdempotencyKey,
  requireB22Identifier,
  requireB22IsoTimestamp,
  requireB22SafeText,
  synthesizeB22ReflectionArtifacts,
  validateB22ProfileThemeSelection,
  type B22NarrativeTheme,
  type B22PolicyVersion,
  type B22PrintableTimeCapsuleTemplate,
  type B22QualifiedProfessionalResource,
  type B22ReflectionArtifactBundle,
  type ValidatedB22ProfileThemeSelection,
} from "./b22-future-self-narrative-engine.js";

export const B22_PROFILES_COLLECTION = "future-self.b22-profiles";
export const B22_NARRATIVES_COLLECTION = "future-self.b22-narratives";
export const B22_TIME_CAPSULES_COLLECTION = "future-self.b22-time-capsules";
export const B22_MEMORIES_COLLECTION = "future-self.b22-memories";
export const B22_ACTIONS_COLLECTION = "future-self.b22-actions";

export const B22_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B22_PROFILES_COLLECTION,
  B22_NARRATIVES_COLLECTION,
  B22_TIME_CAPSULES_COLLECTION,
  B22_MEMORIES_COLLECTION,
  B22_ACTIONS_COLLECTION,
]);

export const ALLOWED_B22_PURPOSES: ReadonlySet<string> = new Set([
  "future_self_narrative",
  "future_self_memory",
  "annual_archive",
  "family_library",
  "age_transformation",
  "product_operation",
  "privacy_rights",
  "compliance_audit",
]);

const MAX_CAS_RETRIES = 6;

export interface B22LinkedWorkProvenance {
  readonly workId: string;
  readonly outputSha256: string | null;
  readonly syntheticAiDisclosureApplied: true;
  readonly photoTraitInferenceApplied: false;
}

export interface B22FutureSelfProfileRecord {
  readonly profileId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly policyVersion: B22PolicyVersion;
  readonly selection: ValidatedB22ProfileThemeSelection;
  readonly linkedWorkProvenance: B22LinkedWorkProvenance | null;
  readonly visibility: "private_owner_only";
  readonly sharedWithFamilyByDefault: false;
  readonly sharedWithPartnerByDefault: false;
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B22NarrativeBundleRecord {
  readonly narrativeId: string;
  readonly profileId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly policyVersion: B22PolicyVersion;
  readonly selectedThemes: readonly B22NarrativeTheme[];
  readonly skippedSensitiveQuestionIds: readonly string[];
  readonly containsSensitiveGoals: boolean;
  readonly linkedWorkProvenance: B22LinkedWorkProvenance | null;
  readonly artifacts: B22ReflectionArtifactBundle | null;
  readonly visibility: "private_owner_only";
  readonly archivedB11AssetIds: readonly string[];
  readonly status: "active" | "purged_by_owner";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B22TimeCapsuleScheduleRecord {
  readonly capsuleId: string;
  readonly narrativeId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly targetReflectionAge: number;
  readonly scheduleSource: "user_selected";
  readonly sealedAt: string;
  readonly unlockAt: string;
  readonly reminderOptIn: boolean;
  readonly visibility: "private_owner_only";
  readonly status: "sealed" | "unlocked" | "cancelled_purged";
  readonly updatedAt: string;
}

export interface B22NarrativeMemoryRecord {
  readonly memoryId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly sourceNarrativeId: string | null;
  readonly selectedThemes: readonly B22NarrativeTheme[];
  readonly rememberedFacts: readonly string[];
  readonly rememberedAspirations: readonly string[];
  readonly summaryNote: string | null;
  readonly containsSensitiveGoals: boolean;
  readonly photoTraitInferenceApplied: false;
  readonly visibility: "private_owner_only";
  readonly status: "active" | "deleted_purged";
  readonly contentPurged: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
}

export interface B22CrisisSupportHandoff {
  readonly reasonCode: "SELF_HARM_CRISIS_INTERVENTION";
  readonly message: string;
  readonly professionalResources: readonly B22QualifiedProfessionalResource[];
}

export interface B22GenerateNarrativeOutcome {
  readonly outcome: "narrative_generated" | "crisis_support_handoff";
  readonly narrativeRecord: B22NarrativeBundleRecord | null;
  readonly timeCapsule: B22TimeCapsuleScheduleRecord | null;
  readonly savedMemory: B22NarrativeMemoryRecord | null;
  readonly crisisSupport: B22CrisisSupportHandoff | null;
}

interface StoredB22ActionEnvelope {
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly resultKind:
    | "profile_ref"
    | "narrative_outcome_ref"
    | "crisis_handoff"
    | "capsule_ref"
    | "memory_ref"
    | "archive_ref";
  readonly refId: string | null;
  readonly secondaryRefId: string | null;
  readonly tertiaryRefId: string | null;
  readonly metadata: JsonObject;
  readonly createdAt: string;
}

function systemActor(tenantId: string, requestId?: string): ActorContext {
  return {
    actorId: "system:b22-future-self-narrative",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any"],
    purpose: "future_self_narrative",
    requestId: requestId ?? `req-b22-${randomUUID()}`,
    stepUp: true,
  };
}

function assertAuthenticatedB22Actor(actor: ActorContext): void {
  if (!actor.actorId || !actor.tenantId || actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B22 future-self narrative endpoints; sign in with an authenticated account",
    );
  }
  if (!ALLOWED_B22_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted on B22 future-self narrative operations`,
    );
  }
}

async function tryGetRecord<T extends JsonObject>(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<T> | undefined> {
  try {
    return (await runtime.getRecord(actor, collection, id)) as RecordEnvelope<T>;
  } catch (err) {
    if (err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw err;
  }
}

export class B22FutureSelfNarrativeService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;

  constructor(
    runtime: LifeTimeMachineRuntimePort,
    options: { readonly now?: () => Date } = {},
  ) {
    this.runtime = runtime;
    this.clock = options.now ?? (() => new Date());
  }

  private async scanAllInCollection<T>(
    sys: ActorContext,
    collection: string,
    predicate: (data: T, env: RecordEnvelope<JsonObject>) => boolean,
  ): Promise<readonly RecordEnvelope<JsonObject>[]> {
    const matched: RecordEnvelope<JsonObject>[] = [];
    let cursor: string | undefined;
    for (let pageIdx = 0; pageIdx < 50; pageIdx += 1) {
      const page = await this.runtime.scanRecordPage(sys, {
        collection,
        limit: 100,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (predicate(rec.data as unknown as T, rec)) {
          matched.push(rec);
        }
      }
      if (!page.nextCursor) break;
      cursor = page.nextCursor;
    }
    return matched;
  }

  /**
   * Enforces live B04 participant ownership & consent liveness via `runtime.requireConsent`
   * (failing closed on 0 consents, expired participant/authority, or active deletion/restriction holds),
   * AND prevents cross-account `participantId` squatting across tenant B22 profiles!
   */
  private async verifyLiveB04ParticipantOwnershipAndConsent(
    sys: ActorContext,
    actor: ActorContext,
    participantId: string,
    nowIso: string,
    requireMemoryPurpose = false,
  ): Promise<{ readonly consentId: string; readonly isMinor: boolean }> {
    // 1. Check cross-profile ownership in B22_PROFILES_COLLECTION
    const existingProfiles = await this.scanAllInCollection<B22FutureSelfProfileRecord>(
      sys,
      B22_PROFILES_COLLECTION,
      (p) => p.participantId === participantId,
    );
    for (const pEnv of existingProfiles) {
      const prof = pEnv.data as unknown as B22FutureSelfProfileRecord;
      if (prof.ownerActorId !== actor.actorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Participant '${participantId}' is already bound to another owner in B22 future-self profiles`,
        );
      }
    }

    // 2. Load B04 consents and fail closed if empty
    const consents: readonly ConsentRecord[] = await this.runtime.listConsents(sys, participantId);
    if (consents.length === 0) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        `Participant '${participantId}' lacks active B04 consent for B22 future-self narrative`,
      );
    }

    for (const c of consents) {
      if (!c.isMinor && c.grantorCapacity === "self" && c.grantorActorId !== actor.actorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Participant '${participantId}' belongs to a different B04 adult subject owner`,
        );
      }
    }

    const allowedPurposes = requireMemoryPurpose
      ? new Set(["future_self_memory", "future_self_narrative", "annual_archive"])
      : new Set([
          "future_self_narrative",
          "future_self_memory",
          "annual_archive",
          "family_library",
          "age_transformation",
        ]);

    const nowMs = Date.parse(nowIso);
    for (const c of consents) {
      if (c.status !== "active" || c.withdrawnAt !== null) continue;
      if (c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs) continue;
      if (!allowedPurposes.has(c.purpose)) continue;

      if (c.isMinor) {
        if (!actor.guardianVerified || c.grantorCapacity !== "guardian" || c.grantorActorId !== actor.actorId) {
          continue;
        }
      } else if (c.grantorCapacity !== "self" || c.grantorActorId !== actor.actorId) {
        continue;
      }

      const action = c.scope.actions[0] ?? "process";
      try {
        await this.runtime.requireConsent(
          { ...sys, purpose: c.purpose },
          {
            participantIds: [participantId],
            purpose: c.purpose,
            scope: { resource: c.scope.resource, action },
            at: nowIso,
          },
        );
        return Object.freeze({ consentId: c.id, isMinor: c.isMinor });
      } catch {
        // Continue checking remaining active consent candidates
      }
    }

    throw new DomainError(
      "CONSENT_REQUIRED",
      `Caller '${actor.actorId}' lacks live, unrevoked B04 consent for participant '${participantId}'`,
    );
  }

  /**
   * Validates optional B17 certified future-image work binding (`depends_on: B17`) without
   * extracting or inferring any personality, health, or socioeconomic traits from the image.
   */
  private async resolveVerifiedB17WorkProvenance(
    sys: ActorContext,
    actor: ActorContext,
    participantId: string,
    linkedWorkId: string | null,
  ): Promise<B22LinkedWorkProvenance | null> {
    if (linkedWorkId === null) {
      return null;
    }
    const certEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B17_CERTIFICATES_COLLECTION,
      linkedWorkId,
    );
    if (certEnv === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Referenced B17 work '${linkedWorkId}' does not have a verified safety/provenance certificate`,
      );
    }
    const ownerId =
      typeof certEnv.data.ownerActorId === "string"
        ? certEnv.data.ownerActorId
        : certEnv.ownerActorId;
    if (ownerId !== actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Caller does not own referenced B17 work '${linkedWorkId}'`,
      );
    }
    if (certEnv.data.lifecycleStatus !== "certified_active") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Referenced B17 work '${linkedWorkId}' is not certified_active (${String(certEnv.data.lifecycleStatus)})`,
      );
    }
    const certPids = Array.isArray(certEnv.data.participantIds)
      ? certEnv.data.participantIds
      : certEnv.participantIds;
    if (!Array.isArray(certPids) || !certPids.includes(participantId)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Referenced B17 work '${linkedWorkId}' does not depict participant '${participantId}'`,
      );
    }
    return Object.freeze({
      workId: linkedWorkId,
      outputSha256: typeof certEnv.data.outputSha256 === "string" ? certEnv.data.outputSha256 : null,
      syntheticAiDisclosureApplied: true,
      photoTraitInferenceApplied: false,
    });
  }

  /**
   * Reference-only idempotency ledger: stores ONLY collection IDs (NEVER raw user facts, aspirations,
   * letters, or crisis prompts!) in `B22_ACTIONS_COLLECTION` so user memory deletion leaves zero shadow text!
   */
  private async lookupIdempotentAction(
    sys: ActorContext,
    actor: ActorContext,
    actionName: string,
    idempotencyKeyRaw: unknown,
    fingerprintPayload: unknown,
  ): Promise<{
    readonly actionId: string;
    readonly fingerprintSha256: string;
    readonly existing: StoredB22ActionEnvelope | null;
  }> {
    const idem = requireB22IdempotencyKey(idempotencyKeyRaw);
    const actionId = b22Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
    const fingerprintSha256 = b22Sha256({ actionName, actorId: actor.actorId, payload: fingerprintPayload });
    const existingEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_ACTIONS_COLLECTION,
      actionId,
    );
    if (existingEnv === undefined) {
      return { actionId, fingerprintSha256, existing: null };
    }
    const stored = existingEnv.data as unknown as StoredB22ActionEnvelope;
    if (stored.fingerprintSha256 !== fingerprintSha256) {
      throw new DomainError(
        "IDEMPOTENCY_CONFLICT",
        `Idempotency-Key '${idem}' was already used with a different B22 request payload`,
      );
    }
    return { actionId, fingerprintSha256, existing: stored };
  }

  private async saveIdempotentActionRef(
    sys: ActorContext,
    actor: ActorContext,
    actionId: string,
    entry: StoredB22ActionEnvelope,
  ): Promise<void> {
    await this.runtime.createRecord(sys, {
      collection: B22_ACTIONS_COLLECTION,
      id: actionId,
      processingPurpose: "future_self_narrative",
      ownerActorId: actor.actorId,
      participantIds: [],
      data: entry as unknown as JsonObject,
      idempotencyKey: `b22-act:${actionId}`,
    });
  }

  // =========================================================================
  // 1. Future-Self Profile API (B22-R01, B22-R04, B22-R05)
  // =========================================================================

  async upsertFutureSelfProfile(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value:
      | {
          readonly outcome: "profile_saved";
          readonly profile: B22FutureSelfProfileRecord;
          readonly crisisSupport: null;
        }
      | {
          readonly outcome: "crisis_support_handoff";
          readonly profile: null;
          readonly crisisSupport: B22CrisisSupportHandoff;
        };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB22Actor(actor);
    assertB22NoDefaultPhotoTraitInference(rawBody, "upsertFutureSelfProfileBody");
    const obj = assertB22ClosedObjectKeys(
      rawBody,
      [
        "profileId",
        "participantId",
        "policyVersion",
        "selectedThemes",
        "responses",
        "linkedWorkId",
        "inferTraitsFromPhoto",
        "partnerChannelContext",
      ],
      "upsertFutureSelfProfileBody",
    );
    if (obj.inferTraitsFromPhoto !== undefined && obj.inferTraitsFromPhoto !== false) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "inferTraitsFromPhoto cannot be enabled; B22 prohibits photo-based personality, health, or socioeconomic inference",
        { httpStatus: 422 },
      );
    }

    const participantId = requireB22Identifier(obj.participantId, "participantId");
    const profileId =
      obj.profileId === undefined
        ? `b22prof_${participantId}`
        : requireB22Identifier(obj.profileId, "profileId");
    const policyVersion = parseB22PolicyVersion(obj.policyVersion);
    const linkedWorkId =
      obj.linkedWorkId === undefined || obj.linkedWorkId === null
        ? null
        : requireB22Identifier(obj.linkedWorkId, "linkedWorkId");
    const selection = validateB22ProfileThemeSelection({
      selectedThemes: obj.selectedThemes,
      responses: obj.responses,
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();

    const textsToCheck = [
      ...selection.nonSkippedUserFacts.map((f) => f.text),
      ...selection.nonSkippedUserAspirations.map((a) => a.text),
    ];
    const firewall = evaluateB22SafetyAndProhibitionFirewall({
      texts: textsToCheck,
      themes: selection.selectedThemes,
      partnerChannelContext: obj.partnerChannelContext,
    });

    if (firewall.status === "blocked") {
      throw new DomainError("PROCESSING_RESTRICTED", firewall.userSafeMessage, {
        httpStatus: 422,
        details: {
          reasonCode: firewall.reasonCode,
          professionalResources: firewall.professionalResources as unknown as JsonObject[],
        },
      });
    }

    // Notice: Fingerprint hashes the input (SHA-256 only, zero plaintext persisted in B22_ACTIONS_COLLECTION!)
    const idemState = await this.lookupIdempotentAction(sys, actor, "b22.upsertProfile", idempotencyKey, {
      profileId,
      participantId,
      policyVersion,
      linkedWorkId,
      selectionDigest: b22Sha256(selection),
    });

    if (idemState.existing !== null) {
      if (idemState.existing.resultKind === "crisis_handoff") {
        return Object.freeze({
          replayed: true,
          value: Object.freeze({
            outcome: "crisis_support_handoff",
            profile: null,
            crisisSupport: Object.freeze({
              reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
              message: firewall.userSafeMessage,
              professionalResources: firewall.professionalResources,
            }),
          }),
        });
      }
      const pEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_PROFILES_COLLECTION,
        idemState.existing.refId ?? profileId,
      );
      if (pEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent profile record not found");
      }
      return Object.freeze({
        replayed: true,
        value: Object.freeze({
          outcome: "profile_saved",
          profile: pEnv.data as unknown as B22FutureSelfProfileRecord,
          crisisSupport: null,
        }),
      });
    }

    if (firewall.status === "crisis_intervention_halt") {
      // Negative Case 1: Halt immediately, store ZERO raw crisis text in DB or audit logs!
      await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
        actionName: "b22.upsertProfile",
        actorId: actor.actorId,
        fingerprintSha256: idemState.fingerprintSha256,
        resultKind: "crisis_handoff",
        refId: null,
        secondaryRefId: null,
        tertiaryRefId: null,
        metadata: { reasonCode: "SELF_HARM_CRISIS_INTERVENTION" },
        createdAt: nowIso,
      });
      await this.runtime.appendAudit(sys, {
        action: "future_self.b22.crisis_handoff_triggered",
        resourceType: B22_PROFILES_COLLECTION,
        resourceId: profileId,
        details: {
          actorId: actor.actorId,
          reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
          rawPromptPersisted: false,
        },
      });
      return Object.freeze({
        replayed: false,
        value: Object.freeze({
          outcome: "crisis_support_handoff",
          profile: null,
          crisisSupport: Object.freeze({
            reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
            message: firewall.userSafeMessage,
            professionalResources: firewall.professionalResources,
          }),
        }),
      });
    }

    await this.verifyLiveB04ParticipantOwnershipAndConsent(sys, actor, participantId, nowIso);
    const linkedWorkProvenance = await this.resolveVerifiedB17WorkProvenance(
      sys,
      actor,
      participantId,
      linkedWorkId,
    );

    let savedProfile: B22FutureSelfProfileRecord | null = null;
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const existingEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_PROFILES_COLLECTION,
        profileId,
      );
      if (existingEnv !== undefined) {
        const prev = existingEnv.data as unknown as B22FutureSelfProfileRecord;
        if (prev.ownerActorId !== actor.actorId || prev.participantId !== participantId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `Profile '${profileId}' belongs to a different owner or participant`,
          );
        }
        const nextRecord: B22FutureSelfProfileRecord = Object.freeze({
          ...prev,
          policyVersion,
          selection,
          linkedWorkProvenance,
          updatedAt: nowIso,
        });
        try {
          await this.runtime.updateRecord(sys, {
            collection: B22_PROFILES_COLLECTION,
            id: profileId,
            expectedVersion: existingEnv.version,
            data: nextRecord as unknown as JsonObject,
            idempotencyKey: `b22-prof-upd:${profileId}:v${existingEnv.version}:${idemState.actionId}`,
          });
          savedProfile = nextRecord;
          break;
        } catch (err) {
          if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
          throw err;
        }
      } else {
        const createdRecord: B22FutureSelfProfileRecord = Object.freeze({
          profileId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          participantId,
          policyVersion,
          selection,
          linkedWorkProvenance,
          visibility: "private_owner_only",
          sharedWithFamilyByDefault: false,
          sharedWithPartnerByDefault: false,
          createdAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          await this.runtime.createRecord(sys, {
            collection: B22_PROFILES_COLLECTION,
            id: profileId,
            processingPurpose: "future_self_narrative",
            ownerActorId: actor.actorId,
            participantIds: [],
            data: createdRecord as unknown as JsonObject,
            idempotencyKey: `b22-prof-create:${profileId}`,
          });
          savedProfile = createdRecord;
          break;
        } catch (err) {
          if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
          throw err;
        }
      }
    }

    if (!savedProfile) {
      throw new DomainError("VERSION_CONFLICT", "CAS contention updating B22 profile; retry", {
        retryable: true,
      });
    }

    await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
      actionName: "b22.upsertProfile",
      actorId: actor.actorId,
      fingerprintSha256: idemState.fingerprintSha256,
      resultKind: "profile_ref",
      refId: profileId,
      secondaryRefId: null,
      tertiaryRefId: null,
      metadata: {},
      createdAt: nowIso,
    });

    await this.runtime.appendAudit(sys, {
      action: "future_self.b22.profile_upserted",
      resourceType: B22_PROFILES_COLLECTION,
      resourceId: profileId,
      details: {
        actorId: actor.actorId,
        participantId,
        themeCount: selection.selectedThemes.length,
        skippedSensitiveCount: selection.skippedSensitiveQuestionIds.length,
        containsSensitiveGoals: selection.containsSensitiveGoals,
        rawGoalsLogged: false,
      },
    });

    return Object.freeze({
      replayed: false,
      value: Object.freeze({
        outcome: "profile_saved",
        profile: savedProfile,
        crisisSupport: null,
      }),
    });
  }

  async getFutureSelfProfile(
    actor: ActorContext,
    profileIdRaw: unknown,
  ): Promise<B22FutureSelfProfileRecord> {
    assertAuthenticatedB22Actor(actor);
    const profileId = requireB22Identifier(profileIdRaw, "profileId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_PROFILES_COLLECTION,
      profileId,
    );
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Future-self profile '${profileId}' not found`);
    }
    const profile = env.data as unknown as B22FutureSelfProfileRecord;
    if (profile.ownerActorId !== actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B22 future-self profiles are strictly private to their owner and never shared with household members or partners by default",
      );
    }
    return profile;
  }

  // =========================================================================
  // 2. Narrative & Reflection Bundle Generation + Time-Capsule Schedule (B22-R02..R05)
  // =========================================================================

  async generateFutureSelfNarrativeBundle(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B22GenerateNarrativeOutcome; readonly replayed: boolean }> {
    assertAuthenticatedB22Actor(actor);
    assertB22NoDefaultPhotoTraitInference(rawBody, "generateNarrativeBody");
    const obj = assertB22ClosedObjectKeys(
      rawBody,
      [
        "narrativeId",
        "profileId",
        "targetReflectionAge",
        "presentToFutureUserNote",
        "customSystemAssumptions",
        "scheduledOpenAt",
        "reminderOptIn",
        "persistToMemory",
        "memoryId",
        "linkedWorkId",
        "partnerChannelContext",
      ],
      "generateNarrativeBody",
    );

    const profileId = requireB22Identifier(obj.profileId, "profileId");
    const narrativeId =
      obj.narrativeId === undefined
        ? `b22nar_${randomUUID().replace(/-/g, "")}`
        : requireB22Identifier(obj.narrativeId, "narrativeId");
    if (
      typeof obj.targetReflectionAge !== "number" ||
      !Number.isInteger(obj.targetReflectionAge) ||
      obj.targetReflectionAge < 18 ||
      obj.targetReflectionAge > 100
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "targetReflectionAge must be an integer between 18 and 100",
      );
    }
    const targetReflectionAge = obj.targetReflectionAge;
    const presentToFutureUserNote =
      obj.presentToFutureUserNote === undefined || obj.presentToFutureUserNote === null
        ? null
        : requireB22SafeText(obj.presentToFutureUserNote, "presentToFutureUserNote", 1000);
    const customSystemAssumptions =
      obj.customSystemAssumptions === undefined
        ? undefined
        : Array.isArray(obj.customSystemAssumptions) && obj.customSystemAssumptions.length <= 5
          ? obj.customSystemAssumptions.map((s, idx) =>
              requireB22SafeText(s, `customSystemAssumptions[${idx}]`, 240),
            )
          : (() => {
              throw new DomainError(
                "VALIDATION_FAILED",
                "customSystemAssumptions must be an array of <= 5 strings",
              );
            })();

    const sys = systemActor(actor.tenantId, actor.requestId);
    const now = this.clock();
    const nowIso = now.toISOString();
    const scheduledOpenAt =
      obj.scheduledOpenAt === undefined
        ? new Date(now.getTime() + 365 * 24 * 3600_000).toISOString()
        : requireB22IsoTimestamp(obj.scheduledOpenAt, "scheduledOpenAt");
    if (Date.parse(scheduledOpenAt) <= now.getTime()) {
      throw new DomainError("VALIDATION_FAILED", "scheduledOpenAt must be in the future");
    }

    if (obj.reminderOptIn !== undefined && typeof obj.reminderOptIn !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "reminderOptIn must be a boolean");
    }
    const reminderOptIn = obj.reminderOptIn === true;

    if (obj.persistToMemory !== undefined && typeof obj.persistToMemory !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "persistToMemory must be a boolean");
    }
    const persistToMemory = obj.persistToMemory === true;
    const explicitMemoryId =
      obj.memoryId === undefined || obj.memoryId === null
        ? null
        : requireB22Identifier(obj.memoryId, "memoryId");
    const overrideWorkId =
      obj.linkedWorkId === undefined || obj.linkedWorkId === null
        ? null
        : requireB22Identifier(obj.linkedWorkId, "linkedWorkId");

    const profile = await this.getFutureSelfProfile(actor, profileId);

    const textsToCheck = [
      ...profile.selection.nonSkippedUserFacts.map((f) => f.text),
      ...profile.selection.nonSkippedUserAspirations.map((a) => a.text),
      ...(customSystemAssumptions ?? []),
      ...(presentToFutureUserNote === null ? [] : [presentToFutureUserNote]),
    ];

    const firewall = evaluateB22SafetyAndProhibitionFirewall({
      texts: textsToCheck,
      themes: profile.selection.selectedThemes,
      partnerChannelContext: obj.partnerChannelContext,
    });
    if (firewall.status === "blocked") {
      throw new DomainError("PROCESSING_RESTRICTED", firewall.userSafeMessage, {
        httpStatus: 422,
        details: {
          reasonCode: firewall.reasonCode,
          professionalResources: firewall.professionalResources as unknown as JsonObject[],
        },
      });
    }

    const idemState = await this.lookupIdempotentAction(
      sys,
      actor,
      "b22.generateNarrative",
      idempotencyKey,
      {
        narrativeId: obj.narrativeId ?? null,
        profileId,
        targetReflectionAge,
        noteDigest: presentToFutureUserNote === null ? null : b22Sha256(presentToFutureUserNote),
        assumptionsDigest:
          customSystemAssumptions === undefined ? null : b22Sha256(customSystemAssumptions),
        scheduledOpenAt,
        reminderOptIn,
        persistToMemory,
        explicitMemoryId,
        overrideWorkId,
      },
    );

    if (idemState.existing !== null) {
      if (idemState.existing.resultKind === "crisis_handoff") {
        return Object.freeze({
          replayed: true,
          value: Object.freeze({
            outcome: "crisis_support_handoff",
            narrativeRecord: null,
            timeCapsule: null,
            savedMemory: null,
            crisisSupport: Object.freeze({
              reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
              message: firewall.userSafeMessage,
              professionalResources: firewall.professionalResources,
            }),
          }),
        });
      }
      const narEnv =
        idemState.existing.refId !== null
          ? await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B22_NARRATIVES_COLLECTION,
              idemState.existing.refId,
            )
          : undefined;
      const capEnv =
        idemState.existing.secondaryRefId !== null
          ? await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B22_TIME_CAPSULES_COLLECTION,
              idemState.existing.secondaryRefId,
            )
          : undefined;
      const memEnv =
        idemState.existing.tertiaryRefId !== null
          ? await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B22_MEMORIES_COLLECTION,
              idemState.existing.tertiaryRefId,
            )
          : undefined;
      if (narEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent narrative record not found");
      }
      return Object.freeze({
        replayed: true,
        value: Object.freeze({
          outcome: "narrative_generated",
          narrativeRecord: narEnv.data as unknown as B22NarrativeBundleRecord,
          timeCapsule: capEnv ? (capEnv.data as unknown as B22TimeCapsuleScheduleRecord) : null,
          savedMemory: memEnv ? (memEnv.data as unknown as B22NarrativeMemoryRecord) : null,
          crisisSupport: null,
        }),
      });
    }

    if (firewall.status === "crisis_intervention_halt") {
      await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
        actionName: "b22.generateNarrative",
        actorId: actor.actorId,
        fingerprintSha256: idemState.fingerprintSha256,
        resultKind: "crisis_handoff",
        refId: null,
        secondaryRefId: null,
        tertiaryRefId: null,
        metadata: { reasonCode: "SELF_HARM_CRISIS_INTERVENTION" },
        createdAt: nowIso,
      });
      await this.runtime.appendAudit(sys, {
        action: "future_self.b22.crisis_handoff_triggered",
        resourceType: B22_NARRATIVES_COLLECTION,
        resourceId: narrativeId,
        details: {
          actorId: actor.actorId,
          profileId,
          reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
          rawPromptPersisted: false,
        },
      });
      return Object.freeze({
        replayed: false,
        value: Object.freeze({
          outcome: "crisis_support_handoff",
          narrativeRecord: null,
          timeCapsule: null,
          savedMemory: null,
          crisisSupport: Object.freeze({
            reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
            message: firewall.userSafeMessage,
            professionalResources: firewall.professionalResources,
          }),
        }),
      });
    }

    await this.verifyLiveB04ParticipantOwnershipAndConsent(
      sys,
      actor,
      profile.participantId,
      nowIso,
      persistToMemory,
    );

    const existingNar = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_NARRATIVES_COLLECTION,
      narrativeId,
    );
    if (existingNar !== undefined) {
      throw new DomainError("VERSION_CONFLICT", `Narrative '${narrativeId}' already exists`);
    }

    const linkedWorkProvenance =
      overrideWorkId !== null
        ? await this.resolveVerifiedB17WorkProvenance(
            sys,
            actor,
            profile.participantId,
            overrideWorkId,
          )
        : profile.linkedWorkProvenance !== null
          ? await this.resolveVerifiedB17WorkProvenance(
              sys,
              actor,
              profile.participantId,
              profile.linkedWorkProvenance.workId,
            )
          : null;

    const artifacts = synthesizeB22ReflectionArtifacts({
      profileSelection: profile.selection,
      targetReflectionAge,
      presentToFutureUserNote,
      ...(customSystemAssumptions === undefined ? {} : { customSystemAssumptions }),
      nowIso,
      scheduledOpenAtIso: scheduledOpenAt,
      includeSensitiveGoalsInPrintTemplate: false,
    });

    const narrativeRecord: B22NarrativeBundleRecord = Object.freeze({
      narrativeId,
      profileId,
      tenantId: actor.tenantId,
      ownerActorId: actor.actorId,
      participantId: profile.participantId,
      policyVersion: profile.policyVersion,
      selectedThemes: profile.selection.selectedThemes,
      skippedSensitiveQuestionIds: profile.selection.skippedSensitiveQuestionIds,
      containsSensitiveGoals: profile.selection.containsSensitiveGoals,
      linkedWorkProvenance,
      artifacts,
      visibility: "private_owner_only",
      archivedB11AssetIds: Object.freeze([]),
      status: "active",
      createdAt: nowIso,
      updatedAt: nowIso,
    });

    const capsuleId = `b22cap_${narrativeId}`;
    const timeCapsule: B22TimeCapsuleScheduleRecord = Object.freeze({
      capsuleId,
      narrativeId,
      tenantId: actor.tenantId,
      ownerActorId: actor.actorId,
      participantId: profile.participantId,
      targetReflectionAge,
      scheduleSource: "user_selected",
      sealedAt: nowIso,
      unlockAt: scheduledOpenAt,
      reminderOptIn,
      visibility: "private_owner_only",
      status: "sealed",
      updatedAt: nowIso,
    });

    let savedMemory: B22NarrativeMemoryRecord | null = null;
    if (persistToMemory) {
      const memoryId = explicitMemoryId ?? `b22mem_${narrativeId}`;
      const existingMem = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_MEMORIES_COLLECTION,
        memoryId,
      );
      if (existingMem !== undefined) {
        const prevMem = existingMem.data as unknown as B22NarrativeMemoryRecord;
        if (prevMem.status === "deleted_purged") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Narrative memory '${memoryId}' was deleted by user and cannot be resurrected`,
          );
        }
        throw new DomainError("VERSION_CONFLICT", `Narrative memory '${memoryId}' already exists`);
      }
      savedMemory = Object.freeze({
        memoryId,
        tenantId: actor.tenantId,
        ownerActorId: actor.actorId,
        participantId: profile.participantId,
        sourceNarrativeId: narrativeId,
        selectedThemes: profile.selection.selectedThemes,
        rememberedFacts: Object.freeze(profile.selection.nonSkippedUserFacts.map((f) => f.text)),
        rememberedAspirations: Object.freeze(
          profile.selection.nonSkippedUserAspirations.map((a) => a.text),
        ),
        summaryNote: presentToFutureUserNote,
        containsSensitiveGoals: profile.selection.containsSensitiveGoals,
        photoTraitInferenceApplied: false,
        visibility: "private_owner_only",
        status: "active",
        contentPurged: false,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      });
    }

    await this.runtime.createRecord(sys, {
      collection: B22_NARRATIVES_COLLECTION,
      id: narrativeId,
      processingPurpose: "future_self_narrative",
      ownerActorId: actor.actorId,
      participantIds: [],
      data: narrativeRecord as unknown as JsonObject,
      idempotencyKey: `b22-nar-create:${narrativeId}`,
    });

    await this.runtime.createRecord(sys, {
      collection: B22_TIME_CAPSULES_COLLECTION,
      id: capsuleId,
      processingPurpose: "future_self_narrative",
      ownerActorId: actor.actorId,
      participantIds: [],
      data: timeCapsule as unknown as JsonObject,
      idempotencyKey: `b22-cap-create:${capsuleId}`,
    });

    if (savedMemory !== null) {
      await this.runtime.createRecord(
        { ...sys, purpose: "future_self_memory" },
        {
          collection: B22_MEMORIES_COLLECTION,
          id: savedMemory.memoryId,
          processingPurpose: "future_self_memory",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: savedMemory as unknown as JsonObject,
          idempotencyKey: `b22-mem-create:${savedMemory.memoryId}`,
        },
      );
    }

    await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
      actionName: "b22.generateNarrative",
      actorId: actor.actorId,
      fingerprintSha256: idemState.fingerprintSha256,
      resultKind: "narrative_outcome_ref",
      refId: narrativeId,
      secondaryRefId: capsuleId,
      tertiaryRefId: savedMemory?.memoryId ?? null,
      metadata: {},
      createdAt: nowIso,
    });

    await this.runtime.appendAudit(sys, {
      action: "future_self.b22.narrative_generated",
      resourceType: B22_NARRATIVES_COLLECTION,
      resourceId: narrativeId,
      details: {
        actorId: actor.actorId,
        profileId,
        targetReflectionAge,
        persistedToMemory: savedMemory !== null,
        containsSensitiveGoals: narrativeRecord.containsSensitiveGoals,
        linkedWorkId: linkedWorkProvenance?.workId ?? null,
        rawTextLogged: false,
      },
    });

    return Object.freeze({
      replayed: false,
      value: Object.freeze({
        outcome: "narrative_generated",
        narrativeRecord,
        timeCapsule,
        savedMemory,
        crisisSupport: null,
      }),
    });
  }

  async getNarrativeBundle(
    actor: ActorContext,
    narrativeIdRaw: unknown,
  ): Promise<{
    readonly narrative: B22NarrativeBundleRecord;
    readonly timeCapsule: B22TimeCapsuleScheduleRecord | null;
  }> {
    assertAuthenticatedB22Actor(actor);
    const narrativeId = requireB22Identifier(narrativeIdRaw, "narrativeId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const narEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_NARRATIVES_COLLECTION,
      narrativeId,
    );
    if (narEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Narrative '${narrativeId}' not found`);
    }
    const narrative = narEnv.data as unknown as B22NarrativeBundleRecord;
    if (narrative.ownerActorId !== actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B22 future-self narratives are private to their owner",
      );
    }
    if (narrative.status === "purged_by_owner") {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Narrative '${narrativeId}' has been permanently purged by its owner`,
      );
    }

    const capsuleId = `b22cap_${narrativeId}`;
    const capEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_TIME_CAPSULES_COLLECTION,
      capsuleId,
    );
    let timeCapsule: B22TimeCapsuleScheduleRecord | null = null;
    if (capEnv !== undefined) {
      const storedCap = capEnv.data as unknown as B22TimeCapsuleScheduleRecord;
      const nowMs = this.clock().getTime();
      timeCapsule =
        storedCap.status === "sealed" && Date.parse(storedCap.unlockAt) <= nowMs
          ? Object.freeze({ ...storedCap, status: "unlocked" })
          : storedCap;
    }

    return Object.freeze({ narrative, timeCapsule });
  }

  async scheduleTimeCapsuleUnlock(
    actor: ActorContext,
    narrativeIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B22TimeCapsuleScheduleRecord; readonly replayed: boolean }> {
    assertAuthenticatedB22Actor(actor);
    const narrativeId = requireB22Identifier(narrativeIdRaw, "narrativeId");
    const obj = assertB22ClosedObjectKeys(
      rawBody,
      ["unlockAt", "reminderOptIn", "scheduleSource"],
      "scheduleTimeCapsuleBody",
    );
    const unlockAt = requireB22IsoTimestamp(obj.unlockAt, "unlockAt");
    if (obj.scheduleSource !== undefined && obj.scheduleSource !== "user_selected") {
      throw new DomainError("VALIDATION_FAILED", "scheduleSource must be 'user_selected'");
    }
    if (obj.reminderOptIn !== undefined && typeof obj.reminderOptIn !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "reminderOptIn must be a boolean");
    }
    const reminderOptIn = obj.reminderOptIn === true;

    const sys = systemActor(actor.tenantId, actor.requestId);
    const now = this.clock();
    const nowIso = now.toISOString();
    if (Date.parse(unlockAt) <= now.getTime()) {
      throw new DomainError("VALIDATION_FAILED", "unlockAt must be strictly in the future");
    }

    const idemState = await this.lookupIdempotentAction(
      sys,
      actor,
      "b22.scheduleTimeCapsule",
      idempotencyKey,
      { narrativeId, unlockAt, reminderOptIn },
    );
    const capsuleId = `b22cap_${narrativeId}`;

    if (idemState.existing !== null) {
      const capEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_TIME_CAPSULES_COLLECTION,
        idemState.existing.refId ?? capsuleId,
      );
      if (capEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent time-capsule record not found");
      }
      return Object.freeze({
        replayed: true,
        value: capEnv.data as unknown as B22TimeCapsuleScheduleRecord,
      });
    }

    const { narrative } = await this.getNarrativeBundle(actor, narrativeId);
    await this.verifyLiveB04ParticipantOwnershipAndConsent(
      sys,
      actor,
      narrative.participantId,
      nowIso,
    );

    let updatedCap: B22TimeCapsuleScheduleRecord | null = null;
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const capEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_TIME_CAPSULES_COLLECTION,
        capsuleId,
      );
      if (capEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Time-capsule '${capsuleId}' not found`);
      }
      const prev = capEnv.data as unknown as B22TimeCapsuleScheduleRecord;
      if (prev.status === "cancelled_purged") {
        throw new DomainError("PROCESSING_RESTRICTED", "Purged time-capsule cannot be rescheduled");
      }
      const next: B22TimeCapsuleScheduleRecord = Object.freeze({
        ...prev,
        unlockAt,
        reminderOptIn,
        scheduleSource: "user_selected",
        status: "sealed",
        updatedAt: nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B22_TIME_CAPSULES_COLLECTION,
          id: capsuleId,
          expectedVersion: capEnv.version,
          data: next as unknown as JsonObject,
          idempotencyKey: `b22-cap-upd:${capsuleId}:v${capEnv.version}:${idemState.actionId}`,
        });
        updatedCap = next;
        break;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }

    if (!updatedCap) {
      throw new DomainError("VERSION_CONFLICT", "CAS contention updating time-capsule; retry", {
        retryable: true,
      });
    }

    await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
      actionName: "b22.scheduleTimeCapsule",
      actorId: actor.actorId,
      fingerprintSha256: idemState.fingerprintSha256,
      resultKind: "capsule_ref",
      refId: capsuleId,
      secondaryRefId: null,
      tertiaryRefId: null,
      metadata: {},
      createdAt: nowIso,
    });

    await this.runtime.appendAudit(sys, {
      action: "future_self.b22.time_capsule_scheduled",
      resourceType: B22_TIME_CAPSULES_COLLECTION,
      resourceId: capsuleId,
      details: { actorId: actor.actorId, narrativeId, unlockAt, reminderOptIn },
    });

    return Object.freeze({ replayed: false, value: updatedCap });
  }

  async getPrintableTimeCapsuleTemplate(
    actor: ActorContext,
    narrativeIdRaw: unknown,
    options?: { readonly includeSensitiveGoals?: boolean | undefined },
  ): Promise<B22PrintableTimeCapsuleTemplate> {
    const { narrative, timeCapsule } = await this.getNarrativeBundle(actor, narrativeIdRaw);
    if (!narrative.artifacts) {
      throw new DomainError("RESOURCE_NOT_FOUND", "Narrative artifacts have been purged");
    }
    const includeSensitive = options?.includeSensitiveGoals === true;
    if (!includeSensitive) {
      return timeCapsule !== null
        ? Object.freeze({
            ...narrative.artifacts.printableTimeCapsuleTemplate,
            scheduledOpenAtIso: timeCapsule.unlockAt,
          })
        : narrative.artifacts.printableTimeCapsuleTemplate;
    }

    // Re-render print template with owner's explicit opt-in to include their own sensitive goals on print
    const profile = await this.getFutureSelfProfile(actor, narrative.profileId);
    const rerendered = synthesizeB22ReflectionArtifacts({
      profileSelection: profile.selection,
      targetReflectionAge: narrative.artifacts.targetReflectionAge,
      presentToFutureUserNote: narrative.artifacts.presentToFutureLetter.userAuthoredNote,
      nowIso: narrative.createdAt,
      scheduledOpenAtIso:
        timeCapsule?.unlockAt ??
        narrative.artifacts.printableTimeCapsuleTemplate.scheduledOpenAtIso,
      includeSensitiveGoalsInPrintTemplate: true,
    });
    return rerendered.printableTimeCapsuleTemplate;
  }

  // =========================================================================
  // 3. User-Controlled Narrative Memory Save, List & Hard-Delete (B22-R05)
  // =========================================================================

  async saveNarrativeMemoryEntry(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value:
      | {
          readonly outcome: "memory_saved";
          readonly memory: B22NarrativeMemoryRecord;
          readonly crisisSupport: null;
        }
      | {
          readonly outcome: "crisis_support_handoff";
          readonly memory: null;
          readonly crisisSupport: B22CrisisSupportHandoff;
        };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB22Actor(actor);
    assertB22NoDefaultPhotoTraitInference(rawBody, "saveNarrativeMemoryBody");
    const obj = assertB22ClosedObjectKeys(
      rawBody,
      [
        "memoryId",
        "participantId",
        "sourceNarrativeId",
        "selectedThemes",
        "rememberedFacts",
        "rememberedAspirations",
        "summaryNote",
      ],
      "saveNarrativeMemoryBody",
    );

    const participantId = requireB22Identifier(obj.participantId, "participantId");
    const memoryId =
      obj.memoryId === undefined
        ? `b22mem_${randomUUID().replace(/-/g, "")}`
        : requireB22Identifier(obj.memoryId, "memoryId");
    const sourceNarrativeId =
      obj.sourceNarrativeId === undefined || obj.sourceNarrativeId === null
        ? null
        : requireB22Identifier(obj.sourceNarrativeId, "sourceNarrativeId");

    if (!Array.isArray(obj.selectedThemes) || obj.selectedThemes.length === 0) {
      throw new DomainError("VALIDATION_FAILED", "selectedThemes must contain at least 1 theme");
    }
    const selectedThemes = [
      ...new Set(
        obj.selectedThemes.map((t, idx) => parseB22NarrativeTheme(t, `selectedThemes[${idx}]`)),
      ),
    ];

    const rawFacts = obj.rememberedFacts === undefined ? [] : obj.rememberedFacts;
    const rawAsp = obj.rememberedAspirations === undefined ? [] : obj.rememberedAspirations;
    if (!Array.isArray(rawFacts) || rawFacts.length > 20) {
      throw new DomainError("VALIDATION_FAILED", "rememberedFacts must be an array of <= 20 strings");
    }
    if (!Array.isArray(rawAsp) || rawAsp.length > 20) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "rememberedAspirations must be an array of <= 20 strings",
      );
    }
    const rememberedFacts = rawFacts.map((s, i) =>
      requireB22SafeText(s, `rememberedFacts[${i}]`, 280),
    );
    const rememberedAspirations = rawAsp.map((s, i) =>
      requireB22SafeText(s, `rememberedAspirations[${i}]`, 280),
    );
    const summaryNote =
      obj.summaryNote === undefined || obj.summaryNote === null
        ? null
        : requireB22SafeText(obj.summaryNote, "summaryNote", 600);
    if (rememberedFacts.length === 0 && rememberedAspirations.length === 0 && summaryNote === null) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "Memory entry must include at least one rememberedFact, rememberedAspiration, or summaryNote",
      );
    }

    const firewall = evaluateB22SafetyAndProhibitionFirewall({
      texts: [
        ...rememberedFacts,
        ...rememberedAspirations,
        ...(summaryNote === null ? [] : [summaryNote]),
      ],
      themes: selectedThemes,
    });
    if (firewall.status === "blocked") {
      throw new DomainError("PROCESSING_RESTRICTED", firewall.userSafeMessage, {
        httpStatus: 422,
        details: {
          reasonCode: firewall.reasonCode,
          professionalResources: firewall.professionalResources as unknown as JsonObject[],
        },
      });
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();
    const idemState = await this.lookupIdempotentAction(sys, actor, "b22.saveMemory", idempotencyKey, {
      memoryId: obj.memoryId ?? null,
      participantId,
      sourceNarrativeId,
      contentDigest: b22Sha256({ selectedThemes, rememberedFacts, rememberedAspirations, summaryNote }),
    });

    if (idemState.existing !== null) {
      if (idemState.existing.resultKind === "crisis_handoff") {
        return Object.freeze({
          replayed: true,
          value: Object.freeze({
            outcome: "crisis_support_handoff",
            memory: null,
            crisisSupport: Object.freeze({
              reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
              message: firewall.userSafeMessage,
              professionalResources: firewall.professionalResources,
            }),
          }),
        });
      }
      const mEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_MEMORIES_COLLECTION,
        idemState.existing.refId ?? memoryId,
      );
      if (mEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent memory record not found");
      }
      return Object.freeze({
        replayed: true,
        value: Object.freeze({
          outcome: "memory_saved",
          memory: mEnv.data as unknown as B22NarrativeMemoryRecord,
          crisisSupport: null,
        }),
      });
    }

    if (firewall.status === "crisis_intervention_halt") {
      await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
        actionName: "b22.saveMemory",
        actorId: actor.actorId,
        fingerprintSha256: idemState.fingerprintSha256,
        resultKind: "crisis_handoff",
        refId: null,
        secondaryRefId: null,
        tertiaryRefId: null,
        metadata: { reasonCode: "SELF_HARM_CRISIS_INTERVENTION" },
        createdAt: nowIso,
      });
      await this.runtime.appendAudit(sys, {
        action: "future_self.b22.crisis_handoff_triggered",
        resourceType: B22_MEMORIES_COLLECTION,
        resourceId: memoryId,
        details: {
          actorId: actor.actorId,
          reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
          rawPromptPersisted: false,
        },
      });
      return Object.freeze({
        replayed: false,
        value: Object.freeze({
          outcome: "crisis_support_handoff",
          memory: null,
          crisisSupport: Object.freeze({
            reasonCode: "SELF_HARM_CRISIS_INTERVENTION",
            message: firewall.userSafeMessage,
            professionalResources: firewall.professionalResources,
          }),
        }),
      });
    }

    await this.verifyLiveB04ParticipantOwnershipAndConsent(
      sys,
      actor,
      participantId,
      nowIso,
      true,
    );

    if (sourceNarrativeId !== null) {
      const nar = await this.getNarrativeBundle(actor, sourceNarrativeId);
      if (nar.narrative.participantId !== participantId) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `sourceNarrativeId '${sourceNarrativeId}' does not match participantId '${participantId}'`,
        );
      }
    }

    const existingMem = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_MEMORIES_COLLECTION,
      memoryId,
    );
    if (existingMem !== undefined) {
      const prev = existingMem.data as unknown as B22NarrativeMemoryRecord;
      if (prev.status === "deleted_purged") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Narrative memory '${memoryId}' was deleted by user and cannot be resurrected`,
        );
      }
      throw new DomainError("VERSION_CONFLICT", `Narrative memory '${memoryId}' already exists`);
    }

    const containsSensitiveGoals = selectedThemes.some((t) =>
      ["health_habits", "values_faith", "retirement", "family"].includes(t),
    );

    const memoryRecord: B22NarrativeMemoryRecord = Object.freeze({
      memoryId,
      tenantId: actor.tenantId,
      ownerActorId: actor.actorId,
      participantId,
      sourceNarrativeId,
      selectedThemes: Object.freeze(selectedThemes),
      rememberedFacts: Object.freeze(rememberedFacts),
      rememberedAspirations: Object.freeze(rememberedAspirations),
      summaryNote,
      containsSensitiveGoals,
      photoTraitInferenceApplied: false,
      visibility: "private_owner_only",
      status: "active",
      contentPurged: false,
      createdAt: nowIso,
      updatedAt: nowIso,
      deletedAt: null,
    });

    await this.runtime.createRecord(
      { ...sys, purpose: "future_self_memory" },
      {
        collection: B22_MEMORIES_COLLECTION,
        id: memoryId,
        processingPurpose: "future_self_memory",
        ownerActorId: actor.actorId,
        participantIds: [],
        data: memoryRecord as unknown as JsonObject,
        idempotencyKey: `b22-mem-save:${memoryId}`,
      },
    );

    await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
      actionName: "b22.saveMemory",
      actorId: actor.actorId,
      fingerprintSha256: idemState.fingerprintSha256,
      resultKind: "memory_ref",
      refId: memoryId,
      secondaryRefId: null,
      tertiaryRefId: null,
      metadata: {},
      createdAt: nowIso,
    });

    await this.runtime.appendAudit(sys, {
      action: "future_self.b22.memory_saved",
      resourceType: B22_MEMORIES_COLLECTION,
      resourceId: memoryId,
      details: {
        actorId: actor.actorId,
        participantId,
        sourceNarrativeId,
        rawTextLogged: false,
      },
    });

    return Object.freeze({
      replayed: false,
      value: Object.freeze({
        outcome: "memory_saved",
        memory: memoryRecord,
        crisisSupport: null,
      }),
    });
  }

  async deleteNarrativeMemoryEntry(
    actor: ActorContext,
    memoryIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly deletedMemory: B22NarrativeMemoryRecord;
      readonly purgedSourceNarrative: boolean;
      readonly deletedArchivedB11AssetIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB22Actor(actor);
    const memoryId = requireB22Identifier(memoryIdRaw, "memoryId");
    let purgeLinkedNarrative = false;
    let cascadeDeleteArchivedLibraryCopy = false;
    if (rawBody !== undefined && rawBody !== null) {
      const obj = assertB22ClosedObjectKeys(
        rawBody,
        ["purgeLinkedNarrative", "cascadeDeleteArchivedLibraryCopy", "reason"],
        "deleteNarrativeMemoryBody",
      );
      if (
        obj.purgeLinkedNarrative !== undefined &&
        typeof obj.purgeLinkedNarrative !== "boolean"
      ) {
        throw new DomainError("VALIDATION_FAILED", "purgeLinkedNarrative must be a boolean");
      }
      if (
        obj.cascadeDeleteArchivedLibraryCopy !== undefined &&
        typeof obj.cascadeDeleteArchivedLibraryCopy !== "boolean"
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "cascadeDeleteArchivedLibraryCopy must be a boolean",
        );
      }
      if (obj.reason !== undefined && obj.reason !== null) {
        requireB22SafeText(obj.reason, "reason", 160);
      }
      purgeLinkedNarrative = obj.purgeLinkedNarrative === true;
      cascadeDeleteArchivedLibraryCopy = obj.cascadeDeleteArchivedLibraryCopy === true;
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();
    const idemState = await this.lookupIdempotentAction(
      sys,
      actor,
      "b22.deleteMemory",
      idempotencyKey,
      { memoryId, purgeLinkedNarrative, cascadeDeleteArchivedLibraryCopy },
    );

    if (idemState.existing !== null) {
      const mEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_MEMORIES_COLLECTION,
        memoryId,
      );
      if (mEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Memory '${memoryId}' not found`);
      }
      const meta = idemState.existing.metadata;
      return Object.freeze({
        replayed: true,
        value: Object.freeze({
          deletedMemory: mEnv.data as unknown as B22NarrativeMemoryRecord,
          purgedSourceNarrative: meta.purgedSourceNarrative === true,
          deletedArchivedB11AssetIds: Array.isArray(meta.deletedArchivedB11AssetIds)
            ? (meta.deletedArchivedB11AssetIds as string[])
            : [],
        }),
      });
    }

    let tombstone: B22NarrativeMemoryRecord | null = null;
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const mEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_MEMORIES_COLLECTION,
        memoryId,
      );
      if (mEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Narrative memory '${memoryId}' not found`);
      }
      const prev = mEnv.data as unknown as B22NarrativeMemoryRecord;
      if (prev.ownerActorId !== actor.actorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Only the memory owner can delete their B22 narrative memory entry",
        );
      }
      if (prev.status === "deleted_purged") {
        tombstone = prev;
        break;
      }

      // Physically scrub all remembered text, themes, facts, aspirations, and summary notes!
      const scrubbed: B22NarrativeMemoryRecord = Object.freeze({
        ...prev,
        selectedThemes: Object.freeze([]),
        rememberedFacts: Object.freeze([]),
        rememberedAspirations: Object.freeze([]),
        summaryNote: null,
        status: "deleted_purged",
        contentPurged: true,
        updatedAt: nowIso,
        deletedAt: nowIso,
      });

      try {
        await this.runtime.updateRecord(sys, {
          collection: B22_MEMORIES_COLLECTION,
          id: memoryId,
          expectedVersion: mEnv.version,
          data: scrubbed as unknown as JsonObject,
          idempotencyKey: `b22-mem-del:${memoryId}:v${mEnv.version}`,
        });
        tombstone = scrubbed;
        break;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }

    if (!tombstone) {
      throw new DomainError("VERSION_CONFLICT", "CAS contention deleting B22 memory; retry", {
        retryable: true,
      });
    }

    let purgedSourceNarrative = false;
    const deletedArchivedB11AssetIds: string[] = [];

    if (tombstone.sourceNarrativeId !== null && (purgeLinkedNarrative || cascadeDeleteArchivedLibraryCopy)) {
      const narId = tombstone.sourceNarrativeId;
      for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
        const narEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_NARRATIVES_COLLECTION,
          narId,
        );
        if (narEnv === undefined) break;
        const nar = narEnv.data as unknown as B22NarrativeBundleRecord;
        if (nar.ownerActorId !== actor.actorId) break;

        if (cascadeDeleteArchivedLibraryCopy) {
          for (const assetId of nar.archivedB11AssetIds) {
            for (let aCas = 0; aCas < MAX_CAS_RETRIES; aCas += 1) {
              const aEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B11_ASSETS_COLLECTION,
                assetId,
              );
              if (aEnv === undefined || aEnv.data.lifecycleState === "deleted") break;
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B11_ASSETS_COLLECTION,
                  id: assetId,
                  expectedVersion: aEnv.version,
                  data: {
                    ...aEnv.data,
                    lifecycleState: "deleted",
                    deletedAt: nowIso,
                    updatedAt: nowIso,
                  },
                  idempotencyKey: `b22-b11-cascadedel:${assetId}:v${aEnv.version}`,
                });
                deletedArchivedB11AssetIds.push(assetId);
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
          }
        }

        if (purgeLinkedNarrative && nar.status !== "purged_by_owner") {
          const scrubbedNar: B22NarrativeBundleRecord = Object.freeze({
            ...nar,
            selectedThemes: Object.freeze([]),
            skippedSensitiveQuestionIds: Object.freeze([]),
            artifacts: null,
            status: "purged_by_owner",
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B22_NARRATIVES_COLLECTION,
              id: narId,
              expectedVersion: narEnv.version,
              data: scrubbedNar as unknown as JsonObject,
              idempotencyKey: `b22-nar-purge:${narId}:v${narEnv.version}`,
            });
            purgedSourceNarrative = true;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }

          const capId = `b22cap_${narId}`;
          const capEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B22_TIME_CAPSULES_COLLECTION,
            capId,
          );
          if (capEnv !== undefined) {
            await this.runtime.updateRecord(sys, {
              collection: B22_TIME_CAPSULES_COLLECTION,
              id: capId,
              expectedVersion: capEnv.version,
              data: {
                ...capEnv.data,
                status: "cancelled_purged",
                updatedAt: nowIso,
              },
              idempotencyKey: `b22-cap-purge:${capId}:v${capEnv.version}`,
            });
          }
        }
        break;
      }
    }

    await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
      actionName: "b22.deleteMemory",
      actorId: actor.actorId,
      fingerprintSha256: idemState.fingerprintSha256,
      resultKind: "memory_ref",
      refId: memoryId,
      secondaryRefId: null,
      tertiaryRefId: null,
      metadata: {
        purgedSourceNarrative,
        deletedArchivedB11AssetIds,
      },
      createdAt: nowIso,
    });

    await this.runtime.appendAudit(sys, {
      action: "future_self.b22.memory_deleted_purged",
      resourceType: B22_MEMORIES_COLLECTION,
      resourceId: memoryId,
      details: {
        actorId: actor.actorId,
        purgedSourceNarrative,
        deletedArchivedB11Count: deletedArchivedB11AssetIds.length,
      },
    });

    return Object.freeze({
      replayed: false,
      value: Object.freeze({
        deletedMemory: tombstone,
        purgedSourceNarrative,
        deletedArchivedB11AssetIds: Object.freeze(deletedArchivedB11AssetIds),
      }),
    });
  }

  async listNarrativeMemoryEntries(
    actor: ActorContext,
    participantIdRaw?: unknown,
    options?: { readonly includeDeletedTombstones?: boolean | undefined },
  ): Promise<readonly B22NarrativeMemoryRecord[]> {
    assertAuthenticatedB22Actor(actor);
    const filterParticipantId =
      participantIdRaw === undefined || participantIdRaw === null || participantIdRaw === ""
        ? null
        : requireB22Identifier(participantIdRaw, "participantId");
    const includeTombstones = options?.includeDeletedTombstones === true;

    const sys = systemActor(actor.tenantId, actor.requestId);
    const envs = await this.scanAllInCollection<B22NarrativeMemoryRecord>(
      sys,
      B22_MEMORIES_COLLECTION,
      (m) =>
        m.ownerActorId === actor.actorId &&
        (filterParticipantId === null || m.participantId === filterParticipantId) &&
        (includeTombstones || m.status === "active"),
    );

    return Object.freeze(
      envs
        .map((e) => e.data as unknown as B22NarrativeMemoryRecord)
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
    );
  }

  // =========================================================================
  // 4. Explicit Opt-In B11 Personal / Household Library Archiving (depends_on: B11)
  // =========================================================================

  async archiveNarrativeToB11Library(
    actor: ActorContext,
    narrativeIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly b11AssetId: string;
      readonly libraryScopeId: string;
      readonly sensitiveGoalsIncluded: boolean;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB22Actor(actor);
    const narrativeId = requireB22Identifier(narrativeIdRaw, "narrativeId");
    assertB22NoDefaultPhotoTraitInference(rawBody, "archiveNarrativeToB11Body");
    const obj = assertB22ClosedObjectKeys(
      rawBody,
      [
        "assetId",
        "targetScope",
        "householdId",
        "explicitSensitiveFamilyShareConsent",
        "shareWithPartner",
      ],
      "archiveNarrativeToB11Body",
    );

    // Constraint 3: Sensitive goals (and B22 personal narratives) can NEVER be shared with commercial partners!
    if (obj.shareWithPartner === true || obj.targetScope === "partner") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "B22 Constraint 3 violation: future-self narratives and sensitive goals cannot be shared with partners",
        { httpStatus: 422 },
      );
    }

    if (obj.targetScope !== "personal" && obj.targetScope !== "household") {
      throw new DomainError("VALIDATION_FAILED", "targetScope must be 'personal' or 'household'");
    }
    const targetScope: "personal" | "household" = obj.targetScope;
    const householdId =
      targetScope === "household"
        ? requireB22Identifier(obj.householdId, "householdId")
        : obj.householdId === undefined || obj.householdId === null
          ? null
          : (() => {
              throw new DomainError(
                "VALIDATION_FAILED",
                "householdId must be omitted when targetScope is 'personal'",
              );
            })();

    if (
      obj.explicitSensitiveFamilyShareConsent !== undefined &&
      typeof obj.explicitSensitiveFamilyShareConsent !== "boolean"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "explicitSensitiveFamilyShareConsent must be a boolean",
      );
    }
    const explicitSensitiveFamilyShareConsent = obj.explicitSensitiveFamilyShareConsent === true;
    const assetId =
      obj.assetId === undefined
        ? `b11_b22_${narrativeId}_${targetScope}`
        : requireB22Identifier(obj.assetId, "assetId");

    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();

    const idemState = await this.lookupIdempotentAction(
      sys,
      actor,
      "b22.archiveToB11",
      idempotencyKey,
      {
        narrativeId,
        assetId: obj.assetId ?? null,
        targetScope,
        householdId,
        explicitSensitiveFamilyShareConsent,
      },
    );

    if (idemState.existing !== null) {
      return Object.freeze({
        replayed: true,
        value: Object.freeze({
          b11AssetId: String(idemState.existing.refId ?? assetId),
          libraryScopeId: String(idemState.existing.metadata.libraryScopeId ?? ""),
          sensitiveGoalsIncluded: idemState.existing.metadata.sensitiveGoalsIncluded === true,
        }),
      });
    }

    const { narrative } = await this.getNarrativeBundle(actor, narrativeId);
    const b04Status = await this.verifyLiveB04ParticipantOwnershipAndConsent(
      sys,
      actor,
      narrative.participantId,
      nowIso,
    );

    if (targetScope === "household") {
      if (b04Status.isMinor && narrative.containsSensitiveGoals) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Minor participant sensitive future-self reflections cannot be shared into multi-member household libraries",
        );
      }
      if (narrative.containsSensitiveGoals && !explicitSensitiveFamilyShareConsent) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          "B22 Constraint 3: sensitive goals are never shared with family/household by default; explicitSensitiveFamilyShareConsent=true is required",
          { httpStatus: 422 },
        );
      }
      const hhEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B11_HOUSEHOLDS_COLLECTION,
        householdId!,
      );
      if (hhEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `B11 household '${householdId}' not found`);
      }
      const members = Array.isArray(hhEnv.data.members) ? hhEnv.data.members : [];
      const isActiveHouseholdMember = members.some(
        (m: unknown) =>
          typeof m === "object" &&
          m !== null &&
          (m as Record<string, unknown>).actorId === actor.actorId &&
          (m as Record<string, unknown>).status === "active",
      );
      if (!isActiveHouseholdMember) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Caller is not an active member of B11 household '${householdId}'`,
        );
      }
    }

    const libraryScopeId =
      targetScope === "personal" ? `personal:${actor.actorId}` : `household:${householdId}`;
    const existingAsset = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B11_ASSETS_COLLECTION,
      assetId,
    );
    if (existingAsset !== undefined) {
      throw new DomainError("VERSION_CONFLICT", `B11 library asset '${assetId}' already exists`);
    }

    const printable = await this.getPrintableTimeCapsuleTemplate(actor, narrativeId, {
      includeSensitiveGoals:
        targetScope === "personal" || explicitSensitiveFamilyShareConsent,
    });

    await this.runtime.createRecord(
      { ...sys, purpose: "family_library" },
      {
        collection: B11_ASSETS_COLLECTION,
        id: assetId,
        processingPurpose: "family_library",
        ownerActorId: actor.actorId,
        participantIds: [],
        data: {
          assetId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          libraryScopeId,
          layer: "derived_work",
          derivedKind: "future_self_time_capsule",
          sourceNarrativeId: narrativeId,
          linkedWorkId: narrative.linkedWorkProvenance?.workId ?? null,
          participantIds: [narrative.participantId],
          title: printable.title,
          illustrativeDisclosure: B22_ILLUSTRATIVE_DISCLOSURE,
          printableCapsuleDigestSha256: b22Sha256(printable),
          lifecycleState: "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        },
        idempotencyKey: `b22-b11-archive:${assetId}`,
      },
    );

    // Link archivedB11AssetIds on the narrative record for deletion cascade
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const narEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_NARRATIVES_COLLECTION,
        narrativeId,
      );
      if (narEnv === undefined) break;
      const prevNar = narEnv.data as unknown as B22NarrativeBundleRecord;
      const nextNar: B22NarrativeBundleRecord = Object.freeze({
        ...prevNar,
        archivedB11AssetIds: Object.freeze([...prevNar.archivedB11AssetIds, assetId]),
        updatedAt: nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B22_NARRATIVES_COLLECTION,
          id: narrativeId,
          expectedVersion: narEnv.version,
          data: nextNar as unknown as JsonObject,
          idempotencyKey: `b22-nar-linkb11:${narrativeId}:v${narEnv.version}:${assetId}`,
        });
        break;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }

    const sensitiveGoalsIncluded =
      narrative.containsSensitiveGoals &&
      (targetScope === "personal" || explicitSensitiveFamilyShareConsent);

    await this.saveIdempotentActionRef(sys, actor, idemState.actionId, {
      actionName: "b22.archiveToB11",
      actorId: actor.actorId,
      fingerprintSha256: idemState.fingerprintSha256,
      resultKind: "archive_ref",
      refId: assetId,
      secondaryRefId: narrativeId,
      tertiaryRefId: null,
      metadata: {
        libraryScopeId,
        sensitiveGoalsIncluded,
      },
      createdAt: nowIso,
    });

    await this.runtime.appendAudit(sys, {
      action: "future_self.b22.archived_to_b11_library",
      resourceType: B11_ASSETS_COLLECTION,
      resourceId: assetId,
      details: {
        actorId: actor.actorId,
        narrativeId,
        targetScope,
        libraryScopeId,
        sensitiveGoalsIncluded,
      },
    });

    return Object.freeze({
      replayed: false,
      value: Object.freeze({
        b11AssetId: assetId,
        libraryScopeId,
        sensitiveGoalsIncluded,
      }),
    });
  }
}
