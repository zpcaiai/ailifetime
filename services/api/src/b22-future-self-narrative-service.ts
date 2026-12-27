import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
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
  B11FamilyLibraryService,
} from "./b11-family-library-service.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
} from "./b17-safety-provenance-service.js";
import {
  B22_SENSITIVE_THEMES,
  assertB22ClosedObjectKeys,
  assertB22NoDefaultPhotoTraitInference,
  b22CanonicalJson,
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
export const B22_TENANT_SECRETS_COLLECTION = "future-self.b22-tenant-secrets";
export const B22_KEYRING_COLLECTION = "future-self.b22-keyring";

const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";

export const B22_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B22_PROFILES_COLLECTION,
  B22_NARRATIVES_COLLECTION,
  B22_TIME_CAPSULES_COLLECTION,
  B22_MEMORIES_COLLECTION,
  B22_ACTIONS_COLLECTION,
  B22_TENANT_SECRETS_COLLECTION,
  B22_KEYRING_COLLECTION,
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

const B22_SUBJECT_MUTATION_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "subject",
  "guardian",
  "household_admin",
  "editor",
  "member",
  "adult_member",
  "user",
  "service_account",
  "platform_admin",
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
  readonly containsMinor?: boolean;
  readonly policyVersion: B22PolicyVersion;
  readonly selection: ValidatedB22ProfileThemeSelection;
  readonly linkedWorkProvenance: B22LinkedWorkProvenance | null;
  readonly visibility: "private_owner_only";
  readonly sharedWithFamilyByDefault: false;
  readonly sharedWithPartnerByDefault: false;
  readonly status?: "active" | "purged_by_owner";
  readonly createdAt: string;
  readonly updatedAt: string;
}

export interface B22NarrativeBundleRecord {
  readonly narrativeId: string;
  readonly profileId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly containsMinor?: boolean;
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
  readonly containsMinor?: boolean;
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

interface B22EncryptedEnvelope {
  readonly keyId: string;
  readonly ivB64: string;
  readonly tagB64: string;
  readonly ciphertextB64: string;
}

interface StoredB22KeyringRecord {
  readonly keyId: string;
  readonly status: "active" | "destroyed";
  readonly wrappedDekB64: string | null;
  readonly wrapIvB64: string | null;
  readonly wrapTagB64: string | null;
  readonly updatedAt: string;
}

interface StoredB22ProfileEnvelope {
  readonly profileId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly containsMinor: boolean;
  readonly policyVersion: B22PolicyVersion;
  readonly containsSensitiveGoals: boolean;
  readonly linkedWorkProvenance: B22LinkedWorkProvenance | null;
  readonly visibility: "private_owner_only";
  readonly sharedWithFamilyByDefault: false;
  readonly sharedWithPartnerByDefault: false;
  readonly status: "active" | "purged_by_owner";
  readonly encryptedSelection: B22EncryptedEnvelope | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface StoredB22NarrativeEnvelope {
  readonly narrativeId: string;
  readonly profileId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly containsMinor: boolean;
  readonly policyVersion: B22PolicyVersion;
  readonly containsSensitiveGoals: boolean;
  readonly linkedWorkProvenance: B22LinkedWorkProvenance | null;
  readonly visibility: "private_owner_only";
  readonly archivedB11AssetIds: readonly string[];
  readonly capsuleContentSha256: string;
  readonly capsuleByteLength: number;
  readonly status: "active" | "purged_by_owner";
  readonly encryptedPayload: B22EncryptedEnvelope | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface StoredB22MemoryEnvelope {
  readonly memoryId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly containsMinor: boolean;
  readonly sourceNarrativeId: string | null;
  readonly containsSensitiveGoals: boolean;
  readonly photoTraitInferenceApplied: false;
  readonly visibility: "private_owner_only";
  readonly status: "active" | "deleted_purged";
  readonly contentPurged: boolean;
  readonly encryptedPayload: B22EncryptedEnvelope | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
}

interface StoredB22ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly status: "in_progress" | "completed" | "failed";
  readonly claimNonce: string;
  readonly resultKind:
    | "in_progress"
    | "profile_ref"
    | "profile_delete_ref"
    | "narrative_outcome_ref"
    | "narrative_delete_ref"
    | "crisis_handoff"
    | "capsule_ref"
    | "memory_ref"
    | "memory_delete_ref"
    | "archive_ref";
  readonly refId: string | null;
  readonly secondaryRefId: string | null;
  readonly tertiaryRefId: string | null;
  readonly metadata: JsonObject;
  readonly startedAt: string;
  readonly updatedAt: string;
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

function actorHasPermission(actor: ActorContext, requiredPerm: "record:read" | "record:create"): boolean {
  const perms = Array.isArray(actor.permissions) ? actor.permissions : [];
  if (perms.includes("*")) return true;
  if (perms.includes(requiredPerm)) return true;
  if (requiredPerm === "record:create" && perms.includes("record:write")) return true;
  return false;
}

function assertAuthenticatedB22Actor(
  actor: ActorContext,
  accessMode: "read" | "mutate" = "read",
): void {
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
  if (accessMode === "read") {
    if (!actorHasPermission(actor, "record:read")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:read' permission for B22 future-self narrative operations",
      );
    }
  } else {
    if (!actorHasPermission(actor, "record:create")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:create' permission for B22 future-self narrative mutations",
      );
    }
    const roles = Array.isArray(actor.roles) ? actor.roles : [];
    const hasSubjectRole =
      actor.identityKind === "service_account" ||
      roles.some((r) => B22_SUBJECT_MUTATION_ROLES.has(r));
    if (!hasSubjectRole) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller role is not authorized to create or mutate B22 future-self narrative records",
      );
    }
  }
}

async function tryGetRecord<T extends JsonObject>(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<T> | undefined> {
  try {
    const rec = (await runtime.getRecord(actor, collection, id)) as RecordEnvelope<T>;
    if (rec.deletedAt !== null) return undefined;
    return rec;
  } catch (err) {
    if (err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw err;
  }
}

const EMPTY_PURGED_SELECTION: ValidatedB22ProfileThemeSelection = Object.freeze({
  selectedThemes: Object.freeze([]),
  responses: Object.freeze([]),
  skippedSensitiveQuestionIds: Object.freeze([]),
  nonSkippedUserFacts: Object.freeze([]),
  nonSkippedUserAspirations: Object.freeze([]),
  containsSensitiveGoals: false,
  defaultVisibility: "private_owner_only",
  sharedWithFamilyByDefault: false,
  sharedWithPartnerByDefault: false,
});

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
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage(sys, {
        collection,
        limit: 200,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const rec of page.records) {
        if (rec.deletedAt !== null) continue;
        if (predicate(rec.data as unknown as T, rec)) {
          matched.push(rec);
        }
      }
      if (!page.nextCursor) break;
      if (seenCursors.has(page.nextCursor)) {
        throw new DomainError("INTERNAL_ERROR", `Cursor cycle detected scanning ${collection}`);
      }
      seenCursors.add(page.nextCursor);
      cursor = page.nextCursor;
    }
    return matched;
  }

  // =========================================================================
  // Envelope Encryption & Crypto-Erasure (B22-R05: Zero Plaintext in Records / Outbox / Idempotency)
  // =========================================================================

  private async ensureTenantKek(sys: ActorContext, nowIso: string): Promise<Buffer> {
    const secretId = "tenant_kek_v1";
    const existing = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_TENANT_SECRETS_COLLECTION,
      secretId,
    );
    if (existing !== undefined && typeof existing.data.kekHex === "string") {
      return Buffer.from(existing.data.kekHex, "hex");
    }
    const kekHex = randomBytes(32).toString("hex");
    try {
      const created = await this.runtime.createRecord(sys, {
        collection: B22_TENANT_SECRETS_COLLECTION,
        id: secretId,
        processingPurpose: "future_self_narrative",
        ownerActorId: sys.actorId,
        participantIds: [],
        data: { secretId, kekHex, createdAt: nowIso },
        idempotencyKey: `b22-init-kek:${sys.tenantId}`,
      });
      return Buffer.from(String(created.value.data.kekHex), "hex");
    } catch (err) {
      if (
        err instanceof DomainError &&
        (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
      ) {
        const raced = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_TENANT_SECRETS_COLLECTION,
          secretId,
        );
        if (raced !== undefined && typeof raced.data.kekHex === "string") {
          return Buffer.from(raced.data.kekHex, "hex");
        }
      }
      throw err;
    }
  }

  private async encryptPayloadForRecord(
    sys: ActorContext,
    collection: string,
    recordId: string,
    keyPrefix: string,
    plaintextObj: unknown,
    nowIso: string,
  ): Promise<B22EncryptedEnvelope> {
    const kek = await this.ensureTenantKek(sys, nowIso);
    const dek = randomBytes(32);
    const keyId = `b22k_${b22Sha256(keyPrefix).slice(0, 24)}_${randomBytes(12).toString("hex")}`;

    // Wrap DEK under tenant KEK and create an immutable per-encryption keyring entry in B22_KEYRING_COLLECTION
    const wrapIv = randomBytes(12);
    const wrapCipher = createCipheriv("aes-256-gcm", kek, wrapIv);
    wrapCipher.setAAD(Buffer.from(`ltm.b22.dek.v1|${sys.tenantId}|${keyId}`, "utf8"));
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapTag = wrapCipher.getAuthTag();

    const keyringData: StoredB22KeyringRecord = Object.freeze({
      keyId,
      status: "active",
      wrappedDekB64: wrappedDek.toString("base64"),
      wrapIvB64: wrapIv.toString("base64"),
      wrapTagB64: wrapTag.toString("base64"),
      updatedAt: nowIso,
    });

    await this.runtime.createRecord(sys, {
      collection: B22_KEYRING_COLLECTION,
      id: keyId,
      processingPurpose: "future_self_narrative",
      ownerActorId: sys.actorId,
      participantIds: [],
      data: keyringData as unknown as JsonObject,
      idempotencyKey: `b22-key-create:${keyId}`,
    });

    // Encrypt payload under per-record DEK
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dek, iv);
    cipher.setAAD(
      Buffer.from(`ltm.b22.payload.v1|${sys.tenantId}|${collection}|${recordId}|${keyId}`, "utf8"),
    );
    const plaintextBuf = Buffer.from(JSON.stringify(plaintextObj), "utf8");
    const ciphertext = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
    const tag = cipher.getAuthTag();

    return Object.freeze({
      keyId,
      ivB64: iv.toString("base64"),
      tagB64: tag.toString("base64"),
      ciphertextB64: ciphertext.toString("base64"),
    });
  }

  private async decryptPayloadForRecord<T>(
    sys: ActorContext,
    collection: string,
    recordId: string,
    envelope: B22EncryptedEnvelope | null | undefined,
    nowIso: string,
  ): Promise<T | null> {
    if (!envelope) return null;
    const keyEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_KEYRING_COLLECTION,
      envelope.keyId,
    );
    if (keyEnv === undefined) {
      return null;
    }
    const keyRec = keyEnv.data as unknown as StoredB22KeyringRecord;
    if (
      keyRec.status !== "active" ||
      !keyRec.wrappedDekB64 ||
      !keyRec.wrapIvB64 ||
      !keyRec.wrapTagB64
    ) {
      return null;
    }
    const kek = await this.ensureTenantKek(sys, nowIso);
    const unwrapDecipher = createDecipheriv(
      "aes-256-gcm",
      kek,
      Buffer.from(keyRec.wrapIvB64, "base64"),
    );
    unwrapDecipher.setAAD(
      Buffer.from(`ltm.b22.dek.v1|${sys.tenantId}|${envelope.keyId}`, "utf8"),
    );
    unwrapDecipher.setAuthTag(Buffer.from(keyRec.wrapTagB64, "base64"));
    const dek = Buffer.concat([
      unwrapDecipher.update(Buffer.from(keyRec.wrappedDekB64, "base64")),
      unwrapDecipher.final(),
    ]);

    const decipher = createDecipheriv(
      "aes-256-gcm",
      dek,
      Buffer.from(envelope.ivB64, "base64"),
    );
    decipher.setAAD(
      Buffer.from(
        `ltm.b22.payload.v1|${sys.tenantId}|${collection}|${recordId}|${envelope.keyId}`,
        "utf8",
      ),
    );
    decipher.setAuthTag(Buffer.from(envelope.tagB64, "base64"));
    const plainBuf = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertextB64, "base64")),
      decipher.final(),
    ]);
    return JSON.parse(plainBuf.toString("utf8")) as T;
  }

  private async destroyRecordKey(sys: ActorContext, keyId: string, nowIso: string): Promise<void> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const keyEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_KEYRING_COLLECTION,
        keyId,
      );
      if (keyEnv === undefined) return;
      const prev = keyEnv.data as unknown as StoredB22KeyringRecord;
      if (prev.status === "destroyed" && prev.wrappedDekB64 === null) return;
      const destroyed: StoredB22KeyringRecord = Object.freeze({
        keyId,
        status: "destroyed",
        wrappedDekB64: null,
        wrapIvB64: null,
        wrapTagB64: null,
        updatedAt: nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B22_KEYRING_COLLECTION,
          id: keyId,
          expectedVersion: keyEnv.version,
          data: destroyed as unknown as JsonObject,
          idempotencyKey: `b22-key-destroy:${keyId}:v${keyEnv.version}`,
        });
        return;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
  }

  private async materializeProfileRecord(
    sys: ActorContext,
    stored: StoredB22ProfileEnvelope,
    nowIso: string,
  ): Promise<B22FutureSelfProfileRecord> {
    const selection =
      stored.status === "purged_by_owner"
        ? EMPTY_PURGED_SELECTION
        : ((await this.decryptPayloadForRecord<ValidatedB22ProfileThemeSelection>(
            sys,
            B22_PROFILES_COLLECTION,
            stored.profileId,
            stored.encryptedSelection,
            nowIso,
          )) ?? EMPTY_PURGED_SELECTION);
    return Object.freeze({
      profileId: stored.profileId,
      tenantId: stored.tenantId,
      ownerActorId: stored.ownerActorId,
      participantId: stored.participantId,
      containsMinor: stored.containsMinor,
      policyVersion: stored.policyVersion,
      selection,
      linkedWorkProvenance: stored.linkedWorkProvenance,
      visibility: "private_owner_only",
      sharedWithFamilyByDefault: false,
      sharedWithPartnerByDefault: false,
      status: stored.status,
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
    });
  }

  private async materializeNarrativeRecord(
    sys: ActorContext,
    stored: StoredB22NarrativeEnvelope,
    nowIso: string,
  ): Promise<B22NarrativeBundleRecord> {
    const decrypted =
      stored.status === "purged_by_owner"
        ? null
        : await this.decryptPayloadForRecord<{
            readonly selectedThemes: readonly B22NarrativeTheme[];
            readonly skippedSensitiveQuestionIds: readonly string[];
            readonly artifacts: B22ReflectionArtifactBundle;
          }>(
            sys,
            B22_NARRATIVES_COLLECTION,
            stored.narrativeId,
            stored.encryptedPayload,
            nowIso,
          );
    return Object.freeze({
      narrativeId: stored.narrativeId,
      profileId: stored.profileId,
      tenantId: stored.tenantId,
      ownerActorId: stored.ownerActorId,
      participantId: stored.participantId,
      containsMinor: stored.containsMinor,
      policyVersion: stored.policyVersion,
      selectedThemes: decrypted ? Object.freeze([...decrypted.selectedThemes]) : Object.freeze([]),
      skippedSensitiveQuestionIds: decrypted
        ? Object.freeze([...decrypted.skippedSensitiveQuestionIds])
        : Object.freeze([]),
      containsSensitiveGoals: stored.containsSensitiveGoals,
      linkedWorkProvenance: stored.linkedWorkProvenance,
      artifacts: decrypted ? decrypted.artifacts : null,
      visibility: "private_owner_only",
      archivedB11AssetIds: Object.freeze([...stored.archivedB11AssetIds]),
      status: stored.status,
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
    });
  }

  private async materializeMemoryRecord(
    sys: ActorContext,
    stored: StoredB22MemoryEnvelope,
    nowIso: string,
  ): Promise<B22NarrativeMemoryRecord> {
    const decrypted =
      stored.status === "deleted_purged" || stored.contentPurged
        ? null
        : await this.decryptPayloadForRecord<{
            readonly selectedThemes: readonly B22NarrativeTheme[];
            readonly rememberedFacts: readonly string[];
            readonly rememberedAspirations: readonly string[];
            readonly summaryNote: string | null;
          }>(sys, B22_MEMORIES_COLLECTION, stored.memoryId, stored.encryptedPayload, nowIso);
    return Object.freeze({
      memoryId: stored.memoryId,
      tenantId: stored.tenantId,
      ownerActorId: stored.ownerActorId,
      participantId: stored.participantId,
      containsMinor: stored.containsMinor,
      sourceNarrativeId: stored.sourceNarrativeId,
      selectedThemes: decrypted ? Object.freeze([...decrypted.selectedThemes]) : Object.freeze([]),
      rememberedFacts: decrypted
        ? Object.freeze([...decrypted.rememberedFacts])
        : Object.freeze([]),
      rememberedAspirations: decrypted
        ? Object.freeze([...decrypted.rememberedAspirations])
        : Object.freeze([]),
      summaryNote: decrypted ? decrypted.summaryNote : null,
      containsSensitiveGoals: stored.containsSensitiveGoals,
      photoTraitInferenceApplied: false,
      visibility: "private_owner_only",
      status: stored.status,
      contentPurged: stored.contentPurged,
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
      deletedAt: stored.deletedAt,
    });
  }

  // =========================================================================
  // Strict Purpose-Specific B04 Consent & Live Guardian Liveness (F-03)
  // =========================================================================

  private consentMatchesB22PurposeAndScope(
    c: ConsentRecord,
    requiredPurpose: "future_self_narrative" | "future_self_memory" | "family_library",
    participantId: string,
    scopeContext: {
      readonly linkedWorkId?: string | null;
      readonly householdId?: string | null;
      readonly libraryScopeId?: string | null;
    } = {},
  ): boolean {
    const resource = typeof c.scope?.resource === "string" ? c.scope.resource : "";
    const matchesParticipantFutureSelf =
      resource === `future-self:${participantId}` ||
      resource === "future-self:*" ||
      resource === "*";
    if (requiredPurpose === "future_self_narrative") {
      if (c.purpose === "future_self_narrative") {
        return matchesParticipantFutureSelf;
      }
      if (c.purpose === "annual_archive") {
        return resource === `future-self:${participantId}` || resource === "future-self:*";
      }
      return false;
    }
    if (requiredPurpose === "future_self_memory") {
      return c.purpose === "future_self_memory" && matchesParticipantFutureSelf;
    }
    // family_library
    if (c.purpose !== "family_library") {
      return false;
    }
    if (
      matchesParticipantFutureSelf ||
      resource === `family:${participantId}` ||
      resource === `library:${participantId}`
    ) {
      return true;
    }
    if (
      typeof scopeContext.linkedWorkId === "string" &&
      scopeContext.linkedWorkId.length > 0 &&
      resource === `work:${scopeContext.linkedWorkId}`
    ) {
      return true;
    }
    if (
      typeof scopeContext.householdId === "string" &&
      scopeContext.householdId.length > 0 &&
      (resource === `family:${scopeContext.householdId}` ||
        resource === `library:household:${scopeContext.householdId}`)
    ) {
      return true;
    }
    if (
      typeof scopeContext.libraryScopeId === "string" &&
      scopeContext.libraryScopeId.length > 0 &&
      resource === `library:${scopeContext.libraryScopeId}`
    ) {
      return true;
    }
    return false;
  }

  private async actorStillHoldsActiveMinorGuardianConsent(
    sys: ActorContext,
    consents: readonly ConsentRecord[],
    participantId: string,
    guardianActorId: string,
    nowIso: string,
  ): Promise<boolean> {
    const nowMs = Date.parse(nowIso);
    for (const c of consents) {
      if (!c.isMinor || c.grantorCapacity !== "guardian" || c.grantorActorId !== guardianActorId) {
        continue;
      }
      if (c.status !== "active" || c.withdrawnAt !== null) continue;
      if (c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs) continue;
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
        return true;
      } catch {
        // Authority revoked or expired
      }
    }
    return false;
  }

  private async assertDeleteAuthorityForRecord(
    sys: ActorContext,
    actor: ActorContext,
    participantId: string,
    recordOwnerActorId: string,
    recordContainsMinor: boolean,
    nowIso: string,
  ): Promise<void> {
    const consents: readonly ConsentRecord[] = await this.runtime.listConsents(sys, participantId);
    const isMinor = recordContainsMinor || consents.some((c) => c.isMinor);
    if (!isMinor) {
      if (recordOwnerActorId !== actor.actorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Only the record owner can delete or purge B22 future-self data",
        );
      }
      // Adult owner ALWAYS retains the right to delete their own data even after withdrawing B04 consent!
      return;
    }
    if (!actor.guardianVerified) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "Verified guardian status is required to mutate or delete minor B22 records",
      );
    }
    const selfStillValidGuardian = await this.actorStillHoldsActiveMinorGuardianConsent(
      sys,
      consents,
      participantId,
      actor.actorId,
      nowIso,
    );
    if (!selfStillValidGuardian) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Active verified B04 guardian authority is required to mutate or delete minor B22 records",
      );
    }
    if (recordOwnerActorId !== actor.actorId) {
      const priorOwnerStillValidGuardian = await this.actorStillHoldsActiveMinorGuardianConsent(
        sys,
        consents,
        participantId,
        recordOwnerActorId,
        nowIso,
      );
      if (priorOwnerStillValidGuardian) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Minor B22 record is actively managed by its creating B04 guardian",
        );
      }
    }
  }

  private async verifyLiveB04ParticipantOwnershipAndConsent(
    sys: ActorContext,
    actor: ActorContext,
    participantId: string,
    nowIso: string,
    options: {
      readonly requiredPurposes?: readonly (
        | "future_self_narrative"
        | "future_self_memory"
        | "family_library"
      )[];
      readonly checkCrossProfileConflict?: boolean;
      readonly scopeContext?: {
        readonly linkedWorkId?: string | null;
        readonly householdId?: string | null;
        readonly libraryScopeId?: string | null;
      };
    } = {},
  ): Promise<{ readonly consentId: string; readonly isMinor: boolean }> {
    const requiredPurposes = options.requiredPurposes ?? ["future_self_narrative"];
    const consents: readonly ConsentRecord[] = await this.runtime.listConsents(sys, participantId);
    if (consents.length === 0) {
      throw new DomainError(
        "CONSENT_REQUIRED",
        `Participant '${participantId}' lacks active B04 consent for B22 future-self narrative`,
      );
    }

    const isMinor = consents.some((c) => c.isMinor);
    if (!isMinor) {
      for (const c of consents) {
        if (c.grantorCapacity === "self" && c.grantorActorId !== actor.actorId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `Participant '${participantId}' belongs to a different B04 adult subject owner`,
          );
        }
      }
    } else if (!actor.guardianVerified) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        `Verified guardian context is required for minor participant '${participantId}'`,
      );
    }

    if (options.checkCrossProfileConflict !== false) {
      const existingProfiles = await this.scanAllInCollection<StoredB22ProfileEnvelope>(
        sys,
        B22_PROFILES_COLLECTION,
        (p) => p.participantId === participantId && p.status !== "purged_by_owner",
      );
      for (const pEnv of existingProfiles) {
        const prof = pEnv.data as unknown as StoredB22ProfileEnvelope;
        if (prof.ownerActorId !== actor.actorId) {
          if (!isMinor) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `Participant '${participantId}' is already bound to another owner in B22 future-self profiles`,
            );
          }
          // For minors: only block if the prior profile owner STILL holds active B04 guardian authority!
          const priorGuardianStillActive = await this.actorStillHoldsActiveMinorGuardianConsent(
            sys,
            consents,
            participantId,
            prof.ownerActorId,
            nowIso,
          );
          if (priorGuardianStillActive) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `Minor participant '${participantId}' is actively managed by another verified B04 guardian`,
            );
          }
        }
      }
    }

    const nowMs = Date.parse(nowIso);
    let primaryConsentId = "";

    for (const reqPurpose of requiredPurposes) {
      const matchingPurposeConsents = consents.filter((c) =>
        this.consentMatchesB22PurposeAndScope(c, reqPurpose, participantId, options.scopeContext),
      );

      const activeCandidates = matchingPurposeConsents.filter((c) => {
        if (c.status !== "active" || c.withdrawnAt !== null) return false;
        if (c.expiresAt !== null && Date.parse(c.expiresAt) <= nowMs) return false;
        if (isMinor) {
          return (
            actor.guardianVerified &&
            c.grantorCapacity === "guardian" &&
            c.grantorActorId === actor.actorId
          );
        }
        return c.grantorCapacity === "self" && c.grantorActorId === actor.actorId;
      });

      if (activeCandidates.length === 0) {
        // Probe runtime.requireConsent first if any matching consent existed so B04 PROCESSING_RESTRICTED holds surface!
        const probeCandidate = matchingPurposeConsents.find((c) =>
          isMinor
            ? c.grantorCapacity === "guardian" && c.grantorActorId === actor.actorId
            : c.grantorCapacity === "self" && c.grantorActorId === actor.actorId,
        );
        if (probeCandidate !== undefined) {
          try {
            await this.runtime.requireConsent(
              { ...sys, purpose: probeCandidate.purpose },
              {
                participantIds: [participantId],
                purpose: probeCandidate.purpose,
                scope: {
                  resource: probeCandidate.scope.resource,
                  action: probeCandidate.scope.actions[0] ?? "process",
                },
                at: nowIso,
              },
            );
          } catch (err) {
            if (err instanceof DomainError && err.code === "PROCESSING_RESTRICTED") {
              throw err;
            }
          }
        }

        const wasExplicitlyWithdrawn = matchingPurposeConsents.some(
          (c) =>
            (c.status === "withdrawn" || c.withdrawnAt !== null) &&
            (isMinor
              ? c.grantorCapacity === "guardian"
              : c.grantorCapacity === "self" && c.grantorActorId === actor.actorId),
        );
        if (wasExplicitlyWithdrawn) {
          throw new DomainError(
            "CONSENT_WITHDRAWN",
            `B04 '${reqPurpose}' consent for participant '${participantId}' has been withdrawn`,
          );
        }
        throw new DomainError(
          "CONSENT_REQUIRED",
          `Caller '${actor.actorId}' lacks active B04 '${reqPurpose}' consent for participant '${participantId}'`,
        );
      }

      let verifiedForPurpose: string | null = null;
      let lastErr: unknown = null;
      for (const c of activeCandidates) {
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
          verifiedForPurpose = c.id;
          break;
        } catch (err) {
          // NEVER swallow B04 PROCESSING_RESTRICTED or CONSENT_WITHDRAWN!
          if (
            err instanceof DomainError &&
            (err.code === "PROCESSING_RESTRICTED" || err.code === "CONSENT_WITHDRAWN")
          ) {
            throw err;
          }
          lastErr = err;
        }
      }

      if (verifiedForPurpose === null) {
        if (lastErr instanceof DomainError) {
          throw lastErr;
        }
        throw new DomainError(
          "CONSENT_REQUIRED",
          `Caller '${actor.actorId}' lacks live verified B04 '${reqPurpose}' consent for participant '${participantId}'`,
        );
      }
      if (primaryConsentId === "") {
        primaryConsentId = verifiedForPurpose;
      }
    }

    return Object.freeze({ consentId: primaryConsentId, isMinor });
  }

  // =========================================================================
  // Live B17 Provenance / Takedown & B05 Media-Erasure Verification (F-06)
  // =========================================================================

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
        { httpStatus: 422, details: { reasonCode: "UPSTREAM_B17_SAFETY_TAKEDOWN" } },
      );
    }
    const maybeSourceAssetId = certEnv.data.sourceAssetId;
    if (typeof maybeSourceAssetId === "string" && maybeSourceAssetId.length > 0) {
      const delReceipt = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        MEDIA_DELETION_RECEIPTS_COLLECTION,
        maybeSourceAssetId,
      );
      if (delReceipt !== undefined) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Source media '${maybeSourceAssetId}' for B17 work '${linkedWorkId}' has been erased`,
          { httpStatus: 422, details: { reasonCode: "UPSTREAM_B05_MEDIA_ERASED" } },
        );
      }
    }
    for (const [kind, val] of [
      ["model", certEnv.data.modelVersion],
      ["template", certEnv.data.templateId],
      ["channel", certEnv.data.channel],
    ] as const) {
      if (typeof val === "string" && val.length > 0) {
        const circuit = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B17_RISK_CIRCUITS_COLLECTION,
          `${kind}:${val}`,
        );
        if (circuit !== undefined && circuit.data.status !== "closed") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B17 safety risk circuit '${kind}:${val}' is open for work '${linkedWorkId}'`,
            { httpStatus: 422, details: { reasonCode: "UPSTREAM_B17_RISK_CIRCUIT_OPEN" } },
          );
        }
      }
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

  // =========================================================================
  // Atomic Claim-First Reference-Only Idempotency (F-06.2)
  // =========================================================================

  private computeActionId(actor: ActorContext, actionName: string, idem: string): string {
    return b22Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: unknown;
    readonly onReplay: (stored: StoredB22ActionEnvelope, nowIso: string) => Promise<T>;
    readonly onExecute: (
      actionId: string,
      nowIso: string,
    ) => Promise<{
      readonly result: T;
      readonly resultKind: Exclude<StoredB22ActionEnvelope["resultKind"], "in_progress">;
      readonly refId: string | null;
      readonly secondaryRefId?: string | null;
      readonly tertiaryRefId?: string | null;
      readonly metadata?: JsonObject;
    }>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB22IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = this.computeActionId(params.actor, params.actionName, idem);
    const fingerprintSha256 = b22Sha256({
      actionName: params.actionName,
      actorId: params.actor.actorId,
      payload: params.fingerprintPayload,
    });

    let claimedVersion = 1;
    let claimNonce = "";
    let claimed = false;

    for (let attempt = 0; attempt < 8; attempt += 1) {
      claimNonce = randomUUID();
      const nowIso = this.clock().toISOString();
      const existingEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B22_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB22ActionEnvelope = Object.freeze({
          actionId,
          actionName: params.actionName,
          actorId: params.actor.actorId,
          fingerprintSha256,
          status: "in_progress",
          claimNonce,
          resultKind: "in_progress",
          refId: null,
          secondaryRefId: null,
          tertiaryRefId: null,
          metadata: {},
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const created = await this.runtime.createRecord(params.sys, {
            collection: B22_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "future_self_narrative",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b22-act-claim:${actionId}:${claimNonce}`,
          });
          if (created.replayed || created.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
          claimedVersion = created.value.version;
          claimed = true;
          break;
        } catch (err) {
          if (
            err instanceof DomainError &&
            (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
          ) {
            await delay(15);
            continue;
          }
          throw err;
        }
      } else {
        const stored = existingEnv.data as unknown as StoredB22ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B22 request payload`,
          );
        }
        if (stored.status === "completed") {
          const replayVal = await params.onReplay(stored, nowIso);
          return Object.freeze({ value: replayVal, replayed: true });
        }
        if (stored.status === "in_progress") {
          const startedMs = Date.parse(stored.startedAt);
          if (Number.isFinite(startedMs) && this.clock().getTime() - startedMs < 15_000) {
            await delay(25);
            continue;
          }
        }
        const reclaimData: StoredB22ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B22_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b22-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
          });
          if (updated.replayed || updated.value.data.claimNonce !== claimNonce) {
            await delay(15);
            continue;
          }
          claimedVersion = updated.value.version;
          claimed = true;
          break;
        } catch (err) {
          if (
            err instanceof DomainError &&
            (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
          ) {
            await delay(15);
            continue;
          }
          throw err;
        }
      }
    }

    if (!claimed) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Concurrent B22 idempotent action '${params.actionName}' is still in progress; retry after the active request completes`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const outcome = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB22ActionEnvelope = Object.freeze({
        actionId,
        actionName: params.actionName,
        actorId: params.actor.actorId,
        fingerprintSha256,
        status: "completed",
        claimNonce,
        resultKind: outcome.resultKind,
        refId: outcome.refId,
        secondaryRefId: outcome.secondaryRefId ?? null,
        tertiaryRefId: outcome.tertiaryRefId ?? null,
        metadata: outcome.metadata ?? {},
        startedAt: execNowIso,
        updatedAt: this.clock().toISOString(),
      });
      await this.runtime.updateRecord(params.sys, {
        collection: B22_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b22-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: outcome.result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B22_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        const failedData: StoredB22ActionEnvelope = Object.freeze({
          ...(curEnv.data as unknown as StoredB22ActionEnvelope),
          status: "failed",
          updatedAt: this.clock().toISOString(),
        });
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B22_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: failedData as unknown as JsonObject,
            idempotencyKey: `b22-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Best-effort release on failure
        }
      }
      throw err;
    }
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
    assertAuthenticatedB22Actor(actor, "mutate");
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

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.upsertProfile",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        profileId,
        participantId,
        policyVersion,
        linkedWorkId,
        selectionDigest: b22Sha256(selection),
      },
      onReplay: async (stored, nowIso) => {
        if (stored.resultKind === "crisis_handoff") {
          return Object.freeze({
            outcome: "crisis_support_handoff" as const,
            profile: null,
            crisisSupport: Object.freeze({
              reasonCode: "SELF_HARM_CRISIS_INTERVENTION" as const,
              message: firewall.userSafeMessage,
              professionalResources: firewall.professionalResources,
            }),
          });
        }
        const profile = await this.getFutureSelfProfile(actor, stored.refId ?? profileId);
        void nowIso;
        return Object.freeze({
          outcome: "profile_saved" as const,
          profile,
          crisisSupport: null,
        });
      },
      onExecute: async (actionId, nowIso) => {
        if (firewall.status === "crisis_intervention_halt") {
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
          return {
            resultKind: "crisis_handoff",
            refId: null,
            metadata: { reasonCode: "SELF_HARM_CRISIS_INTERVENTION" },
            result: Object.freeze({
              outcome: "crisis_support_handoff" as const,
              profile: null,
              crisisSupport: Object.freeze({
                reasonCode: "SELF_HARM_CRISIS_INTERVENTION" as const,
                message: firewall.userSafeMessage,
                professionalResources: firewall.professionalResources,
              }),
            }),
          };
        }

        const b04Status = await this.verifyLiveB04ParticipantOwnershipAndConsent(
          sys,
          actor,
          participantId,
          nowIso,
          {
            requiredPurposes: ["future_self_narrative"],
            checkCrossProfileConflict: true,
            scopeContext: { linkedWorkId },
          },
        );
        const linkedWorkProvenance = await this.resolveVerifiedB17WorkProvenance(
          sys,
          actor,
          participantId,
          linkedWorkId,
        );

        let savedEnvelope: StoredB22ProfileEnvelope | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const existingEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B22_PROFILES_COLLECTION,
            profileId,
          );
          if (existingEnv !== undefined) {
            const prev = existingEnv.data as unknown as StoredB22ProfileEnvelope;
            if (prev.status === "purged_by_owner") {
              throw new DomainError(
                "PROCESSING_RESTRICTED",
                `Profile '${profileId}' was deleted by owner and cannot be resurrected under the same profileId`,
              );
            }
            if (prev.ownerActorId !== actor.actorId || prev.participantId !== participantId) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                `Profile '${profileId}' belongs to a different owner or participant`,
              );
            }
            const encryptedSelection = await this.encryptPayloadForRecord(
              sys,
              B22_PROFILES_COLLECTION,
              profileId,
              `prof:${profileId}`,
              selection,
              nowIso,
            );
            const nextEnv: StoredB22ProfileEnvelope = Object.freeze({
              ...prev,
              containsMinor: b04Status.isMinor,
              policyVersion,
              containsSensitiveGoals: selection.containsSensitiveGoals,
              linkedWorkProvenance,
              encryptedSelection,
              updatedAt: nowIso,
            });
            try {
              await this.runtime.updateRecord(sys, {
                collection: B22_PROFILES_COLLECTION,
                id: profileId,
                expectedVersion: existingEnv.version,
                data: nextEnv as unknown as JsonObject,
                idempotencyKey: `b22-prof-upd:${profileId}:v${existingEnv.version}:${actionId}`,
              });
              if (
                typeof prev.encryptedSelection?.keyId === "string" &&
                prev.encryptedSelection.keyId.length > 0 &&
                prev.encryptedSelection.keyId !== encryptedSelection.keyId
              ) {
                await this.destroyRecordKey(sys, prev.encryptedSelection.keyId, nowIso);
              }
              savedEnvelope = nextEnv;
              break;
            } catch (err) {
              await this.destroyRecordKey(sys, encryptedSelection.keyId, nowIso);
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          } else {
            const encryptedSelection = await this.encryptPayloadForRecord(
              sys,
              B22_PROFILES_COLLECTION,
              profileId,
              `prof:${profileId}`,
              selection,
              nowIso,
            );
            const createdEnv: StoredB22ProfileEnvelope = Object.freeze({
              profileId,
              tenantId: actor.tenantId,
              ownerActorId: actor.actorId,
              participantId,
              containsMinor: b04Status.isMinor,
              policyVersion,
              containsSensitiveGoals: selection.containsSensitiveGoals,
              linkedWorkProvenance,
              visibility: "private_owner_only",
              sharedWithFamilyByDefault: false,
              sharedWithPartnerByDefault: false,
              status: "active",
              encryptedSelection,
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
                containsMinor: b04Status.isMinor,
                data: createdEnv as unknown as JsonObject,
                idempotencyKey: `b22-prof-create:${profileId}`,
              });
              savedEnvelope = createdEnv;
              break;
            } catch (err) {
              await this.destroyRecordKey(sys, encryptedSelection.keyId, nowIso);
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        if (!savedEnvelope) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention updating B22 profile; retry", {
            retryable: true,
          });
        }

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

        const materialized = await this.materializeProfileRecord(sys, savedEnvelope, nowIso);
        return {
          resultKind: "profile_ref",
          refId: profileId,
          result: Object.freeze({
            outcome: "profile_saved" as const,
            profile: materialized,
            crisisSupport: null,
          }),
        };
      },
    });
  }

  async getFutureSelfProfile(
    actor: ActorContext,
    profileIdRaw: unknown,
  ): Promise<B22FutureSelfProfileRecord> {
    assertAuthenticatedB22Actor(actor, "read");
    const profileId = requireB22Identifier(profileIdRaw, "profileId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_PROFILES_COLLECTION,
      profileId,
    );
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Future-self profile '${profileId}' not found`);
    }
    const stored = env.data as unknown as StoredB22ProfileEnvelope;
    if (stored.ownerActorId !== actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B22 future-self profiles are strictly private to their owner and never shared with household members or partners by default",
      );
    }
    if (stored.status === "purged_by_owner") {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Future-self profile '${profileId}' has been permanently purged by its owner`,
      );
    }
    await this.verifyLiveB04ParticipantOwnershipAndConsent(
      sys,
      actor,
      stored.participantId,
      nowIso,
      { requiredPurposes: ["future_self_narrative"], checkCrossProfileConflict: false },
    );
    if (stored.linkedWorkProvenance !== null) {
      await this.resolveVerifiedB17WorkProvenance(
        sys,
        actor,
        stored.participantId,
        stored.linkedWorkProvenance.workId,
      );
    }
    return this.materializeProfileRecord(sys, stored, nowIso);
  }

  async deleteFutureSelfProfile(
    actor: ActorContext,
    profileIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly profileId: string;
      readonly status: "purged_by_owner";
      readonly purgedNarrativeIds: readonly string[];
      readonly purgedMemoryIds: readonly string[];
      readonly deletedArchivedB11AssetIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB22Actor(actor, "mutate");
    const profileId = requireB22Identifier(profileIdRaw, "profileId");
    let cascadePurgeNarratives = true;
    let cascadePurgeMemories = true;
    let cascadeDeleteArchivedLibraryCopies = true;
    if (rawBody !== undefined && rawBody !== null) {
      const obj = assertB22ClosedObjectKeys(
        rawBody,
        [
          "cascadePurgeNarratives",
          "cascadePurgeMemories",
          "cascadeDeleteArchivedLibraryCopies",
          "reason",
        ],
        "deleteFutureSelfProfileBody",
      );
      if (
        obj.cascadePurgeNarratives !== undefined &&
        typeof obj.cascadePurgeNarratives !== "boolean"
      ) {
        throw new DomainError("VALIDATION_FAILED", "cascadePurgeNarratives must be a boolean");
      }
      if (
        obj.cascadePurgeMemories !== undefined &&
        typeof obj.cascadePurgeMemories !== "boolean"
      ) {
        throw new DomainError("VALIDATION_FAILED", "cascadePurgeMemories must be a boolean");
      }
      if (
        obj.cascadeDeleteArchivedLibraryCopies !== undefined &&
        typeof obj.cascadeDeleteArchivedLibraryCopies !== "boolean"
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "cascadeDeleteArchivedLibraryCopies must be a boolean",
        );
      }
      if (obj.reason !== undefined && obj.reason !== null) {
        requireB22SafeText(obj.reason, "reason", 160);
      }
      if (obj.cascadePurgeNarratives !== undefined) {
        cascadePurgeNarratives = obj.cascadePurgeNarratives;
      }
      if (obj.cascadePurgeMemories !== undefined) {
        cascadePurgeMemories = obj.cascadePurgeMemories;
      }
      if (obj.cascadeDeleteArchivedLibraryCopies !== undefined) {
        cascadeDeleteArchivedLibraryCopies = obj.cascadeDeleteArchivedLibraryCopies;
      }
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.deleteProfile",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        profileId,
        cascadePurgeNarratives,
        cascadePurgeMemories,
        cascadeDeleteArchivedLibraryCopies,
      },
      onReplay: async (stored, nowIso) => {
        const pEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_PROFILES_COLLECTION,
          profileId,
        );
        if (pEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Profile '${profileId}' not found`);
        }
        const pRec = pEnv.data as unknown as StoredB22ProfileEnvelope;
        await this.assertDeleteAuthorityForRecord(
          sys,
          actor,
          pRec.participantId,
          pRec.ownerActorId,
          pRec.containsMinor,
          nowIso,
        );
        const meta = stored.metadata;
        return Object.freeze({
          profileId,
          status: "purged_by_owner" as const,
          purgedNarrativeIds: Array.isArray(meta.purgedNarrativeIds)
            ? (meta.purgedNarrativeIds as string[])
            : [],
          purgedMemoryIds: Array.isArray(meta.purgedMemoryIds)
            ? (meta.purgedMemoryIds as string[])
            : [],
          deletedArchivedB11AssetIds: Array.isArray(meta.deletedArchivedB11AssetIds)
            ? (meta.deletedArchivedB11AssetIds as string[])
            : [],
        });
      },
      onExecute: async (_actionId, nowIso) => {
        const pEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_PROFILES_COLLECTION,
          profileId,
        );
        if (pEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Future-self profile '${profileId}' not found`);
        }
        const pStored = pEnv.data as unknown as StoredB22ProfileEnvelope;
        await this.assertDeleteAuthorityForRecord(
          sys,
          actor,
          pStored.participantId,
          pStored.ownerActorId,
          pStored.containsMinor,
          nowIso,
        );

        const recordOwnerId = pStored.ownerActorId;
        await this.purgeProfileInternal(sys, profileId, recordOwnerId, nowIso);

        const purgedNarrativeIds: string[] = [];
        const deletedArchivedB11AssetIds: string[] = [];
        if (cascadePurgeNarratives) {
          const narEnvs = await this.scanAllInCollection<StoredB22NarrativeEnvelope>(
            sys,
            B22_NARRATIVES_COLLECTION,
            (n) => n.profileId === profileId && n.ownerActorId === recordOwnerId,
          );
          for (const nEnv of narEnvs) {
            const nRes = await this.purgeNarrativeInternal(
              sys,
              nEnv.id,
              recordOwnerId,
              cascadeDeleteArchivedLibraryCopies,
              nowIso,
            );
            if (nRes.purged) purgedNarrativeIds.push(nEnv.id);
            deletedArchivedB11AssetIds.push(...nRes.deletedAssetIds);
          }
        }

        const purgedMemoryIds: string[] = [];
        if (cascadePurgeMemories) {
          const memEnvs = await this.scanAllInCollection<StoredB22MemoryEnvelope>(
            sys,
            B22_MEMORIES_COLLECTION,
            (m) =>
              m.participantId === pStored.participantId &&
              m.ownerActorId === recordOwnerId &&
              m.status !== "deleted_purged",
          );
          for (const mEnv of memEnvs) {
            const mDone = await this.purgeMemoryInternal(sys, mEnv.id, recordOwnerId, nowIso);
            if (mDone !== null) purgedMemoryIds.push(mEnv.id);
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "future_self.b22.profile_deleted_purged",
          resourceType: B22_PROFILES_COLLECTION,
          resourceId: profileId,
          details: {
            actorId: actor.actorId,
            purgedNarrativeCount: purgedNarrativeIds.length,
            purgedMemoryCount: purgedMemoryIds.length,
            deletedArchivedB11Count: deletedArchivedB11AssetIds.length,
          },
        });

        return {
          resultKind: "profile_delete_ref",
          refId: profileId,
          metadata: {
            purgedNarrativeIds,
            purgedMemoryIds,
            deletedArchivedB11AssetIds,
          },
          result: Object.freeze({
            profileId,
            status: "purged_by_owner" as const,
            purgedNarrativeIds: Object.freeze(purgedNarrativeIds),
            purgedMemoryIds: Object.freeze(purgedMemoryIds),
            deletedArchivedB11AssetIds: Object.freeze(deletedArchivedB11AssetIds),
          }),
        };
      },
    });
  }

  private async purgeProfileInternal(
    sys: ActorContext,
    profileId: string,
    ownerActorId: string,
    nowIso: string,
  ): Promise<boolean> {
    let purged = false;
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const pEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_PROFILES_COLLECTION,
        profileId,
      );
      if (pEnv === undefined) break;
      const prev = pEnv.data as unknown as StoredB22ProfileEnvelope;
      if (prev.ownerActorId !== ownerActorId) break;
      if (
        typeof prev.encryptedSelection?.keyId === "string" &&
        prev.encryptedSelection.keyId.length > 0
      ) {
        await this.destroyRecordKey(sys, prev.encryptedSelection.keyId, nowIso);
      }
      if (prev.status === "purged_by_owner" && prev.encryptedSelection === null) {
        purged = true;
        break;
      }
      const scrubbed: StoredB22ProfileEnvelope = Object.freeze({
        ...prev,
        containsSensitiveGoals: false,
        linkedWorkProvenance: null,
        status: "purged_by_owner",
        encryptedSelection: null,
        updatedAt: nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B22_PROFILES_COLLECTION,
          id: profileId,
          expectedVersion: pEnv.version,
          data: scrubbed as unknown as JsonObject,
          idempotencyKey: `b22-prof-purge:${profileId}:v${pEnv.version}`,
        });
        purged = true;
        break;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    return purged;
  }

  private async purgeNarrativeInternal(
    sys: ActorContext,
    narrativeId: string,
    ownerActorId: string,
    cascadeDeleteB11Assets: boolean,
    nowIso: string,
  ): Promise<{ readonly purged: boolean; readonly deletedAssetIds: readonly string[]; readonly profileId: string | null }> {
    const deletedAssetIds: string[] = [];
    let purged = false;
    let profileId: string | null = null;

    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const narEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_NARRATIVES_COLLECTION,
        narrativeId,
      );
      if (narEnv === undefined) break;
      const nar = narEnv.data as unknown as StoredB22NarrativeEnvelope;
      if (nar.ownerActorId !== ownerActorId) break;
      profileId = nar.profileId;

      if (cascadeDeleteB11Assets) {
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
              deletedAssetIds.push(assetId);
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }
      }

      if (
        typeof nar.encryptedPayload?.keyId === "string" &&
        nar.encryptedPayload.keyId.length > 0
      ) {
        await this.destroyRecordKey(sys, nar.encryptedPayload.keyId, nowIso);
      }

      if (nar.status !== "purged_by_owner" || nar.encryptedPayload !== null) {
        const scrubbedNar: StoredB22NarrativeEnvelope = Object.freeze({
          ...nar,
          containsSensitiveGoals: false,
          linkedWorkProvenance: null,
          encryptedPayload: null,
          status: "purged_by_owner",
          updatedAt: nowIso,
        });
        try {
          await this.runtime.updateRecord(sys, {
            collection: B22_NARRATIVES_COLLECTION,
            id: narrativeId,
            expectedVersion: narEnv.version,
            data: scrubbedNar as unknown as JsonObject,
            idempotencyKey: `b22-nar-purge:${narrativeId}:v${narEnv.version}`,
          });
          purged = true;
        } catch (err) {
          if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
          throw err;
        }
      } else {
        purged = true;
      }

      const capId = `b22cap_${narrativeId}`;
      const capEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_TIME_CAPSULES_COLLECTION,
        capId,
      );
      if (capEnv !== undefined && capEnv.data.status !== "cancelled_purged") {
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
      break;
    }

    return { purged, deletedAssetIds, profileId };
  }

  private async purgeMemoryInternal(
    sys: ActorContext,
    memoryId: string,
    ownerActorId: string,
    nowIso: string,
  ): Promise<StoredB22MemoryEnvelope | null> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const mEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_MEMORIES_COLLECTION,
        memoryId,
      );
      if (mEnv === undefined) return null;
      const prev = mEnv.data as unknown as StoredB22MemoryEnvelope;
      if (prev.ownerActorId !== ownerActorId) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "Only the memory owner can delete their B22 narrative memory entry",
        );
      }
      if (
        typeof prev.encryptedPayload?.keyId === "string" &&
        prev.encryptedPayload.keyId.length > 0
      ) {
        await this.destroyRecordKey(sys, prev.encryptedPayload.keyId, nowIso);
      }
      if (prev.status === "deleted_purged" && prev.encryptedPayload === null) {
        return prev;
      }
      const scrubbed: StoredB22MemoryEnvelope = Object.freeze({
        ...prev,
        containsSensitiveGoals: false,
        encryptedPayload: null,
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
        return scrubbed;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "CAS contention deleting B22 memory; retry", {
      retryable: true,
    });
  }

  // =========================================================================
  // 2. Narrative & Reflection Bundle Generation + Time-Capsule Schedule + Delete (B22-R02..R05)
  // =========================================================================

  async generateFutureSelfNarrativeBundle(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B22GenerateNarrativeOutcome; readonly replayed: boolean }> {
    assertAuthenticatedB22Actor(actor, "mutate");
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
    const explicitNarrativeId =
      obj.narrativeId === undefined
        ? null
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

    // Pre-validate firewall on supplied note/assumptions/partnerChannelContext even before reading profile
    const earlyFirewall = evaluateB22SafetyAndProhibitionFirewall({
      texts: [
        ...(customSystemAssumptions ?? []),
        ...(presentToFutureUserNote === null ? [] : [presentToFutureUserNote]),
      ],
      partnerChannelContext: obj.partnerChannelContext,
    });
    if (earlyFirewall.status === "blocked") {
      throw new DomainError("PROCESSING_RESTRICTED", earlyFirewall.userSafeMessage, {
        httpStatus: 422,
        details: {
          reasonCode: earlyFirewall.reasonCode,
          professionalResources: earlyFirewall.professionalResources as unknown as JsonObject[],
        },
      });
    }

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.generateNarrative",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        narrativeId: explicitNarrativeId,
        profileId,
        targetReflectionAge,
        noteDigest: presentToFutureUserNote === null ? null : b22Sha256(presentToFutureUserNote),
        assumptionsDigest:
          customSystemAssumptions === undefined ? null : b22Sha256(customSystemAssumptions),
        scheduledOpenAtOverride: obj.scheduledOpenAt ?? null,
        reminderOptIn,
        persistToMemory,
        explicitMemoryId,
        overrideWorkId,
      },
      onReplay: async (stored, nowIso) => {
        if (stored.resultKind === "crisis_handoff") {
          return Object.freeze({
            outcome: "crisis_support_handoff" as const,
            narrativeRecord: null,
            timeCapsule: null,
            savedMemory: null,
            crisisSupport: Object.freeze({
              reasonCode: "SELF_HARM_CRISIS_INTERVENTION" as const,
              message: earlyFirewall.userSafeMessage,
              professionalResources: earlyFirewall.professionalResources,
            }),
          });
        }
        if (stored.refId === null) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent narrative record not found");
        }
        const bundle = await this.getNarrativeBundle(actor, stored.refId);
        let savedMemory: B22NarrativeMemoryRecord | null = null;
        if (stored.tertiaryRefId !== null) {
          await this.verifyLiveB04ParticipantOwnershipAndConsent(
            sys,
            actor,
            bundle.narrative.participantId,
            nowIso,
            { requiredPurposes: ["future_self_memory"], checkCrossProfileConflict: false },
          );
          const memEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B22_MEMORIES_COLLECTION,
            stored.tertiaryRefId,
          );
          if (memEnv === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent memory record not found");
          }
          const memStored = memEnv.data as unknown as StoredB22MemoryEnvelope;
          if (memStored.status === "deleted_purged") {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Narrative memory '${stored.tertiaryRefId}' has been deleted by owner`,
            );
          }
          savedMemory = await this.materializeMemoryRecord(sys, memStored, nowIso);
        }
        return Object.freeze({
          outcome: "narrative_generated" as const,
          narrativeRecord: bundle.narrative,
          timeCapsule: bundle.timeCapsule,
          savedMemory,
          crisisSupport: null,
        });
      },
      onExecute: async (actionId, nowIso) => {
        const narrativeId = explicitNarrativeId ?? `b22nar_${actionId.slice(0, 24)}`;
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
        if (firewall.status === "crisis_intervention_halt") {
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
          return {
            resultKind: "crisis_handoff",
            refId: null,
            metadata: { reasonCode: "SELF_HARM_CRISIS_INTERVENTION" },
            result: Object.freeze({
              outcome: "crisis_support_handoff" as const,
              narrativeRecord: null,
              timeCapsule: null,
              savedMemory: null,
              crisisSupport: Object.freeze({
                reasonCode: "SELF_HARM_CRISIS_INTERVENTION" as const,
                message: firewall.userSafeMessage,
                professionalResources: firewall.professionalResources,
              }),
            }),
          };
        }

        const b04Status = await this.verifyLiveB04ParticipantOwnershipAndConsent(
          sys,
          actor,
          profile.participantId,
          nowIso,
          {
            requiredPurposes: persistToMemory
              ? ["future_self_narrative", "future_self_memory"]
              : ["future_self_narrative"],
            checkCrossProfileConflict: false,
          },
        );

        const existingNar = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_NARRATIVES_COLLECTION,
          narrativeId,
        );
        if (existingNar !== undefined) {
          if (existingNar.data.status === "purged_by_owner") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Narrative '${narrativeId}' was deleted by owner and cannot be resurrected`,
            );
          }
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

        const capsuleSerialized = b22CanonicalJson(artifacts.printableTimeCapsuleTemplate);
        const capsuleContentSha256 = b22Sha256(capsuleSerialized);
        const capsuleByteLength = Math.max(1, Buffer.byteLength(capsuleSerialized, "utf8"));

        const encryptedNarrativePayload = await this.encryptPayloadForRecord(
          sys,
          B22_NARRATIVES_COLLECTION,
          narrativeId,
          `nar:${narrativeId}`,
          {
            selectedThemes: profile.selection.selectedThemes,
            skippedSensitiveQuestionIds: profile.selection.skippedSensitiveQuestionIds,
            artifacts,
          },
          nowIso,
        );

        const storedNarrative: StoredB22NarrativeEnvelope = Object.freeze({
          narrativeId,
          profileId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          participantId: profile.participantId,
          containsMinor: b04Status.isMinor,
          policyVersion: profile.policyVersion,
          containsSensitiveGoals: profile.selection.containsSensitiveGoals,
          linkedWorkProvenance,
          visibility: "private_owner_only",
          archivedB11AssetIds: Object.freeze([]),
          capsuleContentSha256,
          capsuleByteLength,
          status: "active",
          encryptedPayload: encryptedNarrativePayload,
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
        let storedMemory: StoredB22MemoryEnvelope | null = null;
        if (persistToMemory) {
          const memoryId = explicitMemoryId ?? `b22mem_${actionId.slice(0, 24)}`;
          const existingMem = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B22_MEMORIES_COLLECTION,
            memoryId,
          );
          if (existingMem !== undefined) {
            const prevMem = existingMem.data as unknown as StoredB22MemoryEnvelope;
            if (prevMem.status === "deleted_purged") {
              throw new DomainError(
                "PROCESSING_RESTRICTED",
                `Narrative memory '${memoryId}' was deleted by user and cannot be resurrected`,
              );
            }
            throw new DomainError("VERSION_CONFLICT", `Narrative memory '${memoryId}' already exists`);
          }
          const rememberedFacts = profile.selection.nonSkippedUserFacts.map((f) => f.text);
          const rememberedAspirations = profile.selection.nonSkippedUserAspirations.map(
            (a) => a.text,
          );
          const encryptedMemPayload = await this.encryptPayloadForRecord(
            sys,
            B22_MEMORIES_COLLECTION,
            memoryId,
            `mem:${memoryId}`,
            {
              selectedThemes: profile.selection.selectedThemes,
              rememberedFacts,
              rememberedAspirations,
              summaryNote: presentToFutureUserNote,
            },
            nowIso,
          );
          storedMemory = Object.freeze({
            memoryId,
            tenantId: actor.tenantId,
            ownerActorId: actor.actorId,
            participantId: profile.participantId,
            containsMinor: b04Status.isMinor,
            sourceNarrativeId: narrativeId,
            containsSensitiveGoals: profile.selection.containsSensitiveGoals,
            photoTraitInferenceApplied: false,
            visibility: "private_owner_only",
            status: "active",
            contentPurged: false,
            encryptedPayload: encryptedMemPayload,
            createdAt: nowIso,
            updatedAt: nowIso,
            deletedAt: null,
          });
          savedMemory = await this.materializeMemoryRecord(sys, storedMemory, nowIso);
        }

        try {
          await this.runtime.createRecord(sys, {
            collection: B22_NARRATIVES_COLLECTION,
            id: narrativeId,
            processingPurpose: "future_self_narrative",
            ownerActorId: actor.actorId,
            participantIds: [],
            containsMinor: b04Status.isMinor,
            data: storedNarrative as unknown as JsonObject,
            idempotencyKey: `b22-nar-create:${narrativeId}`,
          });

          await this.runtime.createRecord(sys, {
            collection: B22_TIME_CAPSULES_COLLECTION,
            id: capsuleId,
            processingPurpose: "future_self_narrative",
            ownerActorId: actor.actorId,
            participantIds: [],
            containsMinor: b04Status.isMinor,
            data: timeCapsule as unknown as JsonObject,
            idempotencyKey: `b22-cap-create:${capsuleId}`,
          });

          if (storedMemory !== null) {
            await this.runtime.createRecord(
              { ...sys, purpose: "future_self_memory" },
              {
                collection: B22_MEMORIES_COLLECTION,
                id: storedMemory.memoryId,
                processingPurpose: "future_self_memory",
                ownerActorId: actor.actorId,
                participantIds: [],
                containsMinor: b04Status.isMinor,
                data: storedMemory as unknown as JsonObject,
                idempotencyKey: `b22-mem-create:${storedMemory.memoryId}`,
              },
            );
          }
        } catch (err) {
          await this.destroyRecordKey(sys, encryptedNarrativePayload.keyId, nowIso);
          if (storedMemory?.encryptedPayload?.keyId) {
            await this.destroyRecordKey(sys, storedMemory.encryptedPayload.keyId, nowIso);
          }
          throw err;
        }

        await this.runtime.appendAudit(sys, {
          action: "future_self.b22.narrative_generated",
          resourceType: B22_NARRATIVES_COLLECTION,
          resourceId: narrativeId,
          details: {
            actorId: actor.actorId,
            profileId,
            targetReflectionAge,
            persistedToMemory: savedMemory !== null,
            containsSensitiveGoals: storedNarrative.containsSensitiveGoals,
            linkedWorkId: linkedWorkProvenance?.workId ?? null,
            rawTextLogged: false,
          },
        });

        const narrativeRecord = await this.materializeNarrativeRecord(sys, storedNarrative, nowIso);
        return {
          resultKind: "narrative_outcome_ref",
          refId: narrativeId,
          secondaryRefId: capsuleId,
          tertiaryRefId: savedMemory?.memoryId ?? null,
          result: Object.freeze({
            outcome: "narrative_generated" as const,
            narrativeRecord,
            timeCapsule,
            savedMemory,
            crisisSupport: null,
          }),
        };
      },
    });
  }

  async getNarrativeBundle(
    actor: ActorContext,
    narrativeIdRaw: unknown,
  ): Promise<{
    readonly narrative: B22NarrativeBundleRecord;
    readonly timeCapsule: B22TimeCapsuleScheduleRecord | null;
  }> {
    assertAuthenticatedB22Actor(actor, "read");
    const narrativeId = requireB22Identifier(narrativeIdRaw, "narrativeId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();
    const narEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B22_NARRATIVES_COLLECTION,
      narrativeId,
    );
    if (narEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Narrative '${narrativeId}' not found`);
    }
    const stored = narEnv.data as unknown as StoredB22NarrativeEnvelope;
    if (stored.ownerActorId !== actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "B22 future-self narratives are private to their owner",
      );
    }
    if (stored.status === "purged_by_owner") {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Narrative '${narrativeId}' has been permanently purged by its owner`,
      );
    }

    await this.verifyLiveB04ParticipantOwnershipAndConsent(
      sys,
      actor,
      stored.participantId,
      nowIso,
      { requiredPurposes: ["future_self_narrative"], checkCrossProfileConflict: false },
    );
    if (stored.linkedWorkProvenance !== null) {
      await this.resolveVerifiedB17WorkProvenance(
        sys,
        actor,
        stored.participantId,
        stored.linkedWorkProvenance.workId,
      );
    }

    const narrative = await this.materializeNarrativeRecord(sys, stored, nowIso);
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

  async deleteNarrativeBundle(
    actor: ActorContext,
    narrativeIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly narrativeId: string;
      readonly status: "purged_by_owner";
      readonly purgedLinkedMemoryIds: readonly string[];
      readonly purgedLinkedProfile: boolean;
      readonly deletedArchivedB11AssetIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB22Actor(actor, "mutate");
    const narrativeId = requireB22Identifier(narrativeIdRaw, "narrativeId");
    let cascadeDeleteArchivedLibraryCopy = true;
    let purgeLinkedMemories = false;
    let purgeLinkedProfile = false;
    if (rawBody !== undefined && rawBody !== null) {
      const obj = assertB22ClosedObjectKeys(
        rawBody,
        [
          "cascadeDeleteArchivedLibraryCopy",
          "purgeLinkedMemories",
          "purgeLinkedProfile",
          "reason",
        ],
        "deleteNarrativeBundleBody",
      );
      if (
        obj.cascadeDeleteArchivedLibraryCopy !== undefined &&
        typeof obj.cascadeDeleteArchivedLibraryCopy !== "boolean"
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "cascadeDeleteArchivedLibraryCopy must be a boolean",
        );
      }
      if (
        obj.purgeLinkedMemories !== undefined &&
        typeof obj.purgeLinkedMemories !== "boolean"
      ) {
        throw new DomainError("VALIDATION_FAILED", "purgeLinkedMemories must be a boolean");
      }
      if (
        obj.purgeLinkedProfile !== undefined &&
        typeof obj.purgeLinkedProfile !== "boolean"
      ) {
        throw new DomainError("VALIDATION_FAILED", "purgeLinkedProfile must be a boolean");
      }
      if (obj.reason !== undefined && obj.reason !== null) {
        requireB22SafeText(obj.reason, "reason", 160);
      }
      if (obj.cascadeDeleteArchivedLibraryCopy !== undefined) {
        cascadeDeleteArchivedLibraryCopy = obj.cascadeDeleteArchivedLibraryCopy;
      }
      purgeLinkedMemories = obj.purgeLinkedMemories === true;
      purgeLinkedProfile = obj.purgeLinkedProfile === true;
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.deleteNarrative",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        narrativeId,
        cascadeDeleteArchivedLibraryCopy,
        purgeLinkedMemories,
        purgeLinkedProfile,
      },
      onReplay: async (stored, nowIso) => {
        const narEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_NARRATIVES_COLLECTION,
          narrativeId,
        );
        if (narEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Narrative '${narrativeId}' not found`);
        }
        const nStored = narEnv.data as unknown as StoredB22NarrativeEnvelope;
        await this.assertDeleteAuthorityForRecord(
          sys,
          actor,
          nStored.participantId,
          nStored.ownerActorId,
          nStored.containsMinor,
          nowIso,
        );
        const meta = stored.metadata;
        return Object.freeze({
          narrativeId,
          status: "purged_by_owner" as const,
          purgedLinkedMemoryIds: Array.isArray(meta.purgedLinkedMemoryIds)
            ? (meta.purgedLinkedMemoryIds as string[])
            : [],
          purgedLinkedProfile: meta.purgedLinkedProfile === true,
          deletedArchivedB11AssetIds: Array.isArray(meta.deletedArchivedB11AssetIds)
            ? (meta.deletedArchivedB11AssetIds as string[])
            : [],
        });
      },
      onExecute: async (_actionId, nowIso) => {
        const narEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_NARRATIVES_COLLECTION,
          narrativeId,
        );
        if (narEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Narrative '${narrativeId}' not found`);
        }
        const nStored = narEnv.data as unknown as StoredB22NarrativeEnvelope;
        await this.assertDeleteAuthorityForRecord(
          sys,
          actor,
          nStored.participantId,
          nStored.ownerActorId,
          nStored.containsMinor,
          nowIso,
        );

        const recordOwnerId = nStored.ownerActorId;
        const purgedNar = await this.purgeNarrativeInternal(
          sys,
          narrativeId,
          recordOwnerId,
          cascadeDeleteArchivedLibraryCopy,
          nowIso,
        );

        const purgedLinkedMemoryIds: string[] = [];
        if (purgeLinkedMemories) {
          const memEnvs = await this.scanAllInCollection<StoredB22MemoryEnvelope>(
            sys,
            B22_MEMORIES_COLLECTION,
            (m) =>
              m.sourceNarrativeId === narrativeId &&
              m.ownerActorId === recordOwnerId &&
              m.status !== "deleted_purged",
          );
          for (const mEnv of memEnvs) {
            const done = await this.purgeMemoryInternal(sys, mEnv.id, recordOwnerId, nowIso);
            if (done !== null) purgedLinkedMemoryIds.push(mEnv.id);
          }
        }

        let didPurgeProfile = false;
        if (purgeLinkedProfile && purgedNar.profileId !== null) {
          didPurgeProfile = await this.purgeProfileInternal(
            sys,
            purgedNar.profileId,
            recordOwnerId,
            nowIso,
          );
        }

        await this.runtime.appendAudit(sys, {
          action: "future_self.b22.narrative_deleted_purged",
          resourceType: B22_NARRATIVES_COLLECTION,
          resourceId: narrativeId,
          details: {
            actorId: actor.actorId,
            purgedLinkedMemoryCount: purgedLinkedMemoryIds.length,
            purgedLinkedProfile: didPurgeProfile,
            deletedArchivedB11Count: purgedNar.deletedAssetIds.length,
          },
        });

        return {
          resultKind: "narrative_delete_ref",
          refId: narrativeId,
          metadata: {
            purgedLinkedMemoryIds,
            purgedLinkedProfile: didPurgeProfile,
            deletedArchivedB11AssetIds: [...purgedNar.deletedAssetIds],
          },
          result: Object.freeze({
            narrativeId,
            status: "purged_by_owner" as const,
            purgedLinkedMemoryIds: Object.freeze(purgedLinkedMemoryIds),
            purgedLinkedProfile: didPurgeProfile,
            deletedArchivedB11AssetIds: Object.freeze([...purgedNar.deletedAssetIds]),
          }),
        };
      },
    });
  }

  async scheduleTimeCapsuleUnlock(
    actor: ActorContext,
    narrativeIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B22TimeCapsuleScheduleRecord; readonly replayed: boolean }> {
    assertAuthenticatedB22Actor(actor, "mutate");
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
    if (Date.parse(unlockAt) <= now.getTime()) {
      throw new DomainError("VALIDATION_FAILED", "unlockAt must be strictly in the future");
    }
    const capsuleId = `b22cap_${narrativeId}`;

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.scheduleTimeCapsule",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { narrativeId, unlockAt, reminderOptIn },
      onReplay: async (stored) => {
        const bundle = await this.getNarrativeBundle(actor, narrativeId);
        if (bundle.timeCapsule === null || bundle.timeCapsule.status === "cancelled_purged") {
          throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent time-capsule record not found");
        }
        void stored;
        return bundle.timeCapsule;
      },
      onExecute: async (actionId, nowIso) => {
        await this.getNarrativeBundle(actor, narrativeId);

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
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Purged time-capsule cannot be rescheduled",
            );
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
              idempotencyKey: `b22-cap-upd:${capsuleId}:v${capEnv.version}:${actionId}`,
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

        await this.runtime.appendAudit(sys, {
          action: "future_self.b22.time_capsule_scheduled",
          resourceType: B22_TIME_CAPSULES_COLLECTION,
          resourceId: capsuleId,
          details: { actorId: actor.actorId, narrativeId, unlockAt, reminderOptIn },
        });

        return {
          resultKind: "capsule_ref",
          refId: capsuleId,
          result: updatedCap,
        };
      },
    });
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
    assertAuthenticatedB22Actor(actor, "mutate");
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
        "containsSensitiveGoals",
      ],
      "saveNarrativeMemoryBody",
    );

    const participantId = requireB22Identifier(obj.participantId, "participantId");
    const explicitMemoryId =
      obj.memoryId === undefined ? null : requireB22Identifier(obj.memoryId, "memoryId");
    const sourceNarrativeId =
      obj.sourceNarrativeId === undefined || obj.sourceNarrativeId === null
        ? null
        : requireB22Identifier(obj.sourceNarrativeId, "sourceNarrativeId");
    if (
      obj.containsSensitiveGoals !== undefined &&
      typeof obj.containsSensitiveGoals !== "boolean"
    ) {
      throw new DomainError("VALIDATION_FAILED", "containsSensitiveGoals must be a boolean");
    }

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

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.saveMemory",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        memoryId: explicitMemoryId,
        participantId,
        sourceNarrativeId,
        contentDigest: b22Sha256({
          selectedThemes,
          rememberedFacts,
          rememberedAspirations,
          summaryNote,
          containsSensitiveGoals: obj.containsSensitiveGoals ?? null,
        }),
      },
      onReplay: async (stored, nowIso) => {
        if (stored.resultKind === "crisis_handoff") {
          return Object.freeze({
            outcome: "crisis_support_handoff" as const,
            memory: null,
            crisisSupport: Object.freeze({
              reasonCode: "SELF_HARM_CRISIS_INTERVENTION" as const,
              message: firewall.userSafeMessage,
              professionalResources: firewall.professionalResources,
            }),
          });
        }
        await this.verifyLiveB04ParticipantOwnershipAndConsent(
          sys,
          actor,
          participantId,
          nowIso,
          { requiredPurposes: ["future_self_memory"], checkCrossProfileConflict: false },
        );
        if (stored.refId === null) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent memory record not found");
        }
        const mEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_MEMORIES_COLLECTION,
          stored.refId,
        );
        if (mEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Idempotent memory record not found");
        }
        const mStored = mEnv.data as unknown as StoredB22MemoryEnvelope;
        if (mStored.status === "deleted_purged") {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Narrative memory '${stored.refId}' has been deleted by owner`,
          );
        }
        const materialized = await this.materializeMemoryRecord(sys, mStored, nowIso);
        return Object.freeze({
          outcome: "memory_saved" as const,
          memory: materialized,
          crisisSupport: null,
        });
      },
      onExecute: async (actionId, nowIso) => {
        const memoryId = explicitMemoryId ?? `b22mem_${actionId.slice(0, 24)}`;
        if (firewall.status === "crisis_intervention_halt") {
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
          return {
            resultKind: "crisis_handoff",
            refId: null,
            metadata: { reasonCode: "SELF_HARM_CRISIS_INTERVENTION" },
            result: Object.freeze({
              outcome: "crisis_support_handoff" as const,
              memory: null,
              crisisSupport: Object.freeze({
                reasonCode: "SELF_HARM_CRISIS_INTERVENTION" as const,
                message: firewall.userSafeMessage,
                professionalResources: firewall.professionalResources,
              }),
            }),
          };
        }

        const b04Status = await this.verifyLiveB04ParticipantOwnershipAndConsent(
          sys,
          actor,
          participantId,
          nowIso,
          { requiredPurposes: ["future_self_memory"], checkCrossProfileConflict: false },
        );

        let inheritedSensitive = false;
        if (sourceNarrativeId !== null) {
          const nar = await this.getNarrativeBundle(actor, sourceNarrativeId);
          if (nar.narrative.participantId !== participantId) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `sourceNarrativeId '${sourceNarrativeId}' does not match participantId '${participantId}'`,
            );
          }
          inheritedSensitive = nar.narrative.containsSensitiveGoals;
        }

        const existingMem = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_MEMORIES_COLLECTION,
          memoryId,
        );
        if (existingMem !== undefined) {
          const prev = existingMem.data as unknown as StoredB22MemoryEnvelope;
          if (prev.status === "deleted_purged") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Narrative memory '${memoryId}' was deleted by user and cannot be resurrected`,
            );
          }
          throw new DomainError("VERSION_CONFLICT", `Narrative memory '${memoryId}' already exists`);
        }

        const containsSensitiveGoals =
          obj.containsSensitiveGoals === true ||
          inheritedSensitive ||
          selectedThemes.some((t) => B22_SENSITIVE_THEMES.has(t));

        const encryptedPayload = await this.encryptPayloadForRecord(
          sys,
          B22_MEMORIES_COLLECTION,
          memoryId,
          `mem:${memoryId}`,
          {
            selectedThemes,
            rememberedFacts,
            rememberedAspirations,
            summaryNote,
          },
          nowIso,
        );

        const storedMem: StoredB22MemoryEnvelope = Object.freeze({
          memoryId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          participantId,
          containsMinor: b04Status.isMinor,
          sourceNarrativeId,
          containsSensitiveGoals,
          photoTraitInferenceApplied: false,
          visibility: "private_owner_only",
          status: "active",
          contentPurged: false,
          encryptedPayload,
          createdAt: nowIso,
          updatedAt: nowIso,
          deletedAt: null,
        });

        try {
          await this.runtime.createRecord(
            { ...sys, purpose: "future_self_memory" },
            {
              collection: B22_MEMORIES_COLLECTION,
              id: memoryId,
              processingPurpose: "future_self_memory",
              ownerActorId: actor.actorId,
              participantIds: [],
              containsMinor: b04Status.isMinor,
              data: storedMem as unknown as JsonObject,
              idempotencyKey: `b22-mem-save:${memoryId}`,
            },
          );
        } catch (err) {
          await this.destroyRecordKey(sys, encryptedPayload.keyId, nowIso);
          throw err;
        }

        await this.runtime.appendAudit(sys, {
          action: "future_self.b22.memory_saved",
          resourceType: B22_MEMORIES_COLLECTION,
          resourceId: memoryId,
          details: {
            actorId: actor.actorId,
            participantId,
            sourceNarrativeId,
            containsSensitiveGoals,
            rawTextLogged: false,
          },
        });

        const memoryRecord = await this.materializeMemoryRecord(sys, storedMem, nowIso);
        return {
          resultKind: "memory_ref",
          refId: memoryId,
          result: Object.freeze({
            outcome: "memory_saved" as const,
            memory: memoryRecord,
            crisisSupport: null,
          }),
        };
      },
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
      readonly purgedLinkedProfile: boolean;
      readonly deletedArchivedB11AssetIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB22Actor(actor, "mutate");
    const memoryId = requireB22Identifier(memoryIdRaw, "memoryId");
    let purgeLinkedNarrative = false;
    let purgeLinkedProfile = false;
    let cascadeDeleteArchivedLibraryCopy = false;
    if (rawBody !== undefined && rawBody !== null) {
      const obj = assertB22ClosedObjectKeys(
        rawBody,
        [
          "purgeLinkedNarrative",
          "purgeLinkedProfile",
          "cascadeDeleteArchivedLibraryCopy",
          "reason",
        ],
        "deleteNarrativeMemoryBody",
      );
      if (
        obj.purgeLinkedNarrative !== undefined &&
        typeof obj.purgeLinkedNarrative !== "boolean"
      ) {
        throw new DomainError("VALIDATION_FAILED", "purgeLinkedNarrative must be a boolean");
      }
      if (
        obj.purgeLinkedProfile !== undefined &&
        typeof obj.purgeLinkedProfile !== "boolean"
      ) {
        throw new DomainError("VALIDATION_FAILED", "purgeLinkedProfile must be a boolean");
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
      purgeLinkedProfile = obj.purgeLinkedProfile === true;
      cascadeDeleteArchivedLibraryCopy = obj.cascadeDeleteArchivedLibraryCopy === true;
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.deleteMemory",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        memoryId,
        purgeLinkedNarrative,
        purgeLinkedProfile,
        cascadeDeleteArchivedLibraryCopy,
      },
      onReplay: async (stored, nowIso) => {
        const mEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_MEMORIES_COLLECTION,
          memoryId,
        );
        if (mEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Memory '${memoryId}' not found`);
        }
        const mStored = mEnv.data as unknown as StoredB22MemoryEnvelope;
        await this.assertDeleteAuthorityForRecord(
          sys,
          actor,
          mStored.participantId,
          mStored.ownerActorId,
          mStored.containsMinor,
          nowIso,
        );
        const meta = stored.metadata;
        const deletedMemory = await this.materializeMemoryRecord(sys, mStored, nowIso);
        return Object.freeze({
          deletedMemory,
          purgedSourceNarrative: meta.purgedSourceNarrative === true,
          purgedLinkedProfile: meta.purgedLinkedProfile === true,
          deletedArchivedB11AssetIds: Array.isArray(meta.deletedArchivedB11AssetIds)
            ? (meta.deletedArchivedB11AssetIds as string[])
            : [],
        });
      },
      onExecute: async (_actionId, nowIso) => {
        const mEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B22_MEMORIES_COLLECTION,
          memoryId,
        );
        if (mEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Narrative memory '${memoryId}' not found`);
        }
        const prev = mEnv.data as unknown as StoredB22MemoryEnvelope;
        await this.assertDeleteAuthorityForRecord(
          sys,
          actor,
          prev.participantId,
          prev.ownerActorId,
          prev.containsMinor,
          nowIso,
        );

        const recordOwnerId = prev.ownerActorId;
        const scrubbedStored = await this.purgeMemoryInternal(sys, memoryId, recordOwnerId, nowIso);
        if (!scrubbedStored) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Narrative memory '${memoryId}' not found`);
        }

        let purgedSourceNarrative = false;
        let linkedProfileId: string | null = null;
        const deletedArchivedB11AssetIds: string[] = [];

        if (scrubbedStored.sourceNarrativeId !== null) {
          if (purgeLinkedNarrative) {
            const nRes = await this.purgeNarrativeInternal(
              sys,
              scrubbedStored.sourceNarrativeId,
              recordOwnerId,
              cascadeDeleteArchivedLibraryCopy,
              nowIso,
            );
            purgedSourceNarrative = nRes.purged;
            linkedProfileId = nRes.profileId;
            deletedArchivedB11AssetIds.push(...nRes.deletedAssetIds);
          } else {
            const narEnv = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B22_NARRATIVES_COLLECTION,
              scrubbedStored.sourceNarrativeId,
            );
            if (narEnv !== undefined && narEnv.data.ownerActorId === recordOwnerId) {
              const nar = narEnv.data as unknown as StoredB22NarrativeEnvelope;
              linkedProfileId = nar.profileId;
              if (cascadeDeleteArchivedLibraryCopy) {
                for (const assetId of nar.archivedB11AssetIds) {
                  const aEnv = await tryGetRecord<JsonObject>(
                    this.runtime,
                    sys,
                    B11_ASSETS_COLLECTION,
                    assetId,
                  );
                  if (aEnv !== undefined && aEnv.data.lifecycleState !== "deleted") {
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
                  }
                }
              }
            }
          }
        }

        let didPurgeProfile = false;
        if (purgeLinkedProfile) {
          if (linkedProfileId !== null) {
            didPurgeProfile = await this.purgeProfileInternal(
              sys,
              linkedProfileId,
              recordOwnerId,
              nowIso,
            );
          } else {
            const profEnvs = await this.scanAllInCollection<StoredB22ProfileEnvelope>(
              sys,
              B22_PROFILES_COLLECTION,
              (p) =>
                p.participantId === scrubbedStored.participantId &&
                p.ownerActorId === recordOwnerId &&
                p.status !== "purged_by_owner",
            );
            for (const pEnv of profEnvs) {
              if (await this.purgeProfileInternal(sys, pEnv.id, recordOwnerId, nowIso)) {
                didPurgeProfile = true;
              }
            }
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "future_self.b22.memory_deleted_purged",
          resourceType: B22_MEMORIES_COLLECTION,
          resourceId: memoryId,
          details: {
            actorId: actor.actorId,
            purgedSourceNarrative,
            purgedLinkedProfile: didPurgeProfile,
            deletedArchivedB11Count: deletedArchivedB11AssetIds.length,
          },
        });

        const deletedMemory = await this.materializeMemoryRecord(sys, scrubbedStored, nowIso);
        return {
          resultKind: "memory_delete_ref",
          refId: memoryId,
          metadata: {
            purgedSourceNarrative,
            purgedLinkedProfile: didPurgeProfile,
            deletedArchivedB11AssetIds,
          },
          result: Object.freeze({
            deletedMemory,
            purgedSourceNarrative,
            purgedLinkedProfile: didPurgeProfile,
            deletedArchivedB11AssetIds: Object.freeze(deletedArchivedB11AssetIds),
          }),
        };
      },
    });
  }

  async listNarrativeMemoryEntries(
    actor: ActorContext,
    participantIdRaw?: unknown,
    options?: { readonly includeDeletedTombstones?: boolean | undefined },
  ): Promise<readonly B22NarrativeMemoryRecord[]> {
    assertAuthenticatedB22Actor(actor, "read");
    const filterParticipantId =
      participantIdRaw === undefined || participantIdRaw === null || participantIdRaw === ""
        ? null
        : requireB22Identifier(participantIdRaw, "participantId");
    const includeTombstones = options?.includeDeletedTombstones === true;

    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();

    if (filterParticipantId !== null) {
      await this.verifyLiveB04ParticipantOwnershipAndConsent(
        sys,
        actor,
        filterParticipantId,
        nowIso,
        { requiredPurposes: ["future_self_memory"], checkCrossProfileConflict: false },
      );
    }

    const envs = await this.scanAllInCollection<StoredB22MemoryEnvelope>(
      sys,
      B22_MEMORIES_COLLECTION,
      (m) =>
        m.ownerActorId === actor.actorId &&
        (filterParticipantId === null || m.participantId === filterParticipantId) &&
        (includeTombstones || m.status === "active"),
    );

    const out: B22NarrativeMemoryRecord[] = [];
    const verifiedParticipants = new Map<string, boolean>();
    if (filterParticipantId !== null) {
      verifiedParticipants.set(filterParticipantId, true);
    }

    for (const env of envs) {
      const stored = env.data as unknown as StoredB22MemoryEnvelope;
      let isLiveAuthorized = verifiedParticipants.get(stored.participantId);
      if (isLiveAuthorized === undefined) {
        try {
          await this.verifyLiveB04ParticipantOwnershipAndConsent(
            sys,
            actor,
            stored.participantId,
            nowIso,
            { requiredPurposes: ["future_self_memory"], checkCrossProfileConflict: false },
          );
          isLiveAuthorized = true;
        } catch (err) {
          if (err instanceof DomainError && err.code === "PROCESSING_RESTRICTED") {
            throw err;
          }
          isLiveAuthorized = false;
        }
        verifiedParticipants.set(stored.participantId, isLiveAuthorized);
      }
      if (!isLiveAuthorized) continue;
      out.push(await this.materializeMemoryRecord(sys, stored, nowIso));
    }

    return Object.freeze(out.sort((a, b) => a.createdAt.localeCompare(b.createdAt)));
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
    assertAuthenticatedB22Actor(actor, "mutate");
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
    const explicitAssetId =
      obj.assetId === undefined ? null : requireB22Identifier(obj.assetId, "assetId");

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b22.archiveToB11",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        narrativeId,
        assetId: explicitAssetId,
        targetScope,
        householdId,
        explicitSensitiveFamilyShareConsent,
      },
      onReplay: async (stored, nowIso) => {
        const replayScopeId =
          targetScope === "personal" ? `personal:${actor.actorId}` : `household:${householdId}`;
        const { narrative } = await this.getNarrativeBundle(actor, narrativeId);
        await this.verifyLiveB04ParticipantOwnershipAndConsent(
          sys,
          actor,
          narrative.participantId,
          nowIso,
          {
            requiredPurposes: ["future_self_narrative", "family_library"],
            checkCrossProfileConflict: false,
            scopeContext: {
              linkedWorkId: narrative.linkedWorkProvenance?.workId ?? null,
              householdId,
              libraryScopeId: replayScopeId,
            },
          },
        );
        const archivedAssetId = String(stored.refId ?? "");
        const aEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B11_ASSETS_COLLECTION,
          archivedAssetId,
        );
        if (aEnv === undefined || aEnv.data.lifecycleState === "deleted") {
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Archived B11 asset '${archivedAssetId}' has been deleted`,
          );
        }
        return Object.freeze({
          b11AssetId: archivedAssetId,
          libraryScopeId: String(stored.metadata.libraryScopeId ?? ""),
          sensitiveGoalsIncluded: stored.metadata.sensitiveGoalsIncluded === true,
        });
      },
      onExecute: async (actionId, nowIso) => {
        const assetId = explicitAssetId ?? `b11_b22_${narrativeId}_${targetScope}`;
        const libraryScopeId =
          targetScope === "personal" ? `personal:${actor.actorId}` : `household:${householdId}`;
        const { narrative } = await this.getNarrativeBundle(actor, narrativeId);
        const b04Status = await this.verifyLiveB04ParticipantOwnershipAndConsent(
          sys,
          actor,
          narrative.participantId,
          nowIso,
          {
            requiredPurposes: ["future_self_narrative", "family_library"],
            checkCrossProfileConflict: false,
            scopeContext: {
              linkedWorkId: narrative.linkedWorkProvenance?.workId ?? null,
              householdId,
              libraryScopeId,
            },
          },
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
        }

        const printable = await this.getPrintableTimeCapsuleTemplate(actor, narrativeId, {
          includeSensitiveGoals:
            targetScope === "personal" || explicitSensitiveFamilyShareConsent,
        });

        // Delegate 100% of B11 asset schema construction, active household check, curate role check,
        // storage plan tier check, and active byte quota check to B11FamilyLibraryService!
        const b11Service = new B11FamilyLibraryService(this.runtime, { now: this.clock });
        const b11Reg = await b11Service.registerLibraryAsset(
          { ...actor, purpose: "family_library" },
          {
            assetId,
            libraryScopeId,
            layer: "derived_work",
            derivedKind: "future_self_time_capsule",
            upstreamRefId: narrativeId,
            title: printable.title,
          },
          `b22-b11-reg:${actionId.slice(0, 32)}`,
        );

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const narEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B22_NARRATIVES_COLLECTION,
            narrativeId,
          );
          if (narEnv === undefined) break;
          const prevNar = narEnv.data as unknown as StoredB22NarrativeEnvelope;
          if (prevNar.archivedB11AssetIds.includes(b11Reg.value.asset.assetId)) break;
          const nextNar: StoredB22NarrativeEnvelope = Object.freeze({
            ...prevNar,
            archivedB11AssetIds: Object.freeze([
              ...prevNar.archivedB11AssetIds,
              b11Reg.value.asset.assetId,
            ]),
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B22_NARRATIVES_COLLECTION,
              id: narrativeId,
              expectedVersion: narEnv.version,
              data: nextNar as unknown as JsonObject,
              idempotencyKey: `b22-nar-linkb11:${narrativeId}:v${narEnv.version}:${b11Reg.value.asset.assetId}`,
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

        await this.runtime.appendAudit(sys, {
          action: "future_self.b22.archived_to_b11_library",
          resourceType: B11_ASSETS_COLLECTION,
          resourceId: b11Reg.value.asset.assetId,
          details: {
            actorId: actor.actorId,
            narrativeId,
            targetScope,
            libraryScopeId,
            sensitiveGoalsIncluded,
          },
        });

        return {
          resultKind: "archive_ref",
          refId: b11Reg.value.asset.assetId,
          secondaryRefId: narrativeId,
          metadata: {
            libraryScopeId,
            sensitiveGoalsIncluded,
          },
          result: Object.freeze({
            b11AssetId: b11Reg.value.asset.assetId,
            libraryScopeId,
            sensitiveGoalsIncluded,
          }),
        };
      },
    });
  }
}
