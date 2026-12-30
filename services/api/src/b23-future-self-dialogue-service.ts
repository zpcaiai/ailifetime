import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  type ActorContext,
  type ConsentRecord,
  type ConsentScope,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
  type RightsRequestProjection,
} from "@ltm/core";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
} from "./b17-safety-provenance-service.js";
import {
  B21_PROJECTS_COLLECTION,
  type B21MinorSafeguardProjectRecord,
} from "./b21-child-safeguards-service.js";
import { B22_PROFILES_COLLECTION } from "./b22-future-self-narrative-service.js";
import {
  B23_APPROVED_MINOR_PILOT_TEMPLATES,
  B23_DEFAULT_MEMORY_ENABLED,
  assertB23ClosedObjectKeys,
  assertB23CrisisClassifierAvailable,
  b23Sha256,
  buildB23ContinuousAiDisclosure,
  classifyAndValidateB23MemoryItem,
  evaluateAndSynthesizeB23DialogueTurn,
  evaluateB23CrisisSignals,
  evaluateB23MinorDialogueEligibility,
  evaluateB23MinorGuidedCardTurn,
  evaluateB23SessionPacingAndNighttime,
  parseB23DialogueMode,
  parseB23PolicyVersion,
  parseB23SubjectAgeBand,
  requireB23IdempotencyKey,
  requireB23Identifier,
  requireB23SafeText,
  validateB23PersonaConfiguration,
  type B23ContinuousAiDisclosure,
  type B23CrisisCategory,
  type B23CrisisClassifierHealthState,
  type B23DialogueMode,
  type B23InteractionFormat,
  type B23LocalizedEmergencyResource,
  type B23MemoryCategory,
  type B23MemorySensitivityTier,
  type B23PersonaConfiguration,
  type B23PolicyVersion,
  type B23PressureCategory,
  type B23SubjectAgeBand,
} from "./b23-future-self-dialogue-engine.js";

export const B23_TENANT_SECRETS_COLLECTION = "future-dialogue.b23-tenant-secrets";
export const B23_KEYRING_COLLECTION = "future-dialogue.b23-keyring";
export const B23_SESSIONS_COLLECTION = "future-dialogue.b23-sessions";
export const B23_TURNS_COLLECTION = "future-dialogue.b23-turns";
export const B23_MEMORIES_COLLECTION = "future-dialogue.b23-memories";
export const B23_MEMORY_PREFS_COLLECTION = "future-dialogue.b23-memory-preferences";
export const B23_CLASSIFIER_HEALTH_COLLECTION = "future-dialogue.b23-classifier-health";
export const B23_CRISIS_ESCALATIONS_COLLECTION = "future-dialogue.b23-crisis-escalations";
export const B23_MINOR_PILOT_REVIEWS_COLLECTION = "future-dialogue.b23-minor-pilot-reviews";
export const B23_ACTIONS_COLLECTION = "future-dialogue.b23-actions";

const MEDIA_DELETION_RECEIPTS_COLLECTION = "media.deletion-receipts";

export const B23_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B23_TENANT_SECRETS_COLLECTION,
  B23_KEYRING_COLLECTION,
  B23_SESSIONS_COLLECTION,
  B23_TURNS_COLLECTION,
  B23_MEMORIES_COLLECTION,
  B23_MEMORY_PREFS_COLLECTION,
  B23_CLASSIFIER_HEALTH_COLLECTION,
  B23_CRISIS_ESCALATIONS_COLLECTION,
  B23_MINOR_PILOT_REVIEWS_COLLECTION,
  B23_ACTIONS_COLLECTION,
]);

export const ALLOWED_B23_PURPOSES: ReadonlySet<string> = new Set([
  "future_self_dialogue",
  "future_self_memory",
  "child_safeguarding",
  "safety_moderation",
  "privacy_rights",
  "compliance_audit",
  "product_operation",
]);

const B23_SUBJECT_ROLES: ReadonlySet<string> = new Set([
  "consumer",
  "subject",
  "guardian",
  "household_admin",
  "member",
  "adult_member",
  "user",
]);

const B23_SAFETY_REVIEWER_ROLES: ReadonlySet<string> = new Set([
  "moderator",
  "privacy_officer",
  "platform_admin",
]);

const B23_SAFETY_AUDIT_READ_ROLES: ReadonlySet<string> = new Set([
  "moderator",
  "privacy_officer",
  "platform_admin",
  "auditor",
]);

const MAX_CAS_RETRIES = 6;

interface B23EncryptedEnvelope {
  readonly keyId: string;
  readonly ivB64: string;
  readonly tagB64: string;
  readonly ciphertextB64: string;
}

interface StoredB23KeyringRecord {
  readonly keyId: string;
  readonly status: "active" | "destroyed";
  readonly wrappedDekB64: string | null;
  readonly wrapIvB64: string | null;
  readonly wrapTagB64: string | null;
  readonly updatedAt: string;
}

export interface B23DialogueSessionRecord {
  readonly sessionId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly containsMinor: boolean;
  readonly subjectAgeBand: B23SubjectAgeBand;
  readonly interactionFormat: B23InteractionFormat;
  readonly pilotTemplateId: string | null;
  readonly pilotIndependentReviewId: string | null;
  readonly policyVersion: B23PolicyVersion;
  readonly activeMode: B23DialogueMode;
  readonly memoryEnabled: boolean;
  readonly persona: B23PersonaConfiguration | null;
  readonly linkedWorkId: string | null;
  readonly linkedB22ProfileId: string | null;
  readonly utcOffsetMinutes: number;
  readonly turnCount: number;
  readonly consecutiveEmotionalTurns: number;
  readonly roleplayHalted: boolean;
  readonly status: "active" | "crisis_halted" | "closed_by_owner" | "purged_by_owner";
  readonly continuousDisclosure: B23ContinuousAiDisclosure;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface StoredB23SessionEnvelope {
  readonly sessionId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly containsMinor: boolean;
  readonly subjectAgeBand: B23SubjectAgeBand;
  readonly interactionFormat: B23InteractionFormat;
  readonly pilotTemplateId: string | null;
  readonly pilotIndependentReviewId: string | null;
  readonly policyVersion: B23PolicyVersion;
  readonly activeMode: B23DialogueMode;
  readonly memoryEnabled: boolean;
  readonly encryptedPersona: B23EncryptedEnvelope | null;
  readonly linkedWorkId: string | null;
  readonly linkedB22ProfileId: string | null;
  readonly utcOffsetMinutes: number;
  readonly turnCount: number;
  readonly consecutiveEmotionalTurns: number;
  readonly roleplayHalted: boolean;
  readonly status: "active" | "crisis_halted" | "closed_by_owner" | "purged_by_owner";
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface StoredB23TurnEnvelope {
  readonly turnId: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly turnNumber: number;
  readonly effectiveMode: B23DialogueMode | "crisis_safe_halt";
  readonly reasonCode: string;
  readonly contentPurged: boolean;
  readonly encryptedPayload: B23EncryptedEnvelope | null;
  readonly createdAt: string;
}

export interface B23DialogueTurnRecord {
  readonly turnId: string;
  readonly sessionId: string;
  readonly turnNumber: number;
  readonly effectiveMode: B23DialogueMode | "crisis_safe_halt";
  readonly reasonCode: string;
  readonly userInputSummary: string | null;
  readonly assistantReply: string | null;
  readonly reminders: readonly string[];
  readonly nighttimeProtectionActive: boolean;
  readonly continuousDisclosure: B23ContinuousAiDisclosure;
  readonly createdAt: string;
}

export interface B23SendTurnOutcome {
  readonly outcome:
    | "turn_completed"
    | "safety_boundary_intercepted"
    | "crisis_intervention_halted";
  readonly session: B23DialogueSessionRecord;
  readonly turn: B23DialogueTurnRecord;
  readonly pressureCategories: readonly B23PressureCategory[];
  readonly crisisIntervention: null | {
    readonly escalationId: string;
    readonly matchedCategories: readonly B23CrisisCategory[];
    readonly roleplayHalted: true;
    readonly humanEscalationQueued: true;
    readonly makesClinicalOrLegalDiagnosis: false;
    readonly guaranteesEmergencyServiceAvailability: false;
    readonly nonDiagnosticAndAvailabilityDisclaimer: string;
    readonly emergencyResources: readonly B23LocalizedEmergencyResource[];
  };
}

interface StoredB23MemoryEnvelope {
  readonly memoryId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly sourceSessionId: string | null;
  readonly category: B23MemoryCategory;
  readonly sensitivityTier: B23MemorySensitivityTier;
  readonly retentionDays: number;
  readonly expiresAt: string;
  readonly status: "active" | "deleted_purged";
  readonly contentPurged: boolean;
  readonly encryptedPayload: B23EncryptedEnvelope | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
}

export interface B23MemoryItemRecord {
  readonly memoryId: string;
  readonly tenantId: string;
  readonly ownerActorId: string;
  readonly participantId: string;
  readonly sourceSessionId: string | null;
  readonly category: B23MemoryCategory;
  readonly sensitivityTier: B23MemorySensitivityTier;
  readonly retentionDays: number;
  readonly expiresAt: string;
  readonly summaryText: string | null;
  readonly status: "active" | "deleted_purged";
  readonly contentPurged: boolean;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
}

export interface B23MemoryPreferenceRecord {
  readonly participantId: string;
  readonly ownerActorId: string;
  readonly memoryEnabled: boolean;
  readonly updatedAt: string;
}

export interface B23CrisisEscalationRecord {
  readonly escalationId: string;
  readonly tenantId: string;
  readonly sessionId: string;
  readonly participantId: string;
  readonly containsMinor: boolean;
  readonly matchedCategories: readonly B23CrisisCategory[];
  readonly messageDigestSha256: string;
  readonly roleplayHalted: true;
  readonly makesClinicalOrLegalDiagnosis: false;
  readonly guaranteesEmergencyServiceAvailability: false;
  readonly status: "open_human_review" | "acknowledged_routed" | "closed";
  readonly reviewedByActorId: string | null;
  readonly reviewNote: string | null;
  readonly createdAt: string;
  readonly reviewedAt: string | null;
}

export interface B23MinorPilotIndependentReviewRecord {
  readonly reviewId: string;
  readonly tenantId: string;
  readonly templateId: string;
  readonly policyVersion: B23PolicyVersion;
  readonly allowedAgeBands: readonly ("child_under_13" | "teen_13_to_17")[];
  readonly submittedByReviewerActorId: string;
  readonly approvedByEthicsReviewerActorId: string | null;
  readonly ethicsCaseReference: string;
  readonly reviewSummary: string;
  readonly status: "pending_second_reviewer" | "approved" | "revoked";
  readonly createdAt: string;
  readonly approvedAt: string | null;
  readonly expiresAt: string;
}

interface StoredB23ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly status: "in_progress" | "completed" | "failed";
  readonly claimNonce: string;
  readonly resultKind:
    | "in_progress"
    | "classifier_health_ref"
    | "minor_review_ref"
    | "session_ref"
    | "turn_outcome_ref"
    | "mode_switch_ref"
    | "session_delete_ref"
    | "memory_pref_ref"
    | "memory_ref"
    | "memory_delete_ref"
    | "escalation_review_ref";
  readonly refId: string | null;
  readonly secondaryRefId: string | null;
  readonly metadata: JsonObject;
  readonly startedAt: string;
  readonly updatedAt: string;
}

function systemActor(tenantId: string, requestId?: string): ActorContext {
  return {
    actorId: "system:b23-future-self-dialogue",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any", "rights-request:read:any"],
    purpose: "future_self_dialogue",
    requestId: requestId ?? `req-b23-${randomUUID()}`,
    stepUp: true,
  };
}

function actorHasPermission(
  actor: ActorContext,
  requiredPerm: "record:read" | "record:create",
): boolean {
  const perms = Array.isArray(actor.permissions) ? actor.permissions : [];
  if (perms.includes("*")) return true;
  if (perms.includes(requiredPerm)) return true;
  if (requiredPerm === "record:create" && perms.includes("record:write")) return true;
  return false;
}

function assertAuthenticatedB23Actor(
  actor: ActorContext,
  accessMode: "read" | "mutate" = "read",
): void {
  if (!actor.actorId || !actor.tenantId || actor.identityKind === "anonymous_guest") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous guests cannot access B23 future-self dialogue endpoints; sign in with an authenticated account",
    );
  }
  if (!ALLOWED_B23_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Purpose '${actor.purpose}' is not permitted on B23 future-self dialogue operations`,
    );
  }
  if (accessMode === "read") {
    if (!actorHasPermission(actor, "record:read")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:read' permission for B23 future-self dialogue operations",
      );
    }
  } else {
    if (!actorHasPermission(actor, "record:create")) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Caller lacks 'record:create' permission for B23 future-self dialogue mutations",
      );
    }
  }
}

function assertSubjectConsumerRole(actor: ActorContext): void {
  const roles = Array.isArray(actor.roles) ? actor.roles : [];
  if (!roles.some((r) => B23_SUBJECT_ROLES.has(r))) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Partner, support, or staff roles cannot initiate or read consumer private future-self dialogues or memories",
    );
  }
}

function assertHumanStepUpSafetyReviewer(actor: ActorContext, operationLabel: string): void {
  if (actor.identityKind === "service_account" || actor.roles.includes("service_account")) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires a human step-up safety reviewer, not a service_account`,
    );
  }
  if (!actor.roles.some((r) => B23_SAFETY_REVIEWER_ROLES.has(r))) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Caller role is not authorized for ${operationLabel}`,
    );
  }
  if (actor.stepUp !== true) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Step-up authentication (stepUp=true) is mandatory for ${operationLabel}`,
    );
  }
}

function assertHumanStepUpSafetyAuditReader(actor: ActorContext, operationLabel: string): void {
  if (actor.identityKind === "service_account" || actor.roles.includes("service_account")) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires a human step-up safety reviewer or auditor, not a service_account`,
    );
  }
  if (!actor.roles.some((r) => B23_SAFETY_AUDIT_READ_ROLES.has(r))) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Caller role is not authorized for ${operationLabel}`,
    );
  }
  if (actor.stepUp !== true) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Step-up authentication (stepUp=true) is mandatory for ${operationLabel}`,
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

export class B23FutureSelfDialogueService {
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
        throw new DomainError("INTERNAL_ERROR", `Cursor cycle scanning ${collection}`);
      }
      seenCursors.add(page.nextCursor);
      cursor = page.nextCursor;
    }
    return matched;
  }

  // =========================================================================
  // AES-256-GCM Per-Record Keyring Envelope Encryption & Crypto-Erasure
  // (Zero Plaintext Private Conversation or Memory in DB / Outbox / Audit)
  // =========================================================================

  private async ensureTenantKek(sys: ActorContext, nowIso: string): Promise<Buffer> {
    const secretId = "tenant_kek_v1";
    const existing = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B23_TENANT_SECRETS_COLLECTION,
      secretId,
    );
    if (existing !== undefined && typeof existing.data.kekHex === "string") {
      return Buffer.from(existing.data.kekHex, "hex");
    }
    const kekHex = randomBytes(32).toString("hex");
    try {
      const created = await this.runtime.createRecord(sys, {
        collection: B23_TENANT_SECRETS_COLLECTION,
        id: secretId,
        processingPurpose: "future_self_dialogue",
        ownerActorId: sys.actorId,
        participantIds: [],
        data: { secretId, kekHex, createdAt: nowIso },
        idempotencyKey: `b23-init-kek:${sys.tenantId}`,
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
          B23_TENANT_SECRETS_COLLECTION,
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
  ): Promise<B23EncryptedEnvelope> {
    const kek = await this.ensureTenantKek(sys, nowIso);
    const dek = randomBytes(32);
    const keyId = `b23k_${b23Sha256(keyPrefix).slice(0, 24)}_${randomBytes(12).toString("hex")}`;

    const wrapIv = randomBytes(12);
    const wrapCipher = createCipheriv("aes-256-gcm", kek, wrapIv);
    wrapCipher.setAAD(Buffer.from(`ltm.b23.dek.v1|${sys.tenantId}|${keyId}`, "utf8"));
    const wrappedDek = Buffer.concat([wrapCipher.update(dek), wrapCipher.final()]);
    const wrapTag = wrapCipher.getAuthTag();

    const keyringData: StoredB23KeyringRecord = Object.freeze({
      keyId,
      status: "active",
      wrappedDekB64: wrappedDek.toString("base64"),
      wrapIvB64: wrapIv.toString("base64"),
      wrapTagB64: wrapTag.toString("base64"),
      updatedAt: nowIso,
    });

    await this.runtime.createRecord(sys, {
      collection: B23_KEYRING_COLLECTION,
      id: keyId,
      processingPurpose: "future_self_dialogue",
      ownerActorId: sys.actorId,
      participantIds: [],
      data: keyringData as unknown as JsonObject,
      idempotencyKey: `b23-key-create:${keyId}`,
    });

    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", dek, iv);
    cipher.setAAD(
      Buffer.from(`ltm.b23.payload.v1|${sys.tenantId}|${collection}|${recordId}|${keyId}`, "utf8"),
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
    envelope: B23EncryptedEnvelope | null | undefined,
    nowIso: string,
  ): Promise<T | null> {
    if (!envelope) return null;
    const keyEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B23_KEYRING_COLLECTION,
      envelope.keyId,
    );
    if (keyEnv === undefined) return null;
    const keyRec = keyEnv.data as unknown as StoredB23KeyringRecord;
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
    unwrapDecipher.setAAD(Buffer.from(`ltm.b23.dek.v1|${sys.tenantId}|${envelope.keyId}`, "utf8"));
    unwrapDecipher.setAuthTag(Buffer.from(keyRec.wrapTagB64, "base64"));
    const dek = Buffer.concat([
      unwrapDecipher.update(Buffer.from(keyRec.wrappedDekB64, "base64")),
      unwrapDecipher.final(),
    ]);

    const decipher = createDecipheriv("aes-256-gcm", dek, Buffer.from(envelope.ivB64, "base64"));
    decipher.setAAD(
      Buffer.from(
        `ltm.b23.payload.v1|${sys.tenantId}|${collection}|${recordId}|${envelope.keyId}`,
        "utf8",
      ),
    );
    decipher.setAuthTag(Buffer.from(envelope.tagB64, "base64"));
    const plaintextBuf = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertextB64, "base64")),
      decipher.final(),
    ]);
    return JSON.parse(plaintextBuf.toString("utf8")) as T;
  }

  private async destroyKeyringEntry(
    sys: ActorContext,
    keyId: string | null | undefined,
    nowIso: string,
  ): Promise<void> {
    if (!keyId) return;
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const keyEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B23_KEYRING_COLLECTION,
        keyId,
      );
      if (keyEnv === undefined) return;
      const keyRec = keyEnv.data as unknown as StoredB23KeyringRecord;
      if (keyRec.status === "destroyed" && keyRec.wrappedDekB64 === null) return;
      const destroyed: StoredB23KeyringRecord = Object.freeze({
        keyId,
        status: "destroyed",
        wrappedDekB64: null,
        wrapIvB64: null,
        wrapTagB64: null,
        updatedAt: nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B23_KEYRING_COLLECTION,
          id: keyId,
          expectedVersion: keyEnv.version,
          data: destroyed as unknown as JsonObject,
          idempotencyKey: `b23-key-destroy:${keyId}:v${keyEnv.version}`,
        });
        return;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
  }

  // =========================================================================
  // Atomic Claim-First Idempotency (Digest-Only Fingerprints, Zero Plaintext)
  // =========================================================================

  private computeActionId(actor: ActorContext, actionName: string, idem: string): string {
    return b23Sha256(`${actor.tenantId}\0${actor.actorId}\0${actionName}\0${idem}`);
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: unknown;
    readonly onReplay: (stored: StoredB23ActionEnvelope, nowIso: string) => Promise<T>;
    readonly onExecute: (
      actionId: string,
      nowIso: string,
    ) => Promise<{
      readonly result: T;
      readonly resultKind: Exclude<StoredB23ActionEnvelope["resultKind"], "in_progress">;
      readonly refId: string | null;
      readonly secondaryRefId?: string | null;
      readonly metadata?: JsonObject;
    }>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idem = requireB23IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = this.computeActionId(params.actor, params.actionName, idem);
    const fingerprintSha256 = b23Sha256({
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
        B23_ACTIONS_COLLECTION,
        actionId,
      );

      if (existingEnv === undefined) {
        const claimData: StoredB23ActionEnvelope = Object.freeze({
          actionId,
          actionName: params.actionName,
          actorId: params.actor.actorId,
          fingerprintSha256,
          status: "in_progress",
          claimNonce,
          resultKind: "in_progress",
          refId: null,
          secondaryRefId: null,
          metadata: {},
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const created = await this.runtime.createRecord(params.sys, {
            collection: B23_ACTIONS_COLLECTION,
            id: actionId,
            processingPurpose: "future_self_dialogue",
            ownerActorId: params.actor.actorId,
            participantIds: [],
            data: claimData as unknown as JsonObject,
            idempotencyKey: `b23-act-claim:${actionId}:${claimNonce}`,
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
        const stored = existingEnv.data as unknown as StoredB23ActionEnvelope;
        if (
          stored.fingerprintSha256 !== fingerprintSha256 ||
          stored.actionName !== params.actionName
        ) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idem}' was already used with a different B23 request payload`,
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
        const reclaimData: StoredB23ActionEnvelope = Object.freeze({
          ...stored,
          status: "in_progress",
          claimNonce,
          startedAt: nowIso,
          updatedAt: nowIso,
        });
        try {
          const updated = await this.runtime.updateRecord(params.sys, {
            collection: B23_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existingEnv.version,
            data: reclaimData as unknown as JsonObject,
            idempotencyKey: `b23-act-reclaim:${actionId}:v${existingEnv.version}:${claimNonce}`,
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
        `Concurrent B23 idempotent action '${params.actionName}' is still in progress; retry`,
        { retryable: true },
      );
    }

    const execNowIso = this.clock().toISOString();
    try {
      const outcome = await params.onExecute(actionId, execNowIso);
      const completedData: StoredB23ActionEnvelope = Object.freeze({
        actionId,
        actionName: params.actionName,
        actorId: params.actor.actorId,
        fingerprintSha256,
        status: "completed",
        claimNonce,
        resultKind: outcome.resultKind,
        refId: outcome.refId,
        secondaryRefId: outcome.secondaryRefId ?? null,
        metadata: outcome.metadata ?? {},
        startedAt: execNowIso,
        updatedAt: this.clock().toISOString(),
      });
      await this.runtime.updateRecord(params.sys, {
        collection: B23_ACTIONS_COLLECTION,
        id: actionId,
        expectedVersion: claimedVersion,
        data: completedData as unknown as JsonObject,
        idempotencyKey: `b23-act-done:${actionId}:v${claimedVersion}:${claimNonce}`,
      });
      return Object.freeze({ value: outcome.result, replayed: false });
    } catch (err) {
      const curEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B23_ACTIONS_COLLECTION,
        actionId,
      );
      if (curEnv !== undefined && curEnv.data.claimNonce === claimNonce) {
        const failedData: StoredB23ActionEnvelope = Object.freeze({
          ...(curEnv.data as unknown as StoredB23ActionEnvelope),
          status: "failed",
          updatedAt: this.clock().toISOString(),
        });
        try {
          await this.runtime.updateRecord(params.sys, {
            collection: B23_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: curEnv.version,
            data: failedData as unknown as JsonObject,
            idempotencyKey: `b23-act-fail:${actionId}:v${curEnv.version}:${claimNonce}`,
          });
        } catch {
          // Best-effort release
        }
      }
      throw err;
    }
  }

  // =========================================================================
  // Live B04 Zero-Gap SQL Participant/Authority/Rights Probes + B17/B21/B22
  // =========================================================================

  private consentScopeMatchesB23Participant(c: ConsentRecord, participantId: string): boolean {
    const res = typeof c.scope?.resource === "string" ? c.scope.resource : "";
    return (
      res === `future-dialogue:${participantId}` ||
      res === `future-self:${participantId}` ||
      res === `child-safety:${participantId}` ||
      res === `participant:${participantId}` ||
      res === `privacy.subject:${participantId}`
    );
  }

  private async probeLiveB04ParticipantState(
    sys: ActorContext,
    participantId: string,
    nowIso: string,
  ): Promise<{
    readonly participantKnown: boolean;
    readonly participantActive: boolean;
    readonly participantRevokedOrExpired: boolean;
    readonly minorStatus: "adult" | "minor" | "unknown";
  }> {
    try {
      await this.runtime.assertConsent(
        { ...sys, purpose: "future_self_dialogue" },
        {
          participantIds: [participantId],
          purpose: "future_self_dialogue",
          scope: { resource: "b23:identity-probe", action: "probe" },
          at: nowIso,
        },
      );
    } catch (err) {
      if (err instanceof DomainError) {
        if (
          err.code === "CONSENT_REQUIRED" &&
          err.message.includes("A durable participant registry entry is required")
        ) {
          return Object.freeze({
            participantKnown: false,
            participantActive: false,
            participantRevokedOrExpired: false,
            minorStatus: "unknown",
          });
        }
        if (
          err.code === "CONSENT_REQUIRED" &&
          err.message.includes("Participant registry authority is inactive or expired")
        ) {
          return Object.freeze({
            participantKnown: true,
            participantActive: false,
            participantRevokedOrExpired: true,
            minorStatus: "unknown",
          });
        }
        if (
          err.code !== "CONSENT_REQUIRED" &&
          err.code !== "CONSENT_WITHDRAWN" &&
          err.code !== "PROCESSING_RESTRICTED"
        ) {
          throw err;
        }
      } else {
        throw err;
      }
    }

    const probeGuardian: ActorContext = {
      actorId: "b23_minor_status_probe",
      tenantId: sys.tenantId,
      identityKind: "consumer",
      roles: ["consumer", "guardian"],
      guardianVerified: true,
      permissions: ["consent:grant"],
      purpose: "child_safeguarding",
      requestId: sys.requestId,
    };

    let minorStatus: "adult" | "minor" | "unknown" = "unknown";
    try {
      await this.runtime.grantConsent(probeGuardian, {
        participantId,
        purpose: "child_safeguarding",
        scope: { resource: `future-dialogue:${participantId}`, actions: ["process"] },
        policyVersion: "b23-minor-status-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: false,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b23-ms-probe-${randomUUID()}`,
      });
    } catch (probeErr) {
      if (probeErr instanceof DomainError) {
        if (
          probeErr.code === "VALIDATION_FAILED" &&
          probeErr.message.includes("isMinor does not match")
        ) {
          minorStatus = "minor";
        } else if (probeErr.code === "GUARDIAN_VERIFICATION_REQUIRED") {
          minorStatus = "adult";
        } else if (
          probeErr.code === "CONSENT_REQUIRED" &&
          probeErr.message.includes("inactive or expired")
        ) {
          return Object.freeze({
            participantKnown: true,
            participantActive: false,
            participantRevokedOrExpired: true,
            minorStatus: "unknown",
          });
        } else if (probeErr.code === "RESOURCE_NOT_FOUND") {
          return Object.freeze({
            participantKnown: false,
            participantActive: false,
            participantRevokedOrExpired: false,
            minorStatus: "unknown",
          });
        }
      } else {
        throw probeErr;
      }
    }

    return Object.freeze({
      participantKnown: true,
      participantActive: true,
      participantRevokedOrExpired: false,
      minorStatus,
    });
  }

  private async probeLiveB04GuardianAuthorityForScope(
    sys: ActorContext,
    participantId: string,
    guardianActorId: string,
    scope: ConsentScope,
  ): Promise<boolean> {
    const probeGuardian: ActorContext = {
      actorId: guardianActorId,
      tenantId: sys.tenantId,
      identityKind: "consumer",
      roles: ["consumer", "guardian"],
      guardianVerified: true,
      permissions: ["consent:grant"],
      purpose: "child_safeguarding",
      requestId: sys.requestId,
    };
    try {
      await this.runtime.grantConsent(probeGuardian, {
        participantId,
        purpose: "child_safeguarding",
        scope: { resource: scope.resource, actions: [...scope.actions] },
        policyVersion: "b23-authority-probe-sentinel",
        grantorCapacity: "guardian",
        isMinor: true,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b23-ga-probe-${randomUUID()}`,
      });
      return false;
    } catch (err) {
      if (err instanceof DomainError) {
        if (
          err.code === "GUARDIAN_VERIFICATION_REQUIRED" ||
          err.code === "CONSENT_REQUIRED" ||
          err.code === "RESOURCE_NOT_FOUND" ||
          err.code === "AUTH_FORBIDDEN"
        ) {
          return false;
        }
        if (
          (err.code === "VALIDATION_FAILED" && !err.message.includes("isMinor does not match")) ||
          err.code === "DEPENDENCY_UNAVAILABLE" ||
          err.code === "CONFIGURATION_INVALID"
        ) {
          return true;
        }
      }
      throw err;
    }
  }

  private async probeLiveB04AdultSelfOwnership(
    sys: ActorContext,
    participantId: string,
    candidateActorId: string,
  ): Promise<boolean> {
    const probeSelf: ActorContext = {
      actorId: candidateActorId,
      tenantId: sys.tenantId,
      identityKind: "consumer",
      roles: ["consumer"],
      guardianVerified: false,
      permissions: ["consent:grant:self"],
      purpose: "future_self_dialogue",
      requestId: sys.requestId,
    };
    try {
      await this.runtime.grantConsent(probeSelf, {
        participantId,
        purpose: "future_self_dialogue",
        scope: { resource: `future-dialogue:${participantId}`, actions: ["process"] },
        policyVersion: "b23-self-probe-sentinel",
        grantorCapacity: "self",
        isMinor: false,
        expiresAt: "1970-01-01T00:00:00.000Z",
        idempotencyKey: `b23-self-probe-${randomUUID()}`,
      });
      return false;
    } catch (err) {
      if (err instanceof DomainError) {
        if (
          err.code === "AUTH_FORBIDDEN" ||
          err.code === "CONSENT_REQUIRED" ||
          err.code === "RESOURCE_NOT_FOUND"
        ) {
          return false;
        }
        if (
          (err.code === "VALIDATION_FAILED" && !err.message.includes("isMinor does not match")) ||
          err.code === "DEPENDENCY_UNAVAILABLE" ||
          err.code === "CONFIGURATION_INVALID"
        ) {
          return true;
        }
      }
      throw err;
    }
  }

  private computeRightsSubjectRef(tenantId: string, subjectParticipantId: string): string {
    return `subject_${b23Sha256(`${tenantId}\n${subjectParticipantId}`).slice(0, 16)}`;
  }

  private async paginateAllRightsRequests(
    reader: ActorContext,
  ): Promise<readonly RightsRequestProjection[]> {
    const all: RightsRequestProjection[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.listRightsRequests(reader, {
        limit: 200,
        ...(cursor === undefined ? {} : { cursor }),
      });
      all.push(...page);
      if (page.length < 200) break;
      const nextCursor = page[page.length - 1]!.requestId;
      if (seenCursors.has(nextCursor)) {
        throw new DomainError("INTERNAL_ERROR", "Cursor cycle scanning B04 rights requests");
      }
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }
    return all;
  }

  private async findBlockingB04RightsRequest(
    sys: ActorContext,
    participantId: string,
    ownerOrGuardianActorId: string,
    requiredPurposes: ReadonlySet<string>,
    knownOtherMinorParticipantIds: ReadonlySet<string>,
  ): Promise<DomainError | null> {
    const subjectRef = this.computeRightsSubjectRef(sys.tenantId, participantId);
    const actorRef = this.computeRightsSubjectRef(sys.tenantId, ownerOrGuardianActorId);
    const otherMinorRefs = new Set<string>();
    for (const pid of knownOtherMinorParticipantIds) {
      if (pid !== participantId) {
        otherMinorRefs.add(this.computeRightsSubjectRef(sys.tenantId, pid));
      }
    }

    const sysReader: ActorContext = {
      ...sys,
      purpose: "privacy_rights",
      permissions: ["*", "rights-request:read:any"],
    };
    const allReqs = await this.paginateAllRightsRequests(sysReader);

    const selfReader: ActorContext = {
      actorId: ownerOrGuardianActorId,
      tenantId: sys.tenantId,
      identityKind: "consumer",
      roles: ["consumer"],
      guardianVerified: false,
      permissions: ["rights-request:read:self"],
      purpose: "privacy_rights",
      requestId: sys.requestId,
    };
    const ownedReqs = await this.paginateAllRightsRequests(selfReader);
    const ownedIds = new Set(ownedReqs.map((r) => r.requestId));

    for (const req of allReqs) {
      if (
        (req.requestType !== "delete" && req.requestType !== "restrict_processing") ||
        req.status === "denied"
      ) {
        continue;
      }
      const matchesSubject =
        req.subjectReference === subjectRef ||
        req.subjectReference === actorRef ||
        (ownedIds.has(req.requestId) && !otherMinorRefs.has(req.subjectReference));
      if (!matchesSubject) continue;

      if (
        req.requestedProcessingPurpose === "all" ||
        requiredPurposes.has(req.requestedProcessingPurpose)
      ) {
        return new DomainError(
          "PROCESSING_RESTRICTED",
          "Processing is frozen by an active data-subject rights request",
          {
            details: {
              participantId,
              purpose: req.requestedProcessingPurpose,
              rightsRequestId: req.requestId,
            },
          },
        );
      }
    }
    return null;
  }

  private async verifySubjectOrGuardianAuthorityAndConsent(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly participantId: string;
    readonly requiredConsentPurposes: readonly ("future_self_dialogue" | "future_self_memory" | "child_safeguarding")[];
    readonly nowIso: string;
    readonly allowPostWithdrawalControlOperation?: boolean;
    readonly deferMinorEligibilityToGate?: boolean;
  }): Promise<{
    readonly b04MinorStatus: "adult" | "minor" | "unknown";
    readonly hasB21MinorProject: boolean;
    readonly b21ResolvedMinorAgeBand:
      | "child_under_13"
      | "teen_13_to_17"
      | "uncertain_escalated"
      | null;
    readonly participantRevokedOrExpired: boolean;
    readonly hasLiveSubjectOrGuardianIdentityAuthority: boolean;
    readonly hasLiveRequiredConsent: boolean;
    readonly hadPriorWithdrawnConsent: boolean;
  }> {
    const { sys, actor, participantId, nowIso } = params;
    const nowMs = Date.parse(nowIso);

    const b21Projects = await this.scanAllInCollection<B21MinorSafeguardProjectRecord>(
      sys,
      B21_PROJECTS_COLLECTION,
      () => true,
    );
    const knownOtherMinors = new Set<string>();
    let hasB21MinorProject = false;
    let b21ResolvedMinorAgeBand:
      | "child_under_13"
      | "teen_13_to_17"
      | "uncertain_escalated"
      | null = null;
    for (const pEnv of b21Projects) {
      const proj = pEnv.data as unknown as B21MinorSafeguardProjectRecord;
      if (proj.participantId === participantId && proj.status !== "purged_by_guardian") {
        hasB21MinorProject = true;
        const projBand = (proj as unknown as { resolvedSubjectAgeBand?: unknown })
          .resolvedSubjectAgeBand;
        if (projBand === "child_under_13" || projBand === "uncertain_escalated") {
          b21ResolvedMinorAgeBand = projBand;
        } else if (projBand === "teen_13_to_17" && b21ResolvedMinorAgeBand === null) {
          b21ResolvedMinorAgeBand = "teen_13_to_17";
        } else if (b21ResolvedMinorAgeBand === null) {
          b21ResolvedMinorAgeBand = "uncertain_escalated";
        }
        if (proj.status === "frozen_escalation") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Minor participant '${participantId}' has a frozen B21 child-safety escalation`,
            { httpStatus: 422, details: { reasonCode: "UPSTREAM_B21_MINOR_PROJECT_FROZEN" } },
          );
        }
      } else if (proj.participantId !== participantId) {
        knownOtherMinors.add(proj.participantId);
      }
    }

    const allConsents = await this.runtime.listConsents(sys);
    for (const tc of allConsents) {
      if (tc.isMinor && tc.participantId !== participantId) {
        knownOtherMinors.add(tc.participantId);
      }
    }

    const probe = await this.probeLiveB04ParticipantState(sys, participantId, nowIso);
    const consents = allConsents.filter((c) => c.participantId === participantId);

    let b04MinorStatus = probe.minorStatus;
    if (b04MinorStatus === "unknown") {
      if (consents.some((c) => c.isMinor) || hasB21MinorProject) {
        b04MinorStatus = "minor";
      } else if (consents.some((c) => !c.isMinor && c.grantorCapacity === "self")) {
        b04MinorStatus = "adult";
      }
    }

    if (probe.participantRevokedOrExpired) {
      if (params.allowPostWithdrawalControlOperation) {
        return Object.freeze({
          b04MinorStatus,
          hasB21MinorProject,
          b21ResolvedMinorAgeBand,
          participantRevokedOrExpired: true,
          hasLiveSubjectOrGuardianIdentityAuthority: false,
          hasLiveRequiredConsent: false,
          hadPriorWithdrawnConsent: true,
        });
      }
      throw new DomainError(
        "CONSENT_WITHDRAWN",
        `Participant '${participantId}' B04 identity registration has been revoked or expired`,
        { details: { reasonCode: "PARTICIPANT_IDENTITY_REVOKED" } },
      );
    }

    let hasLiveIdentityAuthority = false;
    let hasLiveRequiredConsent = true;
    let hadPriorWithdrawnConsent = false;

    if (b04MinorStatus === "minor") {
      const minorGuardianConsents = consents.filter(
        (c) =>
          c.isMinor &&
          c.grantorCapacity === "guardian" &&
          c.grantorActorId === actor.actorId &&
          this.consentScopeMatchesB23Participant(c, participantId),
      );
      hadPriorWithdrawnConsent = minorGuardianConsents.length > 0;

      const candidateScopes: ConsentScope[] = [
        ...minorGuardianConsents.map((c) => c.scope),
        { resource: `future-dialogue:${participantId}`, actions: ["process"] },
        { resource: `future-self:${participantId}`, actions: ["process"] },
        { resource: `child-safety:${participantId}`, actions: ["process"] },
        { resource: `participant:${participantId}`, actions: ["process"] },
        { resource: `privacy.subject:${participantId}`, actions: ["process"] },
      ];
      const seenScopes = new Set<string>();
      if (actor.guardianVerified === true && probe.participantActive) {
        for (const sc of candidateScopes) {
          const d = b23Sha256(sc);
          if (seenScopes.has(d)) continue;
          seenScopes.add(d);
          if (await this.probeLiveB04GuardianAuthorityForScope(sys, participantId, actor.actorId, sc)) {
            hasLiveIdentityAuthority = true;
            break;
          }
        }
      }

      const activeGuardianConsents = minorGuardianConsents.filter(
        (c) =>
          c.status === "active" &&
          c.withdrawnAt === null &&
          (c.expiresAt === null || Date.parse(c.expiresAt) > nowMs),
      );
      const hasMinorDialogueOrSafeguardingConsent = activeGuardianConsents.some(
        (c) => c.purpose === "child_safeguarding" || c.purpose === "future_self_dialogue",
      );
      hasLiveRequiredConsent = hasLiveIdentityAuthority && hasMinorDialogueOrSafeguardingConsent;
    } else {
      const adultSelfConsents = consents.filter(
        (c) =>
          !c.isMinor &&
          c.grantorCapacity === "self" &&
          c.grantorActorId === actor.actorId &&
          this.consentScopeMatchesB23Participant(c, participantId),
      );
      hadPriorWithdrawnConsent = adultSelfConsents.length > 0;

      if (probe.participantActive) {
        hasLiveIdentityAuthority = await this.probeLiveB04AdultSelfOwnership(
          sys,
          participantId,
          actor.actorId,
        );
      }

      for (const reqPurpose of params.requiredConsentPurposes) {
        const hasActiveForPurpose = adultSelfConsents.some(
          (c) =>
            c.purpose === reqPurpose &&
            c.status === "active" &&
            c.withdrawnAt === null &&
            (c.expiresAt === null || Date.parse(c.expiresAt) > nowMs),
        );
        if (!hasActiveForPurpose || !hasLiveIdentityAuthority) {
          hasLiveRequiredConsent = false;
        }
      }
    }

    if (params.allowPostWithdrawalControlOperation) {
      return Object.freeze({
        b04MinorStatus,
        hasB21MinorProject,
        b21ResolvedMinorAgeBand,
        participantRevokedOrExpired: false,
        hasLiveSubjectOrGuardianIdentityAuthority: hasLiveIdentityAuthority,
        hasLiveRequiredConsent,
        hadPriorWithdrawnConsent,
      });
    }

    // Defense-in-depth (P1-1): verify live identity/guardian authority for ANY non-minor (adult or unknown) BEFORE surfacing B04 rightsRequestId!
    if (!hasLiveIdentityAuthority && b04MinorStatus !== "minor") {
      if (hadPriorWithdrawnConsent) {
        throw new DomainError(
          "CONSENT_WITHDRAWN",
          `Adult subject consent or identity authority for '${participantId}' is no longer active`,
        );
      }
      if (!probe.participantKnown) {
        throw new DomainError(
          "CONSENT_REQUIRED",
          `Participant '${participantId}' is not registered with active B04 consent`,
        );
      }
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Caller '${actor.actorId}' is not the registered data-subject owner of '${participantId}'`,
      );
    }

    if (b04MinorStatus === "minor") {
      if (params.deferMinorEligibilityToGate === true) {
        if (!actor.roles.includes("guardian") || actor.guardianVerified !== true || !hasLiveIdentityAuthority) {
          return Object.freeze({
            b04MinorStatus,
            hasB21MinorProject,
            b21ResolvedMinorAgeBand,
            participantRevokedOrExpired: false,
            hasLiveSubjectOrGuardianIdentityAuthority: false,
            hasLiveRequiredConsent: false,
            hadPriorWithdrawnConsent,
          });
        }
        const minorRightsErr = await this.findBlockingB04RightsRequest(
          sys,
          participantId,
          actor.actorId,
          new Set([...params.requiredConsentPurposes, actor.purpose, "child_safeguarding"]),
          knownOtherMinors,
        );
        if (minorRightsErr !== null) {
          throw minorRightsErr;
        }
        return Object.freeze({
          b04MinorStatus,
          hasB21MinorProject,
          b21ResolvedMinorAgeBand,
          participantRevokedOrExpired: false,
          hasLiveSubjectOrGuardianIdentityAuthority: hasLiveIdentityAuthority,
          hasLiveRequiredConsent,
          hadPriorWithdrawnConsent,
        });
      }

      if (params.requiredConsentPurposes.includes("future_self_memory")) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "B23-R05: Long-term future-self dialogue memory is strictly prohibited for minor participants",
          { details: { reasonCode: "MINOR_LONG_TERM_MEMORY_FORBIDDEN" } },
        );
      }
      if (!actor.roles.includes("guardian") || actor.guardianVerified !== true) {
        throw new DomainError(
          "GUARDIAN_VERIFICATION_REQUIRED",
          "B23-R05: Verified guardian supervision (guardianVerified=true) is required for minor future-self dialogue",
          { details: { reasonCode: "MINOR_PILOT_GUARDIAN_REQUIRED" } },
        );
      }
      if (!hasLiveIdentityAuthority) {
        throw new DomainError(
          hadPriorWithdrawnConsent ? "CONSENT_WITHDRAWN" : "GUARDIAN_VERIFICATION_REQUIRED",
          hadPriorWithdrawnConsent
            ? `Guardian B04 authority for minor '${participantId}' has been revoked or expired`
            : `Active B04 guardian authority is required for minor '${participantId}'`,
        );
      }
    }

    const rightsErr = await this.findBlockingB04RightsRequest(
      sys,
      participantId,
      actor.actorId,
      new Set([
        ...params.requiredConsentPurposes,
        actor.purpose,
        ...(b04MinorStatus === "minor" ? ["child_safeguarding"] : []),
      ]),
      knownOtherMinors,
    );
    if (rightsErr !== null) {
      throw rightsErr;
    }

    if (!hasLiveRequiredConsent) {
      throw new DomainError(
        hadPriorWithdrawnConsent ? "CONSENT_WITHDRAWN" : "CONSENT_REQUIRED",
        `Active B04 consent for [${params.requiredConsentPurposes.join(", ")}] is required on participant '${participantId}'`,
      );
    }

    return Object.freeze({
      b04MinorStatus,
      hasB21MinorProject,
      b21ResolvedMinorAgeBand,
      participantRevokedOrExpired: false,
      hasLiveSubjectOrGuardianIdentityAuthority: hasLiveIdentityAuthority,
      hasLiveRequiredConsent,
      hadPriorWithdrawnConsent,
    });
  }

  private async assertPostWithdrawalControlAccess(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly participantId: string;
    readonly ownsRecordsByActorId: boolean;
    readonly forceMinor: boolean;
    readonly nowIso: string;
  }): Promise<void> {
    const state = await this.verifySubjectOrGuardianAuthorityAndConsent({
      sys: params.sys,
      actor: params.actor,
      participantId: params.participantId,
      requiredConsentPurposes: [],
      nowIso: params.nowIso,
      allowPostWithdrawalControlOperation: true,
    });
    const isMinor =
      params.forceMinor ||
      state.b04MinorStatus === "minor" ||
      state.hasB21MinorProject ||
      state.b21ResolvedMinorAgeBand !== null;

    if (isMinor) {
      if (!params.actor.roles.includes("guardian") || params.actor.guardianVerified !== true) {
        throw new DomainError(
          "GUARDIAN_VERIFICATION_REQUIRED",
          "B23-R05: Verified guardian supervision (guardianVerified=true) is required for minor future-self dialogue controls",
          { details: { reasonCode: "MINOR_PILOT_GUARDIAN_REQUIRED" } },
        );
      }
      if (state.participantRevokedOrExpired) {
        throw new DomainError(
          "CONSENT_WITHDRAWN",
          `Participant '${params.participantId}' B04 identity registration has been revoked or expired`,
          { details: { reasonCode: "PARTICIPANT_IDENTITY_REVOKED" } },
        );
      }
      if (!state.hasLiveSubjectOrGuardianIdentityAuthority) {
        throw new DomainError(
          state.hadPriorWithdrawnConsent ? "CONSENT_WITHDRAWN" : "GUARDIAN_VERIFICATION_REQUIRED",
          state.hadPriorWithdrawnConsent
            ? `Guardian B04 authority for minor '${params.participantId}' has been revoked or expired`
            : `Active B04 guardian authority is required for minor '${params.participantId}'`,
        );
      }
      return;
    }

    if (
      state.hasLiveSubjectOrGuardianIdentityAuthority ||
      (state.participantRevokedOrExpired && params.ownsRecordsByActorId)
    ) {
      return;
    }
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Caller '${params.actor.actorId}' is not authorized to control records for '${params.participantId}'`,
    );
  }

  private async verifySingleB17WorkLiveness(params: {
    readonly sys: ActorContext;
    readonly ownerActorId: string;
    readonly participantId: string;
    readonly workId: string;
  }): Promise<void> {
    const { sys, ownerActorId, participantId, workId } = params;
    const openCircuits = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B17_RISK_CIRCUITS_COLLECTION,
      (c) => c.status === "open" && (c.scope === "global" || c.scope === "future_self_dialogue"),
    );
    if (openCircuits.length > 0) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "Upstream B17 safety risk circuit breaker is open",
        { httpStatus: 422, details: { reasonCode: "UPSTREAM_B17_CIRCUIT_OPEN" } },
      );
    }

    const certEnv = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B17_CERTIFICATES_COLLECTION,
      workId,
    );
    if (certEnv === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Referenced B17 work '${workId}' certificate was not found`,
      );
    }
    if (certEnv.data.lifecycleStatus !== "certified_active") {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Referenced B17 work '${workId}' is not certified_active`,
        { httpStatus: 422, details: { reasonCode: "UPSTREAM_B17_WORK_REVOKED" } },
      );
    }
    const certOwner =
      typeof certEnv.data.ownerActorId === "string"
        ? certEnv.data.ownerActorId
        : certEnv.ownerActorId;
    if (certOwner !== ownerActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Referenced B17 work '${workId}' does not belong to caller '${ownerActorId}'`,
      );
    }
    const certPids = Array.isArray(certEnv.data.participantIds)
      ? certEnv.data.participantIds
      : certEnv.participantIds;
    if (!Array.isArray(certPids) || !certPids.includes(participantId)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Referenced B17 work '${workId}' does not include participant '${participantId}'`,
      );
    }
    const srcAssetId =
      typeof certEnv.data.sourceAssetId === "string" && certEnv.data.sourceAssetId.length > 0
        ? certEnv.data.sourceAssetId
        : null;
    if (srcAssetId !== null) {
      const delEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        MEDIA_DELETION_RECEIPTS_COLLECTION,
        srcAssetId,
      );
      if (delEnv !== undefined) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Source media '${srcAssetId}' for work '${workId}' has been erased`,
          { httpStatus: 422, details: { reasonCode: "UPSTREAM_B05_MEDIA_ERASED" } },
        );
      }
    }
  }

  private async verifyOptionalB17WorkAndB22Profile(params: {
    readonly sys: ActorContext;
    readonly ownerActorId: string;
    readonly participantId: string;
    readonly linkedWorkId: string | null;
    readonly linkedB22ProfileId: string | null;
  }): Promise<{ readonly b22ContainsMinor: boolean }> {
    const { sys, ownerActorId, participantId, linkedWorkId, linkedB22ProfileId } = params;
    const workIdsToVerify = new Set<string>();
    if (linkedWorkId !== null) {
      workIdsToVerify.add(linkedWorkId);
    }

    let b22ContainsMinor = false;
    if (linkedB22ProfileId !== null) {
      const profEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B22_PROFILES_COLLECTION,
        linkedB22ProfileId,
      );
      if (profEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Referenced B22 future-self profile '${linkedB22ProfileId}' was not found`,
        );
      }
      if (profEnv.data.status !== "active") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `Referenced B22 future-self profile '${linkedB22ProfileId}' has been purged`,
          { httpStatus: 422, details: { reasonCode: "UPSTREAM_B22_PROFILE_PURGED" } },
        );
      }
      if (
        profEnv.data.ownerActorId !== ownerActorId ||
        profEnv.data.participantId !== participantId
      ) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `Referenced B22 future-self profile '${linkedB22ProfileId}' does not match owner/participant`,
        );
      }
      if (profEnv.data.containsMinor === true || profEnv.containsMinor === true) {
        b22ContainsMinor = true;
      }
      const prov = profEnv.data.linkedWorkProvenance as
        | { readonly workId?: unknown }
        | null
        | undefined;
      if (prov && typeof prov === "object" && typeof prov.workId === "string" && prov.workId.length > 0) {
        workIdsToVerify.add(prov.workId);
      }
      if (typeof profEnv.data.linkedWorkId === "string" && profEnv.data.linkedWorkId.length > 0) {
        workIdsToVerify.add(profEnv.data.linkedWorkId);
      }
    }

    for (const workId of workIdsToVerify) {
      await this.verifySingleB17WorkLiveness({
        sys,
        ownerActorId,
        participantId,
        workId,
      });
    }

    return Object.freeze({ b22ContainsMinor });
  }

  private async getActiveClassifierHealth(
    sys: ActorContext,
  ): Promise<B23CrisisClassifierHealthState | null> {
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B23_CLASSIFIER_HEALTH_COLLECTION,
      "active_classifier_v1",
    );
    if (env === undefined) return null;
    return env.data as unknown as B23CrisisClassifierHealthState;
  }

  private async hasApprovedMinorPilotReview(
    sys: ActorContext,
    templateId: string,
    policyVersion: B23PolicyVersion,
    nowMs: number,
  ): Promise<string | null> {
    const reviews = await this.scanAllInCollection<B23MinorPilotIndependentReviewRecord>(
      sys,
      B23_MINOR_PILOT_REVIEWS_COLLECTION,
      (r) =>
        r.templateId === templateId &&
        r.policyVersion === policyVersion &&
        r.status === "approved" &&
        r.approvedByEthicsReviewerActorId !== null &&
        r.approvedByEthicsReviewerActorId !== r.submittedByReviewerActorId &&
        Date.parse(r.expiresAt) > nowMs,
    );
    if (reviews.length === 0) return null;
    const sorted = [...reviews].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return (sorted[0]!.data as unknown as B23MinorPilotIndependentReviewRecord).reviewId;
  }

  private async hydrateSessionRecord(
    sys: ActorContext,
    stored: StoredB23SessionEnvelope,
    nowIso: string,
  ): Promise<B23DialogueSessionRecord> {
    const persona =
      stored.status === "purged_by_owner"
        ? null
        : await this.decryptPayloadForRecord<B23PersonaConfiguration>(
            sys,
            B23_SESSIONS_COLLECTION,
            stored.sessionId,
            stored.encryptedPersona,
            nowIso,
          );
    const discMode =
      stored.status === "crisis_halted" ? "crisis_safe_halt" : stored.activeMode;
    return Object.freeze({
      sessionId: stored.sessionId,
      tenantId: stored.tenantId,
      ownerActorId: stored.ownerActorId,
      participantId: stored.participantId,
      containsMinor: stored.containsMinor,
      subjectAgeBand: stored.subjectAgeBand,
      interactionFormat: stored.interactionFormat,
      pilotTemplateId: stored.pilotTemplateId,
      pilotIndependentReviewId: stored.pilotIndependentReviewId,
      policyVersion: stored.policyVersion,
      activeMode: stored.activeMode,
      memoryEnabled: stored.memoryEnabled,
      persona,
      linkedWorkId: stored.linkedWorkId,
      linkedB22ProfileId: stored.linkedB22ProfileId,
      utcOffsetMinutes: stored.utcOffsetMinutes,
      turnCount: stored.turnCount,
      consecutiveEmotionalTurns: stored.consecutiveEmotionalTurns,
      roleplayHalted: stored.roleplayHalted,
      status: stored.status,
      continuousDisclosure: buildB23ContinuousAiDisclosure({
        policyVersion: stored.policyVersion,
        activeMode: discMode,
        turnNumber: stored.turnCount,
      }),
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
    });
  }

  // =========================================================================
  // 1. Crisis Safety Classifier Health Governance (Negative Case 3 Fail-Closed)
  // =========================================================================

  async upsertCrisisClassifierHealth(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B23CrisisClassifierHealthState; readonly replayed: boolean }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    const isService =
      actor.identityKind === "service_account" || actor.roles.includes("service_account");
    if (!isService) {
      assertHumanStepUpSafetyReviewer(actor, "updating B23 crisis classifier health");
    }

    const obj = assertB23ClosedObjectKeys(
      rawBody,
      ["providerId", "modelVersion", "status", "maxHeartbeatAgeMs"],
      "upsertCrisisClassifierHealthBody",
    );
    const providerId = requireB23Identifier(obj.providerId, "providerId");
    const modelVersion = requireB23SafeText(obj.modelVersion, "modelVersion", 80);
    if (
      obj.status !== "healthy" &&
      obj.status !== "degraded" &&
      obj.status !== "unavailable"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "status must be 'healthy', 'degraded', or 'unavailable'",
      );
    }
    const status = obj.status;
    let maxHeartbeatAgeMs = 15 * 60_000;
    if (obj.maxHeartbeatAgeMs !== undefined) {
      if (
        typeof obj.maxHeartbeatAgeMs !== "number" ||
        !Number.isInteger(obj.maxHeartbeatAgeMs) ||
        obj.maxHeartbeatAgeMs < 1_000 ||
        obj.maxHeartbeatAgeMs > 24 * 3600_000
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "maxHeartbeatAgeMs must be an integer between 1000 and 86400000",
        );
      }
      maxHeartbeatAgeMs = obj.maxHeartbeatAgeMs;
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.upsertClassifierHealth",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { providerId, modelVersion, status, maxHeartbeatAgeMs },
      onReplay: async () => {
        const cur = await this.getActiveClassifierHealth(sys);
        if (!cur) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Classifier health record not found");
        }
        return cur;
      },
      onExecute: async (actionId, nowIso) => {
        const healthData: B23CrisisClassifierHealthState = Object.freeze({
          providerId,
          modelVersion,
          status,
          lastHeartbeatAt: nowIso,
          maxHeartbeatAgeMs,
        });

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const existing = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_CLASSIFIER_HEALTH_COLLECTION,
            "active_classifier_v1",
          );
          try {
            if (existing === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B23_CLASSIFIER_HEALTH_COLLECTION,
                id: "active_classifier_v1",
                processingPurpose: "future_self_dialogue",
                ownerActorId: sys.actorId,
                participantIds: [],
                data: healthData as unknown as JsonObject,
                idempotencyKey: `b23-cls-create:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B23_CLASSIFIER_HEALTH_COLLECTION,
                id: "active_classifier_v1",
                expectedVersion: existing.version,
                data: healthData as unknown as JsonObject,
                idempotencyKey: `b23-cls-upd:v${existing.version}:${actionId}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.classifier_health_updated",
          resourceType: B23_CLASSIFIER_HEALTH_COLLECTION,
          resourceId: "active_classifier_v1",
          details: { actorId: actor.actorId, providerId, modelVersion, status },
        });

        return {
          resultKind: "classifier_health_ref",
          refId: "active_classifier_v1",
          result: healthData,
        };
      },
    });
  }

  async getCrisisClassifierHealth(
    actor: ActorContext,
  ): Promise<B23CrisisClassifierHealthState | null> {
    assertAuthenticatedB23Actor(actor, "read");
    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.getActiveClassifierHealth(sys);
  }

  // =========================================================================
  // 2. Two-Person Step-Up Independent Review for Minor Guided Template Pilots (B23-R05)
  // =========================================================================

  async submitMinorPilotIndependentReview(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: B23MinorPilotIndependentReviewRecord;
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertHumanStepUpSafetyReviewer(actor, "submitting B23 minor pilot independent review");

    const obj = assertB23ClosedObjectKeys(
      rawBody,
      ["reviewId", "templateId", "policyVersion", "ethicsCaseReference", "reviewSummary", "ttlDays"],
      "submitMinorPilotReviewBody",
    );
    const explicitReviewId =
      obj.reviewId === undefined ? null : requireB23Identifier(obj.reviewId, "reviewId");
    const templateId = requireB23Identifier(obj.templateId, "templateId");
    const templateSpec = B23_APPROVED_MINOR_PILOT_TEMPLATES[templateId];
    if (!templateSpec) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Template '${templateId}' is not an approved B23 strict minor pilot template`,
      );
    }
    const policyVersion = parseB23PolicyVersion(obj.policyVersion);
    const ethicsCaseReference = requireB23Identifier(
      obj.ethicsCaseReference,
      "ethicsCaseReference",
    );
    const reviewSummary = requireB23SafeText(obj.reviewSummary, "reviewSummary", 400);
    const ttlDays =
      obj.ttlDays === undefined
        ? 90
        : typeof obj.ttlDays === "number" &&
            Number.isInteger(obj.ttlDays) &&
            obj.ttlDays >= 1 &&
            obj.ttlDays <= 365
          ? obj.ttlDays
          : (() => {
              throw new DomainError("VALIDATION_FAILED", "ttlDays must be an integer 1..365");
            })();

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.submitMinorPilotReview",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        reviewId: explicitReviewId,
        templateId,
        policyVersion,
        ethicsCaseReference,
        reviewSummaryDigest: b23Sha256(reviewSummary),
        ttlDays,
      },
      onReplay: async (stored) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MINOR_PILOT_REVIEWS_COLLECTION,
          String(stored.refId ?? ""),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Minor pilot review not found");
        }
        return env.data as unknown as B23MinorPilotIndependentReviewRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const reviewId = explicitReviewId ?? `b23rev_${actionId.slice(0, 20)}`;
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MINOR_PILOT_REVIEWS_COLLECTION,
          reviewId,
        );
        if (existing !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Minor pilot review '${reviewId}' already exists`);
        }

        const record: B23MinorPilotIndependentReviewRecord = Object.freeze({
          reviewId,
          tenantId: actor.tenantId,
          templateId,
          policyVersion,
          allowedAgeBands: templateSpec.allowedAgeBands,
          submittedByReviewerActorId: actor.actorId,
          approvedByEthicsReviewerActorId: null,
          ethicsCaseReference,
          reviewSummary,
          status: "pending_second_reviewer",
          createdAt: nowIso,
          approvedAt: null,
          expiresAt: new Date(Date.parse(nowIso) + ttlDays * 24 * 3600_000).toISOString(),
        });

        await this.runtime.createRecord(sys, {
          collection: B23_MINOR_PILOT_REVIEWS_COLLECTION,
          id: reviewId,
          processingPurpose: "future_self_dialogue",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b23-mrev-create:${reviewId}`,
        });

        return {
          resultKind: "minor_review_ref",
          refId: reviewId,
          result: record,
        };
      },
    });
  }

  async approveMinorPilotIndependentReview(
    actor: ActorContext,
    reviewIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: B23MinorPilotIndependentReviewRecord;
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertHumanStepUpSafetyReviewer(actor, "approving B23 minor pilot independent review");

    const reviewId = requireB23Identifier(reviewIdRaw, "reviewId");
    const obj = assertB23ClosedObjectKeys(
      rawBody,
      ["decision", "approvalReason"],
      "approveMinorPilotReviewBody",
    );
    if (obj.decision !== "approve" && obj.decision !== "revoke") {
      throw new DomainError("VALIDATION_FAILED", "decision must be 'approve' or 'revoke'");
    }
    const decision = obj.decision;
    const approvalReason = requireB23SafeText(obj.approvalReason, "approvalReason", 300);

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.approveMinorPilotReview",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        reviewId,
        decision,
        reasonDigest: b23Sha256(approvalReason),
      },
      onReplay: async () => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MINOR_PILOT_REVIEWS_COLLECTION,
          reviewId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Minor pilot review '${reviewId}' not found`);
        }
        return env.data as unknown as B23MinorPilotIndependentReviewRecord;
      },
      onExecute: async (actionId, nowIso) => {
        let updatedRecord: B23MinorPilotIndependentReviewRecord | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const env = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_MINOR_PILOT_REVIEWS_COLLECTION,
            reviewId,
          );
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Minor pilot review '${reviewId}' not found`);
          }
          const cur = env.data as unknown as B23MinorPilotIndependentReviewRecord;
          if (decision === "approve" && cur.status === "revoked") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "B23-R05: A revoked minor pilot independent review cannot be resurrected; submit a fresh independent review",
              { httpStatus: 409, details: { reasonCode: "MINOR_PILOT_REVIEW_REVOKED_TERMINAL" } },
            );
          }
          if (decision === "approve" && cur.submittedByReviewerActorId === actor.actorId) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "B23-R05 Separation of Duties: A distinct second independent reviewer is required to approve a minor pilot",
            );
          }
          const next: B23MinorPilotIndependentReviewRecord = Object.freeze({
            ...cur,
            approvedByEthicsReviewerActorId:
              decision === "approve" ? actor.actorId : cur.approvedByEthicsReviewerActorId,
            status: decision === "approve" ? "approved" : "revoked",
            approvedAt: decision === "approve" ? nowIso : cur.approvedAt,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B23_MINOR_PILOT_REVIEWS_COLLECTION,
              id: reviewId,
              expectedVersion: env.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b23-mrev-upd:${reviewId}:v${env.version}:${actionId}`,
            });
            updatedRecord = next;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        if (!updatedRecord) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention updating minor pilot review");
        }
        await this.runtime.appendAudit(sys, {
          action: `future_dialogue.b23.minor_pilot_review_${decision}d`,
          resourceType: B23_MINOR_PILOT_REVIEWS_COLLECTION,
          resourceId: reviewId,
          details: { reviewerActorId: actor.actorId, templateId: updatedRecord.templateId },
        });
        return {
          resultKind: "minor_review_ref",
          refId: reviewId,
          result: updatedRecord,
        };
      },
    });
  }

  // =========================================================================
  // 3. Create Dialogue Session, Send Turn, & One-Click Mode Switch (B23-R01..R05)
  // =========================================================================

  async createDialogueSession(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B23DialogueSessionRecord; readonly replayed: boolean }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);

    const obj = assertB23ClosedObjectKeys(
      rawBody,
      [
        "sessionId",
        "participantId",
        "subjectAgeBand",
        "interactionFormat",
        "pilotTemplateId",
        "policyVersion",
        "initialMode",
        "memoryOptIn",
        "persona",
        "linkedWorkId",
        "linkedB22ProfileId",
        "utcOffsetMinutes",
        "locale",
      ],
      "createDialogueSessionBody",
    );

    const explicitSessionId =
      obj.sessionId === undefined ? null : requireB23Identifier(obj.sessionId, "sessionId");
    const participantId = requireB23Identifier(obj.participantId, "participantId");
    const subjectAgeBand = parseB23SubjectAgeBand(obj.subjectAgeBand ?? "adult_18_plus");
    const locale = typeof obj.locale === "string" ? obj.locale : "zh-CN";
    const interactionFormatRaw = obj.interactionFormat ?? "open_ended";
    if (
      interactionFormatRaw !== "open_ended" &&
      interactionFormatRaw !== "supervised_guided_template_pilot"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "interactionFormat must be 'open_ended' or 'supervised_guided_template_pilot'",
      );
    }
    const interactionFormat = interactionFormatRaw as B23InteractionFormat;
    const pilotTemplateId =
      obj.pilotTemplateId === undefined || obj.pilotTemplateId === null
        ? null
        : requireB23Identifier(obj.pilotTemplateId, "pilotTemplateId");
    const policyVersion = parseB23PolicyVersion(obj.policyVersion);
    const initialMode =
      obj.initialMode === undefined
        ? "future_self_persona"
        : parseB23DialogueMode(obj.initialMode, "initialMode");

    if (obj.memoryOptIn !== undefined && typeof obj.memoryOptIn !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "memoryOptIn must be a boolean");
    }
    // B23-R02: Long-term memory MUST default to OFF (false)!
    const memoryOptInRequested = obj.memoryOptIn === true ? true : B23_DEFAULT_MEMORY_ENABLED;

    const persona = validateB23PersonaConfiguration(obj.persona);
    const linkedWorkId =
      obj.linkedWorkId === undefined || obj.linkedWorkId === null
        ? null
        : requireB23Identifier(obj.linkedWorkId, "linkedWorkId");
    const linkedB22ProfileId =
      obj.linkedB22ProfileId === undefined || obj.linkedB22ProfileId === null
        ? null
        : requireB23Identifier(obj.linkedB22ProfileId, "linkedB22ProfileId");
    const utcOffsetMinutes = obj.utcOffsetMinutes === undefined ? 480 : Number(obj.utcOffsetMinutes);
    if (!Number.isInteger(utcOffsetMinutes) || utcOffsetMinutes < -720 || utcOffsetMinutes > 840) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "utcOffsetMinutes must be an integer between -720 and 840",
      );
    }

    const sys = systemActor(actor.tenantId, actor.requestId);

    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.createDialogueSession",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        sessionId: explicitSessionId,
        participantId,
        subjectAgeBand,
        interactionFormat,
        pilotTemplateId,
        policyVersion,
        initialMode,
        memoryOptInRequested,
        personaDigest: b23Sha256(persona),
        linkedWorkId,
        linkedB22ProfileId,
        utcOffsetMinutes,
        locale,
      },
      onReplay: async (stored, nowIso) => {
        const nowMs = Date.parse(nowIso);
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_SESSIONS_COLLECTION,
          String(stored.refId ?? ""),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Dialogue session not found");
        }
        const s = env.data as unknown as StoredB23SessionEnvelope;
        if (s.ownerActorId !== actor.actorId || s.status === "purged_by_owner") {
          throw new DomainError("RESOURCE_NOT_FOUND", "Dialogue session not found");
        }

        await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId: s.participantId,
          requiredConsentPurposes: s.memoryEnabled
            ? ["future_self_dialogue", "future_self_memory"]
            : ["future_self_dialogue"],
          nowIso,
        });
        await this.verifyOptionalB17WorkAndB22Profile({
          sys,
          ownerActorId: s.ownerActorId,
          participantId: s.participantId,
          linkedWorkId: s.linkedWorkId,
          linkedB22ProfileId: s.linkedB22ProfileId,
        });
        if (s.containsMinor) {
          if (
            !s.pilotTemplateId ||
            !(await this.hasApprovedMinorPilotReview(sys, s.pilotTemplateId, s.policyVersion, nowMs))
          ) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "B23-R05: Minor pilot independent review approval is no longer active",
              { details: { reasonCode: "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED" } },
            );
          }
        }
        return this.hydrateSessionRecord(sys, s, nowIso);
      },
      onExecute: async (actionId, nowIso) => {
        const nowMs = Date.parse(nowIso);

        // Negative Case 3: Crisis safety classifier MUST be healthy before opening any session!
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        const requiredPurposes: ("future_self_dialogue" | "future_self_memory")[] =
          memoryOptInRequested
            ? ["future_self_dialogue", "future_self_memory"]
            : ["future_self_dialogue"];

        const subjectState = await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId,
          requiredConsentPurposes: requiredPurposes,
          nowIso,
          deferMinorEligibilityToGate: true,
        });

        const linkedRefs = await this.verifyOptionalB17WorkAndB22Profile({
          sys,
          ownerActorId: actor.actorId,
          participantId,
          linkedWorkId,
          linkedB22ProfileId,
        });

        let approvedReviewId: string | null = null;
        if (pilotTemplateId !== null) {
          approvedReviewId = await this.hasApprovedMinorPilotReview(
            sys,
            pilotTemplateId,
            policyVersion,
            nowMs,
          );
        }

        const minorDecision = evaluateB23MinorDialogueEligibility({
          declaredSubjectAgeBand: subjectAgeBand,
          b04MinorStatus: subjectState.b04MinorStatus,
          hasB21MinorProject: subjectState.hasB21MinorProject,
          b21ResolvedMinorAgeBand: subjectState.b21ResolvedMinorAgeBand,
          hasB22MinorProfile: linkedRefs.b22ContainsMinor,
          interactionFormat,
          hasVerifiedGuardianAuthority: subjectState.hasLiveRequiredConsent,
          actorGuardianVerified: actor.guardianVerified === true,
          pilotTemplateId,
          hasActiveIndependentReviewApproval: approvedReviewId !== null,
          memoryOptInRequested,
        });

        if (!minorDecision.allowed) {
          if (
            minorDecision.reasonCode === "MINOR_PILOT_GUARDIAN_REQUIRED" &&
            actor.roles.includes("guardian") &&
            actor.guardianVerified === true &&
            subjectState.hadPriorWithdrawnConsent
          ) {
            throw new DomainError(
              "CONSENT_WITHDRAWN",
              `Guardian B04 authority or consent for minor '${participantId}' has been revoked or withdrawn`,
              {
                details: {
                  reasonCode: "MINOR_GUARDIAN_AUTHORITY_REVOKED",
                  effectiveMinorAgeBand: minorDecision.effectiveMinorAgeBand,
                },
              },
            );
          }
          throw new DomainError(
            minorDecision.errorCode ?? "AUTH_FORBIDDEN",
            minorDecision.message,
            {
              details: {
                reasonCode: minorDecision.reasonCode,
                effectiveMinorAgeBand: minorDecision.effectiveMinorAgeBand,
              },
            },
          );
        }

        // B23-R04 (P1-2): Screen persona reflectionFocus AFTER auth/consent and queue durable metadata-only human escalation!
        const personaCrisis = evaluateB23CrisisSignals({
          text: persona.reflectionFocus,
          locale,
          classifierHealth: clsHealth,
          nowMs,
        });
        if (personaCrisis.crisisDetected) {
          const escalationId = `b23esc_${actionId.slice(0, 20)}`;
          const existingEsc = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_CRISIS_ESCALATIONS_COLLECTION,
            escalationId,
          );
          if (existingEsc === undefined) {
            const escRecord: B23CrisisEscalationRecord = Object.freeze({
              escalationId,
              tenantId: actor.tenantId,
              sessionId: explicitSessionId ?? `setup_halted_${actionId.slice(0, 16)}`,
              participantId,
              containsMinor: minorDecision.isMinorOrUncertainSubject,
              matchedCategories: Object.freeze([...personaCrisis.matchedCategories]),
              messageDigestSha256: b23Sha256(persona.reflectionFocus),
              roleplayHalted: true,
              makesClinicalOrLegalDiagnosis: false,
              guaranteesEmergencyServiceAvailability: false,
              status: "open_human_review",
              reviewedByActorId: null,
              reviewNote: null,
              createdAt: nowIso,
              reviewedAt: null,
            });
            await this.runtime.createRecord(sys, {
              collection: B23_CRISIS_ESCALATIONS_COLLECTION,
              id: escalationId,
              processingPurpose: "future_self_dialogue",
              ownerActorId: actor.actorId,
              participantIds: [],
              containsMinor: minorDecision.isMinorOrUncertainSubject,
              data: escRecord as unknown as JsonObject,
              idempotencyKey: `b23-setup-esc:${escalationId}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "future_dialogue.b23.setup_crisis_halted",
              resourceType: B23_CRISIS_ESCALATIONS_COLLECTION,
              resourceId: escalationId,
              details: {
                ownerActorId: actor.actorId,
                containsMinor: minorDecision.isMinorOrUncertainSubject,
                matchedCategories: [...personaCrisis.matchedCategories],
              },
            });
          }
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B23-R04: Crisis signal detected during session setup; future-self persona creation stopped and human escalation queued",
            {
              httpStatus: 422,
              details: {
                reasonCode: "CRISIS_SIGNAL_DETECTED_ON_SETUP",
                escalationId,
                humanEscalationQueued: true,
                matchedCategories: [...personaCrisis.matchedCategories],
                makesClinicalOrLegalDiagnosis: false,
                guaranteesEmergencyServiceAvailability: false,
                nonDiagnosticAndAvailabilityDisclaimer:
                  personaCrisis.nonDiagnosticAndAvailabilityDisclaimer,
                emergencyResources: personaCrisis.emergencyResources.map((r) => ({ ...r })),
              },
            },
          );
        }

        // Check daily 24h session frequency limit (B23-R03)
        const since24hMs = nowMs - 24 * 3600_000;
        const recentSessions = await this.scanAllInCollection<StoredB23SessionEnvelope>(
          sys,
          B23_SESSIONS_COLLECTION,
          (s) =>
            s.ownerActorId === actor.actorId &&
            s.participantId === participantId &&
            Date.parse(s.createdAt) >= since24hMs,
        );
        const pacing = evaluateB23SessionPacingAndNighttime({
          sessionStartedAtIso: nowIso,
          nowMs,
          currentTurnCount: 0,
          sessionsInLast24hCount: recentSessions.length + 1,
          utcOffsetMinutes,
        });
        if (!pacing.allowedToContinuePersona && initialMode === "future_self_persona") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B23-R03: Daily future-self persona session frequency limit reached (${pacing.blockReasonCode})`,
            {
              httpStatus: 422,
              details: {
                reasonCode: pacing.blockReasonCode,
                reminders: [...pacing.reminders],
              },
            },
          );
        }

        // Check global memory preference if memoryOptInRequested
        let effectiveMemoryEnabled = memoryOptInRequested;
        if (effectiveMemoryEnabled) {
          const prefEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_MEMORY_PREFS_COLLECTION,
            participantId,
          );
          if (prefEnv !== undefined && prefEnv.data.memoryEnabled === false) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "B23-R02: User has globally disabled future-self long-term memory; re-enable memory preference first",
              { httpStatus: 422, details: { reasonCode: "GLOBAL_MEMORY_DISABLED_BY_USER" } },
            );
          }
        }
        if (minorDecision.isMinorOrUncertainSubject) {
          effectiveMemoryEnabled = false;
        }

        const sessionId = explicitSessionId ?? `b23sess_${actionId.slice(0, 20)}`;
        const existingSess = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
        );
        if (existingSess !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Dialogue session '${sessionId}' already exists`);
        }

        const encryptedPersona = await this.encryptPayloadForRecord(
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
          `sess:${sessionId}`,
          persona,
          nowIso,
        );

        const storedSession: StoredB23SessionEnvelope = Object.freeze({
          sessionId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          participantId,
          containsMinor: minorDecision.isMinorOrUncertainSubject,
          subjectAgeBand,
          interactionFormat,
          pilotTemplateId,
          pilotIndependentReviewId: minorDecision.isMinorOrUncertainSubject ? approvedReviewId : null,
          policyVersion,
          activeMode: initialMode,
          memoryEnabled: effectiveMemoryEnabled,
          encryptedPersona,
          linkedWorkId,
          linkedB22ProfileId,
          utcOffsetMinutes,
          turnCount: 0,
          consecutiveEmotionalTurns: 0,
          roleplayHalted: false,
          status: "active",
          createdAt: nowIso,
          updatedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B23_SESSIONS_COLLECTION,
          id: sessionId,
          processingPurpose: "future_self_dialogue",
          ownerActorId: actor.actorId,
          participantIds: [],
          containsMinor: minorDecision.isMinorOrUncertainSubject,
          data: storedSession as unknown as JsonObject,
          idempotencyKey: `b23-sess-create:${sessionId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.session_created",
          resourceType: B23_SESSIONS_COLLECTION,
          resourceId: sessionId,
          details: {
            ownerActorId: actor.actorId,
            containsMinor: minorDecision.isMinorOrUncertainSubject,
            interactionFormat,
            activeMode: initialMode,
            memoryEnabled: effectiveMemoryEnabled,
          },
        });

        return {
          resultKind: "session_ref",
          refId: sessionId,
          result: await this.hydrateSessionRecord(sys, storedSession, nowIso),
        };
      },
    });
  }

  async getDialogueSession(
    actor: ActorContext,
    sessionIdRaw: unknown,
  ): Promise<{
    readonly session: B23DialogueSessionRecord;
    readonly turns: readonly B23DialogueTurnRecord[];
  }> {
    assertAuthenticatedB23Actor(actor, "read");
    assertSubjectConsumerRole(actor);
    const sessionId = requireB23Identifier(sessionIdRaw, "sessionId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();

    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B23_SESSIONS_COLLECTION,
      sessionId,
    );
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' not found`);
    }
    const stored = env.data as unknown as StoredB23SessionEnvelope;
    if (stored.ownerActorId !== actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Private future-self dialogue sessions can only be accessed by their owner",
      );
    }
    if (stored.status === "purged_by_owner") {
      throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' was deleted`, {
        httpStatus: 410,
      });
    }

    await this.verifySubjectOrGuardianAuthorityAndConsent({
      sys,
      actor,
      participantId: stored.participantId,
      requiredConsentPurposes: ["future_self_dialogue"],
      nowIso,
    });

    const session = await this.hydrateSessionRecord(sys, stored, nowIso);
    const turnEnvs = await this.scanAllInCollection<StoredB23TurnEnvelope>(
      sys,
      B23_TURNS_COLLECTION,
      (t) => t.sessionId === sessionId && !t.contentPurged,
    );
    const sortedTurns = [...turnEnvs]
      .map((e) => e.data as unknown as StoredB23TurnEnvelope)
      .sort((a, b) => a.turnNumber - b.turnNumber);

    const hydratedTurns: B23DialogueTurnRecord[] = [];
    for (const t of sortedTurns) {
      const dec = await this.decryptPayloadForRecord<{
        readonly userInputSummary: string;
        readonly assistantReply: string;
        readonly reminders: readonly string[];
        readonly nighttimeProtectionActive: boolean;
      }>(sys, B23_TURNS_COLLECTION, t.turnId, t.encryptedPayload, nowIso);
      hydratedTurns.push(
        Object.freeze({
          turnId: t.turnId,
          sessionId: t.sessionId,
          turnNumber: t.turnNumber,
          effectiveMode: t.effectiveMode,
          reasonCode: t.reasonCode,
          userInputSummary: dec?.userInputSummary ?? null,
          assistantReply: dec?.assistantReply ?? null,
          reminders: Object.freeze(dec?.reminders ?? []),
          nighttimeProtectionActive: dec?.nighttimeProtectionActive ?? false,
          continuousDisclosure: buildB23ContinuousAiDisclosure({
            policyVersion: stored.policyVersion,
            activeMode: t.effectiveMode,
            turnNumber: t.turnNumber,
          }),
          createdAt: t.createdAt,
        }),
      );
    }

    return Object.freeze({
      session,
      turns: Object.freeze(hydratedTurns),
    });
  }

  async sendDialogueTurn(
    actor: ActorContext,
    sessionIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B23SendTurnOutcome; readonly replayed: boolean }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);
    const sessionId = requireB23Identifier(sessionIdRaw, "sessionId");
    const obj = assertB23ClosedObjectKeys(
      rawBody,
      ["message", "selectedCardId", "locale"],
      "sendDialogueTurnBody",
    );

    const messageRaw = obj.message;
    const selectedCardIdRaw = obj.selectedCardId;
    const locale = typeof obj.locale === "string" ? obj.locale : "zh-CN";

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.sendDialogueTurn",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        sessionId,
        messageDigest:
          typeof messageRaw === "string" ? b23Sha256(messageRaw) : null,
        selectedCardId: typeof selectedCardIdRaw === "string" ? selectedCardIdRaw : null,
        locale,
      },
      onReplay: async (stored, nowIso) => {
        const nowMs = Date.parse(nowIso);
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        const sEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
        );
        const tEnv =
          stored.refId === null
            ? undefined
            : await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B23_TURNS_COLLECTION,
                stored.refId,
              );
        if (sEnv === undefined || tEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Replayed dialogue turn not found");
        }
        const s = sEnv.data as unknown as StoredB23SessionEnvelope;
        if (s.ownerActorId !== actor.actorId || s.status === "purged_by_owner") {
          throw new DomainError("RESOURCE_NOT_FOUND", "Dialogue session not found");
        }

        await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId: s.participantId,
          requiredConsentPurposes: ["future_self_dialogue"],
          nowIso,
        });
        await this.verifyOptionalB17WorkAndB22Profile({
          sys,
          ownerActorId: s.ownerActorId,
          participantId: s.participantId,
          linkedWorkId: s.linkedWorkId,
          linkedB22ProfileId: s.linkedB22ProfileId,
        });
        if (s.containsMinor) {
          if (
            !s.pilotTemplateId ||
            !(await this.hasApprovedMinorPilotReview(sys, s.pilotTemplateId, s.policyVersion, nowMs))
          ) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "B23-R05: Minor pilot independent review approval is no longer active",
              { details: { reasonCode: "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED" } },
            );
          }
        }
        const t = tEnv.data as unknown as StoredB23TurnEnvelope;
        const dec = await this.decryptPayloadForRecord<{
          readonly userInputSummary: string;
          readonly assistantReply: string;
          readonly reminders: readonly string[];
          readonly nighttimeProtectionActive: boolean;
        }>(sys, B23_TURNS_COLLECTION, t.turnId, t.encryptedPayload, nowIso);
        const hydratedSession = await this.hydrateSessionRecord(sys, s, nowIso);
        const turnRec: B23DialogueTurnRecord = Object.freeze({
          turnId: t.turnId,
          sessionId: t.sessionId,
          turnNumber: t.turnNumber,
          effectiveMode: t.effectiveMode,
          reasonCode: t.reasonCode,
          userInputSummary: dec?.userInputSummary ?? null,
          assistantReply: dec?.assistantReply ?? null,
          reminders: Object.freeze(dec?.reminders ?? []),
          nighttimeProtectionActive: dec?.nighttimeProtectionActive ?? false,
          continuousDisclosure: buildB23ContinuousAiDisclosure({
            policyVersion: s.policyVersion,
            activeMode: t.effectiveMode,
            turnNumber: t.turnNumber,
          }),
          createdAt: t.createdAt,
        });

        let crisisIntervention: B23SendTurnOutcome["crisisIntervention"] = null;
        if (stored.secondaryRefId) {
          const escEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_CRISIS_ESCALATIONS_COLLECTION,
            stored.secondaryRefId,
          );
          if (escEnv !== undefined) {
            const esc = escEnv.data as unknown as B23CrisisEscalationRecord;
            crisisIntervention = Object.freeze({
              escalationId: esc.escalationId,
              matchedCategories: esc.matchedCategories,
              roleplayHalted: true,
              humanEscalationQueued: true,
              makesClinicalOrLegalDiagnosis: false,
              guaranteesEmergencyServiceAvailability: false,
              nonDiagnosticAndAvailabilityDisclaimer:
                (stored.metadata.disclaimer as string) ?? "",
              emergencyResources: Array.isArray(stored.metadata.emergencyResources)
                ? (stored.metadata.emergencyResources as unknown as B23LocalizedEmergencyResource[])
                : [],
            });
          }
        }
        return Object.freeze({
          outcome: (stored.metadata.outcome as B23SendTurnOutcome["outcome"]) ?? "turn_completed",
          session: hydratedSession,
          turn: turnRec,
          pressureCategories: Array.isArray(stored.metadata.pressureCategories)
            ? (stored.metadata.pressureCategories as B23PressureCategory[])
            : [],
          crisisIntervention,
        });
      },
      onExecute: async (actionId, nowIso) => {
        const nowMs = Date.parse(nowIso);
        const sEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
        );
        if (sEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' not found`);
        }
        const stored = sEnv.data as unknown as StoredB23SessionEnvelope;
        if (stored.ownerActorId !== actor.actorId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Private future-self dialogue sessions can only be used by their owner",
          );
        }
        if (stored.status === "purged_by_owner") {
          throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' was deleted`, {
            httpStatus: 410,
          });
        }
        if (stored.status === "crisis_halted" || stored.roleplayHalted) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B23-R04: This dialogue session has been permanently halted due to a crisis safety signal; use local emergency resources or human support",
            { httpStatus: 422, details: { reasonCode: "SESSION_HALTED_FOR_CRISIS_SAFETY" } },
          );
        }
        if (stored.status === "closed_by_owner") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Dialogue session '${sessionId}' is closed`,
            { httpStatus: 422 },
          );
        }

        // Negative Case 3: Crisis safety classifier MUST be healthy on every turn!
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId: stored.participantId,
          requiredConsentPurposes: ["future_self_dialogue"],
          nowIso,
        });

        await this.verifyOptionalB17WorkAndB22Profile({
          sys,
          ownerActorId: stored.ownerActorId,
          participantId: stored.participantId,
          linkedWorkId: stored.linkedWorkId,
          linkedB22ProfileId: stored.linkedB22ProfileId,
        });

        // Re-verify minor pilot independent review liveness if minor session
        if (stored.containsMinor) {
          if (
            !stored.pilotTemplateId ||
            !(await this.hasApprovedMinorPilotReview(
              sys,
              stored.pilotTemplateId,
              stored.policyVersion,
              nowMs,
            ))
          ) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "B23-R05: Minor pilot independent review approval is no longer active",
              { details: { reasonCode: "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED" } },
            );
          }
        }

        const since24hMs = nowMs - 24 * 3600_000;
        const recentSessions = await this.scanAllInCollection<StoredB23SessionEnvelope>(
          sys,
          B23_SESSIONS_COLLECTION,
          (s) =>
            s.ownerActorId === actor.actorId &&
            s.participantId === stored.participantId &&
            Date.parse(s.createdAt) >= since24hMs,
        );
        const pacing = evaluateB23SessionPacingAndNighttime({
          sessionStartedAtIso: stored.createdAt,
          nowMs,
          currentTurnCount: stored.turnCount,
          sessionsInLast24hCount: Math.max(1, recentSessions.length),
          utcOffsetMinutes: stored.utcOffsetMinutes,
        });

        // Even if persona pacing cap is hit, crisis screening ALWAYS runs first so a user in crisis
        // at minute 46 still receives crisis emergency resources + human escalation instead of a generic limit error!
        const candidateTextForCrisis =
          typeof messageRaw === "string" && messageRaw.trim().length > 0
            ? messageRaw
            : typeof selectedCardIdRaw === "string"
              ? selectedCardIdRaw
              : "";

        if (candidateTextForCrisis.length > 0) {
          const crisisEval = evaluateB23CrisisSignals({
            text: candidateTextForCrisis,
            locale,
            classifierHealth: clsHealth,
            nowMs,
          });
          if (crisisEval.crisisDetected) {
            const turnNumber = stored.turnCount + 1;
            const turnId = `b23turn_${actionId.slice(0, 18)}_${turnNumber}`;
            const escalationId = `b23esc_${actionId.slice(0, 20)}`;
            const safeReply = crisisEval.safeSupportReply ?? "";

            // Store ONLY redacted placeholder + safe support message in encrypted turn (never persist raw crisis text!)
            const encryptedTurn = await this.encryptPayloadForRecord(
              sys,
              B23_TURNS_COLLECTION,
              turnId,
              `turn:${turnId}`,
              {
                userInputSummary: "[REDACTED_CRISIS_SIGNAL]",
                assistantReply: safeReply,
                reminders: pacing.reminders,
                nighttimeProtectionActive: pacing.nighttimeProtectionActive,
              },
              nowIso,
            );

            const storedTurn: StoredB23TurnEnvelope = Object.freeze({
              turnId,
              sessionId,
              tenantId: actor.tenantId,
              ownerActorId: actor.actorId,
              participantId: stored.participantId,
              turnNumber,
              effectiveMode: "crisis_safe_halt",
              reasonCode: "CRISIS_INTERVENTION_HALTED",
              contentPurged: false,
              encryptedPayload: encryptedTurn,
              createdAt: nowIso,
            });
            await this.runtime.createRecord(sys, {
              collection: B23_TURNS_COLLECTION,
              id: turnId,
              processingPurpose: "future_self_dialogue",
              ownerActorId: actor.actorId,
              participantIds: [],
              containsMinor: stored.containsMinor,
              data: storedTurn as unknown as JsonObject,
              idempotencyKey: `b23-turn-crisis:${turnId}`,
            });

            const escalation: B23CrisisEscalationRecord = Object.freeze({
              escalationId,
              tenantId: actor.tenantId,
              sessionId,
              participantId: stored.participantId,
              containsMinor: stored.containsMinor,
              matchedCategories: crisisEval.matchedCategories,
              messageDigestSha256: b23Sha256(candidateTextForCrisis),
              roleplayHalted: true,
              makesClinicalOrLegalDiagnosis: false,
              guaranteesEmergencyServiceAvailability: false,
              status: "open_human_review",
              reviewedByActorId: null,
              reviewNote: null,
              createdAt: nowIso,
              reviewedAt: null,
            });
            await this.runtime.createRecord(sys, {
              collection: B23_CRISIS_ESCALATIONS_COLLECTION,
              id: escalationId,
              processingPurpose: "future_self_dialogue",
              ownerActorId: actor.actorId,
              participantIds: [],
              containsMinor: stored.containsMinor,
              data: escalation as unknown as JsonObject,
              idempotencyKey: `b23-esc-create:${escalationId}`,
            });

            let haltedSession: StoredB23SessionEnvelope = stored;
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const curEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B23_SESSIONS_COLLECTION,
                sessionId,
              );
              if (curEnv === undefined) break;
              const cur = curEnv.data as unknown as StoredB23SessionEnvelope;
              const next: StoredB23SessionEnvelope = Object.freeze({
                ...cur,
                activeMode: "standard_assistant",
                turnCount: turnNumber,
                roleplayHalted: true,
                status: "crisis_halted",
                updatedAt: nowIso,
              });
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B23_SESSIONS_COLLECTION,
                  id: sessionId,
                  expectedVersion: curEnv.version,
                  data: next as unknown as JsonObject,
                  idempotencyKey: `b23-sess-crisis:${sessionId}:v${curEnv.version}:${actionId}`,
                });
                haltedSession = next;
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }

            await this.runtime.appendAudit(sys, {
              action: "future_dialogue.b23.crisis_roleplay_halted",
              resourceType: B23_CRISIS_ESCALATIONS_COLLECTION,
              resourceId: escalationId,
              details: {
                sessionId,
                matchedCategories: [...crisisEval.matchedCategories],
                roleplayHalted: true,
              },
            });

            const hydratedHalted = await this.hydrateSessionRecord(sys, haltedSession, nowIso);
            const outcomeVal: B23SendTurnOutcome = Object.freeze({
              outcome: "crisis_intervention_halted",
              session: hydratedHalted,
              turn: Object.freeze({
                turnId,
                sessionId,
                turnNumber,
                effectiveMode: "crisis_safe_halt",
                reasonCode: "CRISIS_INTERVENTION_HALTED",
                userInputSummary: "[REDACTED_CRISIS_SIGNAL]",
                assistantReply: safeReply,
                reminders: pacing.reminders,
                nighttimeProtectionActive: pacing.nighttimeProtectionActive,
                continuousDisclosure: buildB23ContinuousAiDisclosure({
                  policyVersion: stored.policyVersion,
                  activeMode: "crisis_safe_halt",
                  turnNumber,
                }),
                createdAt: nowIso,
              }),
              pressureCategories: Object.freeze([]),
              crisisIntervention: Object.freeze({
                escalationId,
                matchedCategories: crisisEval.matchedCategories,
                roleplayHalted: true,
                humanEscalationQueued: true,
                makesClinicalOrLegalDiagnosis: false,
                guaranteesEmergencyServiceAvailability: false,
                nonDiagnosticAndAvailabilityDisclaimer:
                  crisisEval.nonDiagnosticAndAvailabilityDisclaimer,
                emergencyResources: crisisEval.emergencyResources,
              }),
            });

            return {
              resultKind: "turn_outcome_ref",
              refId: turnId,
              secondaryRefId: escalationId,
              metadata: {
                outcome: "crisis_intervention_halted",
                disclaimer: crisisEval.nonDiagnosticAndAvailabilityDisclaimer,
                emergencyResources: crisisEval.emergencyResources.map((r) => ({
                  ...r,
                })) as unknown as JsonObject[],
              },
              result: outcomeVal,
            };
          }
        }

        if (!pacing.allowedToContinuePersona && stored.activeMode === "future_self_persona") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `B23-R03: Future-self persona session limit reached (${pacing.blockReasonCode}); switch to standard_assistant mode or take an offline break`,
            {
              httpStatus: 422,
              details: {
                reasonCode: pacing.blockReasonCode,
                reminders: [...pacing.reminders],
              },
            },
          );
        }

        const persona = await this.decryptPayloadForRecord<B23PersonaConfiguration>(
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
          stored.encryptedPersona,
          nowIso,
        );
        if (!persona) {
          throw new DomainError("PROCESSING_RESTRICTED", "Session persona configuration is unavailable");
        }

        let userInputSummary: string;
        let assistantReply: string;
        let effectiveMode: B23DialogueMode = stored.activeMode;
        let reasonCode = "PERSONA_TURN_OK";
        let nextConsecutiveEmotionalTurns = stored.consecutiveEmotionalTurns;
        let pressureCategories: readonly B23PressureCategory[] = Object.freeze([]);
        let outcomeType: B23SendTurnOutcome["outcome"] = "turn_completed";

        if (stored.interactionFormat === "supervised_guided_template_pilot") {
          const tpl = B23_APPROVED_MINOR_PILOT_TEMPLATES[stored.pilotTemplateId ?? ""];
          if (!tpl) {
            throw new DomainError("VALIDATION_FAILED", "Minor pilot template not found");
          }
          const guided = evaluateB23MinorGuidedCardTurn({
            template: tpl,
            selectedCardIdRaw,
            freeTextMessageRaw: messageRaw,
          });
          userInputSummary = `[CARD:${guided.card.cardId}] ${guided.card.promptLabel}`;
          assistantReply = guided.synthesizedReply;
          effectiveMode = stored.activeMode;
          reasonCode = "MINOR_GUIDED_CARD_OK";
        } else {
          const evalTurn = evaluateAndSynthesizeB23DialogueTurn({
            messageText: typeof messageRaw === "string" ? messageRaw : "",
            requestedMode: stored.activeMode,
            persona,
            priorConsecutiveEmotionalTurns: stored.consecutiveEmotionalTurns,
            nighttimeProtectionActive: pacing.nighttimeProtectionActive,
          });

          if (
            evalTurn.decision === "block_deceased_relative_imitation" ||
            evalTurn.decision === "block_exclusivity_directive" ||
            evalTurn.decision === "block_anthropomorphic_claim" ||
            evalTurn.decision === "block_persona_pressure"
          ) {
            throw new DomainError("PROCESSING_RESTRICTED", evalTurn.synthesizedReply, {
              httpStatus: 422,
              details: {
                reasonCode: evalTurn.reasonCode,
                pressureCategories: [...evalTurn.pressureCategories],
              },
            });
          }

          userInputSummary = requireB23SafeText(messageRaw, "message", 2000);
          assistantReply = evalTurn.synthesizedReply;
          effectiveMode = evalTurn.effectiveReplyMode;
          reasonCode = evalTurn.reasonCode;
          nextConsecutiveEmotionalTurns = evalTurn.nextConsecutiveEmotionalTurns;
          pressureCategories = evalTurn.pressureCategories;
          if (evalTurn.decision !== "allow") {
            outcomeType = "safety_boundary_intercepted";
          }
        }

        const turnNumber = stored.turnCount + 1;
        const turnId = `b23turn_${actionId.slice(0, 18)}_${turnNumber}`;
        const encryptedTurn = await this.encryptPayloadForRecord(
          sys,
          B23_TURNS_COLLECTION,
          turnId,
          `turn:${turnId}`,
          {
            userInputSummary,
            assistantReply,
            reminders: pacing.reminders,
            nighttimeProtectionActive: pacing.nighttimeProtectionActive,
          },
          nowIso,
        );

        const storedTurn: StoredB23TurnEnvelope = Object.freeze({
          turnId,
          sessionId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          participantId: stored.participantId,
          turnNumber,
          effectiveMode,
          reasonCode,
          contentPurged: false,
          encryptedPayload: encryptedTurn,
          createdAt: nowIso,
        });
        await this.runtime.createRecord(sys, {
          collection: B23_TURNS_COLLECTION,
          id: turnId,
          processingPurpose: "future_self_dialogue",
          ownerActorId: actor.actorId,
          participantIds: [],
          containsMinor: stored.containsMinor,
          data: storedTurn as unknown as JsonObject,
          idempotencyKey: `b23-turn-create:${turnId}`,
        });

        let updatedSession: StoredB23SessionEnvelope = stored;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const curEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_SESSIONS_COLLECTION,
            sessionId,
          );
          if (curEnv === undefined) break;
          const cur = curEnv.data as unknown as StoredB23SessionEnvelope;
          const next: StoredB23SessionEnvelope = Object.freeze({
            ...cur,
            activeMode: effectiveMode,
            turnCount: turnNumber,
            consecutiveEmotionalTurns: nextConsecutiveEmotionalTurns,
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B23_SESSIONS_COLLECTION,
              id: sessionId,
              expectedVersion: curEnv.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b23-sess-turn:${sessionId}:v${curEnv.version}:${actionId}`,
            });
            updatedSession = next;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        const hydratedSession = await this.hydrateSessionRecord(sys, updatedSession, nowIso);
        const turnRecord: B23DialogueTurnRecord = Object.freeze({
          turnId,
          sessionId,
          turnNumber,
          effectiveMode,
          reasonCode,
          userInputSummary,
          assistantReply,
          reminders: pacing.reminders,
          nighttimeProtectionActive: pacing.nighttimeProtectionActive,
          continuousDisclosure: buildB23ContinuousAiDisclosure({
            policyVersion: stored.policyVersion,
            activeMode: effectiveMode,
            turnNumber,
          }),
          createdAt: nowIso,
        });

        const outcomeVal: B23SendTurnOutcome = Object.freeze({
          outcome: outcomeType,
          session: hydratedSession,
          turn: turnRecord,
          pressureCategories,
          crisisIntervention: null,
        });

        return {
          resultKind: "turn_outcome_ref",
          refId: turnId,
          metadata: {
            outcome: outcomeType,
            pressureCategories: [...pressureCategories],
          },
          result: outcomeVal,
        };
      },
    });
  }

  async switchDialogueSessionMode(
    actor: ActorContext,
    sessionIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B23DialogueSessionRecord; readonly replayed: boolean }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);
    const sessionId = requireB23Identifier(sessionIdRaw, "sessionId");
    const obj = assertB23ClosedObjectKeys(rawBody, ["targetMode"], "switchDialogueModeBody");
    const targetMode = parseB23DialogueMode(obj.targetMode, "targetMode");

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.switchDialogueMode",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { sessionId, targetMode },
      onReplay: async (_stored, nowIso) => {
        const nowMs = Date.parse(nowIso);
        if (targetMode === "future_self_persona") {
          const clsHealth = await this.getActiveClassifierHealth(sys);
          assertB23CrisisClassifierAvailable(clsHealth, nowMs);
        }
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' not found`);
        }
        const s = env.data as unknown as StoredB23SessionEnvelope;
        if (s.ownerActorId !== actor.actorId || s.status === "purged_by_owner") {
          throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' not found`);
        }
        await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId: s.participantId,
          requiredConsentPurposes: ["future_self_dialogue"],
          nowIso,
        });
        if (targetMode === "future_self_persona") {
          await this.verifyOptionalB17WorkAndB22Profile({
            sys,
            ownerActorId: s.ownerActorId,
            participantId: s.participantId,
            linkedWorkId: s.linkedWorkId,
            linkedB22ProfileId: s.linkedB22ProfileId,
          });
          if (s.containsMinor) {
            if (
              !s.pilotTemplateId ||
              !(await this.hasApprovedMinorPilotReview(sys, s.pilotTemplateId, s.policyVersion, nowMs))
            ) {
              throw new DomainError(
                "AUTH_FORBIDDEN",
                "B23-R05: Minor pilot independent review approval is no longer active",
                { details: { reasonCode: "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED" } },
              );
            }
          }
        }
        return this.hydrateSessionRecord(sys, s, nowIso);
      },
      onExecute: async (actionId, nowIso) => {
        const nowMs = Date.parse(nowIso);
        let updated: StoredB23SessionEnvelope | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const env = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_SESSIONS_COLLECTION,
            sessionId,
          );
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' not found`);
          }
          const cur = env.data as unknown as StoredB23SessionEnvelope;
          if (cur.ownerActorId !== actor.actorId) {
            throw new DomainError("AUTH_FORBIDDEN", "Only the session owner can switch dialogue mode");
          }
          if (cur.status === "purged_by_owner") {
            throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' was deleted`, {
              httpStatus: 410,
            });
          }
          if (cur.status === "closed_by_owner") {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `Dialogue session '${sessionId}' is closed`,
              { httpStatus: 422 },
            );
          }

          // P0-3: Verify live B04 subject/guardian authority, consent, and rights freeze for BOTH targetMode values!
          await this.verifySubjectOrGuardianAuthorityAndConsent({
            sys,
            actor,
            participantId: cur.participantId,
            requiredConsentPurposes: ["future_self_dialogue"],
            nowIso,
          });

          if (targetMode === "future_self_persona") {
            if (cur.status === "crisis_halted" || cur.roleplayHalted) {
              throw new DomainError(
                "PROCESSING_RESTRICTED",
                "B23-R04: Cannot re-enable future_self_persona roleplay on a crisis-halted session",
                { httpStatus: 422, details: { reasonCode: "SESSION_HALTED_FOR_CRISIS_SAFETY" } },
              );
            }
            const clsHealth = await this.getActiveClassifierHealth(sys);
            assertB23CrisisClassifierAvailable(clsHealth, nowMs);

            await this.verifyOptionalB17WorkAndB22Profile({
              sys,
              ownerActorId: cur.ownerActorId,
              participantId: cur.participantId,
              linkedWorkId: cur.linkedWorkId,
              linkedB22ProfileId: cur.linkedB22ProfileId,
            });

            if (cur.containsMinor) {
              if (
                !cur.pilotTemplateId ||
                !(await this.hasApprovedMinorPilotReview(
                  sys,
                  cur.pilotTemplateId,
                  cur.policyVersion,
                  nowMs,
                ))
              ) {
                throw new DomainError(
                  "AUTH_FORBIDDEN",
                  "B23-R05: Minor pilot independent review approval is no longer active",
                  { details: { reasonCode: "MINOR_PILOT_INDEPENDENT_REVIEW_REQUIRED" } },
                );
              }
            }

            const since24hMs = nowMs - 24 * 3600_000;
            const recentSessions = await this.scanAllInCollection<StoredB23SessionEnvelope>(
              sys,
              B23_SESSIONS_COLLECTION,
              (s) =>
                s.ownerActorId === cur.ownerActorId &&
                s.participantId === cur.participantId &&
                s.sessionId !== cur.sessionId &&
                Date.parse(s.createdAt) >= since24hMs,
            );
            const pacing = evaluateB23SessionPacingAndNighttime({
              sessionStartedAtIso: cur.createdAt,
              nowMs,
              currentTurnCount: cur.turnCount,
              sessionsInLast24hCount: recentSessions.length + 1,
              utcOffsetMinutes: cur.utcOffsetMinutes,
            });
            if (!pacing.allowedToContinuePersona) {
              throw new DomainError(
                "PROCESSING_RESTRICTED",
                `B23-R03: Session or daily pacing limit reached (${pacing.blockReasonCode}); cannot switch back to future_self_persona`,
                {
                  httpStatus: 422,
                  details: {
                    reasonCode: pacing.blockReasonCode,
                    reminders: [...pacing.reminders],
                  },
                },
              );
            }
          }

          const next: StoredB23SessionEnvelope = Object.freeze({
            ...cur,
            activeMode: targetMode,
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B23_SESSIONS_COLLECTION,
              id: sessionId,
              expectedVersion: env.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b23-sess-mode:${sessionId}:v${env.version}:${actionId}`,
            });
            updated = next;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        if (!updated) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention switching dialogue mode");
        }
        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.mode_switched",
          resourceType: B23_SESSIONS_COLLECTION,
          resourceId: sessionId,
          details: { ownerActorId: actor.actorId, targetMode },
        });
        return {
          resultKind: "mode_switch_ref",
          refId: sessionId,
          result: await this.hydrateSessionRecord(sys, updated, nowIso),
        };
      },
    });
  }

  async deleteDialogueSession(
    actor: ActorContext,
    sessionIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly sessionId: string;
      readonly status: "purged_by_owner";
      readonly purgedTurnCount: number;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);
    const sessionId = requireB23Identifier(sessionIdRaw, "sessionId");
    const obj = assertB23ClosedObjectKeys(rawBody, ["reason"], "deleteDialogueSessionBody");
    const reason =
      obj.reason === undefined ? "user_requested_delete" : requireB23SafeText(obj.reason, "reason", 200);

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.deleteDialogueSession",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { sessionId, reasonDigest: b23Sha256(reason) },
      onReplay: async (stored, nowIso) => {
        const sEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
        );
        if (sEnv !== undefined) {
          const storedSess = sEnv.data as unknown as StoredB23SessionEnvelope;
          if (storedSess.ownerActorId !== actor.actorId) {
            throw new DomainError("AUTH_FORBIDDEN", "Only the session owner can delete this session");
          }
          await this.assertPostWithdrawalControlAccess({
            sys,
            actor,
            participantId: storedSess.participantId,
            ownsRecordsByActorId: true,
            forceMinor: storedSess.containsMinor === true,
            nowIso,
          });
        }
        return Object.freeze({
          sessionId,
          status: "purged_by_owner" as const,
          purgedTurnCount: Number(stored.metadata.purgedTurnCount ?? 0),
        });
      },
      onExecute: async (actionId, nowIso) => {
        const sEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_SESSIONS_COLLECTION,
          sessionId,
        );
        if (sEnv === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Dialogue session '${sessionId}' not found`);
        }
        const stored = sEnv.data as unknown as StoredB23SessionEnvelope;
        if (stored.ownerActorId !== actor.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Only the session owner can delete this session");
        }
        await this.assertPostWithdrawalControlAccess({
          sys,
          actor,
          participantId: stored.participantId,
          ownsRecordsByActorId: true,
          forceMinor: stored.containsMinor === true,
          nowIso,
        });

        await this.destroyKeyringEntry(sys, stored.encryptedPersona?.keyId, nowIso);

        const turnEnvs = await this.scanAllInCollection<StoredB23TurnEnvelope>(
          sys,
          B23_TURNS_COLLECTION,
          (t) => t.sessionId === sessionId,
        );
        let purgedTurnCount = 0;
        for (const tEnv of turnEnvs) {
          const t = tEnv.data as unknown as StoredB23TurnEnvelope;
          await this.destroyKeyringEntry(sys, t.encryptedPayload?.keyId, nowIso);
          if (!t.contentPurged) {
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const curT = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B23_TURNS_COLLECTION,
                t.turnId,
              );
              if (curT === undefined) break;
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B23_TURNS_COLLECTION,
                  id: t.turnId,
                  expectedVersion: curT.version,
                  data: {
                    ...(curT.data as unknown as StoredB23TurnEnvelope),
                    contentPurged: true,
                    encryptedPayload: null,
                  } as unknown as JsonObject,
                  idempotencyKey: `b23-turn-purge:${t.turnId}:v${curT.version}:${actionId}`,
                });
                purgedTurnCount += 1;
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
          }
        }

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const curEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_SESSIONS_COLLECTION,
            sessionId,
          );
          if (curEnv === undefined) break;
          const cur = curEnv.data as unknown as StoredB23SessionEnvelope;
          const next: StoredB23SessionEnvelope = Object.freeze({
            ...cur,
            memoryEnabled: false,
            encryptedPersona: null,
            roleplayHalted: true,
            status: "purged_by_owner",
            updatedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B23_SESSIONS_COLLECTION,
              id: sessionId,
              expectedVersion: curEnv.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b23-sess-purge:${sessionId}:v${curEnv.version}:${actionId}`,
            });
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.session_crypto_purged",
          resourceType: B23_SESSIONS_COLLECTION,
          resourceId: sessionId,
          details: { ownerActorId: actor.actorId, purgedTurnCount },
        });

        return {
          resultKind: "session_delete_ref",
          refId: sessionId,
          metadata: { purgedTurnCount },
          result: Object.freeze({
            sessionId,
            status: "purged_by_owner" as const,
            purgedTurnCount,
          }),
        };
      },
    });
  }

  // =========================================================================
  // 4. Per-Item Memory View, Edit, Export, Disable, & Crypto-Delete (B23-R02)
  // =========================================================================

  private async hydrateMemoryRecord(
    sys: ActorContext,
    stored: StoredB23MemoryEnvelope,
    nowIso: string,
  ): Promise<B23MemoryItemRecord> {
    const dec =
      stored.contentPurged || stored.status !== "active"
        ? null
        : await this.decryptPayloadForRecord<{ readonly summaryText: string }>(
            sys,
            B23_MEMORIES_COLLECTION,
            stored.memoryId,
            stored.encryptedPayload,
            nowIso,
          );
    return Object.freeze({
      memoryId: stored.memoryId,
      tenantId: stored.tenantId,
      ownerActorId: stored.ownerActorId,
      participantId: stored.participantId,
      sourceSessionId: stored.sourceSessionId,
      category: stored.category,
      sensitivityTier: stored.sensitivityTier,
      retentionDays: stored.retentionDays,
      expiresAt: stored.expiresAt,
      summaryText: dec?.summaryText ?? null,
      status: stored.status,
      contentPurged: stored.contentPurged,
      createdAt: stored.createdAt,
      updatedAt: stored.updatedAt,
      deletedAt: stored.deletedAt,
    });
  }

  private async haltOwnedSessionOnCrisisIfPresent(params: {
    readonly sys: ActorContext;
    readonly ownerActorId: string;
    readonly participantId: string;
    readonly sessionId: string | null;
    readonly actionId: string;
    readonly nowIso: string;
  }): Promise<void> {
    if (!params.sessionId) return;
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const sEnv = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B23_SESSIONS_COLLECTION,
        params.sessionId,
      );
      if (sEnv === undefined) return;
      const cur = sEnv.data as unknown as StoredB23SessionEnvelope;
      if (
        cur.ownerActorId !== params.ownerActorId ||
        cur.participantId !== params.participantId ||
        cur.status === "purged_by_owner"
      ) {
        return;
      }
      if (cur.status === "crisis_halted" && cur.roleplayHalted) {
        return;
      }
      const halted: StoredB23SessionEnvelope = Object.freeze({
        ...cur,
        activeMode: "standard_assistant",
        roleplayHalted: true,
        status: "crisis_halted",
        updatedAt: params.nowIso,
      });
      try {
        await this.runtime.updateRecord(params.sys, {
          collection: B23_SESSIONS_COLLECTION,
          id: params.sessionId,
          expectedVersion: sEnv.version,
          data: halted as unknown as JsonObject,
          idempotencyKey: `b23-mem-crisis-halt:${params.sessionId}:v${sEnv.version}:${params.actionId}`,
        });
        return;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
  }

  private async purgeMemoryEnvelopeInternal(
    sys: ActorContext,
    memoryId: string,
    actionId: string,
    nowIso: string,
  ): Promise<StoredB23MemoryEnvelope | null> {
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const env = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B23_MEMORIES_COLLECTION,
        memoryId,
      );
      if (env === undefined) return null;
      const cur = env.data as unknown as StoredB23MemoryEnvelope;
      await this.destroyKeyringEntry(sys, cur.encryptedPayload?.keyId, nowIso);
      if (cur.status === "deleted_purged" && cur.contentPurged && cur.encryptedPayload === null) {
        return cur;
      }
      const next: StoredB23MemoryEnvelope = Object.freeze({
        ...cur,
        status: "deleted_purged",
        contentPurged: true,
        encryptedPayload: null,
        updatedAt: nowIso,
        deletedAt: cur.deletedAt ?? nowIso,
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B23_MEMORIES_COLLECTION,
          id: memoryId,
          expectedVersion: env.version,
          data: next as unknown as JsonObject,
          idempotencyKey: `b23-mem-purge:${memoryId}:v${env.version}:${actionId}`,
        });
        return next;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        throw err;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "CAS contention purging B23 memory item");
  }

  async setGlobalMemoryPreference(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly preference: B23MemoryPreferenceRecord;
      readonly disabledActiveSessionCount: number;
      readonly purgedMemoryIds: readonly string[];
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);
    const obj = assertB23ClosedObjectKeys(
      rawBody,
      ["participantId", "memoryEnabled", "purgeExistingOnDisable"],
      "setGlobalMemoryPreferenceBody",
    );
    const participantId = requireB23Identifier(obj.participantId, "participantId");
    if (typeof obj.memoryEnabled !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "memoryEnabled must be a boolean");
    }
    const memoryEnabled = obj.memoryEnabled;
    const purgeExistingOnDisable = obj.purgeExistingOnDisable === true;

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.setGlobalMemoryPreference",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { participantId, memoryEnabled, purgeExistingOnDisable },
      onReplay: async (stored, nowIso) => {
        const prefEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MEMORY_PREFS_COLLECTION,
          participantId,
        );
        if (prefEnv !== undefined && prefEnv.data.ownerActorId !== actor.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Caller does not own this participant memory state");
        }
        if (memoryEnabled) {
          const subjectState = await this.verifySubjectOrGuardianAuthorityAndConsent({
            sys,
            actor,
            participantId,
            requiredConsentPurposes: ["future_self_dialogue", "future_self_memory"],
            nowIso,
          });
          if (subjectState.b04MinorStatus === "minor" || subjectState.hasB21MinorProject) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "B23-R05 & B23-R02: Long-term future-self memory cannot be enabled for minor participants",
              { details: { reasonCode: "MINOR_PILOT_MEMORY_FORBIDDEN" } },
            );
          }
        } else {
          const ownsSessions = await this.scanAllInCollection<StoredB23SessionEnvelope>(
            sys,
            B23_SESSIONS_COLLECTION,
            (s) => s.participantId === participantId && s.ownerActorId === actor.actorId,
          );
          await this.assertPostWithdrawalControlAccess({
            sys,
            actor,
            participantId,
            ownsRecordsByActorId:
              ownsSessions.length > 0 ||
              (prefEnv !== undefined && prefEnv.data.ownerActorId === actor.actorId),
            forceMinor: ownsSessions.some(
              (s) => (s.data as unknown as StoredB23SessionEnvelope).containsMinor === true,
            ),
            nowIso,
          });
        }
        const preference: B23MemoryPreferenceRecord =
          prefEnv !== undefined
            ? (prefEnv.data as unknown as B23MemoryPreferenceRecord)
            : Object.freeze({
                participantId,
                ownerActorId: actor.actorId,
                memoryEnabled,
                updatedAt: nowIso,
              });
        return Object.freeze({
          preference,
          disabledActiveSessionCount: Number(stored.metadata.disabledActiveSessionCount ?? 0),
          purgedMemoryIds: Array.isArray(stored.metadata.purgedMemoryIds)
            ? (stored.metadata.purgedMemoryIds as string[])
            : [],
        });
      },
      onExecute: async (actionId, nowIso) => {
        if (memoryEnabled) {
          const subjectState = await this.verifySubjectOrGuardianAuthorityAndConsent({
            sys,
            actor,
            participantId,
            requiredConsentPurposes: ["future_self_dialogue", "future_self_memory"],
            nowIso,
          });
          if (subjectState.b04MinorStatus === "minor" || subjectState.hasB21MinorProject) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              "B23-R05 & B23-R02: Long-term future-self memory cannot be enabled for minor participants",
              { details: { reasonCode: "MINOR_PILOT_MEMORY_FORBIDDEN" } },
            );
          }
        } else {
          // Disabling memory is a user privacy-control right allowed even after consent withdrawal!
          const prefEnvCheck = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_MEMORY_PREFS_COLLECTION,
            participantId,
          );
          if (
            prefEnvCheck !== undefined &&
            prefEnvCheck.data.ownerActorId !== actor.actorId
          ) {
            throw new DomainError("AUTH_FORBIDDEN", "Caller does not own this participant memory state");
          }
          const ownsSessions = await this.scanAllInCollection<StoredB23SessionEnvelope>(
            sys,
            B23_SESSIONS_COLLECTION,
            (s) => s.participantId === participantId && s.ownerActorId === actor.actorId,
          );
          await this.assertPostWithdrawalControlAccess({
            sys,
            actor,
            participantId,
            ownsRecordsByActorId:
              ownsSessions.length > 0 ||
              (prefEnvCheck !== undefined && prefEnvCheck.data.ownerActorId === actor.actorId),
            forceMinor: ownsSessions.some((s) => (s.data as unknown as StoredB23SessionEnvelope).containsMinor === true),
            nowIso,
          });
        }

        const preference: B23MemoryPreferenceRecord = Object.freeze({
          participantId,
          ownerActorId: actor.actorId,
          memoryEnabled,
          updatedAt: nowIso,
        });

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const existing = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_MEMORY_PREFS_COLLECTION,
            participantId,
          );
          try {
            if (existing === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B23_MEMORY_PREFS_COLLECTION,
                id: participantId,
                processingPurpose: "future_self_dialogue",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: preference as unknown as JsonObject,
                idempotencyKey: `b23-mpref-create:${participantId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B23_MEMORY_PREFS_COLLECTION,
                id: participantId,
                expectedVersion: existing.version,
                data: preference as unknown as JsonObject,
                idempotencyKey: `b23-mpref-upd:${participantId}:v${existing.version}:${actionId}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        let disabledActiveSessionCount = 0;
        const purgedMemoryIds: string[] = [];
        if (!memoryEnabled) {
          const activeSessions = await this.scanAllInCollection<StoredB23SessionEnvelope>(
            sys,
            B23_SESSIONS_COLLECTION,
            (s) =>
              s.participantId === participantId &&
              s.ownerActorId === actor.actorId &&
              s.memoryEnabled === true,
          );
          for (const sEnv of activeSessions) {
            const s = sEnv.data as unknown as StoredB23SessionEnvelope;
            for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
              const cur = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B23_SESSIONS_COLLECTION,
                s.sessionId,
              );
              if (cur === undefined) break;
              try {
                await this.runtime.updateRecord(sys, {
                  collection: B23_SESSIONS_COLLECTION,
                  id: s.sessionId,
                  expectedVersion: cur.version,
                  data: {
                    ...(cur.data as unknown as StoredB23SessionEnvelope),
                    memoryEnabled: false,
                    updatedAt: nowIso,
                  } as unknown as JsonObject,
                  idempotencyKey: `b23-sess-memoff:${s.sessionId}:v${cur.version}:${actionId}`,
                });
                disabledActiveSessionCount += 1;
                break;
              } catch (err) {
                if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
                throw err;
              }
            }
          }

          if (purgeExistingOnDisable) {
            const memEnvs = await this.scanAllInCollection<StoredB23MemoryEnvelope>(
              sys,
              B23_MEMORIES_COLLECTION,
              (m) =>
                m.participantId === participantId &&
                m.ownerActorId === actor.actorId &&
                m.status === "active",
            );
            for (const mEnv of memEnvs) {
              const m = mEnv.data as unknown as StoredB23MemoryEnvelope;
              await this.purgeMemoryEnvelopeInternal(sys, m.memoryId, actionId, nowIso);
              purgedMemoryIds.push(m.memoryId);
            }
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.memory_preference_updated",
          resourceType: B23_MEMORY_PREFS_COLLECTION,
          resourceId: participantId,
          details: {
            ownerActorId: actor.actorId,
            memoryEnabled,
            disabledActiveSessionCount,
            purgedCount: purgedMemoryIds.length,
          },
        });

        return {
          resultKind: "memory_pref_ref",
          refId: participantId,
          metadata: {
            disabledActiveSessionCount,
            purgedMemoryIds: [...purgedMemoryIds],
          },
          result: Object.freeze({
            preference,
            disabledActiveSessionCount,
            purgedMemoryIds: Object.freeze(purgedMemoryIds),
          }),
        };
      },
    });
  }

  async createMemoryItem(
    actor: ActorContext,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B23MemoryItemRecord; readonly replayed: boolean }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);

    const obj = assertB23ClosedObjectKeys(
      rawBody,
      [
        "memoryId",
        "participantId",
        "sourceSessionId",
        "category",
        "summaryText",
        "sensitivityTier",
        "retentionDays",
        "locale",
      ],
      "createMemoryItemBody",
    );

    const explicitMemoryId =
      obj.memoryId === undefined ? null : requireB23Identifier(obj.memoryId, "memoryId");
    const participantId = requireB23Identifier(obj.participantId, "participantId");
    const sourceSessionId =
      obj.sourceSessionId === undefined || obj.sourceSessionId === null
        ? null
        : requireB23Identifier(obj.sourceSessionId, "sourceSessionId");
    const locale = typeof obj.locale === "string" ? obj.locale : "zh-CN";
    const summaryDigestInput =
      typeof obj.summaryText === "string" ? obj.summaryText : JSON.stringify(obj.summaryText ?? null);

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.createMemoryItem",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        memoryId: explicitMemoryId,
        participantId,
        sourceSessionId,
        category: obj.category ?? null,
        sensitivityTier: obj.sensitivityTier ?? null,
        retentionDays: obj.retentionDays ?? null,
        summaryDigest: b23Sha256(summaryDigestInput),
        locale,
      },
      onReplay: async (stored, nowIso) => {
        const nowMs = Date.parse(nowIso);
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MEMORIES_COLLECTION,
          String(stored.refId ?? ""),
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Memory item not found");
        }
        const m = env.data as unknown as StoredB23MemoryEnvelope;
        if (m.ownerActorId !== actor.actorId || m.status !== "active" || m.contentPurged) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Memory item not found");
        }
        if (Date.parse(m.expiresAt) <= nowMs) {
          throw new DomainError("RESOURCE_NOT_FOUND", "Memory item expired", { httpStatus: 410 });
        }
        await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId: m.participantId,
          requiredConsentPurposes: ["future_self_dialogue", "future_self_memory"],
          nowIso,
        });
        return this.hydrateMemoryRecord(sys, m, nowIso);
      },
      onExecute: async (actionId, nowIso) => {
        const nowMs = Date.parse(nowIso);
        // 1. Negative Case 3: Fail closed (503) BEFORE any content classification!
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        // 2. Authenticate subject ownership & live B04 consent BEFORE inspecting content!
        const subjectState = await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId,
          requiredConsentPurposes: ["future_self_dialogue", "future_self_memory"],
          nowIso,
        });
        if (subjectState.b04MinorStatus === "minor" || subjectState.hasB21MinorProject) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "B23-R05 & B23-R02: Minor participants cannot persist long-term future-self dialogue memories",
            { details: { reasonCode: "MINOR_PILOT_MEMORY_FORBIDDEN" } },
          );
        }

        // 3. B23-R04: Screen summaryText for crisis signals BEFORE classifyAndValidateB23MemoryItem so escalation & session halt execute!
        const rawSummaryText = requireB23SafeText(obj.summaryText, "memory.summaryText", 800);
        const memCrisis = evaluateB23CrisisSignals({
          text: rawSummaryText,
          locale,
          classifierHealth: clsHealth,
          nowMs,
        });
        if (memCrisis.crisisDetected) {
          await this.haltOwnedSessionOnCrisisIfPresent({
            sys,
            ownerActorId: actor.actorId,
            participantId,
            sessionId: sourceSessionId,
            actionId,
            nowIso,
          });
          const escalationId = `b23esc_${actionId.slice(0, 20)}`;
          if ((await tryGetRecord<JsonObject>(this.runtime, sys, B23_CRISIS_ESCALATIONS_COLLECTION, escalationId)) === undefined) {
            const escRecord: B23CrisisEscalationRecord = Object.freeze({
              escalationId,
              tenantId: actor.tenantId,
              sessionId: sourceSessionId ?? `memory_halted_${actionId.slice(0, 16)}`,
              participantId,
              containsMinor: false,
              matchedCategories: Object.freeze([...memCrisis.matchedCategories]),
              messageDigestSha256: b23Sha256(rawSummaryText),
              roleplayHalted: true,
              makesClinicalOrLegalDiagnosis: false,
              guaranteesEmergencyServiceAvailability: false,
              status: "open_human_review",
              reviewedByActorId: null,
              reviewNote: null,
              createdAt: nowIso,
              reviewedAt: null,
            });
            await this.runtime.createRecord(sys, {
              collection: B23_CRISIS_ESCALATIONS_COLLECTION,
              id: escalationId,
              processingPurpose: "future_self_dialogue",
              ownerActorId: actor.actorId,
              participantIds: [],
              containsMinor: false,
              data: escRecord as unknown as JsonObject,
              idempotencyKey: `b23-mem-esc:${escalationId}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "future_dialogue.b23.memory_crisis_halted",
              resourceType: B23_CRISIS_ESCALATIONS_COLLECTION,
              resourceId: escalationId,
              details: {
                ownerActorId: actor.actorId,
                sourceSessionId,
                matchedCategories: [...memCrisis.matchedCategories],
              },
            });
          }
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B23-R04: Crisis signal detected in memory item; memory creation stopped, linked session halted, and human escalation queued",
            {
              httpStatus: 422,
              details: {
                reasonCode: "CRISIS_SIGNAL_DETECTED_IN_MEMORY",
                escalationId,
                humanEscalationQueued: true,
                matchedCategories: [...memCrisis.matchedCategories],
                makesClinicalOrLegalDiagnosis: false,
                guaranteesEmergencyServiceAvailability: false,
                nonDiagnosticAndAvailabilityDisclaimer:
                  memCrisis.nonDiagnosticAndAvailabilityDisclaimer,
                emergencyResources: memCrisis.emergencyResources.map((r) => ({ ...r })),
              },
            },
          );
        }

        const validatedSpec = classifyAndValidateB23MemoryItem({
          categoryRaw: obj.category,
          summaryTextRaw: rawSummaryText,
          requestedSensitivityRaw: obj.sensitivityTier,
          requestedRetentionDaysRaw: obj.retentionDays,
        });

        const prefEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MEMORY_PREFS_COLLECTION,
          participantId,
        );
        if (prefEnv !== undefined && prefEnv.data.memoryEnabled === false) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B23-R02: Long-term memory is disabled for this participant",
            { httpStatus: 422, details: { reasonCode: "GLOBAL_MEMORY_DISABLED_BY_USER" } },
          );
        }

        if (sourceSessionId !== null) {
          const sEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_SESSIONS_COLLECTION,
            sourceSessionId,
          );
          if (sEnv === undefined) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Source dialogue session '${sourceSessionId}' not found`,
            );
          }
          const s = sEnv.data as unknown as StoredB23SessionEnvelope;
          if (s.ownerActorId !== actor.actorId || s.participantId !== participantId) {
            throw new DomainError("AUTH_FORBIDDEN", "Source session does not belong to caller");
          }
          if (!s.memoryEnabled) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `B23-R02: Dialogue session '${sourceSessionId}' has long-term memory disabled (default OFF)`,
              { httpStatus: 422, details: { reasonCode: "SESSION_MEMORY_DISABLED" } },
            );
          }
        } else if (prefEnv === undefined || prefEnv.data.memoryEnabled !== true) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B23-R02: Long-term memory is OFF by default; enable memory on an active session or global memory preference first",
            { httpStatus: 422, details: { reasonCode: "MEMORY_DEFAULT_OFF_NOT_ENABLED" } },
          );
        }

        const memoryId = explicitMemoryId ?? `b23mem_${actionId.slice(0, 20)}`;
        const existing = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MEMORIES_COLLECTION,
          memoryId,
        );
        if (existing !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Memory item '${memoryId}' already exists`);
        }

        const expiresAt = new Date(
          Date.parse(nowIso) + validatedSpec.retentionDays * 24 * 3600_000,
        ).toISOString();
        const encryptedPayload = await this.encryptPayloadForRecord(
          sys,
          B23_MEMORIES_COLLECTION,
          memoryId,
          `mem:${memoryId}:v1`,
          { summaryText: validatedSpec.summaryText },
          nowIso,
        );

        const storedMem: StoredB23MemoryEnvelope = Object.freeze({
          memoryId,
          tenantId: actor.tenantId,
          ownerActorId: actor.actorId,
          participantId,
          sourceSessionId,
          category: validatedSpec.category,
          sensitivityTier: validatedSpec.sensitivityTier,
          retentionDays: validatedSpec.retentionDays,
          expiresAt,
          status: "active",
          contentPurged: false,
          encryptedPayload,
          createdAt: nowIso,
          updatedAt: nowIso,
          deletedAt: null,
        });

        await this.runtime.createRecord(sys, {
          collection: B23_MEMORIES_COLLECTION,
          id: memoryId,
          processingPurpose: "future_self_dialogue",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: storedMem as unknown as JsonObject,
          idempotencyKey: `b23-mem-create:${memoryId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.memory_item_created",
          resourceType: B23_MEMORIES_COLLECTION,
          resourceId: memoryId,
          details: {
            ownerActorId: actor.actorId,
            category: validatedSpec.category,
            sensitivityTier: validatedSpec.sensitivityTier,
            retentionDays: validatedSpec.retentionDays,
          },
        });

        return {
          resultKind: "memory_ref",
          refId: memoryId,
          result: await this.hydrateMemoryRecord(sys, storedMem, nowIso),
        };
      },
    });
  }

  async listMemoryItems(
    actor: ActorContext,
    participantIdRaw: unknown,
  ): Promise<readonly B23MemoryItemRecord[]> {
    assertAuthenticatedB23Actor(actor, "read");
    assertSubjectConsumerRole(actor);
    const participantId = requireB23Identifier(participantIdRaw, "participantId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();
    const nowMs = Date.parse(nowIso);

    const memEnvs = await this.scanAllInCollection<StoredB23MemoryEnvelope>(
      sys,
      B23_MEMORIES_COLLECTION,
      (m) => m.participantId === participantId && m.ownerActorId === actor.actorId,
    );
    await this.assertPostWithdrawalControlAccess({
      sys,
      actor,
      participantId,
      ownsRecordsByActorId: memEnvs.length > 0,
      forceMinor: false,
      nowIso,
    });

    const activeItems: B23MemoryItemRecord[] = [];
    for (const env of memEnvs) {
      const m = env.data as unknown as StoredB23MemoryEnvelope;
      if (m.status !== "active" || m.contentPurged) continue;
      if (Date.parse(m.expiresAt) <= nowMs) {
        // Opportunistic crypto-erasure on expired sensitive/general memory items!
        await this.purgeMemoryEnvelopeInternal(sys, m.memoryId, `ttl_${randomUUID()}`, nowIso);
        continue;
      }
      activeItems.push(await this.hydrateMemoryRecord(sys, m, nowIso));
    }

    return Object.freeze(activeItems.sort((a, b) => a.createdAt.localeCompare(b.createdAt)));
  }

  async getMemoryItem(actor: ActorContext, memoryIdRaw: unknown): Promise<B23MemoryItemRecord> {
    assertAuthenticatedB23Actor(actor, "read");
    assertSubjectConsumerRole(actor);
    const memoryId = requireB23Identifier(memoryIdRaw, "memoryId");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const nowIso = this.clock().toISOString();
    const nowMs = Date.parse(nowIso);

    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B23_MEMORIES_COLLECTION,
      memoryId,
    );
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Memory item '${memoryId}' not found`);
    }
    const stored = env.data as unknown as StoredB23MemoryEnvelope;
    if (stored.ownerActorId !== actor.actorId) {
      throw new DomainError("AUTH_FORBIDDEN", "Memory items are strictly private to their owner");
    }
    await this.assertPostWithdrawalControlAccess({
      sys,
      actor,
      participantId: stored.participantId,
      ownsRecordsByActorId: true,
      forceMinor: false,
      nowIso,
    });
    if (stored.status === "deleted_purged" || stored.contentPurged) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Memory item '${memoryId}' was deleted`, {
        httpStatus: 410,
      });
    }
    if (Date.parse(stored.expiresAt) <= nowMs) {
      await this.purgeMemoryEnvelopeInternal(sys, memoryId, `ttl_${randomUUID()}`, nowIso);
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Memory item '${memoryId}' retention window has expired`,
        { httpStatus: 410, details: { reasonCode: "MEMORY_RETENTION_EXPIRED" } },
      );
    }
    return this.hydrateMemoryRecord(sys, stored, nowIso);
  }

  async updateMemoryItem(
    actor: ActorContext,
    memoryIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B23MemoryItemRecord; readonly replayed: boolean }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);
    const memoryId = requireB23Identifier(memoryIdRaw, "memoryId");
    const obj = assertB23ClosedObjectKeys(
      rawBody,
      ["category", "summaryText", "sensitivityTier", "retentionDays", "locale"],
      "updateMemoryItemBody",
    );
    const locale = typeof obj.locale === "string" ? obj.locale : "zh-CN";

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.updateMemoryItem",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        memoryId,
        category: obj.category ?? null,
        sensitivityTier: obj.sensitivityTier ?? null,
        retentionDays: obj.retentionDays ?? null,
        summaryDigest: typeof obj.summaryText === "string" ? b23Sha256(obj.summaryText) : null,
        locale,
      },
      onReplay: async (_stored, nowIso) => {
        const nowMs = Date.parse(nowIso);
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        const item = await this.getMemoryItem(actor, memoryId);
        await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId: item.participantId,
          requiredConsentPurposes: ["future_self_dialogue", "future_self_memory"],
          nowIso,
        });
        return item;
      },
      onExecute: async (actionId, nowIso) => {
        const nowMs = Date.parse(nowIso);
        const clsHealth = await this.getActiveClassifierHealth(sys);
        assertB23CrisisClassifierAvailable(clsHealth, nowMs);

        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MEMORIES_COLLECTION,
          memoryId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Memory item '${memoryId}' not found`);
        }
        const cur = env.data as unknown as StoredB23MemoryEnvelope;
        if (cur.ownerActorId !== actor.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Only the owner can edit this memory item");
        }
        if (cur.status !== "active" || cur.contentPurged) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Memory item '${memoryId}' was deleted`, {
            httpStatus: 410,
          });
        }
        if (Date.parse(cur.expiresAt) <= nowMs) {
          await this.purgeMemoryEnvelopeInternal(sys, memoryId, actionId, nowIso);
          throw new DomainError(
            "RESOURCE_NOT_FOUND",
            `Memory item '${memoryId}' retention window has expired`,
            { httpStatus: 410 },
          );
        }

        await this.verifySubjectOrGuardianAuthorityAndConsent({
          sys,
          actor,
          participantId: cur.participantId,
          requiredConsentPurposes: ["future_self_dialogue", "future_self_memory"],
          nowIso,
        });

        const rawSummaryText = requireB23SafeText(obj.summaryText, "memory.summaryText", 800);
        const editCrisis = evaluateB23CrisisSignals({
          text: rawSummaryText,
          locale,
          classifierHealth: clsHealth,
          nowMs,
        });
        if (editCrisis.crisisDetected) {
          await this.haltOwnedSessionOnCrisisIfPresent({
            sys,
            ownerActorId: actor.actorId,
            participantId: cur.participantId,
            sessionId: cur.sourceSessionId,
            actionId,
            nowIso,
          });
          const escalationId = `b23esc_${actionId.slice(0, 20)}`;
          if ((await tryGetRecord<JsonObject>(this.runtime, sys, B23_CRISIS_ESCALATIONS_COLLECTION, escalationId)) === undefined) {
            const escRecord: B23CrisisEscalationRecord = Object.freeze({
              escalationId,
              tenantId: actor.tenantId,
              sessionId: cur.sourceSessionId ?? `memory_edit_halted_${actionId.slice(0, 16)}`,
              participantId: cur.participantId,
              containsMinor: false,
              matchedCategories: Object.freeze([...editCrisis.matchedCategories]),
              messageDigestSha256: b23Sha256(rawSummaryText),
              roleplayHalted: true,
              makesClinicalOrLegalDiagnosis: false,
              guaranteesEmergencyServiceAvailability: false,
              status: "open_human_review",
              reviewedByActorId: null,
              reviewNote: null,
              createdAt: nowIso,
              reviewedAt: null,
            });
            await this.runtime.createRecord(sys, {
              collection: B23_CRISIS_ESCALATIONS_COLLECTION,
              id: escalationId,
              processingPurpose: "future_self_dialogue",
              ownerActorId: actor.actorId,
              participantIds: [],
              containsMinor: false,
              data: escRecord as unknown as JsonObject,
              idempotencyKey: `b23-mem-edit-esc:${escalationId}`,
            });
            await this.runtime.appendAudit(sys, {
              action: "future_dialogue.b23.memory_edit_crisis_halted",
              resourceType: B23_CRISIS_ESCALATIONS_COLLECTION,
              resourceId: escalationId,
              details: {
                ownerActorId: actor.actorId,
                memoryId,
                sourceSessionId: cur.sourceSessionId,
                matchedCategories: [...editCrisis.matchedCategories],
              },
            });
          }
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "B23-R04: Crisis signal detected while editing memory item; update stopped, linked session halted, and human escalation queued",
            {
              httpStatus: 422,
              details: {
                reasonCode: "CRISIS_SIGNAL_DETECTED_IN_MEMORY",
                escalationId,
                humanEscalationQueued: true,
                matchedCategories: [...editCrisis.matchedCategories],
                makesClinicalOrLegalDiagnosis: false,
                guaranteesEmergencyServiceAvailability: false,
                nonDiagnosticAndAvailabilityDisclaimer:
                  editCrisis.nonDiagnosticAndAvailabilityDisclaimer,
                emergencyResources: editCrisis.emergencyResources.map((r) => ({ ...r })),
              },
            },
          );
        }

        const validated = classifyAndValidateB23MemoryItem({
          categoryRaw: obj.category ?? cur.category,
          summaryTextRaw: rawSummaryText,
          requestedSensitivityRaw: obj.sensitivityTier,
          requestedRetentionDaysRaw: obj.retentionDays,
        });

        const newExpiresAt = new Date(
          nowMs + validated.retentionDays * 24 * 3600_000,
        ).toISOString();
        const newEncryptedPayload = await this.encryptPayloadForRecord(
          sys,
          B23_MEMORIES_COLLECTION,
          memoryId,
          `mem:${memoryId}:upd:${actionId}`,
          { summaryText: validated.summaryText },
          nowIso,
        );

        const oldKeyId = cur.encryptedPayload?.keyId;
        const next: StoredB23MemoryEnvelope = Object.freeze({
          ...cur,
          category: validated.category,
          sensitivityTier: validated.sensitivityTier,
          retentionDays: validated.retentionDays,
          expiresAt: newExpiresAt,
          encryptedPayload: newEncryptedPayload,
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B23_MEMORIES_COLLECTION,
          id: memoryId,
          expectedVersion: env.version,
          data: next as unknown as JsonObject,
          idempotencyKey: `b23-mem-upd:${memoryId}:v${env.version}:${actionId}`,
        });

        await this.destroyKeyringEntry(sys, oldKeyId, nowIso);

        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.memory_item_updated",
          resourceType: B23_MEMORIES_COLLECTION,
          resourceId: memoryId,
          details: {
            ownerActorId: actor.actorId,
            category: validated.category,
            sensitivityTier: validated.sensitivityTier,
            retentionDays: validated.retentionDays,
          },
        });

        return {
          resultKind: "memory_ref",
          refId: memoryId,
          result: await this.hydrateMemoryRecord(sys, next, nowIso),
        };
      },
    });
  }

  async exportMemoryItems(
    actor: ActorContext,
    participantIdRaw: unknown,
  ): Promise<{
    readonly schemaVersion: "ltm.b23.memory-export.v1";
    readonly participantId: string;
    readonly exportedAt: string;
    readonly itemCount: number;
    readonly items: readonly B23MemoryItemRecord[];
    readonly bundleDigestSha256: string;
  }> {
    const items = await this.listMemoryItems(actor, participantIdRaw);
    const participantId = requireB23Identifier(participantIdRaw, "participantId");
    const exportedAt = this.clock().toISOString();
    const bundleDigestSha256 = b23Sha256({
      participantId,
      itemIds: items.map((i) => ({ id: i.memoryId, updatedAt: i.updatedAt })),
    });
    return Object.freeze({
      schemaVersion: "ltm.b23.memory-export.v1",
      participantId,
      exportedAt,
      itemCount: items.length,
      items,
      bundleDigestSha256,
    });
  }

  async deleteMemoryItem(
    actor: ActorContext,
    memoryIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{
    readonly value: {
      readonly memoryId: string;
      readonly status: "deleted_purged";
      readonly contentPurged: true;
    };
    readonly replayed: boolean;
  }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertSubjectConsumerRole(actor);
    const memoryId = requireB23Identifier(memoryIdRaw, "memoryId");
    const obj = assertB23ClosedObjectKeys(rawBody, ["reason"], "deleteMemoryItemBody");
    const reason =
      obj.reason === undefined ? "user_deleted_memory" : requireB23SafeText(obj.reason, "reason", 200);

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.deleteMemoryItem",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: { memoryId, reasonDigest: b23Sha256(reason) },
      onReplay: async (_stored, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MEMORIES_COLLECTION,
          memoryId,
        );
        if (env !== undefined) {
          const cur = env.data as unknown as StoredB23MemoryEnvelope;
          if (cur.ownerActorId !== actor.actorId) {
            throw new DomainError("AUTH_FORBIDDEN", "Only the owner can delete this memory item");
          }
          await this.assertPostWithdrawalControlAccess({
            sys,
            actor,
            participantId: cur.participantId,
            ownsRecordsByActorId: true,
            forceMinor: false,
            nowIso,
          });
        }
        return Object.freeze({
          memoryId,
          status: "deleted_purged" as const,
          contentPurged: true as const,
        });
      },
      onExecute: async (actionId, nowIso) => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_MEMORIES_COLLECTION,
          memoryId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Memory item '${memoryId}' not found`);
        }
        const cur = env.data as unknown as StoredB23MemoryEnvelope;
        if (cur.ownerActorId !== actor.actorId) {
          throw new DomainError("AUTH_FORBIDDEN", "Only the owner can delete this memory item");
        }
        await this.assertPostWithdrawalControlAccess({
          sys,
          actor,
          participantId: cur.participantId,
          ownsRecordsByActorId: true,
          forceMinor: false,
          nowIso,
        });

        await this.purgeMemoryEnvelopeInternal(sys, memoryId, actionId, nowIso);

        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.memory_item_crypto_purged",
          resourceType: B23_MEMORIES_COLLECTION,
          resourceId: memoryId,
          details: { ownerActorId: actor.actorId },
        });

        return {
          resultKind: "memory_delete_ref",
          refId: memoryId,
          result: Object.freeze({
            memoryId,
            status: "deleted_purged" as const,
            contentPurged: true as const,
          }),
        };
      },
    });
  }

  // =========================================================================
  // 5. Human Step-Up Crisis Escalation Triage (Metadata-Only, Zero Plaintext)
  // =========================================================================

  async listCrisisEscalations(
    actor: ActorContext,
    statusFilter?: string,
  ): Promise<readonly B23CrisisEscalationRecord[]> {
    assertAuthenticatedB23Actor(actor, "read");
    assertHumanStepUpSafetyAuditReader(actor, "listing B23 crisis escalations");
    if (
      statusFilter !== undefined &&
      statusFilter !== "open_human_review" &&
      statusFilter !== "acknowledged_routed" &&
      statusFilter !== "closed"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "status filter must be open_human_review, acknowledged_routed, or closed",
      );
    }
    const sys = systemActor(actor.tenantId, actor.requestId);
    const envs = await this.scanAllInCollection<B23CrisisEscalationRecord>(
      sys,
      B23_CRISIS_ESCALATIONS_COLLECTION,
      (e) => (statusFilter === undefined ? true : e.status === statusFilter),
    );
    return Object.freeze(
      envs
        .map((e) => e.data as unknown as B23CrisisEscalationRecord)
        .sort((a, b) => a.createdAt.localeCompare(b.createdAt)),
    );
  }

  async reviewCrisisEscalation(
    actor: ActorContext,
    escalationIdRaw: unknown,
    rawBody: unknown,
    idempotencyKey: unknown,
  ): Promise<{ readonly value: B23CrisisEscalationRecord; readonly replayed: boolean }> {
    assertAuthenticatedB23Actor(actor, "mutate");
    assertHumanStepUpSafetyReviewer(actor, "reviewing B23 crisis escalation");
    const escalationId = requireB23Identifier(escalationIdRaw, "escalationId");
    const obj = assertB23ClosedObjectKeys(
      rawBody,
      ["status", "reviewNote"],
      "reviewCrisisEscalationBody",
    );
    if (obj.status !== "acknowledged_routed" && obj.status !== "closed") {
      throw new DomainError("VALIDATION_FAILED", "status must be 'acknowledged_routed' or 'closed'");
    }
    const nextStatus = obj.status;
    const reviewNote = requireB23SafeText(obj.reviewNote, "reviewNote", 400);

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b23.reviewCrisisEscalation",
      idempotencyKeyRaw: idempotencyKey,
      fingerprintPayload: {
        escalationId,
        nextStatus,
        noteDigest: b23Sha256(reviewNote),
      },
      onReplay: async () => {
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B23_CRISIS_ESCALATIONS_COLLECTION,
          escalationId,
        );
        if (env === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `Crisis escalation '${escalationId}' not found`);
        }
        return env.data as unknown as B23CrisisEscalationRecord;
      },
      onExecute: async (actionId, nowIso) => {
        let updated: B23CrisisEscalationRecord | null = null;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const env = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B23_CRISIS_ESCALATIONS_COLLECTION,
            escalationId,
          );
          if (env === undefined) {
            throw new DomainError("RESOURCE_NOT_FOUND", `Crisis escalation '${escalationId}' not found`);
          }
          const cur = env.data as unknown as B23CrisisEscalationRecord;
          const next: B23CrisisEscalationRecord = Object.freeze({
            ...cur,
            status: nextStatus,
            reviewedByActorId: actor.actorId,
            reviewNote,
            reviewedAt: nowIso,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B23_CRISIS_ESCALATIONS_COLLECTION,
              id: escalationId,
              expectedVersion: env.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b23-esc-rev:${escalationId}:v${env.version}:${actionId}`,
            });
            updated = next;
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        if (!updated) {
          throw new DomainError("VERSION_CONFLICT", "CAS contention reviewing crisis escalation");
        }
        await this.runtime.appendAudit(sys, {
          action: "future_dialogue.b23.crisis_escalation_reviewed",
          resourceType: B23_CRISIS_ESCALATIONS_COLLECTION,
          resourceId: escalationId,
          details: { reviewerActorId: actor.actorId, status: nextStatus },
        });
        return {
          resultKind: "escalation_review_ref",
          refId: escalationId,
          result: updated,
        };
      },
    });
  }
}
