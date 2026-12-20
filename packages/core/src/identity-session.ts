import { createHash, randomBytes, randomUUID, scryptSync, timingSafeEqual } from "node:crypto";
import { DomainError } from "./errors.js";
import {
  MAX_STEP_UP_TTL_MS,
  assertConsumerUiAccessAllowed,
  resolveIdentityPrincipalKind,
  validateContext,
  validatePrivilegedAdminApproval,
} from "./policy.js";
import type {
  ActorContext,
  IdentityPrincipalKind,
  JsonObject,
  LifeTimeMachineRuntimePort,
  PrivilegedAdminOperation,
  RecordEnvelope,
  RecordScanPage,
  Role,
} from "./types.js";

export type LoginSurface = "consumer_ui" | "operator_console" | "partner_portal" | "service_api";

const PRINCIPALS_COLLECTION = "identity.principals";
const OTP_COLLECTION = "identity.otp-challenges";
const SESSION_FAMILIES_COLLECTION = "identity.session-families";
const TOKEN_INDEX_COLLECTION = "identity.token-index";
const PRIVILEGED_APPROVALS_COLLECTION = "identity.privileged-approvals";

const ACCESS_TTL_MS = 5 * 60_000;
const FAMILY_TTL_MS = 24 * 60 * 60_000;
const OTP_TTL_MS = 10 * 60_000;
const DEFAULT_STEP_UP_TTL_MS = 10 * 60_000;

interface GuestUpgradeDraft extends JsonObject {
  readonly collection: string;
  readonly id: string;
}

interface PendingGuestUpgrade extends JsonObject {
  readonly fingerprint: string;
  readonly drafts: GuestUpgradeDraft[];
}

interface StoredPrincipalData extends JsonObject {
  readonly actorId: string;
  readonly tenantId: string;
  readonly identityKind: IdentityPrincipalKind;
  readonly roles: Role[];
  readonly permissions: string[];
  readonly allowedPurposes: string[];
  readonly partnerId: string | null;
  readonly guardianVerified: boolean;
  readonly status: "active" | "disabled" | "upgraded";
  readonly upgradedToActorId: string | null;
  readonly pendingGuestUpgrade?: PendingGuestUpgrade | null;
  readonly passwordSaltHex: string | null;
  readonly passwordScryptHex: string | null;
  readonly ssoIssuer: string | null;
  readonly ssoSubject: string | null;
  readonly serviceKeyId: string | null;
  readonly serviceSecretSha256: string | null;
  readonly previousServiceSecretSha256: string | null;
  readonly previousSecretGraceExpiresAt: string | null;
}

interface StoredOtpChallengeData extends JsonObject {
  readonly challengeId: string;
  readonly actorId: string;
  readonly tenantId: string;
  readonly channelDestinationHint: string;
  readonly codeSha256: string;
  readonly expiresAt: string;
  readonly consumedAt: string | null;
}

interface StoredSessionFamilyData extends JsonObject {
  readonly familyId: string;
  readonly actorId: string;
  readonly tenantId: string;
  readonly deviceId: string;
  readonly surface: LoginSurface;
  readonly currentSessionId: string;
  readonly currentAccessTokenSha256: string;
  readonly currentRefreshTokenSha256: string;
  readonly rotatedRefreshTokenDigests: string[];
  readonly accessExpiresAt: string;
  readonly familyExpiresAt: string;
  readonly stepUp: boolean;
  readonly stepUpIssuedAt: string | null;
  readonly stepUpExpiresAt: string | null;
  readonly status: "active" | "revoked" | "upgraded";
  readonly revokeReason: string | null;
}

interface StoredTokenIndexData extends JsonObject {
  readonly tokenSha256: string;
  readonly tokenKind: "access" | "refresh" | "service";
  readonly actorId: string;
  readonly familyId: string | null;
  readonly sessionId: string | null;
}

interface StoredPrivilegedApprovalData extends JsonObject {
  readonly approvalId: string;
  readonly operation: PrivilegedAdminOperation;
  readonly tenantId: string;
  readonly targetResourceId: string;
  readonly reason: string;
  readonly ticketId: string;
  readonly proposerActorId: string;
  readonly proposerRoles: Role[];
  readonly proposerPurpose: string;
  readonly proposerStepUpIssuedAt: string | null;
  readonly proposerStepUpExpiresAt: string | null;
  readonly proposedAt: string;
  readonly approverActorId: string | null;
  readonly approvedAt: string | null;
  readonly status: "pending_second_approver" | "approved_executed";
}

export interface IssuedInteractiveSession {
  readonly familyId: string;
  readonly sessionId: string;
  readonly actorId: string;
  readonly tenantId: string;
  readonly identityKind: IdentityPrincipalKind;
  readonly roles: readonly Role[];
  readonly partnerId?: string;
  readonly deviceId: string;
  readonly surface: LoginSurface;
  readonly accessToken: string;
  readonly refreshToken: string;
  readonly accessExpiresAt: string;
  readonly familyExpiresAt: string;
  readonly stepUp: boolean;
  readonly stepUpExpiresAt?: string;
}

export interface IssuedServiceCredential {
  readonly actorId: string;
  readonly tenantId: string;
  readonly keyId: string;
  readonly credentialToken: string;
  readonly issuedAt: string;
}

export interface PrivilegedApprovalProjection {
  readonly approvalId: string;
  readonly operation: PrivilegedAdminOperation;
  readonly tenantId: string;
  readonly targetResourceId: string;
  readonly reason: string;
  readonly ticketId: string;
  readonly proposerActorId: string;
  readonly approverActorId: string | null;
  readonly status: "pending_second_approver" | "approved_executed";
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function identityWriteKey(operation: string, ...parts: readonly string[]): string {
  const legacyKey = [operation, ...parts].join(":");
  if (legacyKey.length <= 200) return legacyKey;
  // The tuple keeps the operation and variable-length fields distinct.
  return `identity.derived.v1:${sha256Hex(JSON.stringify([operation, ...parts]))}`;
}

function guestUpgradeDraftKey(draft: { readonly collection: string; readonly id: string }): string {
  return JSON.stringify([draft.collection, draft.id]);
}

function constantTimeHexEqual(leftHex: string, rightHex: string): boolean {
  const left = Buffer.from(leftHex, "hex");
  const right = Buffer.from(rightHex, "hex");
  return left.byteLength === right.byteLength && timingSafeEqual(left, right);
}

function hashPassword(password: string, saltHex?: string): { readonly saltHex: string; readonly scryptHex: string } {
  const trimmed = password.trim();
  if (trimmed.length < 12 || trimmed.length > 256 || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", "Password must contain 12-256 printable characters");
  }
  const salt = saltHex ?? randomBytes(16).toString("hex");
  const derived = scryptSync(trimmed, Buffer.from(salt, "hex"), 64).toString("hex");
  return { saltHex: salt, scryptHex: derived };
}

function assertIdentifier(value: string, label: string, max = 128): string {
  const normalized = value.trim();
  if (normalized.length === 0 || normalized.length > max || !/^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(normalized)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return normalized;
}

function opaqueToken(prefix: "ltm_at" | "ltm_rt" | "ltm_svc"): string {
  return `${prefix}_${randomBytes(32).toString("base64url")}`;
}

export class IdentitySessionAuthority {
  constructor(private readonly runtime: LifeTimeMachineRuntimePort) {}

  #authorityActor(tenantId: string, operationTag: string): ActorContext {
    return {
      actorId: "system:identity-session-authority",
      tenantId: assertIdentifier(tenantId, "tenantId"),
      roles: ["service_account"],
      identityKind: "service_account",
      permissions: ["record:create", "record:read", "record:update", "audit:append"],
      purpose: "identity_security",
      requestId: `identity-${operationTag}-${randomUUID()}`,
    };
  }

  async registerPrincipal(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly identityKind: IdentityPrincipalKind;
    readonly roles: readonly Role[];
    readonly allowedPurposes: readonly string[];
    readonly permissions?: readonly string[];
    readonly partnerId?: string;
    readonly guardianVerified?: boolean;
    readonly password?: string;
    readonly ssoBinding?: { readonly issuer: string; readonly subject: string };
    readonly idempotencyKey: string;
  }): Promise<{ readonly actorId: string; readonly tenantId: string; readonly identityKind: IdentityPrincipalKind }> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const actorId = assertIdentifier(input.actorId, "actorId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    if (input.roles.length === 0 || input.allowedPurposes.length === 0) {
      throw new DomainError("VALIDATION_FAILED", "Principal registration requires roles and allowedPurposes");
    }
    if (input.identityKind === "partner_employee" && (input.partnerId === undefined || input.partnerId.trim() === "")) {
      throw new DomainError("VALIDATION_FAILED", "partner_employee principal requires an explicit partnerId");
    }
    if (input.identityKind === "service_account" && (input.password !== undefined || input.ssoBinding !== undefined)) {
      throw new DomainError("VALIDATION_FAILED", "service_account principals use rotated service credentials, not human passwords or SSO");
    }

    const probeContext: ActorContext = {
      actorId,
      tenantId,
      roles: [...input.roles],
      identityKind: input.identityKind,
      ...(input.permissions === undefined ? {} : { permissions: [...input.permissions] }),
      ...(input.partnerId === undefined ? {} : { partnerId: assertIdentifier(input.partnerId, "partnerId") }),
      purpose: input.allowedPurposes[0] === "*" ? "account_security" : input.allowedPurposes[0]!,
      requestId: `validate-${actorId}`,
    };
    validateContext(probeContext);
    resolveIdentityPrincipalKind(probeContext);

    const hashed = input.password === undefined ? undefined : hashPassword(input.password);
    const ssoIssuer = input.ssoBinding === undefined ? null : input.ssoBinding.issuer.trim();
    const ssoSubject = input.ssoBinding === undefined ? null : assertIdentifier(input.ssoBinding.subject, "ssoBinding.subject");
    if (ssoIssuer !== null && !ssoIssuer.startsWith("https://")) {
      throw new DomainError("VALIDATION_FAILED", "SSO issuer must be an HTTPS URL");
    }

    const system = this.#authorityActor(tenantId, "register-principal");
    const data: StoredPrincipalData = {
      actorId,
      tenantId,
      identityKind: input.identityKind,
      roles: [...input.roles],
      permissions: [...(input.permissions ?? [])],
      allowedPurposes: [...input.allowedPurposes],
      partnerId: input.partnerId === undefined ? null : assertIdentifier(input.partnerId, "partnerId"),
      guardianVerified: input.guardianVerified === true,
      status: "active",
      upgradedToActorId: null,
      passwordSaltHex: hashed?.saltHex ?? null,
      passwordScryptHex: hashed?.scryptHex ?? null,
      ssoIssuer,
      ssoSubject,
      serviceKeyId: null,
      serviceSecretSha256: null,
      previousServiceSecretSha256: null,
      previousSecretGraceExpiresAt: null,
    };

    const registration = {
      collection: PRINCIPALS_COLLECTION,
      id: actorId,
      data,
      processingPurpose: "identity_security",
      ownerActorId: actorId,
      idempotencyKey: identityWriteKey("principal.register", idempotencyKey),
    };
    try {
      await this.runtime.createRecord(system, registration);
    } catch (error) {
      if (input.password === undefined || !(error instanceof DomainError) || error.code !== "IDEMPOTENCY_CONFLICT") {
        throw error;
      }
      let existing: RecordEnvelope<StoredPrincipalData>;
      try {
        existing = await this.runtime.getRecord<StoredPrincipalData>(system, PRINCIPALS_COLLECTION, actorId);
      } catch (readError) {
        if (readError instanceof DomainError && readError.code === "RESOURCE_NOT_FOUND") throw error;
        throw readError;
      }
      if (existing.data.passwordSaltHex === null) throw error;
      // The store still compares the entire original request. Reusing the original
      // salt only removes the randomness that made an exact retry look different.
      const { saltHex, scryptHex } = hashPassword(input.password, existing.data.passwordSaltHex);
      await this.runtime.createRecord(system, {
        ...registration,
        data: { ...data, passwordSaltHex: saltHex, passwordScryptHex: scryptHex },
      });
    }
    await this.runtime.appendAudit(system, {
      action: "identity.principal.registered",
      resourceType: PRINCIPALS_COLLECTION,
      resourceId: actorId,
      details: { identityKind: input.identityKind, roles: [...input.roles], hasPartnerScope: data.partnerId !== null },
    });
    return { actorId, tenantId, identityKind: input.identityKind };
  }

  async createAnonymousGuestSession(input: {
    readonly tenantId: string;
    readonly deviceId: string;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const deviceId = assertIdentifier(input.deviceId, "deviceId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const guestActorId = `guest-${sha256Hex(`${tenantId}:${deviceId}:${idempotencyKey}`).slice(0, 24)}`;

    await this.registerPrincipal({
      tenantId,
      actorId: guestActorId,
      identityKind: "anonymous_guest",
      roles: ["consumer"],
      allowedPurposes: ["age_transformation", "account_upgrade"],
      idempotencyKey: identityWriteKey("guest", idempotencyKey),
    });
    return this.#issueSessionFamily({
      tenantId,
      actorId: guestActorId,
      deviceId,
      surface: "consumer_ui",
      authMethod: "anonymous_guest",
      idempotencyKey: identityWriteKey("guest-session", idempotencyKey),
    });
  }

  async upgradeAnonymousGuestToConsumer(input: {
    readonly tenantId: string;
    readonly guestAccessToken: string;
    readonly targetConsumerActorId: string;
    readonly password: string;
    readonly draftCollections?: readonly string[];
    readonly draftPurpose?: string;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession & { readonly migratedRecordIds: readonly string[] }> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const targetConsumerActorId = assertIdentifier(input.targetConsumerActorId, "targetConsumerActorId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const guestContext = await this.verifyAccessToken({
      tenantId,
      accessToken: input.guestAccessToken,
      purpose: "account_upgrade",
      surface: "consumer_ui",
      requestId: `upgrade-${idempotencyKey}`,
    });
    if (guestContext.identityKind !== "anonymous_guest") {
      throw new DomainError("VERSION_CONFLICT", "Only an active anonymous_guest session can be upgraded");
    }
    if (targetConsumerActorId === guestContext.actorId) {
      throw new DomainError("VALIDATION_FAILED", "Upgraded consumer actorId must be distinct from ephemeral guest actorId");
    }

    const system = this.#authorityActor(tenantId, "upgrade-guest");
    let guestPrincipalEnvelope = await this.runtime.getRecord<StoredPrincipalData>(
      system,
      PRINCIPALS_COLLECTION,
      guestContext.actorId,
    );
    if (guestPrincipalEnvelope.data.status !== "active") {
      throw new DomainError("VERSION_CONFLICT", "Anonymous guest principal is no longer active");
    }

    const purpose = input.draftPurpose ?? "age_transformation";
    const collections = [...new Set(input.draftCollections ?? [])];
    const fingerprint = sha256Hex(JSON.stringify([guestContext.actorId, targetConsumerActorId, idempotencyKey, purpose, collections]));
    const pending = guestPrincipalEnvelope.data.pendingGuestUpgrade;
    if (pending != null && pending.fingerprint !== fingerprint) {
      throw new DomainError("IDEMPOTENCY_CONFLICT", "Guest upgrade is already bound to a different request");
    }

    const references = new Map((pending?.drafts ?? []).map(draft => [guestUpgradeDraftKey(draft), draft]));
    const guestDrafts = new Map<string, RecordEnvelope>();
    for (const collection of collections) {
      let cursor: string | undefined;
      do {
        const page: RecordScanPage = await this.runtime.scanRecordPage({ ...guestContext, purpose }, {
          collection,
          limit: 100,
          ...(cursor === undefined ? {} : { cursor }),
        });
        for (const record of page.records) {
          if (record.ownerActorId !== guestContext.actorId || record.tenantId !== tenantId) {
            throw new DomainError("AUTH_FORBIDDEN", "Guest draft lookup returned a record outside the guest scope");
          }
          const key = guestUpgradeDraftKey(record);
          guestDrafts.set(key, record);
          references.set(key, { collection, id: record.id });
        }
        cursor = page.nextCursor;
      } while (cursor !== undefined);
    }

    await this.registerPrincipal({
      tenantId,
      actorId: targetConsumerActorId,
      identityKind: "consumer",
      roles: ["consumer"],
      allowedPurposes: ["*"],
      password: input.password,
      idempotencyKey: identityWriteKey("upgrade-consumer", idempotencyKey),
    });

    // The guest can no longer enumerate a transferred draft. Persist the
    // authorized references before moving any of them, but re-read draft data
    // from the runtime on every attempt so a concurrent edit can survive.
    if (pending == null || references.size !== pending.drafts.length) {
      guestPrincipalEnvelope = (await this.runtime.updateRecord(system, {
        collection: PRINCIPALS_COLLECTION,
        id: guestContext.actorId,
        expectedVersion: guestPrincipalEnvelope.version,
        data: { ...guestPrincipalEnvelope.data, pendingGuestUpgrade: { fingerprint, drafts: [...references.values()] } },
        idempotencyKey: identityWriteKey("upgrade-remember-drafts", fingerprint, String(guestPrincipalEnvelope.version)),
      })).value;
    }

    const migratedRecordIds: string[] = [];
    const migrationSystem = { ...system, purpose };
    for (const [key, reference] of references) {
      const record = guestDrafts.get(key);
      if (record === undefined) {
        const moved = await this.runtime.getRecord(migrationSystem, reference.collection, reference.id);
        if (moved.ownerActorId !== targetConsumerActorId || moved.data.upgradedFromGuestActorId !== guestContext.actorId) {
          throw new DomainError("VERSION_CONFLICT", "A pending guest draft no longer matches this transfer");
        }
        migratedRecordIds.push(reference.id);
        continue;
      }
      await this.runtime.updateRecord(migrationSystem, {
        collection: record.collection,
        id: record.id,
        expectedVersion: record.version,
        data: { ...record.data, upgradedFromGuestActorId: guestContext.actorId },
        ownerActorId: targetConsumerActorId,
        participantIds: [...record.participantIds],
        containsMinor: record.containsMinor,
        idempotencyKey: identityWriteKey("upgrade-migrate", idempotencyKey, record.collection, record.id),
      });
      migratedRecordIds.push(record.id);
    }

    await this.runtime.updateRecord(system, {
      collection: PRINCIPALS_COLLECTION,
      id: guestContext.actorId,
      expectedVersion: guestPrincipalEnvelope.version,
      data: {
        ...guestPrincipalEnvelope.data,
        status: "upgraded",
        upgradedToActorId: targetConsumerActorId,
        pendingGuestUpgrade: null,
      },
      ownerActorId: guestContext.actorId,
      idempotencyKey: identityWriteKey("upgrade-retire-guest", idempotencyKey),
    });

    await this.revokeSessionToken({
      tenantId,
      token: input.guestAccessToken,
      reason: "upgraded_to_consumer",
      idempotencyKey: identityWriteKey("upgrade-revoke-guest", idempotencyKey),
    });

    const upgradedSession = await this.#issueSessionFamily({
      tenantId,
      actorId: targetConsumerActorId,
      deviceId: guestContext.deviceId ?? "upgraded-device",
      surface: "consumer_ui",
      authMethod: "guest_upgrade",
      idempotencyKey: identityWriteKey("upgrade-session", idempotencyKey),
    });
    await this.runtime.appendAudit(system, {
      action: "identity.guest.upgraded_to_consumer",
      resourceType: PRINCIPALS_COLLECTION,
      resourceId: targetConsumerActorId,
      details: {
        previousGuestActorId: guestContext.actorId,
        migratedRecordCount: migratedRecordIds.length,
      },
    });
    return { ...upgradedSession, migratedRecordIds: Object.freeze(migratedRecordIds) };
  }

  async loginWithPassword(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly password: string;
    readonly deviceId: string;
    readonly surface: LoginSurface;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const actorId = assertIdentifier(input.actorId, "actorId");
    const principal = await this.#activePrincipal(tenantId, actorId);
    if (principal.passwordSaltHex === null || principal.passwordScryptHex === null) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Password authentication is not configured for this principal");
    }
    const candidate = hashPassword(input.password, principal.passwordSaltHex);
    if (!constantTimeHexEqual(candidate.scryptHex, principal.passwordScryptHex)) {
      const system = this.#authorityActor(tenantId, "password-fail");
      await this.runtime.appendAudit(system, {
        action: "identity.login.failed",
        resourceType: PRINCIPALS_COLLECTION,
        resourceId: actorId,
        details: { method: "password", surface: input.surface },
      });
      throw new DomainError("AUTH_UNAUTHENTICATED", "Invalid credentials");
    }
    return this.#issueSessionFamily({
      tenantId,
      actorId,
      deviceId: assertIdentifier(input.deviceId, "deviceId"),
      surface: input.surface,
      authMethod: "password",
      idempotencyKey: assertIdentifier(input.idempotencyKey, "idempotencyKey", 200),
    });
  }

  async issuePasswordlessChallenge(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly destinationHint: string;
    readonly idempotencyKey: string;
  }): Promise<{ readonly challengeId: string; readonly oneTimeCode: string; readonly expiresAt: string }> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const actorId = assertIdentifier(input.actorId, "actorId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const principal = await this.#activePrincipal(tenantId, actorId);
    if (principal.identityKind === "service_account") {
      throw new DomainError("AUTH_FORBIDDEN", "Service accounts cannot request human passwordless OTP challenges");
    }
    const now = this.runtime.currentTime();
    const challengeId = `otp-${randomUUID()}`;
    const numeric = (randomBytes(4).readUInt32BE(0) % 900_000) + 100_000;
    const oneTimeCode = String(numeric);
    const expiresAt = new Date(now.getTime() + OTP_TTL_MS).toISOString();
    const system = this.#authorityActor(tenantId, "issue-otp");
    const record: StoredOtpChallengeData = {
      challengeId,
      actorId,
      tenantId,
      channelDestinationHint: input.destinationHint.trim().slice(0, 64),
      codeSha256: sha256Hex(`${challengeId}:${oneTimeCode}`),
      expiresAt,
      consumedAt: null,
    };
    await this.runtime.createRecord(system, {
      collection: OTP_COLLECTION,
      id: challengeId,
      data: record,
      processingPurpose: "identity_security",
      ownerActorId: actorId,
      idempotencyKey: `otp.issue:${idempotencyKey}`,
    });
    await this.runtime.appendAudit(system, {
      action: "identity.otp.issued",
      resourceType: OTP_COLLECTION,
      resourceId: challengeId,
      details: { actorId, expiresAt },
    });
    return { challengeId, oneTimeCode, expiresAt };
  }

  async loginWithPasswordlessOtp(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly challengeId: string;
    readonly oneTimeCode: string;
    readonly deviceId: string;
    readonly surface: LoginSurface;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const actorId = assertIdentifier(input.actorId, "actorId");
    const challengeId = assertIdentifier(input.challengeId, "challengeId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const system = this.#authorityActor(tenantId, "verify-otp");
    const envelope = await this.runtime.getRecord<StoredOtpChallengeData>(system, OTP_COLLECTION, challengeId);
    const now = this.runtime.currentTime();
    if (
      envelope.data.actorId !== actorId ||
      envelope.data.consumedAt !== null ||
      Date.parse(envelope.data.expiresAt) <= now.getTime()
    ) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Passwordless OTP challenge is expired or already consumed");
    }
    const candidateSha = sha256Hex(`${challengeId}:${input.oneTimeCode.trim()}`);
    if (!constantTimeHexEqual(candidateSha, envelope.data.codeSha256)) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Passwordless OTP code is invalid");
    }
    await this.runtime.updateRecord(system, {
      collection: OTP_COLLECTION,
      id: challengeId,
      expectedVersion: envelope.version,
      data: { ...envelope.data, consumedAt: now.toISOString() },
      ownerActorId: actorId,
      idempotencyKey: `otp.consume:${idempotencyKey}`,
    });
    return this.#issueSessionFamily({
      tenantId,
      actorId,
      deviceId: assertIdentifier(input.deviceId, "deviceId"),
      surface: input.surface,
      authMethod: "passwordless_otp",
      idempotencyKey,
    });
  }

  async loginWithSsoAssertion(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly issuer: string;
    readonly subject: string;
    readonly assertionExpiresAt: string;
    readonly mfaVerified?: boolean;
    readonly deviceId: string;
    readonly surface: LoginSurface;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const actorId = assertIdentifier(input.actorId, "actorId");
    const principal = await this.#activePrincipal(tenantId, actorId);
    const now = this.runtime.currentTime();
    if (
      principal.ssoIssuer === null ||
      principal.ssoSubject === null ||
      principal.ssoIssuer !== input.issuer.trim() ||
      principal.ssoSubject !== input.subject.trim() ||
      Date.parse(input.assertionExpiresAt) <= now.getTime()
    ) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "SSO assertion binding or expiration verification failed");
    }
    return this.#issueSessionFamily({
      tenantId,
      actorId,
      deviceId: assertIdentifier(input.deviceId, "deviceId"),
      surface: input.surface,
      authMethod: "sso_oidc",
      stepUp: input.mfaVerified === true,
      idempotencyKey: assertIdentifier(input.idempotencyKey, "idempotencyKey", 200),
    });
  }

  async elevateSessionStepUp(input: {
    readonly tenantId: string;
    readonly accessToken: string;
    readonly ttlMs?: number;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const ttlMs = input.ttlMs ?? DEFAULT_STEP_UP_TTL_MS;
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 30_000 || ttlMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("VALIDATION_FAILED", `Step-up TTL must be between 30000 and ${MAX_STEP_UP_TTL_MS} ms`);
    }
    const system = this.#authorityActor(tenantId, "step-up");
    const tokenDigest = sha256Hex(input.accessToken);
    const tokenEntry = await this.#lookupToken(system, tokenDigest);
    if (tokenEntry.tokenKind !== "access" || tokenEntry.familyId === null) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Step-up elevation requires an active interactive access token");
    }
    const familyEnvelope = await this.runtime.getRecord<StoredSessionFamilyData>(
      system,
      SESSION_FAMILIES_COLLECTION,
      tokenEntry.familyId,
    );
    const now = this.runtime.currentTime();
    const family = familyEnvelope.data;
    if (
      family.status !== "active" ||
      family.currentAccessTokenSha256 !== tokenDigest ||
      Date.parse(family.accessExpiresAt) <= now.getTime() ||
      Date.parse(family.familyExpiresAt) <= now.getTime()
    ) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Interactive session is expired or revoked");
    }
    const principal = await this.#activePrincipal(tenantId, family.actorId);
    const newAccessToken = opaqueToken("ltm_at");
    const newRefreshToken = opaqueToken("ltm_rt");
    const newAccessSha = sha256Hex(newAccessToken);
    const newRefreshSha = sha256Hex(newRefreshToken);
    const newSessionId = `sid-${randomUUID()}`;
    const stepUpIssuedAt = now.toISOString();
    const stepUpExpiresAt = new Date(
      Math.min(now.getTime() + ttlMs, Date.parse(family.familyExpiresAt)),
    ).toISOString();
    const accessExpiresAt = new Date(
      Math.min(now.getTime() + ACCESS_TTL_MS, Date.parse(family.familyExpiresAt)),
    ).toISOString();

    await this.runtime.updateRecord(system, {
      collection: SESSION_FAMILIES_COLLECTION,
      id: family.familyId,
      expectedVersion: familyEnvelope.version,
      data: {
        ...family,
        currentSessionId: newSessionId,
        currentAccessTokenSha256: newAccessSha,
        currentRefreshTokenSha256: newRefreshSha,
        rotatedRefreshTokenDigests: [...family.rotatedRefreshTokenDigests, family.currentRefreshTokenSha256],
        accessExpiresAt,
        stepUp: true,
        stepUpIssuedAt,
        stepUpExpiresAt,
      },
      ownerActorId: family.actorId,
      idempotencyKey: `session.stepup:${idempotencyKey}`,
    });
    await this.#indexToken(system, newAccessSha, "access", family.actorId, family.familyId, newSessionId, `idx-at:${idempotencyKey}`);
    await this.#indexToken(system, newRefreshSha, "refresh", family.actorId, family.familyId, newSessionId, `idx-rt:${idempotencyKey}`);
    await this.runtime.appendAudit(system, {
      action: "identity.session.step_up_elevated",
      resourceType: SESSION_FAMILIES_COLLECTION,
      resourceId: family.familyId,
      details: { actorId: family.actorId, sessionId: newSessionId, stepUpExpiresAt },
    });
    return this.#sessionProjection(principal, {
      ...family,
      currentSessionId: newSessionId,
      accessExpiresAt,
      stepUp: true,
      stepUpIssuedAt,
      stepUpExpiresAt,
    }, newAccessToken, newRefreshToken);
  }

  async refreshSession(input: {
    readonly tenantId: string;
    readonly refreshToken: string;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const system = this.#authorityActor(tenantId, "refresh-session");
    const refreshSha = sha256Hex(input.refreshToken);
    const tokenEntry = await this.#lookupToken(system, refreshSha);
    if (tokenEntry.tokenKind !== "refresh" || tokenEntry.familyId === null) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Refresh token is invalid");
    }
    const familyEnvelope = await this.runtime.getRecord<StoredSessionFamilyData>(
      system,
      SESSION_FAMILIES_COLLECTION,
      tokenEntry.familyId,
    );
    const family = familyEnvelope.data;
    const now = this.runtime.currentTime();

    if (family.status !== "active" || family.rotatedRefreshTokenDigests.includes(refreshSha) || family.currentRefreshTokenSha256 !== refreshSha) {
      if (family.status === "active") {
        await this.runtime.updateRecord(system, {
          collection: SESSION_FAMILIES_COLLECTION,
          id: family.familyId,
          expectedVersion: familyEnvelope.version,
          data: {
            ...family,
            status: "revoked",
            revokeReason: "refresh_token_replay_detected",
          },
          ownerActorId: family.actorId,
          idempotencyKey: `session.replay-revoke:${idempotencyKey}`,
        });
        await this.runtime.appendAudit(system, {
          action: "identity.session.replay_revoked",
          resourceType: SESSION_FAMILIES_COLLECTION,
          resourceId: family.familyId,
          details: { actorId: family.actorId, deviceId: family.deviceId },
        });
      }
      throw new DomainError("AUTH_UNAUTHENTICATED", "Refresh token replay or revocation detected; session family revoked");
    }

    if (Date.parse(family.familyExpiresAt) <= now.getTime()) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Session family has expired");
    }
    const principal = await this.#activePrincipal(tenantId, family.actorId);
    const newAccessToken = opaqueToken("ltm_at");
    const newRefreshToken = opaqueToken("ltm_rt");
    const newAccessSha = sha256Hex(newAccessToken);
    const newRefreshSha = sha256Hex(newRefreshToken);
    const newSessionId = `sid-${randomUUID()}`;
    const accessExpiresAt = new Date(
      Math.min(now.getTime() + ACCESS_TTL_MS, Date.parse(family.familyExpiresAt)),
    ).toISOString();
    const stepUpStillFresh =
      family.stepUp &&
      family.stepUpExpiresAt !== null &&
      Date.parse(family.stepUpExpiresAt) > now.getTime();

    const updatedFamily: StoredSessionFamilyData = {
      ...family,
      currentSessionId: newSessionId,
      currentAccessTokenSha256: newAccessSha,
      currentRefreshTokenSha256: newRefreshSha,
      rotatedRefreshTokenDigests: [...family.rotatedRefreshTokenDigests, refreshSha],
      accessExpiresAt,
      stepUp: stepUpStillFresh,
      stepUpIssuedAt: stepUpStillFresh ? family.stepUpIssuedAt : null,
      stepUpExpiresAt: stepUpStillFresh ? family.stepUpExpiresAt : null,
    };
    await this.runtime.updateRecord(system, {
      collection: SESSION_FAMILIES_COLLECTION,
      id: family.familyId,
      expectedVersion: familyEnvelope.version,
      data: updatedFamily,
      ownerActorId: family.actorId,
      idempotencyKey: `session.refresh:${idempotencyKey}`,
    });
    await this.#indexToken(system, newAccessSha, "access", family.actorId, family.familyId, newSessionId, `refresh-at:${idempotencyKey}`);
    await this.#indexToken(system, newRefreshSha, "refresh", family.actorId, family.familyId, newSessionId, `refresh-rt:${idempotencyKey}`);
    await this.runtime.appendAudit(system, {
      action: "identity.session.rotated",
      resourceType: SESSION_FAMILIES_COLLECTION,
      resourceId: family.familyId,
      details: { actorId: family.actorId, sessionId: newSessionId, deviceId: family.deviceId },
    });
    return this.#sessionProjection(principal, updatedFamily, newAccessToken, newRefreshToken);
  }

  async revokeSessionToken(input: {
    readonly tenantId: string;
    readonly token: string;
    readonly reason: string;
    readonly idempotencyKey: string;
  }): Promise<{ readonly revoked: true; readonly familyId: string }> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const reason = input.reason.trim().slice(0, 200) || "user_logout";
    const system = this.#authorityActor(tenantId, "revoke-token");
    const tokenEntry = await this.#lookupToken(system, sha256Hex(input.token));
    if (tokenEntry.familyId === null) {
      throw new DomainError("VALIDATION_FAILED", "Service credentials must be rotated or disabled via service credential lifecycle");
    }
    const familyEnvelope = await this.runtime.getRecord<StoredSessionFamilyData>(
      system,
      SESSION_FAMILIES_COLLECTION,
      tokenEntry.familyId,
    );
    if (familyEnvelope.data.status !== "revoked") {
      await this.runtime.updateRecord(system, {
        collection: SESSION_FAMILIES_COLLECTION,
        id: familyEnvelope.id,
        expectedVersion: familyEnvelope.version,
        data: {
          ...familyEnvelope.data,
          status: "revoked",
          revokeReason: reason,
        },
        ownerActorId: familyEnvelope.data.actorId,
        idempotencyKey: identityWriteKey("session.revoke", idempotencyKey),
      });
      await this.runtime.appendAudit(system, {
        action: "identity.session.revoked",
        resourceType: SESSION_FAMILIES_COLLECTION,
        resourceId: familyEnvelope.id,
        details: { actorId: familyEnvelope.data.actorId, deviceId: familyEnvelope.data.deviceId, reason },
      });
    }
    return { revoked: true, familyId: familyEnvelope.id };
  }

  async revokeDevice(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly deviceId: string;
    readonly reason: string;
    readonly idempotencyKey: string;
  }): Promise<{ readonly revokedFamilyIds: readonly string[] }> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const actorId = assertIdentifier(input.actorId, "actorId");
    const deviceId = assertIdentifier(input.deviceId, "deviceId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const reason = input.reason.trim().slice(0, 200) || "device_revoked";
    const system = this.#authorityActor(tenantId, "revoke-device");
    const revokedFamilyIds: string[] = [];
    let cursor: string | undefined;
    do {
      const page: RecordScanPage<StoredSessionFamilyData> = await this.runtime.scanRecordPage(system, {
        collection: SESSION_FAMILIES_COLLECTION,
        limit: 200,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const envelope of page.records) {
        if (envelope.data.actorId === actorId && envelope.data.deviceId === deviceId && envelope.data.status === "active") {
          await this.runtime.updateRecord(system, {
            collection: SESSION_FAMILIES_COLLECTION,
            id: envelope.id,
            expectedVersion: envelope.version,
            data: {
              ...envelope.data,
              status: "revoked",
              revokeReason: reason,
            },
            ownerActorId: actorId,
            idempotencyKey: identityWriteKey("device.revoke", idempotencyKey, envelope.id),
          });
          revokedFamilyIds.push(envelope.id);
        }
      }
      cursor = page.nextCursor;
    } while (cursor !== undefined);
    await this.runtime.appendAudit(system, {
      action: "identity.device.revoked",
      resourceType: PRINCIPALS_COLLECTION,
      resourceId: actorId,
      details: { deviceId, revokedCount: revokedFamilyIds.length, reason },
    });
    return { revokedFamilyIds: Object.freeze(revokedFamilyIds) };
  }

  async issueServiceCredential(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly keyId: string;
    readonly idempotencyKey: string;
  }): Promise<IssuedServiceCredential> {
    return this.rotateServiceCredential({ ...input, gracePeriodSeconds: 0 });
  }

  async rotateServiceCredential(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly keyId: string;
    readonly gracePeriodSeconds?: number;
    readonly idempotencyKey: string;
  }): Promise<IssuedServiceCredential> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const actorId = assertIdentifier(input.actorId, "actorId");
    const keyId = assertIdentifier(input.keyId, "keyId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const gracePeriodSeconds = input.gracePeriodSeconds ?? 0;
    if (!Number.isSafeInteger(gracePeriodSeconds) || gracePeriodSeconds < 0 || gracePeriodSeconds > 3_600) {
      throw new DomainError("VALIDATION_FAILED", "Service credential gracePeriodSeconds must be 0..3600");
    }
    const system = this.#authorityActor(tenantId, "rotate-service-cred");
    const envelope = await this.runtime.getRecord<StoredPrincipalData>(system, PRINCIPALS_COLLECTION, actorId);
    const principal = envelope.data;
    if (principal.status !== "active" || principal.identityKind !== "service_account" || !principal.roles.includes("service_account")) {
      throw new DomainError("AUTH_FORBIDDEN", "Service credentials can only be issued for active service_account principals");
    }
    const now = this.runtime.currentTime();
    const credentialToken = opaqueToken("ltm_svc");
    const secretSha = sha256Hex(credentialToken);
    const graceExpiresAt =
      gracePeriodSeconds > 0 && principal.serviceSecretSha256 !== null
        ? new Date(now.getTime() + gracePeriodSeconds * 1_000).toISOString()
        : null;

    await this.runtime.updateRecord(system, {
      collection: PRINCIPALS_COLLECTION,
      id: actorId,
      expectedVersion: envelope.version,
      data: {
        ...principal,
        serviceKeyId: keyId,
        serviceSecretSha256: secretSha,
        previousServiceSecretSha256: graceExpiresAt === null ? null : principal.serviceSecretSha256,
        previousSecretGraceExpiresAt: graceExpiresAt,
      },
      ownerActorId: actorId,
      idempotencyKey: `svc.rotate:${idempotencyKey}`,
    });
    await this.#indexToken(system, secretSha, "service", actorId, null, null, `svc-idx:${idempotencyKey}`);
    await this.runtime.appendAudit(system, {
      action: "identity.service_credential.rotated",
      resourceType: PRINCIPALS_COLLECTION,
      resourceId: actorId,
      details: { keyId, gracePeriodSeconds },
    });
    return { actorId, tenantId, keyId, credentialToken, issuedAt: now.toISOString() };
  }

  async verifyAccessToken(input: {
    readonly tenantId: string;
    readonly accessToken: string;
    readonly purpose: string;
    readonly surface?: LoginSurface;
    readonly requestId: string;
  }): Promise<ActorContext> {
    const tenantId = assertIdentifier(input.tenantId, "tenantId");
    const purpose = input.purpose.trim();
    if (purpose.length === 0) {
      throw new DomainError("PURPOSE_REQUIRED", "A data-use purpose is required");
    }
    const system = this.#authorityActor(tenantId, "verify-token");
    const tokenSha = sha256Hex(input.accessToken);
    const tokenEntry = await this.#lookupToken(system, tokenSha);
    const now = this.runtime.currentTime();
    const principal = await this.#activePrincipal(tenantId, tokenEntry.actorId);

    if (!principal.allowedPurposes.includes("*") && !principal.allowedPurposes.includes(purpose)) {
      throw new DomainError("AUTH_FORBIDDEN", "Principal is not authorized for the requested purpose");
    }

    if (tokenEntry.tokenKind === "service") {
      const currentValid =
        principal.serviceSecretSha256 !== null && constantTimeHexEqual(tokenSha, principal.serviceSecretSha256);
      const graceValid =
        principal.previousServiceSecretSha256 !== null &&
        principal.previousSecretGraceExpiresAt !== null &&
        Date.parse(principal.previousSecretGraceExpiresAt) > now.getTime() &&
        constantTimeHexEqual(tokenSha, principal.previousServiceSecretSha256);
      if (!currentValid && !graceValid) {
        throw new DomainError("AUTH_UNAUTHENTICATED", "Rotated or revoked service credential cannot be replayed");
      }
      const serviceContext: ActorContext = {
        actorId: principal.actorId,
        tenantId: principal.tenantId,
        roles: [...principal.roles],
        identityKind: "service_account",
        ...(principal.permissions.length === 0 ? {} : { permissions: [...principal.permissions] }),
        purpose,
        requestId: input.requestId,
      };
      if (input.surface === "consumer_ui") {
        assertConsumerUiAccessAllowed(serviceContext);
      }
      validateContext(serviceContext);
      return serviceContext;
    }

    if (tokenEntry.tokenKind !== "access" || tokenEntry.familyId === null) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Bearer token is not an access token");
    }
    const familyEnvelope = await this.runtime.getRecord<StoredSessionFamilyData>(
      system,
      SESSION_FAMILIES_COLLECTION,
      tokenEntry.familyId,
    );
    const family = familyEnvelope.data;
    if (
      family.status !== "active" ||
      !constantTimeHexEqual(tokenSha, family.currentAccessTokenSha256) ||
      Date.parse(family.accessExpiresAt) <= now.getTime() ||
      Date.parse(family.familyExpiresAt) <= now.getTime()
    ) {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Access token is expired, rotated, or revoked");
    }
    const stepUpActive =
      family.stepUp &&
      family.stepUpExpiresAt !== null &&
      Date.parse(family.stepUpExpiresAt) > now.getTime();

    const context: ActorContext = {
      actorId: principal.actorId,
      tenantId: principal.tenantId,
      roles: [...principal.roles],
      identityKind: principal.identityKind,
      ...(principal.permissions.length === 0 ? {} : { permissions: [...principal.permissions] }),
      ...(principal.partnerId === null ? {} : { partnerId: principal.partnerId }),
      ...(principal.guardianVerified ? { guardianVerified: true } : {}),
      sessionId: family.currentSessionId,
      deviceId: family.deviceId,
      ...(stepUpActive
        ? {
            stepUp: true,
            ...(family.stepUpIssuedAt === null ? {} : { stepUpIssuedAt: family.stepUpIssuedAt }),
            stepUpExpiresAt: family.stepUpExpiresAt!,
          }
        : {}),
      purpose,
      requestId: input.requestId,
    };
    if ((input.surface ?? family.surface) === "consumer_ui") {
      assertConsumerUiAccessAllowed(context);
    }
    validateContext(context);
    return context;
  }

  async proposePrivilegedOperation(input: {
    readonly proposer: ActorContext;
    readonly operation: PrivilegedAdminOperation;
    readonly targetResourceId: string;
    readonly reason: string;
    readonly ticketId: string;
    readonly idempotencyKey: string;
  }): Promise<PrivilegedApprovalProjection> {
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const now = this.runtime.currentTime();
    // Pre-validate proposer against policy using a synthetic distinct second-approver probe
    const syntheticApprover: ActorContext = {
      ...input.proposer,
      actorId: `__second_approver_probe_${input.proposer.actorId}`,
    };
    const validated = validatePrivilegedAdminApproval({
      operation: input.operation,
      proposer: input.proposer,
      approver: syntheticApprover,
      resourceTenantId: input.proposer.tenantId,
      targetResourceId: input.targetResourceId,
      reason: input.reason,
      ticketId: input.ticketId,
      now,
    });

    const system = this.#authorityActor(input.proposer.tenantId, "propose-priv");
    const approvalId = `priv-${sha256Hex(`${input.proposer.tenantId}:${input.operation}:${idempotencyKey}`).slice(0, 24)}`;
    const record: StoredPrivilegedApprovalData = {
      approvalId,
      operation: validated.operation,
      tenantId: validated.tenantId,
      targetResourceId: validated.targetResourceId,
      reason: validated.reason,
      ticketId: validated.ticketId,
      proposerActorId: input.proposer.actorId,
      proposerRoles: [...input.proposer.roles],
      proposerPurpose: input.proposer.purpose,
      proposerStepUpIssuedAt: input.proposer.stepUpIssuedAt ?? null,
      proposerStepUpExpiresAt: input.proposer.stepUpExpiresAt ?? null,
      proposedAt: now.toISOString(),
      approverActorId: null,
      approvedAt: null,
      status: "pending_second_approver",
    };
    await this.runtime.createRecord(system, {
      collection: PRIVILEGED_APPROVALS_COLLECTION,
      id: approvalId,
      data: record,
      processingPurpose: "identity_security",
      ownerActorId: input.proposer.actorId,
      idempotencyKey: `priv.propose:${idempotencyKey}`,
    });
    await this.runtime.appendAudit(system, {
      action: "identity.privileged_operation.proposed",
      resourceType: PRIVILEGED_APPROVALS_COLLECTION,
      resourceId: approvalId,
      details: {
        operation: record.operation,
        targetResourceId: record.targetResourceId,
        proposerActorId: record.proposerActorId,
        ticketId: record.ticketId,
      },
    });
    return {
      approvalId,
      operation: record.operation,
      tenantId: record.tenantId,
      targetResourceId: record.targetResourceId,
      reason: record.reason,
      ticketId: record.ticketId,
      proposerActorId: record.proposerActorId,
      approverActorId: null,
      status: "pending_second_approver",
    };
  }

  async approvePrivilegedOperation(input: {
    readonly approver: ActorContext;
    readonly approvalId: string;
    readonly idempotencyKey: string;
  }): Promise<PrivilegedApprovalProjection> {
    const approvalId = assertIdentifier(input.approvalId, "approvalId");
    const idempotencyKey = assertIdentifier(input.idempotencyKey, "idempotencyKey", 200);
    const system = this.#authorityActor(input.approver.tenantId, "approve-priv");
    const envelope = await this.runtime.getRecord<StoredPrivilegedApprovalData>(
      system,
      PRIVILEGED_APPROVALS_COLLECTION,
      approvalId,
    );
    const stored = envelope.data;
    if (stored.status !== "pending_second_approver") {
      throw new DomainError("VERSION_CONFLICT", "Privileged operation proposal has already been finalized");
    }
    const now = this.runtime.currentTime();
    const reconstructedProposer: ActorContext = {
      actorId: stored.proposerActorId,
      tenantId: stored.tenantId,
      roles: [...stored.proposerRoles],
      purpose: stored.proposerPurpose,
      requestId: `proposer-${approvalId}`,
      stepUp: true,
    };
    validatePrivilegedAdminApproval({
      operation: stored.operation,
      proposer: reconstructedProposer,
      approver: input.approver,
      resourceTenantId: stored.tenantId,
      targetResourceId: stored.targetResourceId,
      reason: stored.reason,
      ticketId: stored.ticketId,
      now,
    });

    const updated: StoredPrivilegedApprovalData = {
      ...stored,
      approverActorId: input.approver.actorId,
      approvedAt: now.toISOString(),
      status: "approved_executed",
    };
    await this.runtime.updateRecord(system, {
      collection: PRIVILEGED_APPROVALS_COLLECTION,
      id: approvalId,
      expectedVersion: envelope.version,
      data: updated,
      ownerActorId: stored.proposerActorId,
      idempotencyKey: `priv.approve:${idempotencyKey}`,
    });
    await this.runtime.appendAudit(system, {
      action: "identity.privileged_operation.approved",
      resourceType: PRIVILEGED_APPROVALS_COLLECTION,
      resourceId: approvalId,
      details: {
        operation: updated.operation,
        targetResourceId: updated.targetResourceId,
        proposerActorId: updated.proposerActorId,
        approverActorId: updated.approverActorId,
        ticketId: updated.ticketId,
      },
    });
    return {
      approvalId,
      operation: updated.operation,
      tenantId: updated.tenantId,
      targetResourceId: updated.targetResourceId,
      reason: updated.reason,
      ticketId: updated.ticketId,
      proposerActorId: updated.proposerActorId,
      approverActorId: updated.approverActorId,
      status: "approved_executed",
    };
  }

  async #activePrincipal(tenantId: string, actorId: string): Promise<StoredPrincipalData> {
    const system = this.#authorityActor(tenantId, "load-principal");
    let envelope;
    try {
      envelope = await this.runtime.getRecord<StoredPrincipalData>(system, PRINCIPALS_COLLECTION, actorId);
    } catch (error) {
      if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") {
        throw new DomainError("AUTH_UNAUTHENTICATED", "Principal does not exist in tenant");
      }
      throw error;
    }
    if (envelope.data.status !== "active") {
      throw new DomainError("AUTH_UNAUTHENTICATED", "Principal is disabled or retired");
    }
    return envelope.data;
  }

  async #issueSessionFamily(input: {
    readonly tenantId: string;
    readonly actorId: string;
    readonly deviceId: string;
    readonly surface: LoginSurface;
    readonly authMethod: string;
    readonly stepUp?: boolean;
    readonly idempotencyKey: string;
  }): Promise<IssuedInteractiveSession> {
    const principal = await this.#activePrincipal(input.tenantId, input.actorId);
    const probeContext: ActorContext = {
      actorId: principal.actorId,
      tenantId: principal.tenantId,
      roles: [...principal.roles],
      identityKind: principal.identityKind,
      ...(principal.partnerId === null ? {} : { partnerId: principal.partnerId }),
      purpose: principal.allowedPurposes[0] === "*" ? "age_transformation" : principal.allowedPurposes[0]!,
      requestId: `login-${input.idempotencyKey}`,
    };
    if (input.surface === "consumer_ui") {
      assertConsumerUiAccessAllowed(probeContext);
    }
    const now = this.runtime.currentTime();
    const familyId = `fam-${randomUUID()}`;
    const sessionId = `sid-${randomUUID()}`;
    const accessToken = opaqueToken("ltm_at");
    const refreshToken = opaqueToken("ltm_rt");
    const accessSha = sha256Hex(accessToken);
    const refreshSha = sha256Hex(refreshToken);
    const accessExpiresAt = new Date(now.getTime() + ACCESS_TTL_MS).toISOString();
    const familyExpiresAt = new Date(now.getTime() + FAMILY_TTL_MS).toISOString();
    const stepUp = input.stepUp === true;
    const stepUpIssuedAt = stepUp ? now.toISOString() : null;
    const stepUpExpiresAt = stepUp ? new Date(now.getTime() + DEFAULT_STEP_UP_TTL_MS).toISOString() : null;

    const system = this.#authorityActor(input.tenantId, "issue-session");
    const family: StoredSessionFamilyData = {
      familyId,
      actorId: principal.actorId,
      tenantId: principal.tenantId,
      deviceId: input.deviceId,
      surface: input.surface,
      currentSessionId: sessionId,
      currentAccessTokenSha256: accessSha,
      currentRefreshTokenSha256: refreshSha,
      rotatedRefreshTokenDigests: [],
      accessExpiresAt,
      familyExpiresAt,
      stepUp,
      stepUpIssuedAt,
      stepUpExpiresAt,
      status: "active",
      revokeReason: null,
    };
    await this.runtime.createRecord(system, {
      collection: SESSION_FAMILIES_COLLECTION,
      id: familyId,
      data: family,
      processingPurpose: "identity_security",
      ownerActorId: principal.actorId,
      idempotencyKey: identityWriteKey("session.create", input.idempotencyKey),
    });
    await this.#indexToken(system, accessSha, "access", principal.actorId, familyId, sessionId, identityWriteKey("init-at", input.idempotencyKey));
    await this.#indexToken(system, refreshSha, "refresh", principal.actorId, familyId, sessionId, identityWriteKey("init-rt", input.idempotencyKey));
    await this.runtime.appendAudit(system, {
      action: "identity.session.created",
      resourceType: SESSION_FAMILIES_COLLECTION,
      resourceId: familyId,
      details: {
        actorId: principal.actorId,
        identityKind: principal.identityKind,
        deviceId: input.deviceId,
        surface: input.surface,
        authMethod: input.authMethod,
      },
    });
    return this.#sessionProjection(principal, family, accessToken, refreshToken);
  }

  async #indexToken(
    system: ActorContext,
    tokenSha256: string,
    tokenKind: "access" | "refresh" | "service",
    actorId: string,
    familyId: string | null,
    sessionId: string | null,
    idempotencyKey: string,
  ): Promise<void> {
    const entry: StoredTokenIndexData = {
      tokenSha256,
      tokenKind,
      actorId,
      familyId,
      sessionId,
    };
    await this.runtime.createRecord(system, {
      collection: TOKEN_INDEX_COLLECTION,
      id: tokenSha256,
      data: entry,
      processingPurpose: "identity_security",
      ownerActorId: actorId,
      idempotencyKey: identityWriteKey("token.index", idempotencyKey),
    });
  }

  async #lookupToken(system: ActorContext, tokenSha256: string): Promise<StoredTokenIndexData> {
    try {
      const envelope = await this.runtime.getRecord<StoredTokenIndexData>(system, TOKEN_INDEX_COLLECTION, tokenSha256);
      return envelope.data;
    } catch (error) {
      if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") {
        throw new DomainError("AUTH_UNAUTHENTICATED", "Bearer token is unrecognized");
      }
      throw error;
    }
  }

  #sessionProjection(
    principal: StoredPrincipalData,
    family: StoredSessionFamilyData,
    accessToken: string,
    refreshToken: string,
  ): IssuedInteractiveSession {
    return Object.freeze({
      familyId: family.familyId,
      sessionId: family.currentSessionId,
      actorId: principal.actorId,
      tenantId: principal.tenantId,
      identityKind: principal.identityKind,
      roles: Object.freeze([...principal.roles]),
      ...(principal.partnerId === null ? {} : { partnerId: principal.partnerId }),
      deviceId: family.deviceId,
      surface: family.surface,
      accessToken,
      refreshToken,
      accessExpiresAt: family.accessExpiresAt,
      familyExpiresAt: family.familyExpiresAt,
      stepUp: family.stepUp,
      ...(family.stepUpExpiresAt === null ? {} : { stepUpExpiresAt: family.stepUpExpiresAt }),
    });
  }
}
