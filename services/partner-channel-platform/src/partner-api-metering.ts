import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { PartnerError, digest, sha256, stableJson, strictUtc } from "./common.js";
import type { PartnerSettlementRepository, PartnerSettlementState } from "./repository.js";

export const PARTNER_API_SURFACES = Object.freeze(["customer_session", "consent", "upload", "generation", "order", "delivery", "deletion"] as const);
export type PartnerApiSurface = (typeof PARTNER_API_SURFACES)[number];
export const CURRENT_PARTNER_API_VERSION = "2026-08-28";
export const PARTNER_HMAC_CLOCK_SKEW_MS = 300_000;
export const PARTNER_RATE_LIMIT_PER_MINUTE = 100;
export const PARTNER_MIN_DEPRECATION_DAYS = 180;

export interface CanonicalPartnerSignInput {
  readonly apiVersion: string;
  readonly clientId: string;
  readonly tenantId: string;
  readonly subjectType: "human" | "service_account";
  readonly sandbox: boolean;
  readonly method: string;
  readonly path: string;
  readonly occurredAt: string;
  readonly nonce: string;
  readonly idempotencyKey: string;
  readonly bodySha256: string;
}

export function buildCanonicalPartnerRequestString(input: CanonicalPartnerSignInput): string {
  return [
    "ltm-partner-hmac-v1",
    input.apiVersion,
    input.clientId,
    input.tenantId,
    input.subjectType,
    input.sandbox ? "sandbox" : "production",
    input.method.toUpperCase(),
    input.path,
    input.occurredAt,
    input.nonce,
    input.idempotencyKey,
    input.bodySha256,
  ].join("\n");
}

export function signCanonicalPartnerRequestHmac(signingSecret: string, input: CanonicalPartnerSignInput): string {
  if (signingSecret.trim().length < 24) {
    throw new PartnerError("VALIDATION", "partner signing secret is invalid");
  }
  return createHmac("sha256", signingSecret)
    .update(buildCanonicalPartnerRequestString(input), "utf8")
    .digest("hex");
}

export function buildCanonicalPartnerWebhookString(input: {
  readonly eventId: string;
  readonly timestamp: string;
  readonly deliveryNonce: string;
  readonly rawBodySha256: string;
}): string {
  return [
    "ltm-partner-webhook-v1",
    input.eventId,
    input.timestamp,
    input.deliveryNonce,
    input.rawBodySha256,
  ].join("\n");
}

export function signCanonicalPartnerWebhookHmac(
  webhookSecret: string,
  input: {
    readonly eventId: string;
    readonly timestamp: string;
    readonly deliveryNonce: string;
    readonly rawBodySha256: string;
  },
): string {
  if (webhookSecret.trim().length < 24) {
    throw new PartnerError("VALIDATION", "webhook signing secret is invalid");
  }
  const mac = createHmac("sha256", webhookSecret)
    .update(buildCanonicalPartnerWebhookString(input), "utf8")
    .digest("hex");
  return `v1=${mac}`;
}

export function verifyCanonicalPartnerWebhookHmac(input: {
  readonly webhookSecret: string;
  readonly eventId: string;
  readonly timestamp: string;
  readonly deliveryNonce: string;
  readonly rawBody: string;
  readonly signatureHeader: string;
  readonly now: Date;
  readonly seenReplayKeys?: Set<string>;
  readonly maxSkewMs?: number;
}): boolean {
  if (!strictUtc(input.timestamp)) return false;
  const maxSkew = input.maxSkewMs ?? PARTNER_HMAC_CLOCK_SKEW_MS;
  if (Math.abs(Date.parse(input.timestamp) - input.now.getTime()) > maxSkew) {
    return false;
  }
  const rawBodySha256 = sha256(input.rawBody);
  const expected = signCanonicalPartnerWebhookHmac(input.webhookSecret, {
    eventId: input.eventId,
    timestamp: input.timestamp,
    deliveryNonce: input.deliveryNonce,
    rawBodySha256,
  });
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(input.signatureHeader, "utf8");
  if (a.byteLength !== b.byteLength || !timingSafeEqual(a, b)) {
    return false;
  }
  const replayKey = `${input.eventId}:${input.deliveryNonce}`;
  if (input.seenReplayKeys !== undefined) {
    if (input.seenReplayKeys.has(replayKey)) return false;
    input.seenReplayKeys.add(replayKey);
  }
  return true;
}

export interface DurablePartnerApiClientRecord {
  readonly clientId: string;
  readonly tenantId: string;
  readonly partnerId: string;
  readonly subjectType: "human" | "service_account";
  readonly scopes: readonly string[];
  readonly sandboxOnly: boolean;
  readonly revoked: boolean;
  readonly keyVersion: number;
  readonly secretSaltHex: string;
  readonly secretVerifierSha256: string;
  readonly contractSupportUntil?: string;
  readonly createdAt: string;
  readonly rotatedAt?: string;
}

export interface DurablePartnerConsentRef {
  readonly consentReferenceId: string;
  readonly tenantId: string;
  readonly partnerId: string;
  readonly participantId: string;
  readonly purpose: string;
  readonly coreConsentId: string;
  readonly verifiedAt: string;
  readonly sandbox: boolean;
}

export interface DurablePartnerResourceRecord {
  readonly id: string;
  readonly surface: PartnerApiSurface;
  readonly tenantId: string;
  readonly partnerId: string;
  readonly sandbox: boolean;
  readonly consentReferenceId?: string;
  readonly externalReference?: string;
  readonly status: string;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly traceId: string;
  readonly createdAt: string;
}

export interface DurablePartnerWebhookEndpoint {
  readonly endpointId: string;
  readonly tenantId: string;
  readonly partnerId: string;
  readonly targetUrl: string;
  readonly subscribedEvents: readonly string[];
  readonly active: boolean;
  readonly secretVersion: number;
  readonly secretSaltHex: string;
  readonly secretVerifierSha256: string;
  readonly createdAt: string;
}

export interface DurablePartnerWebhookEvent {
  readonly eventId: string;
  readonly endpointId: string;
  readonly tenantId: string;
  readonly partnerId: string;
  readonly eventType: string;
  readonly occurredAt: string;
  readonly payload: Readonly<Record<string, string | number | boolean>>;
  readonly payloadSha256: string;
  readonly attempt: number;
  readonly nextAttemptAt: string;
  readonly state: "pending" | "delivered" | "dead_letter";
  readonly lastHttpStatus?: number;
  readonly lastError?: string;
  readonly receiptSha256?: string;
  readonly replayCount: number;
}

export interface PartnerSsoGroupBinding {
  readonly roles: readonly string[];
  readonly orgNodeId: string;
}

export interface PartnerSsoConfiguration {
  readonly tenantId: string;
  readonly partnerId: string;
  readonly protocol: "OIDC" | "SAML2";
  readonly issuer: string;
  readonly groupBindings: Readonly<Record<string, PartnerSsoGroupBinding>>;
  readonly updatedAt: string;
}

export interface PartnerApiDeprecationNotice {
  readonly apiVersion: string;
  readonly tenantId?: string;
  readonly deprecatedAt: string;
  readonly sunsetAt: string;
  readonly replacementVersion: string;
  readonly changelogEntry: string;
  readonly announcedBy: string;
}

export interface PartnerDeveloperIdempotencyEntry {
  readonly requestSha256: string;
  readonly response: Readonly<Record<string, unknown>>;
  readonly recordedAt: string;
}

export interface PartnerDeveloperPlatformDurableState {
  readonly schemaVersion: 1;
  ownerTenantId?: string;
  readonly clients: Record<string, DurablePartnerApiClientRecord>;
  readonly usedNonces: Record<string, string>;
  readonly rateWindows: Record<string, readonly number[]>;
  readonly idempotencyLedger: Record<string, PartnerDeveloperIdempotencyEntry>;
  readonly consentReferences: Record<string, DurablePartnerConsentRef>;
  readonly customerSessions: Record<string, DurablePartnerResourceRecord>;
  readonly uploads: Record<string, DurablePartnerResourceRecord>;
  readonly generations: Record<string, DurablePartnerResourceRecord>;
  readonly orders: Record<string, DurablePartnerResourceRecord>;
  readonly orderExternalRefs: Record<string, string>;
  readonly deliveries: Record<string, DurablePartnerResourceRecord>;
  readonly deletions: Record<string, DurablePartnerResourceRecord>;
  readonly webhookEndpoints: Record<string, DurablePartnerWebhookEndpoint>;
  readonly webhookEvents: Record<string, DurablePartnerWebhookEvent>;
  ssoConfig?: PartnerSsoConfiguration;
  readonly deprecations: Record<string, PartnerApiDeprecationNotice>;
}

export function emptyPartnerDeveloperPlatformState(): PartnerDeveloperPlatformDurableState {
  return {
    schemaVersion: 1,
    clients: {},
    usedNonces: {},
    rateWindows: {},
    idempotencyLedger: {},
    consentReferences: {},
    customerSessions: {},
    uploads: {},
    generations: {},
    orders: {},
    orderExternalRefs: {},
    deliveries: {},
    deletions: {},
    webhookEndpoints: {},
    webhookEvents: {},
    deprecations: {},
  };
}

export function canonicalPartnerJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalPartnerJson(item)).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalPartnerJson(item)}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

export function isLoopbackOrPrivateWebhookHost(rawHost: string): boolean {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host === "::1" || host === "0:0:0:0:0:0:0:1" || host === "::") {
    return true;
  }
  if (host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd")) {
    return true;
  }
  const mappedIpv4 = host.startsWith("::ffff:") ? host.slice(7) : host;
  const parts = mappedIpv4.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    const a = Number(parts[0]);
    const b = Number(parts[1]);
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

const CONTROLLED_PARTNER_SSO_ROLES = new Set([
  "partner_admin",
  "partner_employee",
  "studio_operator",
  "store_operator",
  "partner_webhook_replay",
  "partner_support_viewer",
]);

const FORBIDDEN_WEBHOOK_PHOTO_KEY_RE =
  /(?:raw[_-]?photo|original[_-]?image|image[_-]?bytes|photo[_-]?bytes|photo[_-]?base64|image[_-]?base64|pixel[_-]?data|jpeg[_-]?bytes|png[_-]?bytes|media[_-]?blob)/iu;

function assertPhotoFreeWebhookPayload(payload: Readonly<Record<string, unknown>>): Readonly<Record<string, string | number | boolean>> {
  const keys = Object.keys(payload);
  if (keys.length === 0 || keys.length > 24) {
    throw new PartnerError("VALIDATION", "webhook payload must contain 1..24 identifier fields");
  }
  const clean: Record<string, string | number | boolean> = {};
  for (const key of keys) {
    if (FORBIDDEN_WEBHOOK_PHOTO_KEY_RE.test(key)) {
      throw new PartnerError("VALIDATION", `WEBHOOK_RAW_MEDIA_FORBIDDEN: field '${key}' is prohibited; webhook payloads must only carry identifiers`);
    }
    const val = payload[key];
    if (typeof val !== "string" && typeof val !== "number" && typeof val !== "boolean") {
      throw new PartnerError("VALIDATION", `webhook payload field '${key}' must be a scalar identifier, number, or boolean`);
    }
    if (typeof val === "string") {
      if (val.length > 512 || /^data:image\//iu.test(val) || /base64,/iu.test(val)) {
        throw new PartnerError("VALIDATION", `WEBHOOK_RAW_MEDIA_FORBIDDEN: field '${key}' contains embedded media or oversized content`);
      }
    }
    clean[key] = val;
  }
  return Object.freeze(clean);
}

function assertClientDidNotSelfClaimConsent(payload: Readonly<Record<string, unknown>>): void {
  for (const forbidden of ["consentGranted", "consentVerified", "hasParticipantConsent", "bypassConsent", "clientDeclaredConsent"]) {
    if (forbidden in payload) {
      throw new PartnerError(
        "AUTHORIZATION",
        `UNVERIFIED_CLIENT_CONSENT_ASSERTION_FORBIDDEN: '${forbidden}' is rejected; supply a verifiable consentReferenceId`,
      );
    }
  }
}

export interface WebhookHttpDispatcherResult {
  readonly statusCode: number;
  readonly receiptSha256?: string;
}

export class PartnerDeveloperPlatformService {
  readonly #repository: PartnerSettlementRepository;
  readonly #now: () => Date;
  readonly #pepper: string;

  constructor(options: {
    readonly repository: PartnerSettlementRepository;
    readonly credentialPepper: string;
    readonly now?: () => Date;
  }) {
    if (typeof options.credentialPepper !== "string" || options.credentialPepper.trim().length < 24) {
      throw new PartnerError(
        "DEPENDENCY",
        "CREDENTIAL_PEPPER_UNCONFIGURED: partnerCredentialPepper (>= 24 chars) is required for HMAC secret derivation",
      );
    }
    this.#repository = options.repository;
    this.#pepper = options.credentialPepper;
    this.#now = options.now ?? (() => new Date());
  }

  #deriveClientSecret(tenantId: string, clientId: string, keyVersion: number, saltHex: string): string {
    const mac = createHmac("sha256", this.#pepper)
      .update(`b33-partner-client:${tenantId}:${clientId}:v${keyVersion}:${saltHex}`, "utf8")
      .digest("hex");
    return `ltm_psec_${mac}`;
  }

  #deriveWebhookSecret(tenantId: string, endpointId: string, secretVersion: number, saltHex: string): string {
    const mac = createHmac("sha256", this.#pepper)
      .update(`b33-partner-webhook:${tenantId}:${endpointId}:v${secretVersion}:${saltHex}`, "utf8")
      .digest("hex");
    return `ltm_whsec_${mac}`;
  }

  #assertTenantOwnsPartnerRow(state: Readonly<PartnerSettlementState>, tenantId: string | undefined): void {
    if (tenantId === undefined) return;
    if (state.tenancyControlPlane !== undefined && state.tenancyControlPlane.tenantId !== tenantId) {
      throw new PartnerError(
        "AUTHORIZATION",
        "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: settlement row belongs to another tenant's tenancyControlPlane",
      );
    }
    if (state.onboardingControlPlane !== undefined) {
      if (state.onboardingControlPlane.tenantId !== tenantId) {
        throw new PartnerError(
          "AUTHORIZATION",
          "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: settlement row belongs to another tenant's onboardingControlPlane",
        );
      }
      for (const rec of state.onboardingControlPlane.records) {
        if (rec.application.tenantId !== undefined && rec.application.tenantId !== tenantId) {
          throw new PartnerError(
            "AUTHORIZATION",
            "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: onboarding application belongs to another tenant",
          );
        }
      }
    }
    const cp = state.developerPlatformControlPlane;
    if (cp !== undefined) {
      if (cp.ownerTenantId !== undefined && cp.ownerTenantId !== tenantId) {
        throw new PartnerError(
          "AUTHORIZATION",
          "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partner developer state is owned by another tenant",
        );
      }
      for (const client of Object.values(cp.clients)) {
        if (client.tenantId !== tenantId) {
          throw new PartnerError("AUTHORIZATION", "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partner client belongs to another tenant");
        }
      }
      for (const ep of Object.values(cp.webhookEndpoints)) {
        if (ep.tenantId !== tenantId) {
          throw new PartnerError("AUTHORIZATION", "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partner webhook belongs to another tenant");
        }
      }
      if (cp.ssoConfig !== undefined && cp.ssoConfig.tenantId !== tenantId) {
        throw new PartnerError("AUTHORIZATION", "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: partner SSO belongs to another tenant");
      }
      for (const dep of Object.values(cp.deprecations)) {
        if (dep.tenantId !== undefined && dep.tenantId !== tenantId) {
          throw new PartnerError("AUTHORIZATION", "CROSS_TENANT_PARTNER_ACCESS_FORBIDDEN: deprecation notice belongs to another tenant");
        }
      }
    }
  }

  #ensureState(state: PartnerSettlementState, tenantId?: string): PartnerDeveloperPlatformDurableState {
    this.#assertTenantOwnsPartnerRow(state, tenantId);
    if (state.developerPlatformControlPlane === undefined) {
      state.developerPlatformControlPlane = emptyPartnerDeveloperPlatformState();
    }
    if (tenantId !== undefined && state.developerPlatformControlPlane.ownerTenantId === undefined) {
      state.developerPlatformControlPlane.ownerTenantId = tenantId;
    }
    return state.developerPlatformControlPlane;
  }

  async registerApiClient(input: {
    readonly partnerId: string;
    readonly tenantId: string;
    readonly clientId: string;
    readonly subjectType: "human" | "service_account";
    readonly scopes: readonly string[];
    readonly sandboxOnly: boolean;
    readonly contractSupportUntil?: string;
    readonly idempotencyKey: string;
  }): Promise<{
    readonly client: Omit<DurablePartnerApiClientRecord, "secretSaltHex" | "secretVerifierSha256">;
    readonly clientSecret?: string;
    readonly replayed: boolean;
  }> {
    if (input.clientId.trim() === "" || input.tenantId.trim() === "" || input.partnerId.trim() === "") {
      throw new PartnerError("VALIDATION", "clientId, tenantId, and partnerId are required");
    }
    if (input.scopes.length === 0 || new Set(input.scopes).size !== input.scopes.length) {
      throw new PartnerError("VALIDATION", "scopes must be non-empty and unique");
    }
    if (input.contractSupportUntil !== undefined && !strictUtc(input.contractSupportUntil)) {
      throw new PartnerError("VALIDATION", "contractSupportUntil must be canonical UTC");
    }
    if (input.idempotencyKey.trim().length < 8) {
      throw new PartnerError("VALIDATION", "idempotencyKey must be at least 8 characters");
    }

    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state, input.tenantId);
      const idemKey = `register-client:${input.tenantId}:${input.idempotencyKey}`;
      const { idempotencyKey: _ignored, ...payloadForHash } = input;
      const reqSha = sha256(canonicalPartnerJson(payloadForHash));
      const prior = cp.idempotencyLedger[idemKey];
      if (prior !== undefined) {
        if (prior.requestSha256 !== reqSha) {
          throw new PartnerError("CONFLICT", "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: client registration idempotency key reused");
        }
        return {
          client: prior.response.client as Omit<DurablePartnerApiClientRecord, "secretSaltHex" | "secretVerifierSha256">,
          replayed: true,
        };
      }
      if (cp.clients[input.clientId] !== undefined) {
        throw new PartnerError("CONFLICT", `Partner API client '${input.clientId}' already exists`);
      }

      const saltHex = randomBytes(32).toString("hex");
      const keyVersion = 1;
      const clientSecret = this.#deriveClientSecret(input.tenantId, input.clientId, keyVersion, saltHex);
      const secretVerifierSha256 = sha256(`${this.#pepper}:verifier:${clientSecret}`);
      const createdAt = this.#now().toISOString();

      const record: DurablePartnerApiClientRecord = Object.freeze({
        clientId: input.clientId,
        tenantId: input.tenantId,
        partnerId: input.partnerId,
        subjectType: input.subjectType,
        scopes: Object.freeze([...input.scopes]),
        sandboxOnly: input.sandboxOnly,
        revoked: false,
        keyVersion,
        secretSaltHex: saltHex,
        secretVerifierSha256,
        ...(input.contractSupportUntil !== undefined ? { contractSupportUntil: input.contractSupportUntil } : {}),
        createdAt,
      });
      cp.clients[input.clientId] = record;

      const publicProjection: Omit<DurablePartnerApiClientRecord, "secretSaltHex" | "secretVerifierSha256"> = Object.freeze({
        clientId: record.clientId,
        tenantId: record.tenantId,
        partnerId: record.partnerId,
        subjectType: record.subjectType,
        scopes: record.scopes,
        sandboxOnly: record.sandboxOnly,
        revoked: record.revoked,
        keyVersion: record.keyVersion,
        ...(record.contractSupportUntil !== undefined ? { contractSupportUntil: record.contractSupportUntil } : {}),
        createdAt: record.createdAt,
      });

      // Secret-free idempotency ledger: NEVER persist clientSecret!
      cp.idempotencyLedger[idemKey] = Object.freeze({
        requestSha256: reqSha,
        response: Object.freeze({ client: publicProjection }),
        recordedAt: createdAt,
      });

      return {
        client: publicProjection,
        clientSecret,
        replayed: false,
      };
    });
  }

  async executeSignedSurfaceOperation(input: {
    readonly partnerId: string;
    readonly apiVersion: string;
    readonly surface: PartnerApiSurface;
    readonly request: PartnerApiRequest;
    readonly payload: Readonly<Record<string, unknown>>;
    readonly rawBody?: string;
    readonly verifyExternalConsentReference?: (ref: {
      readonly participantId: string;
      readonly coreConsentId: string;
      readonly purpose: string;
    }) => Promise<boolean>;
  }): Promise<{
    readonly status: number;
    readonly replayed: boolean;
    readonly traceId: string;
    readonly sandbox: boolean;
    readonly record: DurablePartnerResourceRecord | DurablePartnerConsentRef;
  }> {
    if (input.apiVersion !== CURRENT_PARTNER_API_VERSION) {
      throw new PartnerError("VALIDATION", `Unsupported partner API version '${input.apiVersion}'`);
    }
    const requiredScope = `${input.surface}:write`;
    assertClientDidNotSelfClaimConsent(input.payload);

    // Pre-verify external B04 consent outside the DB lock if surface === "consent"
    if (input.surface === "consent") {
      const participantId = typeof input.payload.participantId === "string" ? input.payload.participantId.trim() : "";
      const coreConsentId = typeof input.payload.coreConsentId === "string" ? input.payload.coreConsentId.trim() : "";
      const purpose = typeof input.payload.purpose === "string" ? input.payload.purpose.trim() : "age_transformation";
      if (participantId === "" || coreConsentId === "") {
        throw new PartnerError(
          "AUTHORIZATION",
          "CONSENT_REFERENCE_REQUIRED: partner consent registration requires participantId and verifiable coreConsentId",
        );
      }
      if (input.verifyExternalConsentReference !== undefined) {
        const valid = await input.verifyExternalConsentReference({ participantId, coreConsentId, purpose });
        if (!valid) {
          throw new PartnerError(
            "AUTHORIZATION",
            `UNVERIFIED_CONSENT_REFERENCE: coreConsentId '${coreConsentId}' is missing, withdrawn, or mismatched`,
          );
        }
      }
    }

    return this.#repository.transaction(input.partnerId, (state) => {
      const req = input.request;
      const cp = this.#ensureState(state, req.tenantId);
      const client = cp.clients[req.clientId];
      const nowMs = this.#now().getTime();
      const nowIso = new Date(nowMs).toISOString();

      if (
        client === undefined ||
        client.revoked ||
        client.partnerId !== input.partnerId ||
        client.tenantId !== req.tenantId ||
        client.subjectType !== req.subjectType
      ) {
        throw new PartnerError("AUTHORIZATION", "PARTNER_CLIENT_UNAUTHORIZED: invalid, revoked, or cross-tenant client");
      }
      if (state.tenancyControlPlane?.offboarding?.keysRevoked === true) {
        throw new PartnerError("AUTHORIZATION", "PARTNER_TENANT_OFFBOARDING: partner API keys have been revoked");
      }
      if (!client.scopes.includes(requiredScope) && !client.scopes.includes("partner:all")) {
        throw new PartnerError("AUTHORIZATION", `PARTNER_SCOPE_DENIED: missing scope '${requiredScope}'`);
      }
      if (client.sandboxOnly && !req.sandbox) {
        throw new PartnerError("AUTHORIZATION", "SANDBOX_ONLY_CLIENT: sandbox credential cannot target production");
      }
      if (!strictUtc(req.occurredAt) || Math.abs(Date.parse(req.occurredAt) - nowMs) > PARTNER_HMAC_CLOCK_SKEW_MS) {
        throw new PartnerError("AUTHORIZATION", "SIGNATURE_CLOCK_SKEW_EXCEEDED: request timestamp outside 300s window");
      }
      if (req.idempotencyKey.trim().length < 8 || req.nonce.trim().length < 8) {
        throw new PartnerError("VALIDATION", "idempotencyKey and nonce must be at least 8 characters");
      }

      const semanticBodySha256 = sha256(canonicalPartnerJson(input.payload));
      const wireBodyMatches =
        input.rawBody !== undefined
          ? req.bodySha256 === sha256(input.rawBody)
          : req.bodySha256 === semanticBodySha256 || req.bodySha256 === sha256(stableJson(input.payload));
      if (!wireBodyMatches) {
        throw new PartnerError("AUTHORIZATION", "BODY_DIGEST_MISMATCH: bodySha256 does not match payload");
      }

      const expectedSecret = this.#deriveClientSecret(
        client.tenantId,
        client.clientId,
        client.keyVersion,
        client.secretSaltHex,
      );
      const expectedSig = signCanonicalPartnerRequestHmac(expectedSecret, {
        apiVersion: input.apiVersion,
        clientId: req.clientId,
        tenantId: req.tenantId,
        subjectType: req.subjectType,
        sandbox: req.sandbox,
        method: req.method,
        path: req.path,
        occurredAt: req.occurredAt,
        nonce: req.nonce,
        idempotencyKey: req.idempotencyKey,
        bodySha256: req.bodySha256,
      });
      const sigA = Buffer.from(expectedSig, "utf8");
      const sigB = Buffer.from(req.signature, "utf8");
      if (sigA.byteLength !== sigB.byteLength || !timingSafeEqual(sigA, sigB)) {
        throw new PartnerError("AUTHORIZATION", "INVALID_PARTNER_SIGNATURE: HMAC-SHA256 verification failed");
      }

      // Rate limit check (100 requests / 60s per client)
      const recentHits = (cp.rateWindows[req.clientId] ?? []).filter((ts) => ts > nowMs - 60_000);
      if (recentHits.length >= PARTNER_RATE_LIMIT_PER_MINUTE) {
        throw new PartnerError("RATE_LIMIT", "PARTNER_RATE_LIMIT_EXCEEDED: exceeded 100 requests per minute");
      }
      cp.rateWindows[req.clientId] = [...recentHits, nowMs];

      // Nonce anti-replay check (distinct network requests must never reuse a nonce)
      const nonceScope = `${req.clientId}:${req.nonce}`;
      if (cp.usedNonces[nonceScope] !== undefined) {
        throw new PartnerError("CONFLICT", "PARTNER_NONCE_REPLAYED: request nonce was already consumed");
      }
      cp.usedNonces[nonceScope] = nowIso;

      // Request-fingerprint idempotency check (scoped by tenant + environment + surface + idempotencyKey)
      const idemScope = `surface:${req.tenantId}:${req.sandbox ? "sbx" : "prd"}:${input.surface}:${req.idempotencyKey}`;
      const priorIdem = cp.idempotencyLedger[idemScope];
      if (priorIdem !== undefined) {
        if (priorIdem.requestSha256 !== semanticBodySha256) {
          throw new PartnerError(
            "CONFLICT",
            "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: partner idempotency key reused with mutated payload",
          );
        }
        return {
          status: 200,
          replayed: true,
          traceId: String(priorIdem.response.traceId),
          sandbox: req.sandbox,
          record: priorIdem.response.record as DurablePartnerResourceRecord | DurablePartnerConsentRef,
        };
      }

      const traceId = sha256(`${req.clientId}:${req.nonce}:${req.idempotencyKey}:${nowIso}`);

      // Execute surface-specific domain contract
      let createdRecord: DurablePartnerResourceRecord | DurablePartnerConsentRef;

      if (input.surface === "consent") {
        const participantId = String(input.payload.participantId).trim();
        const coreConsentId = String(input.payload.coreConsentId).trim();
        const purpose = typeof input.payload.purpose === "string" ? input.payload.purpose.trim() : "age_transformation";
        const consentRefId = typeof input.payload.consentReferenceId === "string" && input.payload.consentReferenceId.trim() !== ""
          ? input.payload.consentReferenceId.trim()
          : `pcref_${sha256(`${req.tenantId}:${coreConsentId}:${req.sandbox}`).slice(0, 24)}`;
        createdRecord = Object.freeze({
          consentReferenceId: consentRefId,
          tenantId: req.tenantId,
          partnerId: input.partnerId,
          participantId,
          purpose,
          coreConsentId,
          verifiedAt: nowIso,
          sandbox: req.sandbox,
        });
        cp.consentReferences[consentRefId] = createdRecord;
      } else {
        // B33-R02: ALL 6 non-consent surfaces (customer_session, upload, generation, order, delivery, deletion) require a verified consentReferenceId
        const requireConsentRef = (): DurablePartnerConsentRef => {
          const refId = typeof input.payload.consentReferenceId === "string" ? input.payload.consentReferenceId.trim() : "";
          if (refId === "") {
            throw new PartnerError(
              "AUTHORIZATION",
              `CONSENT_REFERENCE_REQUIRED: surface '${input.surface}' requires a server-verified consentReferenceId`,
            );
          }
          const found = cp.consentReferences[refId];
          if (found === undefined || found.tenantId !== req.tenantId || found.sandbox !== req.sandbox) {
            throw new PartnerError(
              "AUTHORIZATION",
              `UNVERIFIED_CONSENT_REFERENCE: consentReferenceId '${refId}' does not exist in this tenant/environment`,
            );
          }
          return found;
        };

        if (input.surface === "customer_session") {
          const cref = requireConsentRef();
          const sessionId = typeof input.payload.sessionId === "string" && input.payload.sessionId.trim() !== ""
            ? input.payload.sessionId.trim()
            : `psess_${traceId.slice(0, 20)}`;
          const customerExternalId = typeof input.payload.customerExternalId === "string" ? input.payload.customerExternalId.trim() : "";
          const channel = typeof input.payload.channel === "string" ? input.payload.channel.trim() : "partner_embedded";
          if (customerExternalId === "") {
            throw new PartnerError("VALIDATION", "customerExternalId is required for customer_session");
          }
          createdRecord = Object.freeze({
            id: sessionId,
            surface: "customer_session",
            tenantId: req.tenantId,
            partnerId: input.partnerId,
            sandbox: req.sandbox,
            consentReferenceId: cref.consentReferenceId,
            status: "active",
            payload: Object.freeze({
              customerExternalId,
              channel,
              illustrativeAiDisclosureRequired: true,
            }),
            traceId,
            createdAt: nowIso,
          });
          cp.customerSessions[sessionId] = createdRecord;
        } else if (input.surface === "upload") {
          const cref = requireConsentRef();
          const uploadId = typeof input.payload.uploadId === "string" && input.payload.uploadId.trim() !== ""
            ? input.payload.uploadId.trim()
            : `pupl_${traceId.slice(0, 20)}`;
          const contentSha256 = typeof input.payload.contentSha256 === "string" ? input.payload.contentSha256 : "";
          const byteLength = Number(input.payload.byteLength ?? 0);
          if (!digest(contentSha256) || !Number.isSafeInteger(byteLength) || byteLength <= 0 || byteLength > 25 * 1024 * 1024) {
            throw new PartnerError("VALIDATION", "upload requires valid contentSha256 and byteLength (1..26214400)");
          }
          createdRecord = Object.freeze({
            id: uploadId,
            surface: "upload",
            tenantId: req.tenantId,
            partnerId: input.partnerId,
            sandbox: req.sandbox,
            consentReferenceId: cref.consentReferenceId,
            status: "accepted",
            payload: Object.freeze({
              participantId: cref.participantId,
              contentSha256,
              byteLength,
              mimeType: "image/jpeg",
            }),
            traceId,
            createdAt: nowIso,
          });
          cp.uploads[uploadId] = createdRecord;
        } else if (input.surface === "generation") {
          const cref = requireConsentRef();
          const uploadId = typeof input.payload.uploadId === "string" ? input.payload.uploadId.trim() : "";
          const upload = cp.uploads[uploadId];
          if (upload === undefined || upload.sandbox !== req.sandbox) {
            throw new PartnerError("NOT_FOUND", `Referenced partner upload '${uploadId}' does not exist`);
          }
          const targetAges = Array.isArray(input.payload.targetAges) ? input.payload.targetAges : [];
          if (targetAges.length === 0 || targetAges.some((a) => !Number.isInteger(a) || Number(a) < 0 || Number(a) > 100)) {
            throw new PartnerError("VALIDATION", "generation requires non-empty integer targetAges in 0..100");
          }
          const generationId = typeof input.payload.generationId === "string" && input.payload.generationId.trim() !== ""
            ? input.payload.generationId.trim()
            : `pgen_${traceId.slice(0, 20)}`;
          createdRecord = Object.freeze({
            id: generationId,
            surface: "generation",
            tenantId: req.tenantId,
            partnerId: input.partnerId,
            sandbox: req.sandbox,
            consentReferenceId: cref.consentReferenceId,
            status: "queued",
            payload: Object.freeze({
              uploadId,
              targetAges: [...targetAges],
              templateId: typeof input.payload.templateId === "string" ? input.payload.templateId : "partner-classic-v1",
              aiLabel: "AI 示意性年龄变换 / 艺术化模拟",
            }),
            traceId,
            createdAt: nowIso,
          });
          cp.generations[generationId] = createdRecord;
        } else if (input.surface === "order") {
          const cref = requireConsentRef();
          const externalOrderReference =
            typeof input.payload.externalOrderReference === "string" ? input.payload.externalOrderReference.trim() : "";
          const sku = typeof input.payload.sku === "string" ? input.payload.sku.trim() : "";
          const amountMinor = Number(input.payload.amountMinor ?? -1);
          const currency = typeof input.payload.currency === "string" ? input.payload.currency.trim() : "CNY";
          if (externalOrderReference === "" || sku === "" || !Number.isSafeInteger(amountMinor) || amountMinor < 0) {
            throw new PartnerError("VALIDATION", "order requires externalOrderReference, sku, and non-negative amountMinor");
          }
          // Negative Case #3 (伙伴重复创建订单): prevent duplicate orders for the same externalOrderReference across distinct idempotency keys
          const extKey = `${req.sandbox ? "sbx" : "prd"}:${externalOrderReference}`;
          if (cp.orderExternalRefs[extKey] !== undefined) {
            throw new PartnerError(
              "CONFLICT",
              `DUPLICATE_PARTNER_ORDER: externalOrderReference '${externalOrderReference}' already created order '${cp.orderExternalRefs[extKey]}'`,
            );
          }
          const orderId = typeof input.payload.orderId === "string" && input.payload.orderId.trim() !== ""
            ? input.payload.orderId.trim()
            : `pord_${traceId.slice(0, 20)}`;
          if (cp.orders[orderId] !== undefined) {
            throw new PartnerError("CONFLICT", `DUPLICATE_PARTNER_ORDER: orderId '${orderId}' already exists`);
          }
          createdRecord = Object.freeze({
            id: orderId,
            surface: "order",
            tenantId: req.tenantId,
            partnerId: input.partnerId,
            sandbox: req.sandbox,
            consentReferenceId: cref.consentReferenceId,
            externalReference: externalOrderReference,
            status: "confirmed",
            payload: Object.freeze({
              externalOrderReference,
              sku,
              amountMinor,
              currency,
              generationId: typeof input.payload.generationId === "string" ? input.payload.generationId : null,
            }),
            traceId,
            createdAt: nowIso,
          });
          cp.orders[orderId] = createdRecord;
          cp.orderExternalRefs[extKey] = orderId;
        } else if (input.surface === "delivery") {
          const cref = requireConsentRef();
          const orderId = typeof input.payload.orderId === "string" ? input.payload.orderId.trim() : "";
          const order = cp.orders[orderId];
          if (order === undefined || order.sandbox !== req.sandbox) {
            throw new PartnerError("NOT_FOUND", `Referenced partner order '${orderId}' does not exist`);
          }
          const deliveryId = typeof input.payload.deliveryId === "string" && input.payload.deliveryId.trim() !== ""
            ? input.payload.deliveryId.trim()
            : `pdlv_${traceId.slice(0, 20)}`;
          createdRecord = Object.freeze({
            id: deliveryId,
            surface: "delivery",
            tenantId: req.tenantId,
            partnerId: input.partnerId,
            sandbox: req.sandbox,
            consentReferenceId: cref.consentReferenceId,
            status: "ready_for_pickup",
            payload: Object.freeze({
              orderId,
              channel: typeof input.payload.channel === "string" ? input.payload.channel : "partner_portal",
              aiProvenanceEmbedded: true,
            }),
            traceId,
            createdAt: nowIso,
          });
          cp.deliveries[deliveryId] = createdRecord;
        } else {
          // deletion
          const cref = requireConsentRef();
          const targetResourceId =
            typeof input.payload.targetResourceId === "string" ? input.payload.targetResourceId.trim() : "";
          const reason = typeof input.payload.reason === "string" ? input.payload.reason.trim() : "";
          if (targetResourceId === "" || reason === "") {
            throw new PartnerError("VALIDATION", "deletion requires targetResourceId and reason");
          }
          const deletionId = typeof input.payload.deletionId === "string" && input.payload.deletionId.trim() !== ""
            ? input.payload.deletionId.trim()
            : `pdel_${traceId.slice(0, 20)}`;
          createdRecord = Object.freeze({
            id: deletionId,
            surface: "deletion",
            tenantId: req.tenantId,
            partnerId: input.partnerId,
            sandbox: req.sandbox,
            consentReferenceId: cref.consentReferenceId,
            status: "propagation_scheduled",
            payload: Object.freeze({
              targetResourceId,
              reason,
            }),
            traceId,
            createdAt: nowIso,
          });
          cp.deletions[deletionId] = createdRecord;
        }
      }

      cp.idempotencyLedger[idemScope] = Object.freeze({
        requestSha256: semanticBodySha256,
        response: Object.freeze({
          traceId,
          record: createdRecord as unknown as Record<string, unknown>,
        }),
        recordedAt: nowIso,
      });

      return {
        status: 201,
        replayed: false,
        traceId,
        sandbox: req.sandbox,
        record: createdRecord,
      };
    });
  }

  async registerWebhookEndpoint(input: {
    readonly partnerId: string;
    readonly tenantId: string;
    readonly endpointId: string;
    readonly targetUrl: string;
    readonly subscribedEvents: readonly string[];
    readonly allowLoopbackHttp?: boolean;
    readonly idempotencyKey: string;
  }): Promise<{
    readonly endpoint: Omit<DurablePartnerWebhookEndpoint, "secretSaltHex" | "secretVerifierSha256">;
    readonly signingSecret?: string;
    readonly replayed: boolean;
  }> {
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(input.targetUrl);
    } catch {
      throw new PartnerError("VALIDATION", "targetUrl must be a valid URL");
    }
    const isPrivateOrLoopback = isLoopbackOrPrivateWebhookHost(parsedUrl.hostname);
    if (input.allowLoopbackHttp !== true) {
      if (parsedUrl.protocol !== "https:" || isPrivateOrLoopback) {
        throw new PartnerError(
          "VALIDATION",
          "WEBHOOK_PRIVATE_TARGET_FORBIDDEN: webhook targetUrl must use public HTTPS (loopback/private/link-local hosts forbidden)",
        );
      }
    } else if (parsedUrl.protocol !== "https:" && !(parsedUrl.protocol === "http:" && isPrivateOrLoopback)) {
      throw new PartnerError("VALIDATION", "webhook targetUrl must use HTTPS (or loopback HTTP in local test mode)");
    }
    if (input.subscribedEvents.length === 0 || new Set(input.subscribedEvents).size !== input.subscribedEvents.length) {
      throw new PartnerError("VALIDATION", "subscribedEvents must be non-empty and unique");
    }
    if (input.idempotencyKey.trim().length < 8) {
      throw new PartnerError("VALIDATION", "idempotencyKey must be at least 8 characters");
    }

    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state, input.tenantId);
      const idemKey = `register-webhook:${input.tenantId}:${input.idempotencyKey}`;
      const { idempotencyKey: _ignored, ...payloadForHash } = input;
      const reqSha = sha256(canonicalPartnerJson(payloadForHash));
      const prior = cp.idempotencyLedger[idemKey];
      if (prior !== undefined) {
        if (prior.requestSha256 !== reqSha) {
          throw new PartnerError("CONFLICT", "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: webhook registration idempotency key reused");
        }
        return {
          endpoint: prior.response.endpoint as Omit<DurablePartnerWebhookEndpoint, "secretSaltHex" | "secretVerifierSha256">,
          replayed: true,
        };
      }
      if (cp.webhookEndpoints[input.endpointId] !== undefined) {
        throw new PartnerError("CONFLICT", `Webhook endpoint '${input.endpointId}' already exists`);
      }

      const saltHex = randomBytes(32).toString("hex");
      const secretVersion = 1;
      const signingSecret = this.#deriveWebhookSecret(input.tenantId, input.endpointId, secretVersion, saltHex);
      const secretVerifierSha256 = sha256(`${this.#pepper}:whverifier:${signingSecret}`);
      const createdAt = this.#now().toISOString();

      const record: DurablePartnerWebhookEndpoint = Object.freeze({
        endpointId: input.endpointId,
        tenantId: input.tenantId,
        partnerId: input.partnerId,
        targetUrl: input.targetUrl,
        subscribedEvents: Object.freeze([...input.subscribedEvents]),
        active: true,
        secretVersion,
        secretSaltHex: saltHex,
        secretVerifierSha256,
        createdAt,
      });
      cp.webhookEndpoints[input.endpointId] = record;

      const publicEndpoint: Omit<DurablePartnerWebhookEndpoint, "secretSaltHex" | "secretVerifierSha256"> = Object.freeze({
        endpointId: record.endpointId,
        tenantId: record.tenantId,
        partnerId: record.partnerId,
        targetUrl: record.targetUrl,
        subscribedEvents: record.subscribedEvents,
        active: record.active,
        secretVersion: record.secretVersion,
        createdAt: record.createdAt,
      });

      cp.idempotencyLedger[idemKey] = Object.freeze({
        requestSha256: reqSha,
        response: Object.freeze({ endpoint: publicEndpoint }),
        recordedAt: createdAt,
      });

      return {
        endpoint: publicEndpoint,
        signingSecret,
        replayed: false,
      };
    });
  }

  async enqueueWebhookEvent(input: {
    readonly partnerId: string;
    readonly tenantId: string;
    readonly endpointId: string;
    readonly eventId: string;
    readonly eventType: string;
    readonly payload: Readonly<Record<string, unknown>>;
    readonly idempotencyKey: string;
  }): Promise<DurablePartnerWebhookEvent> {
    if (input.idempotencyKey.trim().length < 8) {
      throw new PartnerError("VALIDATION", "idempotencyKey must be at least 8 characters");
    }
    const cleanPayload = assertPhotoFreeWebhookPayload(input.payload);
    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state, input.tenantId);
      const idemKey = `enqueue-webhook:${input.tenantId}:${input.idempotencyKey}`;
      const reqSha = sha256(
        canonicalPartnerJson({
          partnerId: input.partnerId,
          tenantId: input.tenantId,
          endpointId: input.endpointId,
          eventId: input.eventId,
          eventType: input.eventType,
          payload: cleanPayload,
        }),
      );
      const prior = cp.idempotencyLedger[idemKey];
      if (prior !== undefined) {
        if (prior.requestSha256 !== reqSha) {
          throw new PartnerError(
            "CONFLICT",
            "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: webhook enqueue idempotency key reused with mutated payload",
          );
        }
        return prior.response.event as DurablePartnerWebhookEvent;
      }
      const endpoint = cp.webhookEndpoints[input.endpointId];
      if (endpoint === undefined || !endpoint.active || endpoint.tenantId !== input.tenantId) {
        throw new PartnerError("NOT_FOUND", `Active webhook endpoint '${input.endpointId}' does not exist`);
      }
      if (!endpoint.subscribedEvents.includes(input.eventType) && !endpoint.subscribedEvents.includes("*")) {
        throw new PartnerError("VALIDATION", `Endpoint '${input.endpointId}' is not subscribed to '${input.eventType}'`);
      }
      const existing = cp.webhookEvents[input.eventId];
      const rawEnvelopeSha = sha256(canonicalPartnerJson({ eventId: input.eventId, eventType: input.eventType, payload: cleanPayload }));
      if (existing !== undefined) {
        if (existing.payloadSha256 !== rawEnvelopeSha) {
          throw new PartnerError("CONFLICT", `Webhook eventId '${input.eventId}' was reused with different payload`);
        }
        return existing;
      }
      const nowIso = this.#now().toISOString();
      const event: DurablePartnerWebhookEvent = Object.freeze({
        eventId: input.eventId,
        endpointId: input.endpointId,
        tenantId: input.tenantId,
        partnerId: input.partnerId,
        eventType: input.eventType,
        occurredAt: nowIso,
        payload: cleanPayload,
        payloadSha256: rawEnvelopeSha,
        attempt: 0,
        nextAttemptAt: nowIso,
        state: "pending",
        replayCount: 0,
      });
      cp.webhookEvents[input.eventId] = event;
      cp.idempotencyLedger[idemKey] = Object.freeze({
        requestSha256: reqSha,
        response: Object.freeze({ event }),
        recordedAt: nowIso,
      });
      return event;
    });
  }

  async deliverWebhookAttempt(input: {
    readonly partnerId: string;
    readonly eventId: string;
    readonly now?: Date;
    readonly dispatcher: (delivery: {
      readonly targetUrl: string;
      readonly rawBody: string;
      readonly headers: Readonly<Record<string, string>>;
    }) => Promise<WebhookHttpDispatcherResult>;
  }): Promise<DurablePartnerWebhookEvent> {
    const attemptTime = input.now ?? this.#now();
    const prepared = await this.#repository.read(input.partnerId, (state) => {
      const cp = state.developerPlatformControlPlane;
      const current = cp?.webhookEvents[input.eventId];
      if (current === undefined) {
        throw new PartnerError("NOT_FOUND", `Webhook event '${input.eventId}' does not exist`);
      }
      const endpoint = cp?.webhookEndpoints[current.endpointId];
      if (endpoint === undefined || !endpoint.active) {
        throw new PartnerError("AUTHORIZATION", "Webhook endpoint is inactive");
      }
      return { current, endpoint };
    });

    if (prepared.current.state === "delivered") {
      return prepared.current;
    }
    if (prepared.current.state === "dead_letter") {
      throw new PartnerError("CONFLICT", "Webhook event is in dead_letter; invoke self-service replay first");
    }
    if (prepared.current.nextAttemptAt > attemptTime.toISOString()) {
      throw new PartnerError("CONFLICT", "Webhook retry backoff window has not elapsed yet");
    }

    const secret = this.#deriveWebhookSecret(
      prepared.endpoint.tenantId,
      prepared.endpoint.endpointId,
      prepared.endpoint.secretVersion,
      prepared.endpoint.secretSaltHex,
    );
    const timestamp = attemptTime.toISOString();
    const deliveryNonce = `${prepared.current.eventId}-a${prepared.current.attempt + 1}-r${prepared.current.replayCount}`;
    const rawBody = stableJson({
      eventId: prepared.current.eventId,
      eventType: prepared.current.eventType,
      tenantId: prepared.current.tenantId,
      partnerId: prepared.current.partnerId,
      occurredAt: prepared.current.occurredAt,
      data: prepared.current.payload,
    });
    const signature = signCanonicalPartnerWebhookHmac(secret, {
      eventId: prepared.current.eventId,
      timestamp,
      deliveryNonce,
      rawBodySha256: sha256(rawBody),
    });

    let dispatchResult: WebhookHttpDispatcherResult;
    try {
      dispatchResult = await input.dispatcher({
        targetUrl: prepared.endpoint.targetUrl,
        rawBody,
        headers: Object.freeze({
          "content-type": "application/json",
          "x-ltm-webhook-id": prepared.current.eventId,
          "x-ltm-webhook-timestamp": timestamp,
          "x-ltm-webhook-nonce": deliveryNonce,
          "x-ltm-webhook-signature": signature,
        }),
      });
    } catch (err) {
      dispatchResult = {
        statusCode: 503,
      };
      void err;
    }

    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state);
      const current = cp.webhookEvents[input.eventId];
      if (current === undefined) throw new PartnerError("NOT_FOUND", "Webhook event not found");
      if (current.state === "delivered") return current;

      const attempt = current.attempt + 1;
      const accepted = dispatchResult.statusCode >= 200 && dispatchResult.statusCode < 300;
      let updated: DurablePartnerWebhookEvent;
      if (accepted) {
        const receipt = dispatchResult.receiptSha256 ?? sha256(`${current.eventId}:${timestamp}:${dispatchResult.statusCode}`);
        updated = Object.freeze({
          ...current,
          attempt,
          state: "delivered",
          lastHttpStatus: dispatchResult.statusCode,
          receiptSha256: receipt,
        });
      } else if (attempt < 5 && (dispatchResult.statusCode >= 500 || dispatchResult.statusCode === 429)) {
        const backoffMs = 1_000 * 2 ** (attempt - 1);
        updated = Object.freeze({
          ...current,
          attempt,
          state: "pending",
          lastHttpStatus: dispatchResult.statusCode,
          lastError: `HTTP_${dispatchResult.statusCode}`,
          nextAttemptAt: new Date(attemptTime.getTime() + backoffMs).toISOString(),
        });
      } else {
        updated = Object.freeze({
          ...current,
          attempt,
          state: "dead_letter",
          lastHttpStatus: dispatchResult.statusCode,
          lastError: `DEAD_LETTER_HTTP_${dispatchResult.statusCode}`,
        });
      }
      cp.webhookEvents[input.eventId] = updated;
      return updated;
    });
  }

  async replayDeadLetterWebhook(input: {
    readonly partnerId: string;
    readonly tenantId: string;
    readonly eventId: string;
    readonly actorRoles: readonly string[];
    readonly idempotencyKey: string;
  }): Promise<DurablePartnerWebhookEvent> {
    const canReplay = input.actorRoles.some((r) =>
      ["partner_admin", "partner_webhook_replay", "platform_admin"].includes(r),
    );
    if (!canReplay) {
      throw new PartnerError("AUTHORIZATION", "Webhook self-service replay requires partner_admin or partner_webhook_replay role");
    }

    if (input.idempotencyKey.trim().length < 8) {
      throw new PartnerError("VALIDATION", "idempotencyKey must be at least 8 characters");
    }
    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state, input.tenantId);
      if (state.tenancyControlPlane?.offboarding?.keysRevoked === true) {
        throw new PartnerError("AUTHORIZATION", "Cannot replay webhooks after partner offboarding key revocation");
      }
      const idemKey = `replay-webhook:${input.tenantId}:${input.idempotencyKey}`;
      const reqSha = sha256(
        canonicalPartnerJson({
          partnerId: input.partnerId,
          tenantId: input.tenantId,
          eventId: input.eventId,
        }),
      );
      const prior = cp.idempotencyLedger[idemKey];
      if (prior !== undefined) {
        if (prior.requestSha256 !== reqSha) {
          throw new PartnerError(
            "CONFLICT",
            "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: webhook replay idempotency key reused with mutated eventId",
          );
        }
        return prior.response.event as DurablePartnerWebhookEvent;
      }
      const current = cp.webhookEvents[input.eventId];
      if (current === undefined || current.tenantId !== input.tenantId) {
        throw new PartnerError("NOT_FOUND", `Webhook event '${input.eventId}' does not exist`);
      }
      const endpoint = cp.webhookEndpoints[current.endpointId];
      if (endpoint === undefined || !endpoint.active) {
        throw new PartnerError("AUTHORIZATION", "Webhook endpoint is no longer active");
      }
      if (current.state !== "dead_letter") {
        throw new PartnerError("CONFLICT", `Only dead_letter webhooks can be replayed (current: '${current.state}')`);
      }
      const nowIso = this.#now().toISOString();
      const reset: DurablePartnerWebhookEvent = Object.freeze({
        ...current,
        state: "pending",
        attempt: 0,
        nextAttemptAt: nowIso,
        replayCount: current.replayCount + 1,
      });
      cp.webhookEvents[input.eventId] = reset;
      cp.idempotencyLedger[idemKey] = Object.freeze({
        requestSha256: reqSha,
        response: Object.freeze({ event: reset }),
        recordedAt: nowIso,
      });
      return reset;
    });
  }

  async configureSso(input: {
    readonly partnerId: string;
    readonly tenantId: string;
    readonly protocol: "OIDC" | "SAML2";
    readonly issuer: string;
    readonly groupBindings: Readonly<Record<string, PartnerSsoGroupBinding>>;
    readonly idempotencyKey: string;
  }): Promise<PartnerSsoConfiguration> {
    if (input.idempotencyKey.trim().length < 8) {
      throw new PartnerError("VALIDATION", "idempotencyKey must be at least 8 characters");
    }
    const groups = Object.keys(input.groupBindings);
    if (groups.length === 0 || input.issuer.trim() === "") {
      throw new PartnerError("VALIDATION", "SSO issuer and non-empty groupBindings are required");
    }
    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state, input.tenantId);
      const idemKey = `configure-sso:${input.tenantId}:${input.idempotencyKey}`;
      const { idempotencyKey: _ignored, ...payloadForHash } = input;
      const reqSha = sha256(canonicalPartnerJson(payloadForHash));
      const prior = cp.idempotencyLedger[idemKey];
      if (prior !== undefined) {
        if (prior.requestSha256 !== reqSha) {
          throw new PartnerError(
            "CONFLICT",
            "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: SSO configuration idempotency key reused with mutated payload",
          );
        }
        return prior.response.ssoConfig as PartnerSsoConfiguration;
      }
      const tenancyNodes = state.tenancyControlPlane?.nodes ?? [];

      for (const [groupName, binding] of Object.entries(input.groupBindings)) {
        if (groupName.trim() === "" || binding.orgNodeId.trim() === "" || binding.roles.length === 0) {
          throw new PartnerError("VALIDATION", `Invalid SSO group binding for '${groupName}'`);
        }
        for (const role of binding.roles) {
          if (!CONTROLLED_PARTNER_SSO_ROLES.has(role)) {
            throw new PartnerError(
              "AUTHORIZATION",
              `OVERPRIVILEGED_SSO_ROLE_FORBIDDEN: role '${role}' cannot be granted via partner SSO`,
            );
          }
        }
        if (tenancyNodes.length > 0) {
          const matchedNode = tenancyNodes.find(
            (n) => n.id === binding.orgNodeId && n.tenantId === input.tenantId && n.active,
          );
          if (matchedNode === undefined || matchedNode.kind === "service_account") {
            throw new PartnerError(
              "AUTHORIZATION",
              `SSO_ORG_NODE_INVALID: orgNodeId '${binding.orgNodeId}' is missing, inactive, or a service_account node`,
            );
          }
        }
      }

      const updatedAt = this.#now().toISOString();
      const config: PartnerSsoConfiguration = Object.freeze({
        tenantId: input.tenantId,
        partnerId: input.partnerId,
        protocol: input.protocol,
        issuer: input.issuer,
        groupBindings: structuredClone(input.groupBindings),
        updatedAt,
      });
      cp.ssoConfig = config;
      cp.idempotencyLedger[idemKey] = Object.freeze({
        requestSha256: reqSha,
        response: Object.freeze({ ssoConfig: config }),
        recordedAt: updatedAt,
      });
      return config;
    });
  }

  async establishSsoSession(input: {
    readonly partnerId: string;
    readonly tenantId: string;
    readonly subjectId: string;
    readonly principalType: "human" | "service_account";
    readonly groups: readonly string[];
    readonly idempotencyKey?: string;
  }): Promise<{
    readonly sessionId: string;
    readonly principalType: "human";
    readonly tenantId: string;
    readonly partnerId: string;
    readonly subjectId: string;
    readonly roles: readonly string[];
    readonly orgNodeIds: readonly string[];
    readonly issuedAt: string;
  }> {
    if (input.principalType !== "human") {
      throw new PartnerError(
        "AUTHORIZATION",
        "SERVICE_ACCOUNT_SSO_FORBIDDEN: service accounts and human SSO sessions are strictly separated",
      );
    }
    if (input.groups.length === 0 || input.subjectId.trim() === "") {
      throw new PartnerError("AUTHORIZATION", "SSO assertion requires subjectId and at least one mapped group");
    }
    if (input.idempotencyKey !== undefined && input.idempotencyKey.trim().length < 8) {
      throw new PartnerError("VALIDATION", "idempotencyKey must be at least 8 characters");
    }

    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state, input.tenantId);
      if (input.idempotencyKey !== undefined) {
        const idemKey = `sso-session:${input.tenantId}:${input.idempotencyKey}`;
        const { idempotencyKey: _ignored, ...payloadForHash } = input;
        const reqSha = sha256(canonicalPartnerJson(payloadForHash));
        const prior = cp.idempotencyLedger[idemKey];
        if (prior !== undefined) {
          if (prior.requestSha256 !== reqSha) {
            throw new PartnerError(
              "CONFLICT",
              "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: SSO session idempotency key reused with mutated payload",
            );
          }
          return prior.response.session as {
            readonly sessionId: string;
            readonly principalType: "human";
            readonly tenantId: string;
            readonly partnerId: string;
            readonly subjectId: string;
            readonly roles: readonly string[];
            readonly orgNodeIds: readonly string[];
            readonly issuedAt: string;
          };
        }
      }
      const sso = cp.ssoConfig;
      if (sso === undefined || sso.tenantId !== input.tenantId) {
        throw new PartnerError("NOT_FOUND", "Partner SSO configuration does not exist for this tenant");
      }
      const unmapped = input.groups.filter((g) => sso.groupBindings[g] === undefined);
      if (unmapped.length > 0) {
        throw new PartnerError(
          "AUTHORIZATION",
          `UNMAPPED_SSO_GROUP_REJECTED: unmapped IdP groups fail closed (${unmapped.join(", ")})`,
        );
      }
      const roles = [...new Set(input.groups.flatMap((g) => sso.groupBindings[g]!.roles))];
      const orgNodeIds = [...new Set(input.groups.map((g) => sso.groupBindings[g]!.orgNodeId))];
      const issuedAt = this.#now().toISOString();
      const session = Object.freeze({
        sessionId: `psso_${sha256(`${input.tenantId}:${input.subjectId}:${issuedAt}:${input.idempotencyKey ?? ""}`).slice(0, 24)}`,
        principalType: "human" as const,
        tenantId: input.tenantId,
        partnerId: input.partnerId,
        subjectId: input.subjectId,
        roles: Object.freeze(roles),
        orgNodeIds: Object.freeze(orgNodeIds),
        issuedAt,
      });
      if (input.idempotencyKey !== undefined) {
        const idemKey = `sso-session:${input.tenantId}:${input.idempotencyKey}`;
        const { idempotencyKey: _ignored, ...payloadForHash } = input;
        const reqSha = sha256(canonicalPartnerJson(payloadForHash));
        cp.idempotencyLedger[idemKey] = Object.freeze({
          requestSha256: reqSha,
          response: Object.freeze({ session }),
          recordedAt: issuedAt,
        });
      }
      return session;
    });
  }

  async scheduleApiVersionDeprecation(input: {
    readonly partnerId: string;
    readonly tenantId?: string;
    readonly apiVersion: string;
    readonly sunsetAt: string;
    readonly replacementVersion: string;
    readonly changelogEntry: string;
    readonly announcedBy: string;
    readonly idempotencyKey?: string;
  }): Promise<PartnerApiDeprecationNotice> {
    if (input.idempotencyKey !== undefined && input.idempotencyKey.trim().length < 8) {
      throw new PartnerError("VALIDATION", "idempotencyKey must be at least 8 characters");
    }
    if (!strictUtc(input.sunsetAt)) {
      throw new PartnerError("VALIDATION", "sunsetAt must be canonical UTC");
    }
    const nowMs = this.#now().getTime();
    const minSunsetMs = nowMs + PARTNER_MIN_DEPRECATION_DAYS * 24 * 3600_000;
    if (Date.parse(input.sunsetAt) < minSunsetMs) {
      throw new PartnerError(
        "VALIDATION",
        `DEPRECATION_WINDOW_TOO_SHORT: sunsetAt must allow at least ${PARTNER_MIN_DEPRECATION_DAYS} days migration window`,
      );
    }

    return this.#repository.transaction(input.partnerId, (state) => {
      const cp = this.#ensureState(state, input.tenantId);
      if (input.idempotencyKey !== undefined) {
        const idemKey = `deprecation:${input.tenantId ?? input.partnerId}:${input.idempotencyKey}`;
        const { idempotencyKey: _ignored, ...payloadForHash } = input;
        const reqSha = sha256(canonicalPartnerJson(payloadForHash));
        const prior = cp.idempotencyLedger[idemKey];
        if (prior !== undefined) {
          if (prior.requestSha256 !== reqSha) {
            throw new PartnerError(
              "CONFLICT",
              "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: deprecation idempotency key reused with mutated payload",
            );
          }
          return prior.response.deprecation as PartnerApiDeprecationNotice;
        }
      }

      // Deterministic constraint #3: 弃用不能破坏在合同支持期内的伙伴
      const activeClientSupportTerms = Object.values(cp.clients)
        .filter((c) => !c.revoked && c.contractSupportUntil !== undefined)
        .map((c) => c.contractSupportUntil!);
      const activeRateContractTerms = Object.values(state.contracts)
        .filter((c) => c.effectiveUntil !== undefined)
        .map((c) => c.effectiveUntil!);
      const maxProtectedUntil = [...activeClientSupportTerms, ...activeRateContractTerms]
        .sort()
        .at(-1);

      if (maxProtectedUntil !== undefined && input.sunsetAt < maxProtectedUntil) {
        throw new PartnerError(
          "CONFLICT",
          `CONTRACT_SUPPORT_PERIOD_PROTECTED: cannot sunset API version '${input.apiVersion}' at ${input.sunsetAt} while active partner contract support runs until ${maxProtectedUntil}`,
        );
      }

      const deprecatedAt = new Date(nowMs).toISOString();
      const notice: PartnerApiDeprecationNotice = Object.freeze({
        apiVersion: input.apiVersion,
        ...(input.tenantId !== undefined ? { tenantId: input.tenantId } : {}),
        deprecatedAt,
        sunsetAt: input.sunsetAt,
        replacementVersion: input.replacementVersion,
        changelogEntry: input.changelogEntry,
        announcedBy: input.announcedBy,
      });
      cp.deprecations[input.apiVersion] = notice;
      if (input.idempotencyKey !== undefined) {
        const idemKey = `deprecation:${input.tenantId ?? input.partnerId}:${input.idempotencyKey}`;
        const { idempotencyKey: _ignored, ...payloadForHash } = input;
        const reqSha = sha256(canonicalPartnerJson(payloadForHash));
        cp.idempotencyLedger[idemKey] = Object.freeze({
          requestSha256: reqSha,
          response: Object.freeze({ deprecation: notice }),
          recordedAt: deprecatedAt,
        });
      }
      return notice;
    });
  }

  async getDeveloperPortalBundle(partnerId: string, tenantId?: string): Promise<Readonly<Record<string, unknown>>> {
    return this.#repository.read(partnerId, (state) => {
      this.#assertTenantOwnsPartnerRow(state, tenantId);
      const cp = state.developerPlatformControlPlane;
      const basePath = `/v1/partners/platform/v${CURRENT_PARTNER_API_VERSION}`;
      const paths: Record<string, unknown> = {
        [`${basePath}/customer-sessions`]: { post: { operationId: "createPartnerCustomerSession", summary: "Create partner customer session" } },
        [`${basePath}/consents`]: { post: { operationId: "bindVerifiedPartnerConsent", summary: "Bind verified B04 consent reference" } },
        [`${basePath}/uploads`]: { post: { operationId: "registerPartnerUpload", summary: "Register partner photo upload with consent reference" } },
        [`${basePath}/generations`]: { post: { operationId: "createPartnerGeneration", summary: "Queue illustrative age generation" } },
        [`${basePath}/orders`]: { post: { operationId: "createPartnerOrder", summary: "Create idempotent partner order" } },
        [`${basePath}/deliveries`]: { post: { operationId: "createPartnerDelivery", summary: "Create partner order delivery manifest" } },
        [`${basePath}/deletions`]: { post: { operationId: "requestPartnerDeletion", summary: "Request partner media/data deletion propagation" } },
      };

      const httpFile = PARTNER_API_SURFACES.map(
        (surface) =>
          `### ${surface}\nPOST https://api.ailifetime.example${basePath}/${surface === "delivery" ? "deliveries" : `${surface.replace("_", "-")}s`} HTTP/1.1\nContent-Type: application/json\nIdempotency-Key: idem-${surface}-0001\nX-Partner-Client-Id: {{clientId}}\nX-Partner-Signature: {{hmacSha256}}`,
      ).join("\n\n");

      return Object.freeze({
        apiVersion: CURRENT_PARTNER_API_VERSION,
        minimumDeprecationDays: PARTNER_MIN_DEPRECATION_DAYS,
        sdkLanguages: ["TypeScript", "Java", "Python"],
        surfaces: [...PARTNER_API_SURFACES],
        openapi: {
          openapi: "3.1.0",
          info: {
            title: "AI Life Time Machine Partner Developer Platform API",
            version: CURRENT_PARTNER_API_VERSION,
          },
          paths,
        },
        postmanCollection: {
          info: {
            name: "AI Life Time Machine Partner API v2026-08-28",
            schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
          },
          item: PARTNER_API_SURFACES.map((surface) => ({
            name: surface,
            request: {
              method: "POST",
              url: `{{baseUrl}}${basePath}/${surface === "delivery" ? "deliveries" : `${surface.replace("_", "-")}s`}`,
            },
          })),
        },
        httpExamples: httpFile,
        changelog: [
          {
            version: CURRENT_PARTNER_API_VERSION,
            releasedAt: "2026-08-28T00:00:00.000Z",
            changes: [
              "Published 7 signed idempotent partner surfaces (customer_session, consent, upload, generation, order, delivery, deletion).",
              "Added photo-free HMAC-SHA256 webhooks with 5-attempt exponential backoff, dead-letter queue, and self-service replay.",
              "Added org-bound OIDC/SAML2 employee SSO with strict human vs. service_account separation.",
            ],
          },
        ],
        deprecations: Object.values(cp?.deprecations ?? {}),
        contractTestSuiteVersion: "b33-polyglot-contract-v1",
      });
    });
  }
}
export interface PartnerApiRequest { readonly clientId: string; readonly tenantId: string; readonly subjectType: "human" | "service_account"; readonly method: "POST" | "PUT" | "DELETE"; readonly path: string; readonly occurredAt: string; readonly nonce: string; readonly idempotencyKey: string; readonly bodySha256: string; readonly signature: string; readonly sandbox: boolean; }
export interface PartnerRequestSignatureVerifier { verify(clientId: string, canonicalRequest: string, signature: string): Promise<boolean>; }
export class PartnerApiSecurity {
  readonly #clients = new Map<string, Readonly<{ tenantId: string; subjectType: "human" | "service_account"; scopes: readonly string[]; sandboxOnly: boolean; revoked: boolean }>>();
  readonly #nonces = new Set<string>(); readonly #idempotency = new Map<string, string>(); readonly #rate = new Map<string, number[]>();
  constructor(readonly verifier: PartnerRequestSignatureVerifier, readonly now: () => Date = () => new Date()) {}
  registerClient(id: string, value: { readonly tenantId: string; readonly subjectType: "human" | "service_account"; readonly scopes: readonly string[]; readonly sandboxOnly: boolean }): void { if (this.#clients.has(id) || value.scopes.length === 0) throw new PartnerError("VALIDATION", "partner API client is invalid"); this.#clients.set(id, Object.freeze({ ...structuredClone(value), revoked: false })); }
  async authorize(request: PartnerApiRequest, requiredScope: string): Promise<Readonly<{ tenantId: string; traceId: string; sandbox: boolean; duplicate: boolean }>> { const client = this.#clients.get(request.clientId); if (client === undefined || client.revoked || client.tenantId !== request.tenantId || client.subjectType !== request.subjectType || !client.scopes.includes(requiredScope) || (client.sandboxOnly && !request.sandbox) || !strictUtc(request.occurredAt) || Math.abs(Date.parse(request.occurredAt) - this.now().getTime()) > 300_000 || !digest(request.bodySha256) || request.idempotencyKey.length < 8) throw new PartnerError("AUTHORIZATION", "partner API identity, scope, tenant, time, body, environment, or idempotency is invalid"); const canonical = stableJson({ clientId: request.clientId, tenantId: request.tenantId, subjectType: request.subjectType, method: request.method, path: request.path, occurredAt: request.occurredAt, nonce: request.nonce, idempotencyKey: request.idempotencyKey, bodySha256: request.bodySha256, sandbox: request.sandbox }); if (!await this.verifier.verify(request.clientId, canonical, request.signature)) throw new PartnerError("AUTHORIZATION", "partner API signature is invalid"); const nonceKey = `${request.clientId}:${request.nonce}`; if (this.#nonces.has(nonceKey)) throw new PartnerError("CONFLICT", "partner API nonce was replayed"); this.#nonces.add(nonceKey); const key = `${request.tenantId}:${request.idempotencyKey}`; const prior = this.#idempotency.get(key); if (prior !== undefined && prior !== request.bodySha256) throw new PartnerError("CONFLICT", "partner idempotency key was reused"); const events = (this.#rate.get(request.clientId) ?? []).filter((time) => time > this.now().getTime() - 60_000); if (events.length >= 100) throw new PartnerError("RATE_LIMIT", "partner API rate limit exceeded"); events.push(this.now().getTime()); this.#rate.set(request.clientId, events); const duplicate = prior !== undefined; this.#idempotency.set(key, request.bodySha256); return Object.freeze({ tenantId: request.tenantId, traceId: sha256(canonical), sandbox: request.sandbox, duplicate }); }
  sdkContract(): Readonly<{ apiVersion: string; languages: readonly string[]; surfaces: typeof PARTNER_API_SURFACES; artifacts: readonly string[]; deprecationDays: number }> { return Object.freeze({ apiVersion: "2026-08-28", languages: ["TypeScript", "Java", "Python"], surfaces: PARTNER_API_SURFACES, artifacts: ["OpenAPI", "Postman", "HTTP examples", "contract tests", "changelog"], deprecationDays: 180 }); }
}

export class PartnerSsoMapper {
  readonly #mappings = new Map<string, Readonly<Record<string, readonly string[]>>>();
  configure(tenantId: string, groupMappings: Readonly<Record<string, readonly string[]>>): void { if (Object.keys(groupMappings).length === 0 || Object.values(groupMappings).some((roles) => roles.length === 0 || roles.some((role) => role === "platform_super_admin"))) throw new PartnerError("AUTHORIZATION", "SSO mapping is empty or overprivileged"); this.#mappings.set(tenantId, structuredClone(groupMappings)); }
  map(input: { readonly tenantId: string; readonly groups: readonly string[]; readonly sessionType: "human" | "service_account" }): readonly string[] { if (input.sessionType !== "human") throw new PartnerError("AUTHORIZATION", "service accounts cannot enter human SSO sessions"); const mapping = this.#mappings.get(input.tenantId); if (mapping === undefined) throw new PartnerError("NOT_FOUND", "tenant SSO mapping does not exist"); const unknown = input.groups.filter((group) => mapping[group] === undefined); if (unknown.length > 0) throw new PartnerError("AUTHORIZATION", "unmapped identity groups fail closed"); return Object.freeze([...new Set(input.groups.flatMap((group) => mapping[group] ?? []))]); }
}

export interface PartnerWebhook { readonly eventId: string; readonly tenantId: string; readonly type: string; readonly occurredAt: string; readonly payloadSha256: string; readonly attempt: number; readonly nextAttemptAt: string; readonly state: "pending" | "delivered" | "dead_letter"; readonly receiptSha256?: string; }
export class PartnerWebhookQueue {
  readonly #events = new Map<string, PartnerWebhook>();
  constructor(readonly now: () => Date = () => new Date()) {}
  enqueue(input: Omit<PartnerWebhook, "attempt" | "nextAttemptAt" | "state">): PartnerWebhook { if (this.#events.has(input.eventId) || !strictUtc(input.occurredAt) || !digest(input.payloadSha256)) throw new PartnerError("VALIDATION", "partner webhook is invalid or duplicated"); const value: PartnerWebhook = Object.freeze({ ...input, attempt: 0, nextAttemptAt: input.occurredAt, state: "pending" }); this.#events.set(input.eventId, value); return value; }
  async deliver(eventId: string, sender: (event: PartnerWebhook) => Promise<{ accepted: boolean; receiptSha256?: string }>, now: Date): Promise<PartnerWebhook> { const current = this.#required(eventId); if (current.state === "delivered") return current; if (current.nextAttemptAt > now.toISOString()) throw new PartnerError("CONFLICT", "partner webhook retry is not due"); const attempt = current.attempt + 1; let result: { accepted: boolean; receiptSha256?: string }; try { result = await sender(current); } catch { result = { accepted: false }; } let next: PartnerWebhook; if (result.accepted && digest(result.receiptSha256)) next = Object.freeze({ ...current, attempt, state: "delivered", receiptSha256: result.receiptSha256 }); else if (attempt < 5) next = Object.freeze({ ...current, attempt, nextAttemptAt: new Date(now.getTime() + 1_000 * 2 ** (attempt - 1)).toISOString() }); else next = Object.freeze({ ...current, attempt, state: "dead_letter" }); this.#events.set(eventId, next); return next; }
  replay(input: { readonly eventId: string; readonly actorRoles: readonly string[]; readonly currentAuthorization: boolean }): PartnerWebhook { const current = this.#required(input.eventId); if (current.state !== "dead_letter" || !input.actorRoles.includes("partner_webhook_replay") || !input.currentAuthorization) throw new PartnerError("AUTHORIZATION", "partner webhook replay is not authorized by current state"); const next = Object.freeze({ ...current, attempt: 0, state: "pending" as const, nextAttemptAt: this.now().toISOString() }); this.#events.set(input.eventId, next); return next; }
  #required(id: string): PartnerWebhook { const value = this.#events.get(id); if (value === undefined) throw new PartnerError("NOT_FOUND", "partner webhook does not exist"); return value; }
}

export interface UsageEvent { readonly id: string; readonly partnerId: string; readonly storeId: string; readonly customerPseudonym: string; readonly sku: string; readonly model: string; readonly unit: string; readonly quantity: number; readonly costMinor: number; readonly revenueMinor: number; readonly orderId: string; readonly currency: string; readonly occurredAt: string; readonly previousSha256: string; readonly eventSha256: string; }
export interface PendingAnomalyDecision { readonly statementId: string; readonly anomaly: string; readonly decision: "resolved" | "waived"; readonly reason: string; readonly evidenceSha256: string; readonly waiverExpiresAt?: string; readonly proposedBy: string; readonly proposedAt: string }
export type PartnerStatement = Omit<SettlementStatement, "usageEventIds">;
export interface PartnerStatementView { readonly statement: PartnerStatement; readonly anomalyCodes: readonly Readonly<{ code: string; count: number }>[]; readonly resolvedAnomalyCount: number; readonly disputes: readonly SettlementDispute[]; readonly appliedAdjustments: readonly Readonly<{ ref: string; category: "late_usage" | "late_refund" | "manual_adjustment"; amountMinor: number }>[]; readonly lateRefunds: readonly Readonly<{ ref: string; amountMinor: number; currency: string; mode: "next_period" | "reopen"; targetPeriod?: string }>[] }
export interface StatementView { readonly statement: SettlementStatement; readonly anomalies: readonly string[]; readonly anomalyDecisions: Readonly<Record<string, AnomalyDecision>>; readonly pendingAnomalyDecisions: readonly PendingAnomalyDecision[]; readonly disputes: readonly SettlementDispute[]; readonly adjustments: readonly SettlementAdjustment[]; readonly lateRefunds: readonly LateRefund[] }
export type DetailGranularity = "summary" | "store" | "sku" | "order";
export interface PaidOrderRecord { readonly orderId: string; readonly currency: string; readonly paidMinor: number; readonly refundedMinor?: number; readonly kind?: "digital" | "print" }
export interface LateRefund { readonly id: string; readonly partnerId: string; readonly statementId: string; readonly orderId: string; readonly amountMinor: number; readonly currency: string; readonly reason: string; readonly mode: "next_period" | "reopen"; readonly targetPeriod?: string; readonly appliedStatementId?: string; readonly adjustmentId?: string }
export type StatementDetailRow = Readonly<{ storeId?: string; sku?: string; unit?: string; quantity: number; orderId?: string }>;
const LATE_REFUND_ACTOR = "system:late-refund";
const LATE_USAGE_ACTOR = "system:late-usage";
const isSystemProposer = (actor: string): boolean => actor.startsWith("system:");
export interface RateContract { readonly detailGranularity?: DetailGranularity; readonly currency: string; readonly id: string; readonly partnerId: string; readonly version: number; readonly effectiveFrom: string; readonly effectiveUntil?: string; readonly saasMinor: number; readonly includedUnits: number; readonly perUnitMinor: number; readonly minimumCommitmentMinor: number; readonly tiers: readonly Readonly<{ throughUnits: number; perUnitMinor: number }>[]; readonly channelCommissionBasisPoints: number; readonly physicalRevenueShareBasisPoints: number; }
export interface SettlementStatement { readonly id: string; readonly period: string; readonly partnerId: string; readonly amountMinor: number; readonly state: "draft" | "locked" | "reopened"; readonly currency: string; readonly usageEventIds: readonly string[]; readonly breakdown: SettlementBreakdown; readonly contract: Readonly<{ id: string; version: number; detailGranularity: DetailGranularity }>; readonly artifactSha256: string; }
export interface SettlementBreakdown { readonly saasMinor: number; readonly usageChargeMinor: number; readonly commissionMinor: number; readonly physicalShareMinor: number; readonly minimumTopUpMinor: number; readonly refundsMinor: number; readonly carriedRefundsMinor: number; readonly chargebacksMinor: number; readonly taxMinor: number; readonly calculatedAmountMinor: number; }
export interface SettlementAdjustment { readonly id: string; readonly statementId: string; readonly amountMinor: number; readonly reason: string; readonly attachmentSha256: string; readonly proposedBy: string; readonly approvals: readonly string[]; readonly appliedBy?: string; readonly state: "proposed" | "applied"; }
export interface SettlementDispute { readonly id: string; readonly statementId: string; readonly partnerId: string; readonly reason: string; readonly attachmentSha256: string; readonly state: "open" | "resolved"; readonly resolution?: string; }
export interface AnomalyDecision { readonly statementId: string; readonly anomaly: string; readonly decision: "resolved" | "waived"; readonly decidedBy: readonly [string, string]; readonly reason: string; readonly evidenceSha256: string; readonly decidedAt: string; readonly waiverExpiresAt?: string; }
export interface SettlementRequest { readonly paidOrders?: readonly PaidOrderRecord[]; readonly currency: string; readonly statementId: string; readonly partnerId: string; readonly period: string; readonly contractId: string; readonly contractVersion: number; readonly paymentsMinor: number; readonly refundsMinor: number; readonly chargebacksMinor: number; readonly printMinor: number; readonly taxMinor: number; }

export class PartnerMeteringSettlement {
  constructor(readonly repository: PartnerSettlementRepository, readonly now: () => Date = () => new Date()) {}

  async ingest(input: Omit<UsageEvent, "previousSha256" | "eventSha256">): Promise<UsageEvent> { return this.repository.transaction(input.partnerId, (state) => ingestState(state, input)); }

  async publishContract(value: RateContract): Promise<void> {
    if (!/^[A-Z]{3}$/u.test(value.currency) || ![value.version, value.saasMinor, value.includedUnits, value.perUnitMinor, value.minimumCommitmentMinor, value.channelCommissionBasisPoints, value.physicalRevenueShareBasisPoints, ...value.tiers.flatMap((tier) => [tier.throughUnits, tier.perUnitMinor])].every(Number.isSafeInteger) || (value.detailGranularity !== undefined && !["summary", "store", "sku", "order"].includes(value.detailGranularity)) || !isUtcMonthStart(value.effectiveFrom) || (value.effectiveUntil !== undefined && !isUtcMonthStart(value.effectiveUntil))) throw new PartnerError("VALIDATION", "partner rate contract currency or effective window is invalid (rate versions switch only on UTC month boundaries)");
    const tiersValid = value.tiers.every((tier, index) => tier.throughUnits > (value.tiers[index - 1]?.throughUnits ?? 0) && tier.perUnitMinor >= 0);
    if (value.partnerId.trim() === "" || !strictUtc(value.effectiveFrom) || (value.effectiveUntil !== undefined && (!strictUtc(value.effectiveUntil) || value.effectiveUntil <= value.effectiveFrom)) || value.version < 1 || value.saasMinor < 0 || value.includedUnits < 0 || value.perUnitMinor < 0 || value.minimumCommitmentMinor < 0 || !tiersValid || value.channelCommissionBasisPoints < 0 || value.channelCommissionBasisPoints > 10_000 || value.physicalRevenueShareBasisPoints < 0 || value.physicalRevenueShareBasisPoints > 10_000) throw new PartnerError("VALIDATION", "partner rate contract is invalid");
    await this.repository.transaction(value.partnerId, (state) => { const key = `${value.id}:${value.version}`; if (state.contracts[key] !== undefined) throw new PartnerError("CONFLICT", "partner rate contract version is immutable"); const siblings = Object.values(state.contracts).filter((item) => item.partnerId === value.partnerId && item.id === value.id); if (siblings.some((item) => item.version >= value.version || item.effectiveFrom >= value.effectiveFrom)) throw new PartnerError("CONFLICT", "RATE_VERSION_ORDER: a new rate version must increase both version and effectiveFrom (no retroactive or out-of-order versions)"); state.contracts[key] = Object.freeze(structuredClone(value)); });
  }

  async settle(input: SettlementRequest): Promise<Readonly<{ statement: SettlementStatement; anomalies: readonly string[] }>> {
    return this.repository.transaction(input.partnerId, (state) => {
      const requestSha256 = sha256(stableJson(input)); const existing = state.statements[input.statementId]; if (existing !== undefined) { if (state.statementRequests[input.statementId] !== requestSha256) throw new PartnerError("CONFLICT", "settlement statement id was reused"); return Object.freeze({ statement: existing, anomalies: state.settlementAnomalies[input.statementId] ?? [] }); }
      if (!/^\d{4}-(0[1-9]|1[0-2])$/u.test(input.period) || [input.paymentsMinor, input.refundsMinor, input.chargebacksMinor, input.printMinor, input.taxMinor].some((amount) => !Number.isSafeInteger(amount) || amount < 0)) throw new PartnerError("VALIDATION", "settlement period or amounts are invalid");
      for (const order of input.paidOrders ?? []) { if (order.orderId.trim() === "" || !/^[A-Z]{3}$/u.test(order.currency) || !Number.isSafeInteger(order.paidMinor) || order.paidMinor < 0 || (order.refundedMinor !== undefined && (!Number.isSafeInteger(order.refundedMinor) || order.refundedMinor < 0)) || (order.kind !== undefined && order.kind !== "digital" && order.kind !== "print")) throw new PartnerError("VALIDATION", "settlement paid order is invalid"); } const periodStart = `${input.period}-01T00:00:00.000Z`; const contract = effectiveContract(state, input.partnerId, input.contractId, periodStart); if (contract === undefined) throw new PartnerError("NOT_FOUND", "effective partner-bound rate contract does not exist"); if (contract.version !== input.contractVersion) throw new PartnerError("CONFLICT", `RATE_VERSION_NOT_EFFECTIVE_FOR_PERIOD: period ${input.period} is governed by version ${contract.version}, not ${input.contractVersion}`); if (contract.currency !== input.currency) throw new PartnerError("VALIDATION", "settlement currency does not match the rate contract currency");
      const periodUsage = state.usage.filter((item) => item.partnerId === input.partnerId && periodFor(state, item) === input.period); const usage = periodUsage.filter((item) => item.currency === input.currency); const currencyMismatched = periodUsage.filter((item) => item.currency !== input.currency); const units = usage.reduce((sum, item) => sum + item.quantity, 0); const billable = Math.max(0, units - contract.includedUnits); const usageCharge = tieredCharge(billable, contract); const commission = Math.round(input.paymentsMinor * contract.channelCommissionBasisPoints / 10_000); const physicalShare = Math.round(input.printMinor * contract.physicalRevenueShareBasisPoints / 10_000); const gross = contract.saasMinor + usageCharge + commission + physicalShare; const base = Math.max(contract.minimumCommitmentMinor, gross); state.lateRefunds ??= {}; const carried = Object.values(state.lateRefunds).filter((item) => item.partnerId === input.partnerId && item.mode === "next_period" && item.targetPeriod === input.period && item.currency === input.currency && item.appliedStatementId === undefined); const carriedTotal = carried.reduce((sum, item) => sum + item.amountMinor, 0); const refundsTotal = input.refundsMinor + carriedTotal; const calculated = base - refundsTotal - input.chargebacksMinor + input.taxMinor; const breakdown: SettlementBreakdown = Object.freeze({ saasMinor: contract.saasMinor, usageChargeMinor: usageCharge, commissionMinor: commission, physicalShareMinor: physicalShare, minimumTopUpMinor: base - gross, refundsMinor: refundsTotal, carriedRefundsMinor: carriedTotal, chargebacksMinor: input.chargebacksMinor, taxMinor: input.taxMinor, calculatedAmountMinor: calculated });
      if (!Number.isSafeInteger(calculated) || calculated < 0) throw new PartnerError("CONFLICT", "settlement calculation produced a negative or unsafe amount");
      const expectedRevenue = usage.reduce((sum, item) => sum + item.revenueMinor, 0); const anomalies = Object.freeze([expectedRevenue !== input.paymentsMinor ? `payment_usage_difference:${input.paymentsMinor - expectedRevenue}` : "", input.refundsMinor > input.paymentsMinor ? "refunds_exceed_payments" : "", ...currencyMismatched.map((item) => `usage_currency_mismatch:${item.id}`), ...reconcileOrders(input, usage), input.chargebacksMinor > input.paymentsMinor ? "chargebacks_exceed_payments" : ""].filter(Boolean)); const unsigned = { id: input.statementId, period: input.period, partnerId: input.partnerId, amountMinor: calculated, state: "draft" as const, currency: input.currency, usageEventIds: Object.freeze(usage.map((item) => item.id)), breakdown, contract: Object.freeze({ id: contract.id, version: contract.version, detailGranularity: contract.detailGranularity ?? "order" }) }; const statement: SettlementStatement = Object.freeze({ ...unsigned, artifactSha256: sha256(stableJson({ ...input, contract, usage, calculated, breakdown, anomalies })) }); for (const item of carried) state.lateRefunds[item.id] = Object.freeze({ ...item, appliedStatementId: input.statementId }); state.statements[input.statementId] = statement; state.statementRequests[input.statementId] = requestSha256; state.settlementAnomalies[input.statementId] = anomalies; state.anomalyDecisions[input.statementId] = {}; return Object.freeze({ statement, anomalies });
    });
  }

  async decideAnomaly(partnerId: string, input: { readonly statementId: string; readonly anomaly: string; readonly decision: "resolved" | "waived"; readonly decidedBy: readonly [string, string]; readonly reason: string; readonly evidenceSha256: string; readonly waiverExpiresAt?: string }): Promise<AnomalyDecision> {
    return this.repository.transaction(partnerId, (state) => { const statement = requiredStatement(state, input.statementId, partnerId); const anomalies = state.settlementAnomalies[input.statementId] ?? []; const [first, second] = input.decidedBy; if (statement.state === "locked" || !anomalies.includes(input.anomaly) || state.anomalyDecisions[input.statementId]?.[input.anomaly] !== undefined || first.trim() === "" || second.trim() === "" || first === second || input.reason.trim() === "" || !digest(input.evidenceSha256) || (input.decision === "waived" && (input.waiverExpiresAt === undefined || !strictUtc(input.waiverExpiresAt) || input.waiverExpiresAt <= this.now().toISOString())) || (input.decision === "resolved" && input.waiverExpiresAt !== undefined)) throw new PartnerError("AUTHORIZATION", "anomaly decision lacks scope, independent approval, evidence, or active waiver"); const decidedBy: readonly [string, string] = Object.freeze([first, second]); const value: AnomalyDecision = Object.freeze({ statementId: input.statementId, anomaly: input.anomaly, decision: input.decision, decidedBy, reason: input.reason, evidenceSha256: input.evidenceSha256, decidedAt: this.now().toISOString(), ...(input.waiverExpiresAt === undefined ? {} : { waiverExpiresAt: input.waiverExpiresAt }) }); (state.anomalyDecisions[input.statementId] ??= {})[input.anomaly] = value; return value; });
  }

  async detail(statementId: string, partnerId: string): Promise<readonly StatementDetailRow[]> { return this.repository.read(partnerId, (state) => projectDetail(state, requiredStatement(state, statementId, partnerId))); }
  /** Partner audience (default) is sanitized: no usage ids, no anomaly detail, no internal decisions. Internal audience is for finance only. */
  async statementArtifact(statementId: string, partnerId: string, audience: "partner" | "internal" = "partner"): Promise<Readonly<{ mediaType: "application/json"; body: string; sha256: string }>> { return this.repository.read(partnerId, (state) => { const statement = requiredStatement(state, statementId, partnerId); const anomalies = state.settlementAnomalies[statementId] ?? []; const body = audience === "internal" ? stableJson({ statement, anomalies, anomalyDecisions: state.anomalyDecisions[statementId] ?? {}, detail: projectDetail(state, statement) }) : stableJson({ statement: toPartnerStatement(statement), anomalyCodes: anomalyCodes(anomalies), detail: projectDetail(state, statement) }); return Object.freeze({ mediaType: "application/json" as const, body, sha256: sha256(body) }); }); }

  async partnerStatementView(statementId: string, partnerId: string): Promise<PartnerStatementView> {
    return this.repository.read(partnerId, (state) => { const statement = requiredStatement(state, statementId, partnerId); return Object.freeze({ statement: toPartnerStatement(statement), anomalyCodes: anomalyCodes(state.settlementAnomalies[statementId] ?? []), resolvedAnomalyCount: Object.keys(state.anomalyDecisions[statementId] ?? {}).length, disputes: Object.values(state.disputes).filter((item) => item.statementId === statementId), appliedAdjustments: Object.freeze(Object.values(state.adjustments).filter((item) => item.statementId === statementId && item.state === "applied").sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)).map((item, index) => Object.freeze({ ref: `adjustment-${index + 1}`, category: item.id.startsWith("late-usage:") ? "late_usage" as const : item.id.startsWith("late-refund:") ? "late_refund" as const : "manual_adjustment" as const, amountMinor: item.amountMinor }))), lateRefunds: Object.freeze(Object.values(state.lateRefunds ?? {}).filter((item) => item.statementId === statementId).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)).map((item, index) => Object.freeze({ ref: `late-refund-${index + 1}`, amountMinor: item.amountMinor, currency: item.currency, mode: item.mode, ...(item.targetPeriod === undefined ? {} : { targetPeriod: item.targetPeriod }) })))}); });
  }

  async submitDispute(input: { readonly id: string; readonly statementId: string; readonly partnerId: string; readonly reason: string; readonly attachmentSha256: string }): Promise<SettlementDispute> { return this.repository.transaction(input.partnerId, (state) => { const statement = state.statements[input.statementId]; if (statement === undefined || statement.partnerId !== input.partnerId || input.reason.trim() === "" || !digest(input.attachmentSha256) || state.disputes[input.id] !== undefined) throw new PartnerError("AUTHORIZATION", "settlement dispute is invalid or outside partner scope"); const value: SettlementDispute = Object.freeze({ ...input, state: "open" }); state.disputes[input.id] = value; return value; }); }
  async resolveDispute(partnerId: string, id: string, actorRoles: readonly string[], resolution: string): Promise<SettlementDispute> { return this.repository.transaction(partnerId, (state) => { const current = state.disputes[id]; if (current === undefined || current.state !== "open" || !actorRoles.includes("settlement_dispute_resolve") || resolution.trim() === "") throw new PartnerError("AUTHORIZATION", "settlement dispute resolution is not authorized"); const next: SettlementDispute = Object.freeze({ ...current, state: "resolved", resolution }); state.disputes[id] = next; return next; }); }
  async proposeAdjustment(partnerId: string, input: { readonly id: string; readonly statementId: string; readonly amountMinor: number; readonly reason: string; readonly attachmentSha256: string; readonly proposedBy: string }): Promise<void> { await this.repository.transaction(partnerId, (state) => { const priorAdjustment = state.adjustments[input.id]; if (priorAdjustment !== undefined && priorAdjustment.statementId === input.statementId && priorAdjustment.amountMinor === input.amountMinor && priorAdjustment.reason === input.reason && priorAdjustment.attachmentSha256 === input.attachmentSha256 && priorAdjustment.proposedBy === input.proposedBy) return; const statement = state.statements[input.statementId]; if (statement === undefined || statement.partnerId !== partnerId || statement.state === "locked" || !Number.isSafeInteger(input.amountMinor) || input.amountMinor === 0 || statement.amountMinor + input.amountMinor < 0 || input.reason.trim() === "" || input.proposedBy.trim() === "" || !digest(input.attachmentSha256) || state.adjustments[input.id] !== undefined) throw new PartnerError("VALIDATION", "settlement adjustment requires a mutable statement and non-negative resulting amount"); state.adjustments[input.id] = Object.freeze({ ...input, approvals: [], state: "proposed" }); }); }
  async approveAdjustment(partnerId: string, id: string, actorId: string): Promise<readonly string[]> { return this.repository.transaction(partnerId, (state) => { const current = state.adjustments[id]; if (current !== undefined && actorId.trim() !== "" && current.approvals.includes(actorId)) return current.approvals; if (current === undefined || current.approvals.includes(actorId) || current.proposedBy === actorId || actorId.trim() === "") throw new PartnerError("CONFLICT", "settlement adjustment approval is invalid"); const next: SettlementAdjustment = Object.freeze({ ...current, approvals: Object.freeze([...current.approvals, actorId]) }); state.adjustments[id] = next; return next.approvals; }); }
  async applyAdjustment(partnerId: string, id: string, actorId: string): Promise<SettlementStatement> { return this.repository.transaction(partnerId, (state) => { const adjustment = state.adjustments[id]; if (adjustment !== undefined && adjustment.state === "applied" && adjustment.appliedBy === actorId) return requiredStatement(state, adjustment.statementId, partnerId); if (adjustment === undefined || adjustment.state !== "proposed" || adjustment.approvals.length < 2 || adjustment.approvals.includes(actorId) || adjustment.proposedBy === actorId) throw new PartnerError("AUTHORIZATION", "settlement adjustment lacks independent two-person approval"); const statement = requiredStatement(state, adjustment.statementId, partnerId); const amountMinor = statement.amountMinor + adjustment.amountMinor; if (statement.state === "locked" || amountMinor < 0 || !Number.isSafeInteger(amountMinor)) throw new PartnerError("CONFLICT", "settlement adjustment would make the statement invalid"); const next: SettlementStatement = Object.freeze({ ...statement, amountMinor, artifactSha256: sha256(`${statement.artifactSha256}:${stableJson(adjustment)}`) }); state.statements[statement.id] = next; state.adjustments[id] = Object.freeze({ ...adjustment, state: "applied" as const, appliedBy: actorId }); return next; }); }

  async lock(partnerId: string, statementId: string, accountingExportSha256: string): Promise<SettlementStatement> { return this.repository.transaction(partnerId, (state) => { const current = state.statements[statementId]; if (current !== undefined && current.partnerId === partnerId && current.state === "locked" && digest(accountingExportSha256) && accountingExportSha256 === buildAccountingExport(state, current).sha256) return current; const hasOpenDispute = Object.values(state.disputes).some((item) => item.statementId === statementId && item.state === "open"); const unresolved = (state.settlementAnomalies[statementId] ?? []).filter((anomaly) => { const decision = state.anomalyDecisions[statementId]?.[anomaly]; return decision === undefined || (decision.decision === "waived" && (decision.waiverExpiresAt === undefined || decision.waiverExpiresAt <= this.now().toISOString())); }); if (current === undefined || current.partnerId !== partnerId || current.state === "locked" || !digest(accountingExportSha256) || (current !== undefined && accountingExportSha256 !== buildAccountingExport(state, current).sha256) || hasOpenDispute || Object.values(state.adjustments).some((item) => item.statementId === statementId && item.state === "proposed" && isSystemProposer(item.proposedBy)) || unresolved.length > 0) throw new PartnerError("VALIDATION", "statement, accounting export, dispute, or anomaly decision state is invalid"); const next: SettlementStatement = Object.freeze({ ...current, state: "locked", artifactSha256: sha256(`${current.artifactSha256}:${accountingExportSha256}:${stableJson(state.anomalyDecisions[statementId] ?? {})}`) }); state.statements[statementId] = next; return next; }); }

  /** Server-generated balanced accounting export; lock() accepts only this exact digest, never a caller-asserted one. */
  async accountingExport(partnerId: string, statementId: string): Promise<Readonly<{ mediaType: "application/json"; body: string; sha256: string; lines: readonly AccountingExportLine[] }>> { return this.repository.read(partnerId, (state) => buildAccountingExport(state, requiredStatement(state, statementId, partnerId))); }

  /** Natural-key idempotent ingest: the same event id with an identical payload replays; a different payload is rejected. */
  async ingestOnce(input: Omit<UsageEvent, "previousSha256" | "eventSha256">): Promise<Readonly<{ event: UsageEvent; replayed: boolean }>> {
    return this.repository.transaction(input.partnerId, (state) => {
      const prior = state.usage.find((item) => item.id === input.id);
      if (prior !== undefined) { const { previousSha256: _previous, eventSha256: _digest, ...stored } = prior; if (stableJson(stored) !== stableJson(input)) throw new PartnerError("CONFLICT", "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: usage event id was reused with a different payload"); return Object.freeze({ event: prior, replayed: true }); }
      return Object.freeze({ event: ingestState(state, input), replayed: false });
    });
  }

  async publishContractOnce(value: RateContract): Promise<Readonly<{ contract: RateContract; replayed: boolean }>> {
    const prior = await this.repository.read(value.partnerId, (state) => state.contracts[`${value.id}:${value.version}`]);
    if (prior !== undefined) { if (stableJson(prior) !== stableJson(value)) throw new PartnerError("CONFLICT", "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: rate contract version was reused with a different payload"); return Object.freeze({ contract: prior, replayed: true }); }
    await this.publishContract(value);
    return Object.freeze({ contract: value, replayed: false });
  }

  /** Two-person anomaly decision, step 1: the first authenticated actor records the proposal. */
  async proposeAnomalyDecision(partnerId: string, input: { readonly statementId: string; readonly anomaly: string; readonly decision: "resolved" | "waived"; readonly reason: string; readonly evidenceSha256: string; readonly waiverExpiresAt?: string; readonly proposedBy: string }): Promise<PendingAnomalyDecision> {
    return this.repository.transaction(partnerId, (state) => {
      const statement = requiredStatement(state, input.statementId, partnerId); const key = `${input.statementId}::${input.anomaly}`; state.pendingAnomalyDecisions ??= {};
      if (statement.state === "locked" || !(state.settlementAnomalies[input.statementId] ?? []).includes(input.anomaly) || state.anomalyDecisions[input.statementId]?.[input.anomaly] !== undefined || input.proposedBy.trim() === "" || input.reason.trim() === "" || !digest(input.evidenceSha256) || (input.decision !== "resolved" && input.decision !== "waived") || (input.decision === "waived" && (input.waiverExpiresAt === undefined || !strictUtc(input.waiverExpiresAt) || input.waiverExpiresAt <= this.now().toISOString())) || (input.decision === "resolved" && input.waiverExpiresAt !== undefined)) throw new PartnerError("AUTHORIZATION", "anomaly decision lacks scope, evidence, or active waiver");
      const awaiting = state.pendingAnomalyDecisions[key]; if (awaiting !== undefined) { if (awaiting.proposedBy === input.proposedBy && awaiting.decision === input.decision && awaiting.reason === input.reason && awaiting.evidenceSha256 === input.evidenceSha256 && awaiting.waiverExpiresAt === input.waiverExpiresAt) return awaiting; throw new PartnerError("CONFLICT", "an anomaly decision proposal is already awaiting independent confirmation"); }
      const value: PendingAnomalyDecision = Object.freeze({ statementId: input.statementId, anomaly: input.anomaly, decision: input.decision, reason: input.reason, evidenceSha256: input.evidenceSha256, ...(input.waiverExpiresAt === undefined ? {} : { waiverExpiresAt: input.waiverExpiresAt }), proposedBy: input.proposedBy, proposedAt: this.now().toISOString() });
      state.pendingAnomalyDecisions[key] = value; return value;
    });
  }

  /** Step 2: a different authenticated actor confirms; only then does the decision become effective. */
  async confirmAnomalyDecision(partnerId: string, input: { readonly statementId: string; readonly anomaly: string; readonly confirmedBy: string }): Promise<AnomalyDecision> {
    return this.repository.transaction(partnerId, (state) => {
      const statement = requiredStatement(state, input.statementId, partnerId); const key = `${input.statementId}::${input.anomaly}`; const pending = state.pendingAnomalyDecisions?.[key]; const settledDecision = state.anomalyDecisions[input.statementId]?.[input.anomaly]; if (settledDecision !== undefined && settledDecision.decidedBy[1] === input.confirmedBy) return settledDecision;
      if (pending === undefined || statement.state === "locked" || input.confirmedBy.trim() === "" || input.confirmedBy === pending.proposedBy || state.anomalyDecisions[input.statementId]?.[input.anomaly] !== undefined || (pending.decision === "waived" && (pending.waiverExpiresAt === undefined || pending.waiverExpiresAt <= this.now().toISOString()))) throw new PartnerError("AUTHORIZATION", "anomaly decision confirmation requires a pending proposal and an independent second approver");
      const decidedBy: readonly [string, string] = Object.freeze([pending.proposedBy, input.confirmedBy]);
      const value: AnomalyDecision = Object.freeze({ statementId: pending.statementId, anomaly: pending.anomaly, decision: pending.decision, decidedBy, reason: pending.reason, evidenceSha256: pending.evidenceSha256, decidedAt: this.now().toISOString(), ...(pending.waiverExpiresAt === undefined ? {} : { waiverExpiresAt: pending.waiverExpiresAt }) });
      (state.anomalyDecisions[input.statementId] ??= {})[input.anomaly] = value; delete state.pendingAnomalyDecisions![key]; return value;
    });
  }

  async statementView(statementId: string, partnerId: string): Promise<StatementView> {
    return this.repository.read(partnerId, (state) => { const statement = requiredStatement(state, statementId, partnerId); return Object.freeze({ statement, anomalies: state.settlementAnomalies[statementId] ?? [], anomalyDecisions: state.anomalyDecisions[statementId] ?? {}, pendingAnomalyDecisions: Object.values(state.pendingAnomalyDecisions ?? {}).filter((item) => item.statementId === statementId), disputes: Object.values(state.disputes).filter((item) => item.statementId === statementId), adjustments: Object.values(state.adjustments).filter((item) => item.statementId === statementId), lateRefunds: Object.values(state.lateRefunds ?? {}).filter((item) => item.statementId === statementId) }); });
  }

  /** Refund arriving after lock: carried into the first unsettled later period, or reopens the statement behind a mandatory two-person adjustment. History is never rewritten silently. */
  async lateRefund(input: Omit<LateRefund, "targetPeriod" | "appliedStatementId" | "adjustmentId">): Promise<LateRefund> {
    return this.repository.transaction(input.partnerId, (state) => {
      state.lateRefunds ??= {}; const prior = state.lateRefunds[input.id];
      if (prior !== undefined) { const same = prior.partnerId === input.partnerId && prior.statementId === input.statementId && prior.orderId === input.orderId && prior.amountMinor === input.amountMinor && prior.currency === input.currency && prior.reason === input.reason && prior.mode === input.mode; if (!same) throw new PartnerError("CONFLICT", "late refund id was reused with a different payload"); return prior; }
      const statement = requiredStatement(state, input.statementId, input.partnerId);
      if (input.id.trim() === "" || input.orderId.trim() === "" || input.reason.trim() === "" || !Number.isSafeInteger(input.amountMinor) || input.amountMinor < 1 || (input.mode !== "next_period" && input.mode !== "reopen") || input.currency !== statement.currency) throw new PartnerError("VALIDATION", "late refund is invalid or its currency differs from the statement");
      if (statement.state !== "locked") throw new PartnerError("CONFLICT", "LATE_REFUND_REQUIRES_LOCKED_STATEMENT: refunds before lock belong in the settlement request");
      const core = { id: input.id, partnerId: input.partnerId, statementId: input.statementId, orderId: input.orderId, amountMinor: input.amountMinor, currency: input.currency, reason: input.reason, mode: input.mode };
      let value: LateRefund;
      if (input.mode === "next_period") { const target = firstUnsettledPeriodAfter(state, input.partnerId, statement.period); value = Object.freeze({ ...core, targetPeriod: target }); }
      else { if (statement.amountMinor - input.amountMinor < 0) throw new PartnerError("CONFLICT", "LATE_REFUND_EXCEEDS_STATEMENT: carry the refund into the next period instead of reopening"); const adjustmentId = `late-refund:${input.id}`; state.statements[statement.id] = Object.freeze({ ...statement, state: "reopened" as const }); state.adjustments[adjustmentId] = Object.freeze({ id: adjustmentId, statementId: statement.id, amountMinor: -input.amountMinor, reason: `late refund ${input.id}: ${input.reason}`, attachmentSha256: sha256(stableJson(core)), proposedBy: LATE_REFUND_ACTOR, approvals: [], state: "proposed" as const }); value = Object.freeze({ ...core, adjustmentId }); }
      state.lateRefunds[input.id] = value; return value;
    });
  }

  /** Usage that arrives after lock: billed in the first unsettled later period, or the statement is reopened behind a two-person adjustment for exactly the marginal charge. */
  async lateEvent(event: Omit<UsageEvent, "previousSha256" | "eventSha256">, lockedStatementId: string, mode: "next_period" | "reopen"): Promise<void> {
    await this.repository.transaction(event.partnerId, (state) => {
      const statement = state.statements[lockedStatementId];
      if (statement === undefined || statement.partnerId !== event.partnerId) throw new PartnerError("CONFLICT", "late-event handling requires the matching locked statement");
      if (mode !== "next_period" && mode !== "reopen") throw new PartnerError("VALIDATION", "late usage mode must be next_period or reopen");
      const prior = state.usage.find((item) => item.id === event.id);
      if (prior !== undefined) {
        const { previousSha256: _previous, eventSha256: _digest, ...stored } = prior;
        const sameMode = mode === "next_period" ? state.usageAllocations[prior.id] !== undefined : statement.usageEventIds.includes(prior.id);
        if (stableJson(stored) !== stableJson(event) || !sameMode) throw new PartnerError("CONFLICT", "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: late usage event id was reused with a different payload or mode");
        return;
      }
      if (statement.state !== "locked") throw new PartnerError("CONFLICT", "late-event handling requires the matching locked statement");
      if (event.currency !== statement.currency) throw new PartnerError("VALIDATION", "late usage currency differs from the statement currency");
      if (!strictUtc(event.occurredAt) || event.occurredAt.slice(0, 7) !== statement.period) throw new PartnerError("VALIDATION", "late usage does not belong to the locked statement period");
      const ingested = ingestState(state, event, true);
      if (mode === "next_period") { state.usageAllocations[ingested.id] = firstUnsettledPeriodAfter(state, event.partnerId, statement.period); return; }
      const contract = state.contracts[`${statement.contract.id}:${statement.contract.version}`];
      if (contract === undefined) throw new PartnerError("CONFLICT", "the statement rate contract is no longer resolvable");
      const b = statement.breakdown; const units = [...statement.usageEventIds, ingested.id].reduce((sum, id) => sum + (state.usage.find((item) => item.id === id)?.quantity ?? 0), 0);
      const usageCharge = tieredCharge(Math.max(0, units - contract.includedUnits), contract); const previousBase = b.saasMinor + b.usageChargeMinor + b.commissionMinor + b.physicalShareMinor + b.minimumTopUpMinor;
      const delta = Math.max(contract.minimumCommitmentMinor, b.saasMinor + usageCharge + b.commissionMinor + b.physicalShareMinor) - previousBase;
      if (!Number.isSafeInteger(delta)) throw new PartnerError("CONFLICT", "late usage produced an unsafe amount");
      state.statements[statement.id] = Object.freeze({ ...statement, state: "reopened" as const, usageEventIds: Object.freeze([...statement.usageEventIds, ingested.id]) });
      if (delta !== 0) { const adjustmentId = `late-usage:${ingested.id}`; state.adjustments[adjustmentId] = Object.freeze({ id: adjustmentId, statementId: statement.id, amountMinor: delta, reason: `late usage ${ingested.id}`, attachmentSha256: sha256(stableJson(event)), proposedBy: LATE_USAGE_ACTOR, approvals: [], state: "proposed" as const }); }
    });
  }
  async allocationPeriod(partnerId: string, eventId: string): Promise<string> { return this.repository.read(partnerId, (state) => { const event = state.usage.find((item) => item.id === eventId); if (event === undefined) throw new PartnerError("NOT_FOUND", "usage event does not exist"); return periodFor(state, event); }); }
}

function ingestState(state: PartnerSettlementState, input: Omit<UsageEvent, "previousSha256" | "eventSha256">, allowSettledPeriod = false): UsageEvent {
  if (!allowSettledPeriod && strictUtc(input.occurredAt) && Object.values(state.statements).some((item) => item.partnerId === input.partnerId && item.period === input.occurredAt.slice(0, 7))) throw new PartnerError("CONFLICT", "USAGE_PERIOD_ALREADY_SETTLED: usage for a settled period must enter through the late-event flow (next_period or reopen)"); if (state.usage.some((item) => item.id === input.id) || input.quantity < 1 || !Number.isSafeInteger(input.quantity) || input.costMinor < 0 || input.revenueMinor < 0 || !Number.isSafeInteger(input.costMinor) || !Number.isSafeInteger(input.revenueMinor) || !strictUtc(input.occurredAt) || !/^[A-Z]{3}$/u.test(input.currency) || [input.partnerId, input.storeId, input.sku, input.model, input.unit, input.orderId].some((field) => field.trim() === "" || field.length > 200) || !isAnonymousCustomerRef(input.customerPseudonym)) throw new PartnerError("VALIDATION", "usage event is invalid, duplicated, carries a non-anonymous customer reference, or lacks a valid currency"); const unsigned = { ...input, previousSha256: state.usage.at(-1)?.eventSha256 ?? "0".repeat(64) }; const value: UsageEvent = Object.freeze({ ...unsigned, eventSha256: sha256(stableJson(unsigned)) }); state.usage.push(value); return value; }
function requiredStatement(state: Readonly<PartnerSettlementState>, statementId: string, partnerId: string): SettlementStatement { const statement = state.statements[statementId]; if (statement === undefined || statement.partnerId !== partnerId) throw new PartnerError("AUTHORIZATION", "settlement statement is outside partner scope"); return statement; }
export interface AccountingExportLine { readonly account: string; readonly debitMinor: number; readonly creditMinor: number }
function buildAccountingExport(state: Readonly<PartnerSettlementState>, statement: SettlementStatement): Readonly<{ mediaType: "application/json"; body: string; sha256: string; lines: readonly AccountingExportLine[] }> {
  const b = statement.breakdown; const adjustments = Object.values(state.adjustments).filter((item) => item.statementId === statement.id && item.state === "applied").sort((a, c) => (a.id < c.id ? -1 : a.id > c.id ? 1 : 0)); const adjustmentTotal = adjustments.reduce((sum, item) => sum + item.amountMinor, 0);
  const candidates: AccountingExportLine[] = [
    { account: "partner_saas_revenue", debitMinor: 0, creditMinor: b.saasMinor }, { account: "partner_usage_revenue", debitMinor: 0, creditMinor: b.usageChargeMinor }, { account: "channel_commission_revenue", debitMinor: 0, creditMinor: b.commissionMinor },
    { account: "physical_revenue_share", debitMinor: 0, creditMinor: b.physicalShareMinor }, { account: "minimum_commitment_topup", debitMinor: 0, creditMinor: b.minimumTopUpMinor }, { account: "tax_payable", debitMinor: 0, creditMinor: b.taxMinor },
    { account: "settlement_adjustment", debitMinor: adjustmentTotal < 0 ? -adjustmentTotal : 0, creditMinor: adjustmentTotal > 0 ? adjustmentTotal : 0 },
    { account: "partner_refunds", debitMinor: b.refundsMinor, creditMinor: 0 }, { account: "partner_chargebacks", debitMinor: b.chargebacksMinor, creditMinor: 0 }, { account: "partner_settlement_receivable", debitMinor: statement.amountMinor, creditMinor: 0 },
  ];
  const lines = Object.freeze(candidates.filter((line) => line.debitMinor !== 0 || line.creditMinor !== 0).map((line) => Object.freeze(line)));
  const debit = lines.reduce((sum, line) => sum + line.debitMinor, 0); const credit = lines.reduce((sum, line) => sum + line.creditMinor, 0);
  if (debit !== credit || !Number.isSafeInteger(debit)) throw new PartnerError("CONFLICT", "settlement accounting export is unbalanced");
  const body = stableJson({ schemaVersion: "ltm.partner-accounting-export.v1", statementId: statement.id, partnerId: statement.partnerId, period: statement.period, currency: statement.currency, lines, appliedAdjustmentIds: adjustments.map((item) => item.id), anomalyDecisions: state.anomalyDecisions[statement.id] ?? {} });
  return Object.freeze({ mediaType: "application/json" as const, body, sha256: sha256(body), lines });
}
function toPartnerStatement(statement: SettlementStatement): PartnerStatement { const { usageEventIds: _ids, ...visible } = statement; return Object.freeze(visible); }
function anomalyCodes(anomalies: readonly string[]): readonly Readonly<{ code: string; count: number }>[] { const counts = new Map<string, number>(); for (const anomaly of anomalies) { const code = anomaly.split(":")[0] as string; counts.set(code, (counts.get(code) ?? 0) + 1); } return Object.freeze([...counts.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([code, count]) => Object.freeze({ code, count }))); }
function firstUnsettledPeriodAfter(state: Readonly<PartnerSettlementState>, partnerId: string, period: string): string { let target = nextPeriod(period); while (Object.values(state.statements).some((item) => item.partnerId === partnerId && item.period === target)) target = nextPeriod(target); return target; }
function projectDetail(state: Readonly<PartnerSettlementState>, statement: SettlementStatement): readonly StatementDetailRow[] {
  const billed = new Set(statement.usageEventIds); const events = state.usage.filter((item) => item.partnerId === statement.partnerId && billed.has(item.id)); const granularity = statement.contract.detailGranularity;
  if (granularity === "order") return Object.freeze(events.map(({ storeId, sku, unit, quantity, orderId }) => Object.freeze({ storeId, sku, unit, quantity, orderId })));
  const buckets = new Map<string, { storeId?: string; sku?: string; unit?: string; quantity: number }>();
  for (const event of events) { const key = granularity === "summary" ? "all" : granularity === "store" ? event.storeId : `${event.sku}\u0000${event.unit}`; const bucket = buckets.get(key) ?? (granularity === "summary" ? { quantity: 0 } : granularity === "store" ? { storeId: event.storeId, quantity: 0 } : { sku: event.sku, unit: event.unit, quantity: 0 }); bucket.quantity += event.quantity; buckets.set(key, bucket); }
  return Object.freeze([...buckets.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, bucket]) => Object.freeze(bucket)));
}
function reconcileOrders(input: SettlementRequest, billableUsage: readonly UsageEvent[]): string[] {
  if (input.paidOrders === undefined) return [];
  const anomalies: string[] = []; const seen = new Map<string, PaidOrderRecord>(); let digital = 0; let print = 0; let refunded = 0;
  for (const order of input.paidOrders) {
    if (seen.has(order.orderId)) { anomalies.push(`duplicate_paid_order:${order.orderId}`); continue; }
    seen.set(order.orderId, order);
    if (order.currency !== input.currency) { anomalies.push(`order_currency_mismatch:${order.orderId}`); continue; }
    if ((order.kind ?? "digital") === "print") print += order.paidMinor; else digital += order.paidMinor;
    const orderRefund = order.refundedMinor ?? 0; refunded += orderRefund; if (orderRefund > order.paidMinor) anomalies.push(`order_refund_exceeds_payment:${order.orderId}`);
  }
  const usageOrders = new Set(billableUsage.map((item) => item.orderId));
  for (const id of [...usageOrders].sort()) if (!seen.has(id)) anomalies.push(`usage_without_paid_order:${id}`);
  for (const [id, order] of [...seen.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) if ((order.kind ?? "digital") === "digital" && order.currency === input.currency && !usageOrders.has(id)) anomalies.push(`paid_order_without_usage:${id}`);
  if (digital !== input.paymentsMinor) anomalies.push(`payments_order_total_difference:${digital - input.paymentsMinor}`);
  if (print !== input.printMinor) anomalies.push(`print_order_total_difference:${print - input.printMinor}`);
  if (refunded !== input.refundsMinor) anomalies.push(`refunds_order_total_difference:${refunded - input.refundsMinor}`);
  return anomalies;
}
function isUtcMonthStart(value: string): boolean { return /^\d{4}-\d{2}-01T00:00:00\.000Z$/u.test(value) && strictUtc(value); }
function isAnonymousCustomerRef(value: string): boolean { return value.trim() === value && value.length >= 4 && value.length <= 128 && !/[@\s]/u.test(value) && !/^[+\d][\d()-]{6,}$/u.test(value); }
function effectiveContract(state: Readonly<PartnerSettlementState>, partnerId: string, contractId: string, periodStart: string): RateContract | undefined { return Object.values(state.contracts).filter((item) => item.partnerId === partnerId && item.id === contractId && item.effectiveFrom <= periodStart && (item.effectiveUntil === undefined || item.effectiveUntil > periodStart)).sort((a, b) => (a.effectiveFrom === b.effectiveFrom ? b.version - a.version : a.effectiveFrom < b.effectiveFrom ? 1 : -1))[0]; }
function periodFor(state: Readonly<PartnerSettlementState>, event: UsageEvent): string { return state.usageAllocations[event.id] ?? event.occurredAt.slice(0, 7); }
function tieredCharge(units: number, contract: RateContract): number { if (contract.tiers.length === 0) return units * contract.perUnitMinor; let remaining = units; let previous = 0; let total = 0; for (const tier of contract.tiers) { const available = Math.max(0, tier.throughUnits - previous); const consumed = Math.min(remaining, available); total += consumed * tier.perUnitMinor; remaining -= consumed; previous = tier.throughUnits; if (remaining === 0) return total; } return total + remaining * contract.perUnitMinor; }
function nextPeriod(period: string): string { const [yearText, monthText] = period.split("-"); const year = Number(yearText); const month = Number(monthText); return month === 12 ? `${year + 1}-01` : `${year}-${String(month + 1).padStart(2, "0")}`; }
