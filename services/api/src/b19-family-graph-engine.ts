import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { DomainError, type JsonObject } from "@ltm/core";

export const B19_SUPPORTED_POLICY_VERSIONS = ["ltm.b19.family-graph-consent.v1"] as const;
export type B19PolicyVersion = (typeof B19_SUPPORTED_POLICY_VERSIONS)[number];

export const B19_DECLARED_RELATIONSHIP_TYPES = [
  "parent",
  "child",
  "spouse",
  "sibling",
  "guardian",
  "co_guardian",
  "grandparent",
  "grandchild",
  "relative_declared",
  "friend_collaborator",
] as const;
export type B19DeclaredRelationshipType = (typeof B19_DECLARED_RELATIONSHIP_TYPES)[number];

export const B19_RELATIONSHIP_STATUSES = [
  "pending_counterparty_confirmation",
  "active_confirmed",
  "rejected_by_counterparty",
  "contested_frozen",
  "severed",
] as const;
export type B19RelationshipStatus = (typeof B19_RELATIONSHIP_STATUSES)[number];

export const B19_PROJECT_STAGES = [
  "generation",
  "public_sharing",
  "marketing",
  "print_fulfillment",
  "partner_delivery",
] as const;
export type B19ProjectStage = (typeof B19_PROJECT_STAGES)[number];

export const B19_HIGH_RISK_STAGES: readonly B19ProjectStage[] = [
  "public_sharing",
  "marketing",
  "print_fulfillment",
  "partner_delivery",
] as const;

export const B19_MINOR_STATUTORILY_PROHIBITED_STAGES: readonly B19ProjectStage[] = [
  "public_sharing",
  "marketing",
] as const;

export const B19_PARTICIPANT_DECISION_KINDS = [
  "accept",
  "reject",
  "restrict_purposes",
  "withdraw",
] as const;
export type B19ParticipantDecisionKind = (typeof B19_PARTICIPANT_DECISION_KINDS)[number];

export const B19_GRAPH_ROLES = [
  "guardian",
  "co_guardian",
  "household_admin",
  "photographer_agent",
  "temporary_collaborator",
] as const;
export type B19GraphRole = (typeof B19_GRAPH_ROLES)[number];

export const B19_CO_GUARDIAN_QUORUM_MODES = [
  "all_guardians_required",
  "any_guardian_unless_opposed",
] as const;
export type B19CoGuardianQuorumMode = (typeof B19_CO_GUARDIAN_QUORUM_MODES)[number];

export const B19_ROLE_ACTIONS = [
  "graph:manage_structure",
  "invitation:send",
  "invitation:revoke",
  "invitation:send_customer_consent_request",
  "project:create",
  "project:intake_prepare",
  "project:curate_draft",
  "project:view",
  "project:comment",
  "project:view_minor_related",
  "role:grant_bounded_collaborator",
  "minor:grant_bounded_stage_consent",
  "minor:withdraw_consent",
  "minor:veto_stage",
  "adult:proxy_consent",
] as const;
export type B19RoleAction = (typeof B19_ROLE_ACTIONS)[number];

export const B19_FREEZE_TRIGGERS = [
  "relationship_dispute",
  "divorce_separation",
  "guardianship_change",
  "member_exit",
] as const;
export type B19FreezeTrigger = (typeof B19_FREEZE_TRIGGERS)[number];

export const B19_MINIMIZED_EVIDENCE_CLASSES = [
  "court_order_digest",
  "notarized_guardianship_digest",
  "mutual_settlement_digest",
  "identity_challenge_digest",
  "member_exit_signed_notice_digest",
] as const;
export type B19MinimizedEvidenceClass = (typeof B19_MINIMIZED_EVIDENCE_CLASSES)[number];

export const B19_MINIMIZED_EVIDENCE_SUMMARY_CODES = [
  "FORGED_KINSHIP_CHALLENGE",
  "DIVORCE_HOUSEHOLD_SEPARATION",
  "CO_GUARDIAN_DISAGREEMENT",
  "GUARDIANSHIP_REASSIGNMENT",
  "VOLUNTARY_MEMBER_EXIT",
] as const;
export type B19MinimizedEvidenceSummaryCode = (typeof B19_MINIMIZED_EVIDENCE_SUMMARY_CODES)[number];

export const B19_FREEZE_RESOLUTION_OUTCOMES = [
  "uphold_claim_and_sever",
  "reassign_guardianship",
  "confirm_member_exit_detach",
  "dismiss_with_audit",
] as const;
export type B19FreezeResolutionOutcome = (typeof B19_FREEZE_RESOLUTION_OUTCOMES)[number];

export interface B19RolePolicySpec {
  readonly role: B19GraphRole;
  readonly maxLeaseDurationHours: number;
  readonly requiresTargetMinorParticipants: boolean;
  readonly requiresProjectScope: boolean;
  readonly canProxyAdultConsent: false;
  readonly allowedActions: readonly B19RoleAction[];
  readonly prohibitedStagesDirectTrigger: readonly B19ProjectStage[];
}

export const B19_ROLE_POLICY_TABLE: Readonly<Record<B19GraphRole, B19RolePolicySpec>> = Object.freeze({
  guardian: Object.freeze({
    role: "guardian",
    maxLeaseDurationHours: 24 * 365,
    requiresTargetMinorParticipants: true,
    requiresProjectScope: false,
    canProxyAdultConsent: false,
    allowedActions: Object.freeze([
      "minor:grant_bounded_stage_consent",
      "minor:withdraw_consent",
      "minor:veto_stage",
      "project:view_minor_related",
      "project:view",
    ] as const),
    prohibitedStagesDirectTrigger: Object.freeze(["public_sharing", "marketing"] as const),
  }),
  co_guardian: Object.freeze({
    role: "co_guardian",
    maxLeaseDurationHours: 24 * 365,
    requiresTargetMinorParticipants: true,
    requiresProjectScope: false,
    canProxyAdultConsent: false,
    allowedActions: Object.freeze([
      "minor:grant_bounded_stage_consent",
      "minor:withdraw_consent",
      "minor:veto_stage",
      "project:view_minor_related",
      "project:view",
    ] as const),
    prohibitedStagesDirectTrigger: Object.freeze(["public_sharing", "marketing"] as const),
  }),
  household_admin: Object.freeze({
    role: "household_admin",
    maxLeaseDurationHours: 24 * 365,
    requiresTargetMinorParticipants: false,
    requiresProjectScope: false,
    canProxyAdultConsent: false,
    allowedActions: Object.freeze([
      "graph:manage_structure",
      "invitation:send",
      "invitation:revoke",
      "project:create",
      "project:curate_draft",
      "project:view",
      "role:grant_bounded_collaborator",
    ] as const),
    prohibitedStagesDirectTrigger: Object.freeze([] as const),
  }),
  photographer_agent: Object.freeze({
    role: "photographer_agent",
    maxLeaseDurationHours: 72,
    requiresTargetMinorParticipants: false,
    requiresProjectScope: true,
    canProxyAdultConsent: false,
    allowedActions: Object.freeze([
      "project:intake_prepare",
      "project:curate_draft",
      "project:view",
      "invitation:send_customer_consent_request",
    ] as const),
    prohibitedStagesDirectTrigger: Object.freeze(["public_sharing", "marketing"] as const),
  }),
  temporary_collaborator: Object.freeze({
    role: "temporary_collaborator",
    maxLeaseDurationHours: 24 * 7,
    requiresTargetMinorParticipants: false,
    requiresProjectScope: true,
    canProxyAdultConsent: false,
    allowedActions: Object.freeze([
      "project:view",
      "project:comment",
      "project:curate_draft",
    ] as const),
    prohibitedStagesDirectTrigger: Object.freeze([
      "public_sharing",
      "marketing",
      "print_fulfillment",
      "partner_delivery",
    ] as const),
  }),
});

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{1,127}$/;
const CANONICAL_EVIDENCE_CODE_RE = /^[A-Z0-9][A-Z0-9._:-]{1,63}$/;
const SHA256_RE = /^[a-f0-9]{64}$/;
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/;
const SUBSTRING_EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;

const FORBIDDEN_KINSHIP_OR_PROFILING_KEY_PATTERNS: readonly RegExp[] = [
  /face[_-]?sim/i,
  /facial[_-]?sim/i,
  /biometric/i,
  /embedding/i,
  /cosine[_-]?dist/i,
  /surname[_-]?(match|proof|infer|score)/i,
  /last[_-]?name[_-]?(match|proof|infer|score)/i,
  /dna[_-]?/i,
  /genetic/i,
  /kinship[_-]?(score|prob|infer)/i,
  /ad[_-]?(segment|profile|target|persona)/i,
  /advertis/i,
  /insurance[_-]?(price|pricing|tier|risk|score|underwrit)/i,
  /underwrit/i,
  /credit[_-]?(score|tier|decision)/i,
  /actuarial/i,
];

const RAW_PII_PATTERNS: readonly RegExp[] = [
  /(?<![0-9])\d{6}[-.\s]?\d{8}[-.\s]?\d{3}[0-9Xx](?![0-9A-Za-z])/, // CN 18-digit ID number (with or without separators/prefix)
  /(?<![0-9])\d{15}(?![0-9])/, // 15-digit legacy ID / long numeric identifier
  /(?<![0-9])\d{3}-\d{2}-\d{4}(?![0-9])/, // US SSN
  /(?<![0-9])(?:\+?[0-9]{1,3}[-.\s]?)?(?:1[3-9][0-9][-.\s]?[0-9]{4}[-.\s]?[0-9]{4}|[0-9]{3}[-.\s][0-9]{3,4}[-.\s][0-9]{4})(?![0-9])/, // raw or hyphenated phone number
  /-----BEGIN [A-Z0-9 ]+-----/,
  /[a-z][a-z0-9+.-]*:\/\//i, // any raw URL / URI scheme (https://, s3://, file://, etc.)
  /data:[a-z0-9/+.-]+[,;]/i, // any data: URI blob
  /\beyJ[A-Za-z0-9_-]{10,}\./, // JWT token
  /\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/i, // bearer token
  /\bb19inv_v1\./i, // raw invitation token
];

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      if (obj[key] !== undefined) {
        out[key] = canonicalizeValue(obj[key]);
      }
    }
    return out;
  }
  return value;
}

export function b19CanonicalJson(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

export function b19Sha256(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

export function assertB19ClosedObjectKeys(
  input: unknown,
  allowedKeys: readonly string[],
  label: string,
): Record<string, unknown> {
  if (input === null || typeof input !== "object" || Array.isArray(input)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  const obj = input as Record<string, unknown>;
  const allowed = new Set(allowedKeys);
  for (const key of Object.keys(obj)) {
    for (const pattern of FORBIDDEN_KINSHIP_OR_PROFILING_KEY_PATTERNS) {
      if (pattern.test(key)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `${label} contains prohibited biometric/surname kinship inference or ad/insurance profiling field: ${key}`,
          { httpStatus: 422 },
        );
      }
    }
    if (!allowed.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `${label} contains unsupported field: ${key}`);
    }
  }
  return obj;
}

export function assertB19NoBiometricOrSurnameOrProfilingSignals(
  value: unknown,
  label = "family graph payload",
  depth = 0,
): void {
  if (depth > 8) {
    throw new DomainError("VALIDATION_FAILED", `${label} exceeds maximum nesting depth`);
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertB19NoBiometricOrSurnameOrProfilingSignals(value[i], `${label}[${i}]`, depth + 1);
    }
    return;
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    for (const [k, v] of Object.entries(obj)) {
      for (const pattern of FORBIDDEN_KINSHIP_OR_PROFILING_KEY_PATTERNS) {
        if (pattern.test(k)) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `${label}.${k} violates B19-R01/constraints: facial similarity, surname kinship proof, ad profiling, and insurance pricing are forbidden`,
            { httpStatus: 422 },
          );
        }
      }
      assertB19NoBiometricOrSurnameOrProfilingSignals(v, `${label}.${k}`, depth + 1);
    }
  }
}

export function requireB19Identifier(value: unknown, label: string): string {
  if (typeof value !== "string" || !IDENTIFIER_RE.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid canonical identifier`);
  }
  return value;
}

export function requireB19IdempotencyKey(value: unknown, label = "idempotencyKey"): string {
  if (typeof value !== "string" || value.trim().length < 4 || value.trim().length > 128) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be between 4 and 128 characters`);
  }
  return value.trim();
}

export function requireB19Sha256(value: unknown, label: string): string {
  if (typeof value !== "string" || !SHA256_RE.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a lowercase 64-char hex SHA-256 digest`);
  }
  return value;
}

export function requireB19IsoTimestamp(value: unknown, label: string): string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value))) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid ISO-8601 timestamp`);
  }
  return new Date(Date.parse(value)).toISOString();
}

export function requireB19SafeText(value: unknown, label: string, maxLen = 120): string {
  if (typeof value !== "string") {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a string`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > maxLen) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be 1..${maxLen} characters`);
  }
  if (/[<>]|javascript:/i.test(trimmed)) {
    throw new DomainError("VALIDATION_FAILED", `${label} contains unsafe markup characters`);
  }
  return trimmed;
}

export function parseB19PolicyVersion(value: unknown): B19PolicyVersion {
  if (
    typeof value !== "string" ||
    !(B19_SUPPORTED_POLICY_VERSIONS as readonly string[]).includes(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", "unknown or unsupported B19 policyVersion fails closed");
  }
  return value as B19PolicyVersion;
}

export function parseB19RelationshipType(value: unknown): B19DeclaredRelationshipType {
  if (
    typeof value !== "string" ||
    !(B19_DECLARED_RELATIONSHIP_TYPES as readonly string[]).includes(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", "unsupported B19 declared relationshipType");
  }
  return value as B19DeclaredRelationshipType;
}

export function parseB19ProjectStage(value: unknown): B19ProjectStage {
  if (typeof value !== "string" || !(B19_PROJECT_STAGES as readonly string[]).includes(value)) {
    throw new DomainError("VALIDATION_FAILED", "unsupported B19 project stage");
  }
  return value as B19ProjectStage;
}

export function parseB19GraphRole(value: unknown): B19GraphRole {
  if (typeof value !== "string" || !(B19_GRAPH_ROLES as readonly string[]).includes(value)) {
    throw new DomainError("VALIDATION_FAILED", "unsupported B19 graph role");
  }
  return value as B19GraphRole;
}

export function parseB19FreezeTrigger(value: unknown): B19FreezeTrigger {
  if (typeof value !== "string" || !(B19_FREEZE_TRIGGERS as readonly string[]).includes(value)) {
    throw new DomainError("VALIDATION_FAILED", "unsupported B19 freeze trigger");
  }
  return value as B19FreezeTrigger;
}

export function normalizeAndHashB19Email(
  rawEmail: unknown,
  tenantEmailPepperHex: string,
): {
  readonly normalizedEmail: string;
  readonly maskedEmailHint: string;
  readonly emailPepperMacHex: string;
} {
  if (typeof rawEmail !== "string") {
    throw new DomainError("VALIDATION_FAILED", "email must be a string");
  }
  const normalizedEmail = rawEmail.trim().toLowerCase();
  if (!EMAIL_RE.test(normalizedEmail) || normalizedEmail.length > 254) {
    throw new DomainError("VALIDATION_FAILED", "email must be a syntactically valid email address");
  }
  const [local = "", domain = ""] = normalizedEmail.split("@");
  const prefix = local.slice(0, Math.min(2, local.length));
  const maskedEmailHint = `${prefix}***@${domain}`;
  const emailPepperMacHex = createHmac("sha256", Buffer.from(tenantEmailPepperHex, "hex"))
    .update(`b19.email.v1:${normalizedEmail}`)
    .digest("hex");
  return Object.freeze({
    normalizedEmail,
    maskedEmailHint,
    emailPepperMacHex,
  });
}

export interface B19ParticipantNode {
  readonly participantId: string;
  readonly actorId: string | null; // null while unregistered external invitee
  readonly ageStatus: "adult" | "minor";
  readonly displayLabel: string;
  readonly coGuardianQuorumMode: B19CoGuardianQuorumMode;
  readonly status: "invited_unregistered" | "active" | "exited";
}

export interface ValidateB19DeclaredRelationshipInput {
  readonly graphId: string;
  readonly edgeId: string;
  readonly declaredByActorId: string;
  readonly fromParticipant: B19ParticipantNode;
  readonly toParticipant: B19ParticipantNode;
  readonly relationshipType: B19DeclaredRelationshipType;
  readonly declarationBasis: "user_explicit_declaration";
  readonly verifiedGuardianAuthorityId?: string | null;
  readonly verifiedGuardianAuthorityExpiresAt?: string | null;
  readonly nowIso: string;
  readonly rawDeclarationPayload?: unknown;
}

export interface ValidatedB19DeclaredRelationshipEdge {
  readonly edgeId: string;
  readonly graphId: string;
  readonly fromParticipantId: string;
  readonly toParticipantId: string;
  readonly relationshipType: B19DeclaredRelationshipType;
  readonly declarationBasis: "user_explicit_declaration";
  readonly proofSource: "user_declared_not_biometric_or_surname";
  readonly adAndInsuranceProfilingForbidden: true;
  readonly declaredByActorId: string;
  readonly requiresCounterpartyConfirmation: boolean;
  readonly requiredConfirmingParticipantId: string | null;
  readonly verifiedGuardianAuthorityId: string | null;
  readonly status: B19RelationshipStatus;
  readonly priorStatusBeforeFreeze?: "pending_counterparty_confirmation" | "active_confirmed" | null;
  readonly declaredAt: string;
}

/**
 * B19-R01 + Deterministic Constraints 1 & 3 + Anti-Forgery:
 * - Only explicit user-declared relationships are accepted; biometric similarity, surname matching,
 *   ad profiling, and insurance pricing fields fail closed.
 * - Adult-to-adult relationships NEVER auto-confirm unilaterally (even if proposer is household_admin);
 *   the counterparty adult must confirm before the edge reaches `active_confirmed`.
 * - Guardian / co-guardian or adult-to-minor parent/guardian declarations over a minor require a
 *   live verified B04 guardian authority reference.
 */
export function validateB19DeclaredRelationshipEdge(
  input: ValidateB19DeclaredRelationshipInput,
): ValidatedB19DeclaredRelationshipEdge {
  if (input.rawDeclarationPayload !== undefined) {
    assertB19NoBiometricOrSurnameOrProfilingSignals(input.rawDeclarationPayload, "relationshipDeclaration");
  }
  if (input.declarationBasis !== "user_explicit_declaration") {
    throw new DomainError(
      "PROCESSING_RESTRICTED",
      "B19-R01 allows only user_explicit_declaration; inferred or biometric kinship proof is prohibited",
      { httpStatus: 422 },
    );
  }
  const graphId = requireB19Identifier(input.graphId, "graphId");
  const edgeId = requireB19Identifier(input.edgeId, "edgeId");
  const declaredByActorId = requireB19Identifier(input.declaredByActorId, "declaredByActorId");
  const relationshipType = parseB19RelationshipType(input.relationshipType);
  const nowIso = requireB19IsoTimestamp(input.nowIso, "nowIso");
  const nowMs = Date.parse(nowIso);

  if (input.fromParticipant.participantId === input.toParticipant.participantId) {
    throw new DomainError("VALIDATION_FAILED", "self-referential relationship edge is forbidden");
  }
  if (input.fromParticipant.status === "exited" || input.toParticipant.status === "exited") {
    throw new DomainError("PROCESSING_RESTRICTED", "cannot declare new relationship edge for an exited member");
  }
  if (input.fromParticipant.actorId !== declaredByActorId) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "relationship declaration must originate from the authenticated fromParticipant actor (no unilateral third-party proxy)",
    );
  }
  if (input.fromParticipant.ageStatus !== "adult") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "only an adult participant may initiate a relationship declaration edge",
    );
  }

  const isGuardianshipEdge = relationshipType === "guardian" || relationshipType === "co_guardian";
  if (isGuardianshipEdge && input.toParticipant.ageStatus !== "minor") {
    throw new DomainError(
      "VALIDATION_FAILED",
      "guardian/co_guardian relationship edges can target only minor participants",
    );
  }
  if (relationshipType === "spouse" && input.toParticipant.ageStatus !== "adult") {
    throw new DomainError("VALIDATION_FAILED", "spouse relationship requires two adult participants");
  }

  if (input.toParticipant.ageStatus === "minor") {
    if (
      relationshipType !== "guardian" &&
      relationshipType !== "co_guardian" &&
      relationshipType !== "parent" &&
      relationshipType !== "grandparent" &&
      relationshipType !== "relative_declared"
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `relationshipType ${relationshipType} is invalid from adult to minor participant`,
      );
    }
    if (!input.verifiedGuardianAuthorityId || !input.verifiedGuardianAuthorityExpiresAt) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "declaring a relationship to a minor requires verified B04 guardian authority",
      );
    }
    const authExpMs = Date.parse(
      requireB19IsoTimestamp(input.verifiedGuardianAuthorityExpiresAt, "verifiedGuardianAuthorityExpiresAt"),
    );
    if (authExpMs <= nowMs) {
      throw new DomainError("GUARDIAN_VERIFICATION_REQUIRED", "verified guardian authority has expired");
    }
    return Object.freeze({
      edgeId,
      graphId,
      fromParticipantId: input.fromParticipant.participantId,
      toParticipantId: input.toParticipant.participantId,
      relationshipType,
      declarationBasis: "user_explicit_declaration",
      proofSource: "user_declared_not_biometric_or_surname",
      adAndInsuranceProfilingForbidden: true,
      declaredByActorId,
      requiresCounterpartyConfirmation: false,
      requiredConfirmingParticipantId: null,
      verifiedGuardianAuthorityId: requireB19Identifier(
        input.verifiedGuardianAuthorityId,
        "verifiedGuardianAuthorityId",
      ),
      status: "active_confirmed",
      priorStatusBeforeFreeze: null,
      declaredAt: nowIso,
    });
  }

  // Adult-to-adult edge: always requires independent confirmation by the target adult participant!
  return Object.freeze({
    edgeId,
    graphId,
    fromParticipantId: input.fromParticipant.participantId,
    toParticipantId: input.toParticipant.participantId,
    relationshipType,
    declarationBasis: "user_explicit_declaration",
    proofSource: "user_declared_not_biometric_or_surname",
    adAndInsuranceProfilingForbidden: true,
    declaredByActorId,
    requiresCounterpartyConfirmation: true,
    requiredConfirmingParticipantId: input.toParticipant.participantId,
    verifiedGuardianAuthorityId: null,
    status: "pending_counterparty_confirmation",
    priorStatusBeforeFreeze: null,
    declaredAt: nowIso,
  });
}

export interface MintB19InvitationInput {
  readonly tenantId: string;
  readonly graphId: string;
  readonly invitationId: string;
  readonly targetParticipantId: string;
  readonly inviteeEmail: string;
  readonly proposedRole: B19GraphRole | "adult_participant";
  readonly projectIds: readonly string[];
  readonly requestedStages: readonly B19ProjectStage[];
  readonly expiresInHours: number;
  readonly nowIso: string;
  readonly inviteSecretHex: string;
  readonly emailPepperHex: string;
}

export interface MintedB19ParticipantInvitation {
  readonly invitationId: string;
  readonly graphId: string;
  readonly targetParticipantId: string;
  readonly maskedEmailHint: string;
  readonly emailPepperMacHex: string;
  readonly proposedRole: B19GraphRole | "adult_participant";
  readonly projectIds: readonly string[];
  readonly requestedStages: readonly B19ProjectStage[];
  readonly inviteToken: string;
  readonly tokenDigestSha256: string;
  readonly issuedAt: string;
  readonly expiresAt: string;
}

export function deriveB19DeterministicInvitationToken(params: {
  readonly tenantId: string;
  readonly graphId: string;
  readonly invitationId: string;
  readonly targetParticipantId: string;
  readonly emailPepperMacHex: string;
  readonly proposedRole: B19GraphRole | "adult_participant";
  readonly expiresAt: string;
  readonly inviteSecretHex: string;
}): {
  readonly inviteToken: string;
  readonly tokenDigestSha256: string;
} {
  const secretBuf = Buffer.from(params.inviteSecretHex, "hex");
  const nonceHex = createHmac("sha256", secretBuf)
    .update(
      `ltm.b19.invite-nonce.v1|${params.tenantId}|${params.graphId}|${params.invitationId}|${params.targetParticipantId}|${params.emailPepperMacHex}|${params.proposedRole}|${params.expiresAt}`,
      "utf8",
    )
    .digest("hex")
    .slice(0, 32);
  const macPayload = b19CanonicalJson({
    v: "ltm.b19.invite.v1",
    tenantId: params.tenantId,
    graphId: params.graphId,
    invitationId: params.invitationId,
    targetParticipantId: params.targetParticipantId,
    emailPepperMacHex: params.emailPepperMacHex,
    proposedRole: params.proposedRole,
    expiresAt: params.expiresAt,
    nonceHex,
  });
  const macHex = createHmac("sha256", secretBuf).update(macPayload).digest("hex");
  const inviteToken = `b19inv_v1.${params.invitationId}.${nonceHex}.${macHex}`;
  return Object.freeze({
    inviteToken,
    tokenDigestSha256: b19Sha256(inviteToken),
  });
}

/**
 * B19-R02: Secure HMAC-authenticated invitation flow for registered or unregistered adult participants
 * and bounded role invitees. Uses deterministic HMAC nonce derivation so plaintext inviteToken never
 * needs to be persisted in idempotency action tables at rest.
 */
export function mintB19ParticipantInvitationToken(
  input: MintB19InvitationInput,
): MintedB19ParticipantInvitation {
  const tenantId = requireB19Identifier(input.tenantId, "tenantId");
  const graphId = requireB19Identifier(input.graphId, "graphId");
  const invitationId = requireB19Identifier(input.invitationId, "invitationId");
  const targetParticipantId = requireB19Identifier(input.targetParticipantId, "targetParticipantId");
  const nowIso = requireB19IsoTimestamp(input.nowIso, "nowIso");
  const nowMs = Date.parse(nowIso);

  if (
    typeof input.expiresInHours !== "number" ||
    !Number.isFinite(input.expiresInHours) ||
    input.expiresInHours < 1 ||
    input.expiresInHours > 168
  ) {
    throw new DomainError("VALIDATION_FAILED", "invitation expiresInHours must be within 1..168 hours");
  }

  const proposedRole =
    input.proposedRole === "adult_participant"
      ? "adult_participant"
      : parseB19GraphRole(input.proposedRole);

  if (proposedRole !== "adult_participant") {
    const rolePolicy = B19_ROLE_POLICY_TABLE[proposedRole];
    if (input.expiresInHours > rolePolicy.maxLeaseDurationHours) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `invitation TTL exceeds maxLeaseDurationHours (${rolePolicy.maxLeaseDurationHours}h) for role ${proposedRole}`,
      );
    }
  }

  const projectIds = [...new Set(input.projectIds.map((id, i) => requireB19Identifier(id, `projectIds[${i}]`)))];
  const requestedStages = [
    ...new Set(input.requestedStages.map((st) => parseB19ProjectStage(st))),
  ];

  const emailInfo = normalizeAndHashB19Email(input.inviteeEmail, input.emailPepperHex);
  const expiresAt = new Date(nowMs + Math.round(input.expiresInHours * 3600_000)).toISOString();
  const { inviteToken, tokenDigestSha256 } = deriveB19DeterministicInvitationToken({
    tenantId,
    graphId,
    invitationId,
    targetParticipantId,
    emailPepperMacHex: emailInfo.emailPepperMacHex,
    proposedRole,
    expiresAt,
    inviteSecretHex: input.inviteSecretHex,
  });

  return Object.freeze({
    invitationId,
    graphId,
    targetParticipantId,
    maskedEmailHint: emailInfo.maskedEmailHint,
    emailPepperMacHex: emailInfo.emailPepperMacHex,
    proposedRole,
    projectIds: Object.freeze(projectIds),
    requestedStages: Object.freeze(requestedStages),
    inviteToken,
    tokenDigestSha256,
    issuedAt: nowIso,
    expiresAt,
  });
}

export function verifyB19ParticipantInvitationToken(params: {
  readonly tenantId: string;
  readonly graphId: string;
  readonly invitationId: string;
  readonly targetParticipantId: string;
  readonly expectedEmailPepperMacHex: string;
  readonly responderEmailPepperMacHex: string;
  readonly responderVerifiedAgeStatus: "adult" | "minor";
  readonly proposedRole: B19GraphRole | "adult_participant";
  readonly expiresAt: string;
  readonly expectedTokenDigestSha256: string;
  readonly presentedToken: string;
  readonly invitationStatus: "pending" | "claimed" | "revoked" | "expired_no_response";
  readonly nowIso: string;
  readonly inviteSecretHex: string;
}): { readonly valid: true } {
  const nowMs = Date.parse(requireB19IsoTimestamp(params.nowIso, "nowIso"));
  const expMs = Date.parse(requireB19IsoTimestamp(params.expiresAt, "expiresAt"));

  if (params.invitationStatus === "revoked") {
    throw new DomainError("AUTH_FORBIDDEN", "invitation has been revoked");
  }
  if (params.invitationStatus === "claimed") {
    throw new DomainError("VERSION_CONFLICT", "invitation has already been claimed");
  }
  if (params.invitationStatus === "expired_no_response" || nowMs >= expMs) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "invitation expired without response; unanswered invitations fail closed and never imply consent",
    );
  }
  if (params.responderVerifiedAgeStatus !== "adult") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "only a verified adult account may claim a B19 participant or role invitation",
    );
  }

  if (typeof params.presentedToken !== "string" || !params.presentedToken.startsWith("b19inv_v1.")) {
    throw new DomainError("AUTH_FORBIDDEN", "malformed B19 invitation token");
  }
  const parts = params.presentedToken.split(".");
  if (parts.length !== 4 || parts[1] !== params.invitationId) {
    throw new DomainError("AUTH_FORBIDDEN", "invalid B19 invitation token envelope");
  }
  const nonceHex = parts[2] ?? "";
  const presentedMacHex = parts[3] ?? "";
  if (!/^[a-f0-9]{32}$/.test(nonceHex) || !SHA256_RE.test(presentedMacHex)) {
    throw new DomainError("AUTH_FORBIDDEN", "invalid B19 invitation cryptographic fields");
  }

  const presentedDigest = b19Sha256(params.presentedToken);
  if (
    !timingSafeEqual(
      Buffer.from(presentedDigest, "hex"),
      Buffer.from(params.expectedTokenDigestSha256, "hex"),
    )
  ) {
    throw new DomainError("AUTH_FORBIDDEN", "B19 invitation token digest mismatch");
  }

  const macPayload = b19CanonicalJson({
    v: "ltm.b19.invite.v1",
    tenantId: params.tenantId,
    graphId: params.graphId,
    invitationId: params.invitationId,
    targetParticipantId: params.targetParticipantId,
    emailPepperMacHex: params.expectedEmailPepperMacHex,
    proposedRole: params.proposedRole,
    expiresAt: params.expiresAt,
    nonceHex,
  });
  const expectedMacHex = createHmac("sha256", Buffer.from(params.inviteSecretHex, "hex"))
    .update(macPayload)
    .digest("hex");
  if (!timingSafeEqual(Buffer.from(presentedMacHex, "hex"), Buffer.from(expectedMacHex, "hex"))) {
    throw new DomainError("AUTH_FORBIDDEN", "B19 invitation HMAC verification failed");
  }

  if (
    !timingSafeEqual(
      Buffer.from(params.responderEmailPepperMacHex, "hex"),
      Buffer.from(params.expectedEmailPepperMacHex, "hex"),
    )
  ) {
    throw new DomainError("AUTH_FORBIDDEN", "responder verified email does not match invited participant email");
  }

  return Object.freeze({ valid: true });
}

export function evaluateB19InvitationResponseStatus(params: {
  readonly currentStatus: "pending" | "claimed" | "revoked" | "expired_no_response";
  readonly expiresAt: string;
  readonly nowIso: string;
}): {
  readonly effectiveStatus: "pending" | "claimed" | "revoked" | "expired_no_response";
  readonly impliedConsentGranted: false;
} {
  const nowMs = Date.parse(requireB19IsoTimestamp(params.nowIso, "nowIso"));
  const expMs = Date.parse(requireB19IsoTimestamp(params.expiresAt, "expiresAt"));
  if (params.currentStatus === "pending" && nowMs >= expMs) {
    return Object.freeze({
      effectiveStatus: "expired_no_response",
      impliedConsentGranted: false,
    });
  }
  return Object.freeze({
    effectiveStatus: params.currentStatus,
    impliedConsentGranted: false,
  });
}

export interface B19RoleLeaseRecord {
  readonly leaseId: string;
  readonly graphId: string;
  readonly actorId: string;
  readonly role: B19GraphRole;
  readonly targetParticipantIds: readonly string[];
  readonly projectScopeIds: readonly string[];
  readonly allowedActions: readonly B19RoleAction[];
  readonly verifiedGuardianAuthorityId: string | null;
  readonly grantedByActorId: string;
  readonly grantedAt: string;
  readonly expiresAt: string;
  readonly status: "active" | "revoked" | "expired";
  readonly revokedAt: string | null;
  readonly revokedReason: string | null;
}

export interface ValidateB19RoleLeaseInput {
  readonly leaseId: string;
  readonly graphId: string;
  readonly actorId: string;
  readonly actorVerifiedAgeStatus: "adult" | "minor";
  readonly role: B19GraphRole;
  readonly targetParticipants: readonly B19ParticipantNode[];
  readonly projectScopeIds: readonly string[];
  readonly requestedActions?: readonly B19RoleAction[];
  readonly verifiedGuardianAuthorityId?: string | null;
  readonly verifiedGuardianAuthorityExpiresAt?: string | null;
  readonly grantedByActorId: string;
  readonly nowIso: string;
  readonly expiresAt: string;
}

/**
 * B19-R04: Independent permissions and independent expiration (`expiresAt`) for
 * guardian, co_guardian, household_admin, photographer_agent, and temporary_collaborator.
 */
export function validateB19RoleLeaseAssignment(
  input: ValidateB19RoleLeaseInput,
): B19RoleLeaseRecord {
  const leaseId = requireB19Identifier(input.leaseId, "leaseId");
  const graphId = requireB19Identifier(input.graphId, "graphId");
  const actorId = requireB19Identifier(input.actorId, "actorId");
  const grantedByActorId = requireB19Identifier(input.grantedByActorId, "grantedByActorId");
  const role = parseB19GraphRole(input.role);
  const policy = B19_ROLE_POLICY_TABLE[role];
  const nowIso = requireB19IsoTimestamp(input.nowIso, "nowIso");
  const expiresAt = requireB19IsoTimestamp(input.expiresAt, "expiresAt");
  const nowMs = Date.parse(nowIso);
  const expMs = Date.parse(expiresAt);

  if (input.actorVerifiedAgeStatus !== "adult") {
    throw new DomainError("AUTH_FORBIDDEN", `role ${role} cannot be assigned to a minor account`);
  }
  if (expMs <= nowMs) {
    throw new DomainError("VALIDATION_FAILED", "role lease expiresAt must be strictly in the future");
  }
  const maxDurationMs = policy.maxLeaseDurationHours * 3600_000;
  if (expMs - nowMs > maxDurationMs) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `role ${role} lease duration exceeds maximum allowed ${policy.maxLeaseDurationHours} hours`,
    );
  }

  let targetParticipantIds: string[] = [];
  if (policy.requiresTargetMinorParticipants) {
    if (input.targetParticipants.length === 0) {
      throw new DomainError("VALIDATION_FAILED", `role ${role} requires at least one minor targetParticipant`);
    }
    for (const p of input.targetParticipants) {
      if (p.ageStatus !== "minor") {
        throw new DomainError("VALIDATION_FAILED", `role ${role} cannot target adult participant ${p.participantId}`);
      }
      if (p.status === "exited") {
        throw new DomainError("PROCESSING_RESTRICTED", `cannot assign ${role} over exited participant ${p.participantId}`);
      }
      targetParticipantIds.push(p.participantId);
    }
    targetParticipantIds = [...new Set(targetParticipantIds)];
    if (!input.verifiedGuardianAuthorityId || !input.verifiedGuardianAuthorityExpiresAt) {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        `role ${role} requires verified B04 guardian authority`,
      );
    }
    const authExpMs = Date.parse(
      requireB19IsoTimestamp(input.verifiedGuardianAuthorityExpiresAt, "verifiedGuardianAuthorityExpiresAt"),
    );
    if (authExpMs <= nowMs) {
      throw new DomainError("GUARDIAN_VERIFICATION_REQUIRED", "verified B04 guardian authority has expired");
    }
    if (expMs > authExpMs) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `role ${role} expiresAt cannot exceed verified B04 guardian authority expiry`,
      );
    }
  } else if (input.targetParticipants.length > 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `role ${role} does not accept participant-level guardianship targets (household_admin/agent/collaborator cannot proxy participants)`,
    );
  }

  const projectScopeIds = [
    ...new Set(input.projectScopeIds.map((pid, idx) => requireB19Identifier(pid, `projectScopeIds[${idx}]`))),
  ];
  if (policy.requiresProjectScope && projectScopeIds.length === 0) {
    throw new DomainError("VALIDATION_FAILED", `role ${role} requires explicit projectScopeIds`);
  }

  let allowedActions: readonly B19RoleAction[] = policy.allowedActions;
  if (input.requestedActions !== undefined) {
    if (input.requestedActions.length === 0) {
      throw new DomainError("VALIDATION_FAILED", "requestedActions must not be empty when provided");
    }
    for (const act of input.requestedActions) {
      if (act === "adult:proxy_consent") {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          "no B19 role can ever hold adult:proxy_consent (household_admin is not an infinite proxy for adults)",
        );
      }
      if (!policy.allowedActions.includes(act)) {
        throw new DomainError(
          "AUTH_FORBIDDEN",
          `action ${act} is outside the permitted capability envelope of role ${role}`,
        );
      }
    }
    allowedActions = Object.freeze([...new Set(input.requestedActions)]);
  }

  return Object.freeze({
    leaseId,
    graphId,
    actorId,
    role,
    targetParticipantIds: Object.freeze(targetParticipantIds),
    projectScopeIds: Object.freeze(projectScopeIds),
    allowedActions,
    verifiedGuardianAuthorityId: policy.requiresTargetMinorParticipants
      ? requireB19Identifier(input.verifiedGuardianAuthorityId, "verifiedGuardianAuthorityId")
      : null,
    grantedByActorId,
    grantedAt: nowIso,
    expiresAt,
    status: "active",
    revokedAt: null,
    revokedReason: null,
  });
}

export function evaluateB19RoleActionPermission(params: {
  readonly leases: readonly B19RoleLeaseRecord[];
  readonly actorId: string;
  readonly action: B19RoleAction;
  readonly targetParticipantId?: string | null;
  readonly projectId?: string | null;
  readonly nowIso: string;
}): {
  readonly allowed: boolean;
  readonly matchedLeaseId: string | null;
  readonly matchedRole: B19GraphRole | null;
  readonly reasonCode: string;
} {
  if (params.action === "adult:proxy_consent") {
    return Object.freeze({
      allowed: false,
      matchedLeaseId: null,
      matchedRole: null,
      reasonCode: "ADULT_PROXY_CONSENT_FORBIDDEN",
    });
  }
  const nowMs = Date.parse(requireB19IsoTimestamp(params.nowIso, "nowIso"));
  let sawExpiredOrRevokedMatch = false;

  for (const lease of params.leases) {
    if (lease.actorId !== params.actorId) continue;
    if (!lease.allowedActions.includes(params.action)) continue;

    const policy = B19_ROLE_POLICY_TABLE[lease.role];
    if (policy.requiresTargetMinorParticipants) {
      if (!params.targetParticipantId || !lease.targetParticipantIds.includes(params.targetParticipantId)) {
        continue;
      }
    }
    if (policy.requiresProjectScope) {
      if (!params.projectId || !lease.projectScopeIds.includes(params.projectId)) {
        continue;
      }
    } else if (lease.projectScopeIds.length > 0 && params.projectId && !lease.projectScopeIds.includes(params.projectId)) {
      continue;
    }

    if (lease.status !== "active" || lease.revokedAt !== null || Date.parse(lease.expiresAt) <= nowMs) {
      sawExpiredOrRevokedMatch = true;
      continue;
    }

    return Object.freeze({
      allowed: true,
      matchedLeaseId: lease.leaseId,
      matchedRole: lease.role,
      reasonCode: "ROLE_LEASE_AUTHORIZED",
    });
  }

  return Object.freeze({
    allowed: false,
    matchedLeaseId: null,
    matchedRole: null,
    reasonCode: sawExpiredOrRevokedMatch ? "ROLE_LEASE_EXPIRED_OR_REVOKED" : "ROLE_ACTION_NOT_GRANTED",
  });
}

export interface B19ParticipantProjectConsentRecord {
  readonly decisionId: string;
  readonly projectId: string;
  readonly graphId: string;
  readonly participantId: string;
  readonly participantAgeStatus: "adult" | "minor";
  readonly grantorActorId: string;
  readonly grantorRole: "self_adult" | "guardian" | "co_guardian";
  readonly decision: B19ParticipantDecisionKind;
  readonly allowedStages: readonly B19ProjectStage[];
  readonly serviceEligibilityImpact: "none";
  readonly independentServiceEligibilityPreserved: true;
  readonly upstreamB04ConsentId: string | null;
  readonly decidedAt: string;
  readonly expiresAt: string | null;
  readonly withdrawnAt: string | null;
  readonly version: number;
}

export function normalizeB19ParticipantConsentDecision(params: {
  readonly decisionId: string;
  readonly projectId: string;
  readonly graphId: string;
  readonly participant: B19ParticipantNode;
  readonly grantorActorId: string;
  readonly grantorRole: "self_adult" | "guardian" | "co_guardian";
  readonly decision: unknown;
  readonly allowedStages?: readonly unknown[];
  readonly upstreamB04ConsentId?: string | null;
  readonly expiresAt?: string | null;
  readonly previousRecord?: B19ParticipantProjectConsentRecord | null;
  readonly isRollbackOrCancelOperation?: boolean;
  readonly nowIso: string;
}): B19ParticipantProjectConsentRecord {
  const decisionId = requireB19Identifier(params.decisionId, "decisionId");
  const projectId = requireB19Identifier(params.projectId, "projectId");
  const graphId = requireB19Identifier(params.graphId, "graphId");
  const grantorActorId = requireB19Identifier(params.grantorActorId, "grantorActorId");
  const nowIso = requireB19IsoTimestamp(params.nowIso, "nowIso");
  const nowMs = Date.parse(nowIso);

  if (
    typeof params.decision !== "string" ||
    !(B19_PARTICIPANT_DECISION_KINDS as readonly string[]).includes(params.decision)
  ) {
    throw new DomainError("VALIDATION_FAILED", "unsupported participant consent decision kind");
  }
  const decision = params.decision as B19ParticipantDecisionKind;

  if (params.isRollbackOrCancelOperation === true && params.previousRecord?.decision === "withdraw") {
    throw new DomainError(
      "CONSENT_WITHDRAWN",
      "cancellation or rollback must never resurrect withdrawn participant consent",
    );
  }

  if (params.participant.ageStatus === "adult") {
    if (params.grantorRole !== "self_adult" || params.participant.actorId !== grantorActorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "adult identifiable participant consent can only be decided by that adult participant (household_admin or guardian proxy forbidden)",
      );
    }
  } else {
    if (params.grantorRole !== "guardian" && params.grantorRole !== "co_guardian") {
      throw new DomainError(
        "GUARDIAN_VERIFICATION_REQUIRED",
        "minor participant consent requires a verified guardian or co_guardian",
      );
    }
  }

  let normalizedStages: B19ProjectStage[] = [];
  if (decision === "accept" || decision === "restrict_purposes") {
    if (!Array.isArray(params.allowedStages) || params.allowedStages.length === 0) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `${decision} requires an explicit non-empty allowedStages list`,
      );
    }
    normalizedStages = [...new Set(params.allowedStages.map((s) => parseB19ProjectStage(s)))];
    if (decision === "restrict_purposes" && normalizedStages.length === B19_PROJECT_STAGES.length) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "restrict_purposes must restrict at least one stage compared to full stage set",
      );
    }
    if (params.participant.ageStatus === "minor") {
      for (const prohibited of B19_MINOR_STATUTORILY_PROHIBITED_STAGES) {
        if (normalizedStages.includes(prohibited)) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            `stage ${prohibited} is statutorily prohibited for minors and cannot be enabled by any guardian or paid plan`,
          );
        }
      }
    }
  }

  let expiresAt: string | null = null;
  if (params.expiresAt !== undefined && params.expiresAt !== null) {
    expiresAt = requireB19IsoTimestamp(params.expiresAt, "expiresAt");
    if (Date.parse(expiresAt) <= nowMs && (decision === "accept" || decision === "restrict_purposes")) {
      throw new DomainError("VALIDATION_FAILED", "consent decision expiresAt must be in the future");
    }
  }

  const nextVersion = (params.previousRecord?.version ?? 0) + 1;

  return Object.freeze({
    decisionId,
    projectId,
    graphId,
    participantId: params.participant.participantId,
    participantAgeStatus: params.participant.ageStatus,
    grantorActorId,
    grantorRole: params.grantorRole,
    decision,
    allowedStages: Object.freeze(normalizedStages),
    serviceEligibilityImpact: "none",
    independentServiceEligibilityPreserved: true,
    upstreamB04ConsentId: params.upstreamB04ConsentId
      ? requireB19Identifier(params.upstreamB04ConsentId, "upstreamB04ConsentId")
      : null,
    decidedAt: nowIso,
    expiresAt,
    withdrawnAt: decision === "withdraw" ? nowIso : null,
    version: nextVersion,
  });
}

export interface B19ActiveFreezeHold {
  readonly freezeId: string;
  readonly graphId: string;
  readonly trigger: B19FreezeTrigger;
  readonly status: "active_frozen" | "resolved";
  readonly affectedParticipantIds: readonly string[];
  readonly affectedProjectIds: readonly string[];
  readonly frozenStages: readonly B19ProjectStage[];
  readonly blocksRoleEscalation: boolean;
}

export interface B19StageParticipantEvaluationInput {
  readonly participant: B19ParticipantNode;
  readonly invitationEffectiveStatus: "not_required" | "pending" | "claimed" | "revoked" | "expired_no_response";
  readonly adultSelfDecision: B19ParticipantProjectConsentRecord | null;
  readonly activeGuardianLeases: readonly B19RoleLeaseRecord[];
  readonly guardianDecisionsByActorId: Readonly<Record<string, B19ParticipantProjectConsentRecord | undefined>>;
  readonly upstreamB04ConsentActive: boolean;
  readonly upstreamB04GuardianAuthoritiesActiveByActorId: Readonly<Record<string, boolean | undefined>>;
}

export interface B19ParticipantStageCell {
  readonly participantId: string;
  readonly ageStatus: "adult" | "minor";
  readonly stage: B19ProjectStage;
  readonly authorized: boolean;
  readonly reasonCode: string;
  readonly authorizingActorIds: readonly string[];
}

export interface B19StageAuthorizationMatrixResult {
  readonly projectId: string;
  readonly graphId: string;
  readonly stage: B19ProjectStage;
  readonly allowed: boolean;
  readonly blockingReasonCodes: readonly string[];
  readonly participantCells: readonly B19ParticipantStageCell[];
  readonly evaluatedAt: string;
}

/**
 * B19-R03 + Negative Cases 1..3:
 * Evaluates the per-person authorization matrix for an exact lifecycle stage:
 * `generation | public_sharing | marketing | print_fulfillment | partner_delivery`.
 */
export function evaluateB19StageAuthorizationMatrix(params: {
  readonly projectId: string;
  readonly graphId: string;
  readonly stage: B19ProjectStage;
  readonly requestingActorId: string;
  readonly requestingActorRoleLeases: readonly B19RoleLeaseRecord[];
  readonly participants: readonly B19StageParticipantEvaluationInput[];
  readonly activeFreezes: readonly B19ActiveFreezeHold[];
  readonly unconfirmedOrContestedEdgesForProject?: readonly {
    readonly edgeId: string;
    readonly status: B19RelationshipStatus;
  }[];
  readonly projectRelationshipEdges?: readonly {
    readonly edgeId: string;
    readonly fromParticipantId: string;
    readonly toParticipantId: string;
    readonly status: B19RelationshipStatus;
  }[];
  readonly nowIso: string;
}): B19StageAuthorizationMatrixResult {
  const projectId = requireB19Identifier(params.projectId, "projectId");
  const graphId = requireB19Identifier(params.graphId, "graphId");
  const stage = parseB19ProjectStage(params.stage);
  const nowIso = requireB19IsoTimestamp(params.nowIso, "nowIso");
  const nowMs = Date.parse(nowIso);

  if (params.participants.length === 0) {
    throw new DomainError("VALIDATION_FAILED", "project stage matrix requires at least one identifiable participant");
  }

  const blockingReasons = new Set<string>();

  // Check if requesting actor is operating solely under a restricted collaborator/photographer lease
  const activeScopedLeases = params.requestingActorRoleLeases.filter(
    (l) =>
      l.actorId === params.requestingActorId &&
      l.status === "active" &&
      l.revokedAt === null &&
      Date.parse(l.expiresAt) > nowMs &&
      (l.projectScopeIds.length === 0 || l.projectScopeIds.includes(projectId)),
  );
  const isParticipantSelf = params.participants.some(
    (p) => p.participant.ageStatus === "adult" && p.participant.actorId === params.requestingActorId,
  );
  const isActiveGuardianForDepictee = params.participants.some(
    (p) =>
      p.participant.ageStatus === "minor" &&
      p.activeGuardianLeases.some(
        (gl) =>
          gl.actorId === params.requestingActorId &&
          gl.status === "active" &&
          gl.revokedAt === null &&
          Date.parse(gl.expiresAt) > nowMs,
      ),
  );
  if (!isParticipantSelf && !isActiveGuardianForDepictee) {
    const allowedByRole = activeScopedLeases.some(
      (l) => !B19_ROLE_POLICY_TABLE[l.role].prohibitedStagesDirectTrigger.includes(stage),
    );
    if (!allowedByRole) {
      blockingReasons.add("REQUESTER_ROLE_CANNOT_TRIGGER_STAGE");
    }
  }

  // Pair-aware relationship edge evaluation (prevents benign rejected secondary edge DoS while strictly blocking contested/severed/unconfirmed pairs)
  if (params.projectRelationshipEdges !== undefined) {
    const depictedIds = new Set(params.participants.map((p) => p.participant.participantId));
    const edgesByPair = new Map<string, B19RelationshipStatus[]>();
    for (const edge of params.projectRelationshipEdges) {
      const touchesAny =
        depictedIds.has(edge.fromParticipantId) || depictedIds.has(edge.toParticipantId);
      if (touchesAny && edge.status === "contested_frozen") {
        blockingReasons.add("RELATIONSHIP_EDGE_CONTESTED_OR_REJECTED");
      }
      if (depictedIds.has(edge.fromParticipantId) && depictedIds.has(edge.toParticipantId)) {
        const pairKey = [edge.fromParticipantId, edge.toParticipantId].sort().join("::");
        const list = edgesByPair.get(pairKey) ?? [];
        list.push(edge.status);
        edgesByPair.set(pairKey, list);
      }
    }
    for (const statuses of edgesByPair.values()) {
      const hasConfirmed = statuses.includes("active_confirmed");
      if (statuses.includes("contested_frozen")) {
        blockingReasons.add("RELATIONSHIP_EDGE_CONTESTED_OR_REJECTED");
      } else if (statuses.includes("severed") && !hasConfirmed) {
        blockingReasons.add("RELATIONSHIP_EDGE_CONTESTED_OR_REJECTED");
      } else if (
        statuses.includes("pending_counterparty_confirmation") &&
        !hasConfirmed &&
        B19_HIGH_RISK_STAGES.includes(stage)
      ) {
        blockingReasons.add("RELATIONSHIP_EDGE_UNCONFIRMED_FOR_HIGH_RISK_STAGE");
      }
    }
  } else if (params.unconfirmedOrContestedEdgesForProject !== undefined) {
    for (const edge of params.unconfirmedOrContestedEdgesForProject) {
      if (edge.status === "contested_frozen" || edge.status === "severed") {
        blockingReasons.add("RELATIONSHIP_EDGE_CONTESTED_OR_REJECTED");
      } else if (edge.status === "pending_counterparty_confirmation" && B19_HIGH_RISK_STAGES.includes(stage)) {
        blockingReasons.add("RELATIONSHIP_EDGE_UNCONFIRMED_FOR_HIGH_RISK_STAGE");
      }
    }
  }

  const cells: B19ParticipantStageCell[] = [];

  for (const entry of params.participants) {
    const p = entry.participant;

    // 1. Exited member check
    if (p.status === "exited") {
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: p.ageStatus,
          stage,
          authorized: false,
          reasonCode: "PARTICIPANT_EXITED_FROZEN",
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add("PARTICIPANT_EXITED_FROZEN");
      continue;
    }

    // 2. Active B19-R05 freeze hold check
    const matchingFreeze = params.activeFreezes.find(
      (f) =>
        f.status === "active_frozen" &&
        f.frozenStages.includes(stage) &&
        (f.affectedProjectIds.length === 0 ||
          f.affectedProjectIds.includes(projectId) ||
          f.affectedParticipantIds.includes(p.participantId)),
    );
    if (matchingFreeze) {
      const code = `FROZEN_BY_${matchingFreeze.trigger.toUpperCase()}`;
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: p.ageStatus,
          stage,
          authorized: false,
          reasonCode: code,
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add(code);
      continue;
    }

    // 3. Adult participant decision sovereignty
    if (p.ageStatus === "adult") {
      if (
        p.status === "invited_unregistered" ||
        !p.actorId ||
        entry.invitationEffectiveStatus === "pending" ||
        entry.invitationEffectiveStatus === "expired_no_response" ||
        entry.invitationEffectiveStatus === "revoked"
      ) {
        const code =
          entry.invitationEffectiveStatus === "expired_no_response"
            ? "PARTICIPANT_INVITATION_EXPIRED_NO_RESPONSE"
            : "PARTICIPANT_INVITATION_UNCLAIMED";
        cells.push(
          Object.freeze({
            participantId: p.participantId,
            ageStatus: "adult",
            stage,
            authorized: false,
            reasonCode: code,
            authorizingActorIds: Object.freeze([]),
          }),
        );
        blockingReasons.add(code);
        continue;
      }

      const dec = entry.adultSelfDecision;
      if (!dec || dec.grantorRole !== "self_adult" || dec.grantorActorId !== p.actorId) {
        cells.push(
          Object.freeze({
            participantId: p.participantId,
            ageStatus: "adult",
            stage,
            authorized: false,
            reasonCode: "ADULT_SELF_CONSENT_MISSING",
            authorizingActorIds: Object.freeze([]),
          }),
        );
        blockingReasons.add("ADULT_SELF_CONSENT_MISSING");
        continue;
      }
      if (dec.decision === "reject") {
        cells.push(
          Object.freeze({
            participantId: p.participantId,
            ageStatus: "adult",
            stage,
            authorized: false,
            reasonCode: "PARTICIPANT_REJECTED",
            authorizingActorIds: Object.freeze([]),
          }),
        );
        blockingReasons.add("PARTICIPANT_REJECTED");
        continue;
      }
      if (dec.decision === "withdraw" || dec.withdrawnAt !== null) {
        cells.push(
          Object.freeze({
            participantId: p.participantId,
            ageStatus: "adult",
            stage,
            authorized: false,
            reasonCode: "PARTICIPANT_CONSENT_WITHDRAWN",
            authorizingActorIds: Object.freeze([]),
          }),
        );
        blockingReasons.add("PARTICIPANT_CONSENT_WITHDRAWN");
        continue;
      }
      if (dec.expiresAt !== null && Date.parse(dec.expiresAt) <= nowMs) {
        cells.push(
          Object.freeze({
            participantId: p.participantId,
            ageStatus: "adult",
            stage,
            authorized: false,
            reasonCode: "PARTICIPANT_CONSENT_EXPIRED",
            authorizingActorIds: Object.freeze([]),
          }),
        );
        blockingReasons.add("PARTICIPANT_CONSENT_EXPIRED");
        continue;
      }
      if (!dec.allowedStages.includes(stage)) {
        cells.push(
          Object.freeze({
            participantId: p.participantId,
            ageStatus: "adult",
            stage,
            authorized: false,
            reasonCode: "STAGE_RESTRICTED_BY_PARTICIPANT",
            authorizingActorIds: Object.freeze([]),
          }),
        );
        blockingReasons.add("STAGE_RESTRICTED_BY_PARTICIPANT");
        continue;
      }
      if (!entry.upstreamB04ConsentActive) {
        cells.push(
          Object.freeze({
            participantId: p.participantId,
            ageStatus: "adult",
            stage,
            authorized: false,
            reasonCode: "UPSTREAM_B04_CONSENT_INACTIVE",
            authorizingActorIds: Object.freeze([]),
          }),
        );
        blockingReasons.add("UPSTREAM_B04_CONSENT_INACTIVE");
        continue;
      }

      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: "adult",
          stage,
          authorized: true,
          reasonCode: "ADULT_SELF_AUTHORIZED",
          authorizingActorIds: Object.freeze([p.actorId]),
        }),
      );
      continue;
    }

    // 4. Minor participant statutory safety + guardian / co-guardian quorum & conflict evaluation
    if (B19_MINOR_STATUTORILY_PROHIBITED_STAGES.includes(stage)) {
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: "minor",
          stage,
          authorized: false,
          reasonCode: "MINOR_STATUTORY_STAGE_PROHIBITED",
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add("MINOR_STATUTORY_STAGE_PROHIBITED");
      continue;
    }

    const validGuardianLeases = entry.activeGuardianLeases.filter(
      (l) =>
        (l.role === "guardian" || l.role === "co_guardian") &&
        l.targetParticipantIds.includes(p.participantId) &&
        l.status === "active" &&
        l.revokedAt === null &&
        Date.parse(l.expiresAt) > nowMs &&
        entry.upstreamB04GuardianAuthoritiesActiveByActorId[l.actorId] === true,
    );

    const guardianActors = [...new Set(validGuardianLeases.map((l) => l.actorId))];
    if (guardianActors.length === 0) {
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: "minor",
          stage,
          authorized: false,
          reasonCode: "VERIFIED_GUARDIAN_AUTHORITY_MISSING",
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add("VERIFIED_GUARDIAN_AUTHORITY_MISSING");
      continue;
    }

    const approvingGuardians: string[] = [];
    let opposingGuardianDetected = false;
    let missingCoGuardianApproval = false;

    for (const gActorId of guardianActors) {
      const gDec = entry.guardianDecisionsByActorId[gActorId];
      if (!gDec) {
        missingCoGuardianApproval = true;
        continue;
      }
      if (gDec.decision === "reject" || gDec.decision === "withdraw" || gDec.withdrawnAt !== null) {
        opposingGuardianDetected = true;
        continue;
      }
      if (gDec.expiresAt !== null && Date.parse(gDec.expiresAt) <= nowMs) {
        missingCoGuardianApproval = true;
        continue;
      }
      if (!gDec.allowedStages.includes(stage)) {
        // Explicit restriction excluding this stage by an active co-guardian counts as opposition for that stage
        if (gDec.decision === "restrict_purposes") {
          opposingGuardianDetected = true;
        } else {
          missingCoGuardianApproval = true;
        }
        continue;
      }
      approvingGuardians.push(gActorId);
    }

    if (opposingGuardianDetected) {
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: "minor",
          stage,
          authorized: false,
          reasonCode: "CO_GUARDIAN_CONFLICT_BLOCKED",
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add("CO_GUARDIAN_CONFLICT_BLOCKED");
      continue;
    }

    const requiresAllGuardians =
      p.coGuardianQuorumMode === "all_guardians_required" ||
      validGuardianLeases.some((l) => l.role === "co_guardian" && guardianActors.length > 1);

    if (requiresAllGuardians && (missingCoGuardianApproval || approvingGuardians.length < guardianActors.length)) {
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: "minor",
          stage,
          authorized: false,
          reasonCode: "CO_GUARDIAN_QUORUM_INCOMPLETE",
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add("CO_GUARDIAN_QUORUM_INCOMPLETE");
      continue;
    }

    if (approvingGuardians.length === 0) {
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: "minor",
          stage,
          authorized: false,
          reasonCode: "GUARDIAN_STAGE_CONSENT_MISSING",
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add("GUARDIAN_STAGE_CONSENT_MISSING");
      continue;
    }

    if (!entry.upstreamB04ConsentActive) {
      cells.push(
        Object.freeze({
          participantId: p.participantId,
          ageStatus: "minor",
          stage,
          authorized: false,
          reasonCode: "UPSTREAM_B04_CONSENT_INACTIVE",
          authorizingActorIds: Object.freeze([]),
        }),
      );
      blockingReasons.add("UPSTREAM_B04_CONSENT_INACTIVE");
      continue;
    }

    cells.push(
      Object.freeze({
        participantId: p.participantId,
        ageStatus: "minor",
        stage,
        authorized: true,
        reasonCode: "GUARDIAN_QUORUM_AUTHORIZED",
        authorizingActorIds: Object.freeze(approvingGuardians.sort()),
      }),
    );
  }

  const allowed = blockingReasons.size === 0 && cells.every((c) => c.authorized);

  return Object.freeze({
    projectId,
    graphId,
    stage,
    allowed,
    blockingReasonCodes: Object.freeze([...blockingReasons].sort()),
    participantCells: Object.freeze(cells),
    evaluatedAt: nowIso,
  });
}

export interface B19MinimizedEvidenceSubmission {
  readonly evidenceClass: B19MinimizedEvidenceClass;
  readonly evidenceDigestSha256: string;
  readonly summaryCode: B19MinimizedEvidenceSummaryCode;
  readonly caseTicketId: string;
  readonly redactedIssuerCode: string;
}

/**
 * B19-R05: Validates that dispute / divorce / guardianship-change / member-exit
 * evidence uses strictly minimized digest-only commitments and never stores raw
 * identity numbers, raw legal scans/PDFs, emails, tokens, or chat transcripts.
 */
export function validateB19MinimizedEvidencePackage(
  rawInput: unknown,
): B19MinimizedEvidenceSubmission {
  const obj = assertB19ClosedObjectKeys(
    rawInput,
    ["evidenceClass", "evidenceDigestSha256", "summaryCode", "caseTicketId", "redactedIssuerCode"],
    "minimizedEvidence",
  );
  assertB19NoBiometricOrSurnameOrProfilingSignals(obj, "minimizedEvidence");

  if (
    typeof obj.evidenceClass !== "string" ||
    !(B19_MINIMIZED_EVIDENCE_CLASSES as readonly string[]).includes(obj.evidenceClass)
  ) {
    throw new DomainError("VALIDATION_FAILED", "unsupported minimizedEvidence.evidenceClass");
  }
  if (
    typeof obj.summaryCode !== "string" ||
    !(B19_MINIMIZED_EVIDENCE_SUMMARY_CODES as readonly string[]).includes(obj.summaryCode)
  ) {
    throw new DomainError("VALIDATION_FAILED", "unsupported minimizedEvidence.summaryCode");
  }

  const evidenceDigestSha256 = requireB19Sha256(
    obj.evidenceDigestSha256,
    "minimizedEvidence.evidenceDigestSha256",
  );
  const rawCaseTicket = requireB19SafeText(obj.caseTicketId, "minimizedEvidence.caseTicketId", 64);
  const rawRedactedIssuer = requireB19SafeText(
    obj.redactedIssuerCode,
    "minimizedEvidence.redactedIssuerCode",
    64,
  );

  for (const fieldVal of [rawCaseTicket, rawRedactedIssuer]) {
    if (EMAIL_RE.test(fieldVal) || SUBSTRING_EMAIL_RE.test(fieldVal)) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "minimizedEvidence must not embed raw email addresses (DATA_MINIMIZATION_VIOLATION)",
        { httpStatus: 422 },
      );
    }
    for (const piiRe of RAW_PII_PATTERNS) {
      if (piiRe.test(fieldVal)) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          "minimizedEvidence must not embed raw government IDs, phone numbers, URLs, PEMs, media blobs, or tokens",
          { httpStatus: 422 },
        );
      }
    }
  }

  if (!CANONICAL_EVIDENCE_CODE_RE.test(rawCaseTicket)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "minimizedEvidence.caseTicketId must use canonical uppercase code format (^[A-Z0-9][A-Z0-9._:-]{1,63}$)",
    );
  }
  if (!CANONICAL_EVIDENCE_CODE_RE.test(rawRedactedIssuer)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "minimizedEvidence.redactedIssuerCode must use canonical uppercase code format without spaces or free-form prose",
    );
  }

  return Object.freeze({
    evidenceClass: obj.evidenceClass as B19MinimizedEvidenceClass,
    evidenceDigestSha256,
    summaryCode: obj.summaryCode as B19MinimizedEvidenceSummaryCode,
    caseTicketId: rawCaseTicket,
    redactedIssuerCode: rawRedactedIssuer,
  });
}

export interface B19FreezeEvaluationPlan {
  readonly trigger: B19FreezeTrigger;
  readonly frozenStages: readonly B19ProjectStage[];
  readonly blocksRoleEscalation: true;
  readonly requiresB10ShareRevocation: true;
  readonly revokesPriorGuardianLeases: false;
  readonly defersGuardianRevocationToAdjudication: true;
  readonly marksExitedParticipantFrozen: boolean;
}

/**
 * B19-R05: Computes deterministic high-risk freeze consequences when relationship
 * dispute, divorce/separation, guardianship change, or member exit is triggered.
 * Guardian/co-guardian leases are frozen via the active hold and never stripped
 * before independent step-up adjudication.
 */
export function evaluateB19FreezeRules(params: {
  readonly trigger: B19FreezeTrigger;
  readonly involvesMinorOrForgedKinship: boolean;
}): B19FreezeEvaluationPlan {
  const trigger = parseB19FreezeTrigger(params.trigger);
  const freezeGenerationToo =
    params.involvesMinorOrForgedKinship ||
    trigger === "relationship_dispute" ||
    trigger === "guardianship_change" ||
    trigger === "member_exit";

  const frozenStages: B19ProjectStage[] = freezeGenerationToo
    ? [...B19_PROJECT_STAGES]
    : [...B19_HIGH_RISK_STAGES];

  return Object.freeze({
    trigger,
    frozenStages: Object.freeze(frozenStages),
    blocksRoleEscalation: true,
    requiresB10ShareRevocation: true,
    revokesPriorGuardianLeases: false,
    defersGuardianRevocationToAdjudication: true,
    marksExitedParticipantFrozen: trigger === "member_exit",
  });
}

export interface B19RelatedWorkSummary extends JsonObject {
  readonly workRefId: string;
  readonly sourceKind: "b19_project" | "b11_library_asset" | "b17_certificate";
  readonly projectId: string | null;
  readonly title: string;
  readonly participantDecisionStatus: string;
  readonly allowedStages: string[];
  readonly frozen: boolean;
  readonly illustrativeDisclosure: "AI_ILLUSTRATIVE_TRANSFORMATION_NOT_PREDICTION";
}

export function projectB19ParticipantRelatedWorks(params: {
  readonly viewerParticipantId: string;
  readonly items: readonly {
    readonly workRefId: string;
    readonly sourceKind: "b19_project" | "b11_library_asset" | "b17_certificate";
    readonly projectId: string | null;
    readonly title: string;
    readonly depictedParticipantIds: readonly string[];
    readonly viewerDecision: B19ParticipantProjectConsentRecord | null;
    readonly frozen: boolean;
  }[];
}): readonly B19RelatedWorkSummary[] {
  const viewerParticipantId = requireB19Identifier(params.viewerParticipantId, "viewerParticipantId");
  const out: B19RelatedWorkSummary[] = [];
  for (const item of params.items) {
    if (!item.depictedParticipantIds.includes(viewerParticipantId)) continue;
    out.push(
      Object.freeze({
        workRefId: item.workRefId,
        sourceKind: item.sourceKind,
        projectId: item.projectId,
        title: item.title,
        participantDecisionStatus: item.viewerDecision?.decision ?? "no_decision_recorded",
        allowedStages: [...(item.viewerDecision?.allowedStages ?? [])],
        frozen: item.frozen,
        illustrativeDisclosure: "AI_ILLUSTRATIVE_TRANSFORMATION_NOT_PREDICTION",
      }),
    );
  }
  return Object.freeze(out);
}
