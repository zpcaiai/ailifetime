export type B119Env = "local" | "ci" | "staging" | "production";

export class B119DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B119DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

const IMMUTABLE_SAFETY_KEYS = new Set([
  "requireParticipantConsent",
  "enableContentSafetyGuard",
  "enforceVisibleAiLabel",
  "enforceC2paProvenance",
  "enableChildProtection",
  "highImpactKillSwitchLocked",
]);

const ALLOWED_TENANT_OVERRIDE_KEYS = new Set([
  "brandDisplayName",
  "supportEmail",
  "defaultLocale",
  "themeAccentHex",
]);

export function resolveB119LayeredConfig(layers: {
  codeDefaults: Record<string, unknown>;
  envConfig: Record<string, unknown>;
  regionConfig: Record<string, unknown>;
  tenantOverrides: Record<string, unknown>;
  dynamicFlags: Record<string, unknown>;
}) {
  return {
    ...layers.codeDefaults,
    ...layers.envConfig,
    ...layers.regionConfig,
    ...layers.tenantOverrides,
    ...layers.dynamicFlags,
  };
}

export function validateB119SecretAndEnvBinding(params: {
  targetEnv: B119Env;
  secretReferences: string[];
  containsPlaintextSecretInRepoOrLogs: boolean;
}) {
  if (params.containsPlaintextSecretInRepoOrLogs) {
    throw new B119DomainError(
      "B119_PLAINTEXT_SECRET_FORBIDDEN",
      "Secrets must be injected only via secret-manager or workload identity, never stored in repo, image, logs, frontend, or evidence.",
      403,
    );
  }
  for (const ref of params.secretReferences) {
    if (!ref.startsWith("secret-manager:") && !ref.startsWith("workload-identity:")) {
      throw new B119DomainError("B119_UNMANAGED_SECRET_REF", `Secret reference '${ref}' must use secret-manager: or workload-identity:.`, 400);
    }
    if (params.targetEnv === "production" && /(?:test|sandbox|staging|local)/i.test(ref)) {
      throw new B119DomainError(
        "B119_WRONG_ENV_SECRET_FORBIDDEN",
        `Test, sandbox, or staging secret reference '${ref}' cannot be bound to production.`,
        403,
      );
    }
  }
  return { valid: true, count: params.secretReferences.length };
}

export function evaluateB119TenantOverride(overrides: Record<string, unknown>): { approvedOverrides: Record<string, unknown> } {
  for (const [key, val] of Object.entries(overrides)) {
    if (IMMUTABLE_SAFETY_KEYS.has(key) && val !== true) {
      throw new B119DomainError(
        "B119_IMMUTABLE_SAFETY_FLAG_OVERRIDE",
        `Tenant override cannot disable mandatory safety/consent/AI-label/child control '${key}'.`,
        403,
      );
    }
    if (!IMMUTABLE_SAFETY_KEYS.has(key) && !ALLOWED_TENANT_OVERRIDE_KEYS.has(key)) {
      throw new B119DomainError("B119_UNAPPROVED_TENANT_FIELD", `Field '${key}' is not allowlisted for tenant override.`, 403);
    }
  }
  return { approvedOverrides: { ...overrides } };
}

export function evaluateB119HighRiskChange(params: {
  impactPreviewGenerated: boolean;
  proposerActorId: string;
  secondApproverActorId?: string | null;
  canaryRolloutPercent: number;
  errorRateBreached: boolean;
  emergencyBypassUsed?: boolean;
  postIncidentReviewTicketId?: string | null;
}): {
  outcome: "canary_active" | "auto_rolled_back";
} {
  if (!params.impactPreviewGenerated) {
    throw new B119DomainError("B119_IMPACT_PREVIEW_REQUIRED", "High-risk config change requires impact preview.", 400);
  }
  if (params.emergencyBypassUsed) {
    if (!params.postIncidentReviewTicketId?.trim()) {
      throw new B119DomainError("B119_EMERGENCY_RETRO_REVIEW_REQUIRED", "Emergency change requires mandatory post-incident review ticket.", 403);
    }
  } else if (!params.secondApproverActorId || params.secondApproverActorId === params.proposerActorId) {
    throw new B119DomainError("B119_TWO_PERSON_APPROVAL_REQUIRED", "High-risk config change requires two-person approval.", 403);
  }
  if (params.errorRateBreached) {
    return { outcome: "auto_rolled_back" };
  }
  return { outcome: "canary_active" };
}

export function auditB119RotationAndDrift(params: {
  declaredConfigHash: string;
  observedConfigHash: string;
  apiSecretGeneration: number;
  workerSecretGeneration: number;
  credentialExpiresAtMs: number;
  nowMs: number;
}) {
  if (params.apiSecretGeneration !== params.workerSecretGeneration) {
    throw new B119DomainError(
      "B119_WORKER_ROTATION_OUT_OF_SYNC",
      `Secret rotation out of sync: API generation=${params.apiSecretGeneration}, worker generation=${params.workerSecretGeneration}.`,
      409,
    );
  }
  if (params.nowMs >= params.credentialExpiresAtMs) {
    throw new B119DomainError("B119_CREDENTIAL_EXPIRED", "Credential has expired.", 409);
  }
  if (params.declaredConfigHash !== params.observedConfigHash) {
    throw new B119DomainError("B119_CONFIG_DRIFT_DETECTED", "Observed configuration drifted from declared version.", 409);
  }
  return { healthy: true };
}
