import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const B47_REQUIRED_CI_GATES = [
  "format",
  "lint",
  "type",
  "unit",
  "integration",
  "contract",
  "e2e",
  "negative",
  "migration",
  "scan",
  "sbom",
  "anti_placeholder",
] as const;
export type B47CiGateName = (typeof B47_REQUIRED_CI_GATES)[number];

export const B47_RELEASE_STAGES = ["preview", "staging", "canary", "production"] as const;
export type B47ReleaseStage = (typeof B47_RELEASE_STAGES)[number];

export const B47_IAC_RESOURCES = [
  "network",
  "database",
  "storage",
  "queue",
  "workflow",
  "secrets",
  "monitoring",
  "iam",
] as const;
export type B47IacResourceKind = (typeof B47_IAC_RESOURCES)[number];

export const B47_MIGRATION_PHASES = ["expand", "migrate", "contract"] as const;
export type B47MigrationPhase = (typeof B47_MIGRATION_PHASES)[number];

export interface B47CiGateResult {
  gate: B47CiGateName;
  status: "passed" | "failed" | "skipped";
  durationMs: number;
}

export interface B47DependencyDigestCheck {
  packageName: string;
  expectedSha256: string;
  actualSha256: string;
}

export interface B47CiEvaluationResult {
  passed: boolean;
  missingGates: B47CiGateName[];
  failedGates: B47CiGateName[];
  skippedGates: B47CiGateName[];
  poisonedDependencies: string[];
}

export interface B47ArtifactManifest {
  artifactId: string;
  commitSha: string;
  digestSha256: string;
  sbomSha256: string;
  provenanceSha256: string;
  reproducible: boolean;
  b49CertificateId: string | null;
  signatureHex: string;
}

export interface B47IacResourceState {
  resourceKind: B47IacResourceKind;
  resourceId: string;
  declaredHash: string;
  observedHash: string;
  driftChangeTicketId: string | null;
  aiAgentHasPermanentAdminKey: boolean;
}

export interface B47MigrationGateInput {
  migrationId: string;
  phase: B47MigrationPhase;
  backwardCompatible: boolean;
  reversible: boolean;
  backupVerified: boolean;
  explicitApprovalActorId: string | null;
  rollbackScriptPresent: boolean;
}

export interface B47RolloutEvaluationInput {
  currentStage: B47ReleaseStage;
  targetStage: B47ReleaseStage;
  canaryTrafficPercent: number;
  minCanaryTrafficPercent: number;
  canarySampleRequests: number;
  minCanarySampleRequests: number;
  errorRateBps: number;
  maxErrorRateBps: number;
  p95LatencyMs: number;
  maxP95LatencyMs: number;
  costDeltaBps: number;
  maxCostDeltaBps: number;
  qualityScoreBps: number;
  minQualityScoreBps: number;
  revokedConsentIds: string[];
  deletedAssetIds: string[];
  restoredConsentIds?: string[];
  restoredAssetIds?: string[];
}

export interface B47RolloutEvaluationResult {
  action: "promote" | "hold" | "rollback";
  reasonCodes: string[];
  targetStage: B47ReleaseStage;
  resurrectedConsentIds: string[];
  resurrectedAssetIds: string[];
}

export class B47DomainError extends Error {
  readonly code: string;
  readonly httpStatus: number;

  constructor(code: string, message: string, httpStatus = 400) {
    super(message);
    this.name = "B47DomainError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hmacHex(secret: string, payload: string): string {
  return createHmac("sha256", secret).update(payload, "utf8").digest("hex");
}

function constantTimeMatchHex(expectedHex: string, actualHex: string): boolean {
  if (!/^[0-9a-f]{64}$/i.test(expectedHex) || !/^[0-9a-f]{64}$/i.test(actualHex)) {
    return false;
  }
  const a = Buffer.from(expectedHex.toLowerCase(), "hex");
  const b = Buffer.from(actualHex.toLowerCase(), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function evaluateB47CiPipeline(
  gates: B47CiGateResult[],
  dependencies: B47DependencyDigestCheck[],
): B47CiEvaluationResult {
  const byName = new Map<B47CiGateName, B47CiGateResult>();
  for (const g of gates) {
    byName.set(g.gate, g);
  }

  const missingGates: B47CiGateName[] = [];
  const failedGates: B47CiGateName[] = [];
  const skippedGates: B47CiGateName[] = [];

  for (const req of B47_REQUIRED_CI_GATES) {
    const entry = byName.get(req);
    if (!entry) {
      missingGates.push(req);
    } else if (entry.status === "failed") {
      failedGates.push(req);
    } else if (entry.status === "skipped") {
      skippedGates.push(req);
    }
  }

  const poisonedDependencies: string[] = [];
  for (const dep of dependencies) {
    if (dep.expectedSha256.toLowerCase() !== dep.actualSha256.toLowerCase()) {
      poisonedDependencies.push(dep.packageName);
    }
  }

  return {
    passed:
      missingGates.length === 0 &&
      failedGates.length === 0 &&
      skippedGates.length === 0 &&
      poisonedDependencies.length === 0,
    missingGates,
    failedGates,
    skippedGates,
    poisonedDependencies,
  };
}

export function signB47ArtifactManifest(
  manifest: Omit<B47ArtifactManifest, "signatureHex">,
  signingSecret: string,
): string {
  if (!signingSecret) {
    throw new B47DomainError("B47_CONFIG_INVALID", "Artifact signing secret is required.", 500);
  }
  const payload = [
    manifest.artifactId,
    manifest.commitSha,
    manifest.digestSha256,
    manifest.sbomSha256,
    manifest.provenanceSha256,
    manifest.reproducible ? "1" : "0",
    manifest.b49CertificateId ?? "",
  ].join("|");
  return hmacHex(signingSecret, payload);
}

export function verifyB47ArtifactPromotion(params: {
  manifest: B47ArtifactManifest;
  signingSecret: string;
  targetStage: B47ReleaseStage;
  expectedDigestSha256: string;
}): void {
  const { manifest, signingSecret, targetStage, expectedDigestSha256 } = params;

  const expectedSig = signB47ArtifactManifest(
    {
      artifactId: manifest.artifactId,
      commitSha: manifest.commitSha,
      digestSha256: manifest.digestSha256,
      sbomSha256: manifest.sbomSha256,
      provenanceSha256: manifest.provenanceSha256,
      reproducible: manifest.reproducible,
      b49CertificateId: manifest.b49CertificateId,
    },
    signingSecret,
  );
  if (!constantTimeMatchHex(expectedSig, manifest.signatureHex)) {
    throw new B47DomainError(
      "B47_INVALID_ARTIFACT_SIGNATURE",
      "Artifact manifest HMAC signature verification failed.",
      401,
    );
  }
  if (!manifest.reproducible) {
    throw new B47DomainError(
      "B47_ARTIFACT_NOT_REPRODUCIBLE",
      "Artifact build is not marked reproducible.",
      422,
    );
  }
  if (manifest.digestSha256.toLowerCase() !== expectedDigestSha256.toLowerCase()) {
    throw new B47DomainError(
      "B47_ARTIFACT_DIGEST_MISMATCH",
      "Same artifact digest must be promoted across environments without rebuilding.",
      409,
    );
  }
  if (targetStage === "production" && !manifest.b49CertificateId) {
    throw new B47DomainError(
      "B47_B49_CERTIFICATE_REQUIRED",
      "Branch CI pass alone does not authorize production release; B49 evidence certificate is required.",
      403,
    );
  }
}

export function evaluateB47IacCompliance(resources: B47IacResourceState[]): {
  compliant: boolean;
  unrecordedDriftIds: string[];
  permanentAgentKeyViolations: string[];
} {
  const unrecordedDriftIds: string[] = [];
  const permanentAgentKeyViolations: string[] = [];

  for (const r of resources) {
    if (r.aiAgentHasPermanentAdminKey) {
      permanentAgentKeyViolations.push(r.resourceId);
    }
    if (r.declaredHash !== r.observedHash && !r.driftChangeTicketId) {
      unrecordedDriftIds.push(r.resourceId);
    }
  }

  return {
    compliant: unrecordedDriftIds.length === 0 && permanentAgentKeyViolations.length === 0,
    unrecordedDriftIds,
    permanentAgentKeyViolations,
  };
}

export function evaluateB47MigrationGate(input: B47MigrationGateInput): {
  allowed: boolean;
  reasonCodes: string[];
} {
  const reasonCodes: string[] = [];
  if (!input.backwardCompatible) {
    reasonCodes.push("NOT_BACKWARD_COMPATIBLE");
  }
  if (!input.reversible) {
    if (!input.backupVerified) {
      reasonCodes.push("IRREVERSIBLE_MIGRATION_REQUIRES_BACKUP");
    }
    if (!input.explicitApprovalActorId) {
      reasonCodes.push("IRREVERSIBLE_MIGRATION_REQUIRES_EXPLICIT_APPROVAL");
    }
  } else if (!input.rollbackScriptPresent) {
    reasonCodes.push("REVERSIBLE_MIGRATION_MISSING_ROLLBACK_SCRIPT");
  }

  return {
    allowed: reasonCodes.length === 0,
    reasonCodes,
  };
}

export function evaluateB47ProgressiveRollout(
  input: B47RolloutEvaluationInput,
): B47RolloutEvaluationResult {
  const currentIdx = B47_RELEASE_STAGES.indexOf(input.currentStage);
  const targetIdx = B47_RELEASE_STAGES.indexOf(input.targetStage);
  if (currentIdx < 0 || targetIdx < 0) {
    throw new B47DomainError("B47_INVALID_STAGE", "Unknown release stage.", 400);
  }
  if (targetIdx > currentIdx + 1) {
    throw new B47DomainError(
      "B47_STAGE_SKIP_FORBIDDEN",
      `Cannot skip stages from '${input.currentStage}' directly to '${input.targetStage}'.`,
      409,
    );
  }

  const revokedSet = new Set(input.revokedConsentIds);
  const deletedSet = new Set(input.deletedAssetIds);
  const resurrectedConsentIds = (input.restoredConsentIds ?? []).filter((id) => revokedSet.has(id));
  const resurrectedAssetIds = (input.restoredAssetIds ?? []).filter((id) => deletedSet.has(id));

  const rollbackReasons: string[] = [];
  if (input.errorRateBps > input.maxErrorRateBps) {
    rollbackReasons.push("SLO_ERROR_RATE_BREACH");
  }
  if (input.p95LatencyMs > input.maxP95LatencyMs) {
    rollbackReasons.push("SLO_LATENCY_BREACH");
  }
  if (input.costDeltaBps > input.maxCostDeltaBps) {
    rollbackReasons.push("COST_GUARDRAIL_BREACH");
  }
  if (input.qualityScoreBps < input.minQualityScoreBps) {
    rollbackReasons.push("QUALITY_GUARDRAIL_BREACH");
  }

  if (rollbackReasons.length > 0) {
    if (resurrectedConsentIds.length > 0 || resurrectedAssetIds.length > 0) {
      throw new B47DomainError(
        "B47_ROLLBACK_RESURRECTION_FORBIDDEN",
        "Rollback must never resurrect revoked consent or deleted content.",
        409,
      );
    }
    const prevStage = currentIdx > 0 ? B47_RELEASE_STAGES[currentIdx - 1]! : "preview";
    return {
      action: "rollback",
      reasonCodes: rollbackReasons,
      targetStage: prevStage,
      resurrectedConsentIds: [],
      resurrectedAssetIds: [],
    };
  }

  const holdReasons: string[] = [];
  if (input.currentStage === "canary" && input.targetStage === "production") {
    if (input.canaryTrafficPercent < input.minCanaryTrafficPercent) {
      holdReasons.push("CANARY_TRAFFIC_BELOW_MINIMUM");
    }
    if (input.canarySampleRequests < input.minCanarySampleRequests) {
      holdReasons.push("CANARY_SAMPLES_BELOW_MINIMUM");
    }
  }

  if (holdReasons.length > 0) {
    return {
      action: "hold",
      reasonCodes: holdReasons,
      targetStage: input.currentStage,
      resurrectedConsentIds: [],
      resurrectedAssetIds: [],
    };
  }

  return {
    action: "promote",
    reasonCodes: ["GUARDRAILS_HEALTHY"],
    targetStage: input.targetStage,
    resurrectedConsentIds: [],
    resurrectedAssetIds: [],
  };
}
