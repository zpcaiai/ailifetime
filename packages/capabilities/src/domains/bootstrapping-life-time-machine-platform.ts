import {
  CONSENT_CHANNELS,
  CONSENT_JOURNEY_KINDS,
  CONSENT_PRODUCT_FEATURES,
  DOMAIN_AGGREGATE_TYPES,
  DomainError,
  MINOR_PROHIBITED_PURPOSES,
  resolveIdentityPrincipalKind,
  validateDataDictionary,
  validateDomainAggregateContracts,
} from "@ltm/core";
import type { JsonObject } from "../registry.js";
import { requiredBoolean, requiredNumber, requiredString, stringList } from "../validation.js";
import {
  assertActorTenant,
  assertISODate,
  assertKnownState,
  defineCapability,
  registerDefinitions,
  requireNonEmptyObject,
  type DomainCapabilityDefinition,
} from "./_shared.js";
import type { CapabilityInvocation, CapabilityRegistry } from "../registry.js";

const SKILL = "bootstrapping-life-time-machine-platform";

function requirePlatformControlActor(invocation: CapabilityInvocation, batchId: "B01" | "B02"): void {
  if (!invocation.actor.roles.some((role) => role === "platform_admin" || role === "service_account")) {
    throw new DomainError("AUTH_FORBIDDEN", `${batchId} is restricted to a platform administrator or service identity`);
  }
}

function architecture(input: JsonObject, invocation: CapabilityInvocation): JsonObject {
  requirePlatformControlActor(invocation, "B01");
  const repositoryId = requiredString(input, "repositoryId");
  const stackProfile = requiredString(input, "stackProfile");
  const boundedContexts = stringList(input, "boundedContexts", { min: 2, unique: true });
  const healthChecks = stringList(input, "healthChecks", { min: 2, unique: true });
  const ownershipRules = stringList(input, "ownershipRules", { min: 1, unique: true });
  if (!healthChecks.includes("liveness") || !healthChecks.includes("readiness")) {
    throw new DomainError("VALIDATION_FAILED", "both liveness and readiness checks are required");
  }
  return { repositoryId, stackProfile, boundedContexts, healthChecks, ownershipRules };
}

function contracts(input: JsonObject, invocation: CapabilityInvocation): JsonObject {
  requirePlatformControlActor(invocation, "B02");
  const contractVersion = requiredString(input, "contractVersion");
  const schemaVersion = requiredString(input, "schemaVersion");
  const aggregateTypes = stringList(input, "aggregateTypes", { min: 1, unique: true });
  const allowedAggregates = new Set<string>(DOMAIN_AGGREGATE_TYPES);
  const unknownAggregates = aggregateTypes.filter((aggregate) => !allowedAggregates.has(aggregate));
  if (unknownAggregates.length > 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `aggregateTypes contains unregistered domain aggregates: ${unknownAggregates.join(", ")}`,
      { details: { unknownAggregates } },
    );
  }
  const compatibility = assertKnownState(requiredString(input, "compatibility"), ["backward", "additive"] as const, "compatibility");
  const sensitiveFieldsClassified = requiredBoolean(input, "sensitiveFieldsClassified");
  if (!sensitiveFieldsClassified) {
    throw new DomainError("VALIDATION_FAILED", "sensitive fields must be classified before contract publication");
  }
  const dictionaryValidation = validateDataDictionary();
  const aggregateValidation = validateDomainAggregateContracts();
  return {
    contractVersion,
    schemaVersion,
    aggregateTypes,
    compatibility,
    sensitiveFieldsClassified,
    verifiedTableCount: dictionaryValidation.tableCount,
    verifiedAggregateCount: aggregateValidation.aggregateCount,
  };
}

function consentPolicyCatalogPublication(input: JsonObject, invocation: CapabilityInvocation): JsonObject {
  assertActorTenant(input, invocation);
  const principalKind = resolveIdentityPrincipalKind(invocation.actor);
  if (
    principalKind === "anonymous_guest" ||
    !invocation.actor.roles.some((role) => role === "platform_admin" || role === "service_account")
  ) {
    throw new DomainError("AUTH_FORBIDDEN", "B03 is restricted to a platform administrator or service identity");
  }
  if (
    Object.prototype.hasOwnProperty.call(input, "role") ||
    Object.prototype.hasOwnProperty.call(input, "roles") ||
    Object.prototype.hasOwnProperty.call(input, "partnerId")
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Client-supplied role, tenant, or partner claims are never accepted as authorization truth",
    );
  }
  const unsupported = Object.keys(input).filter((field) => field !== "tenantId");
  if (unsupported.length > 0) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "B03 accepts no client-authored policy; it publishes runtime-verified catalog metadata",
      { details: { fields: unsupported.sort() } },
    );
  }
  return {};
}

function consentRecord(input: JsonObject): JsonObject {
  const participantId = typeof input.participantId === "string"
    ? requiredString(input, "participantId")
    : requiredString(input, "subjectId");
  const purpose = requiredString(input, "purpose");
  const policyVersion = requiredString(input, "policyVersion");
  const evidenceHash = input.evidenceHash === undefined ? undefined : requiredString(input, "evidenceHash");
  if (evidenceHash !== undefined && !/^[a-f0-9]{64}$/.test(evidenceHash)) {
    throw new DomainError("VALIDATION_FAILED", "evidenceHash must be a lowercase 64-char SHA-256 hex digest");
  }
  const expiresAt = input.expiresAt === undefined || input.expiresAt === null
    ? undefined
    : assertISODate(requiredString(input, "expiresAt"), "expiresAt");
  const status = assertKnownState(requiredString(input, "status"), ["active"] as const, "status");
  const grantorCapacity = assertKnownState(
    requiredString(input, "grantorCapacity"),
    ["self", "guardian", "authorized_agent"] as const,
    "grantorCapacity",
  );
  if (
    input.generalTosBundledOnly === true ||
    input.separateFromGeneralTos === false ||
    (typeof input.generalTermsSha256 === "string" &&
      evidenceHash !== undefined &&
      input.generalTermsSha256 === evidenceHash)
  ) {
    throw new DomainError(
      "CONSENT_REQUIRED",
      "Accepting general Terms of Service cannot substitute for separate portrait and sensitive biometric consent",
    );
  }
  if (
    input.precheckedBoxes === true ||
    input.equalRejectProminence === false ||
    input.bundledUnrelatedPurposes === true ||
    input.confirmShamingUsed === true
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "Dark-pattern consent UI flags are forbidden in portrait authorization records",
    );
  }
  const journeyKind =
    input.journeyKind === undefined
      ? undefined
      : assertKnownState(requiredString(input, "journeyKind"), CONSENT_JOURNEY_KINDS, "journeyKind");
  const channel =
    input.channel === undefined
      ? undefined
      : assertKnownState(requiredString(input, "channel"), CONSENT_CHANNELS, "channel");
  const productFeature =
    input.productFeature === undefined
      ? undefined
      : assertKnownState(requiredString(input, "productFeature"), CONSENT_PRODUCT_FEATURES, "productFeature");
  if (grantorCapacity === "guardian" || journeyKind === "minor_with_guardian") {
    if ((MINOR_PROHIBITED_PURPOSES as readonly string[]).includes(purpose)) {
      throw new DomainError("AUTH_FORBIDDEN", `Minor participant data cannot be authorized for ${purpose}`);
    }
    if (
      input.publicSharingEnabled === true ||
      input.marketingEnabled === true ||
      productFeature === "public_sharing" ||
      productFeature === "marketing_showcase"
    ) {
      throw new DomainError("AUTH_FORBIDDEN", "Minor scenarios default-close and prohibit public sharing and marketing");
    }
  }
  const scopeInput = requireNonEmptyObject(input, "scope");
  const scope = {
    resource: requiredString(scopeInput, "resource"),
    actions: stringList(scopeInput, "actions", { min: 1, unique: true }),
  };
  if (Object.prototype.hasOwnProperty.call(input, "guardianConsentId") ||
      Object.prototype.hasOwnProperty.call(input, "isMinor")) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "guardian and minor authority are derived from the durable participant registry, not client assertions",
    );
  }
  if (expiresAt !== undefined && new Date(expiresAt).getTime() <= Date.now() && status === "active") {
    throw new DomainError("CONSENT_REQUIRED", "expired consent cannot be recorded as active");
  }
  return {
    participantId,
    purpose,
    policyVersion,
    ...(evidenceHash === undefined ? {} : { evidenceHash }),
    ...(expiresAt === undefined ? {} : { expiresAt }),
    ...(journeyKind === undefined ? {} : { journeyKind }),
    ...(channel === undefined ? {} : { channel }),
    ...(productFeature === undefined ? {} : { productFeature }),
    status,
    grantorCapacity,
    scope,
  };
}

function assertNoRawImagePayloadInMetadata(value: unknown): void {
  if (typeof value === "string") {
    if (/^data:image\//iu.test(value.trim()) || /\xff\xd8\xff/u.test(value)) {
      throw new DomainError("VALIDATION_FAILED", "raw media bytes or data URIs must never enter application logs or metadata");
    }
    return;
  }
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoRawImagePayloadInMetadata(item);
    return;
  }
  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (/^(?:rawImage|imageBytes|rawPhoto|jpegBase64|photoBase64)$/iu.test(key)) {
      throw new DomainError("VALIDATION_FAILED", `raw media field '${key}' is forbidden in lifecycle records and logs`);
    }
    assertNoRawImagePayloadInMetadata(entry);
  }
}

function mediaLifecycle(input: JsonObject): JsonObject {
  assertNoRawImagePayloadInMetadata(input);
  const assetId = requiredString(input, "assetId");
  const classification = assertKnownState(
    requiredString(input, "classification"),
    ["raw", "intermediate", "embedding", "derived", "share", "print", "backup"] as const,
    "classification",
  );
  const retentionDays = requiredNumber(input, "retentionDays", 0);
  const encrypted = requiredBoolean(input, "encrypted");
  const deletionTargets = stringList(input, "deletionTargets", { min: 1, unique: true });
  if (!Number.isInteger(retentionDays) || !encrypted || deletionTargets.includes("unknown")) {
    throw new DomainError("VALIDATION_FAILED", "media lifecycle requires encryption and a known integer retention policy");
  }
  if (input.publicBucket === true || input.permanentUrl === true) {
    throw new DomainError("VALIDATION_FAILED", "public buckets and permanent media URLs are strictly prohibited");
  }
  const signedUrlTtlSeconds =
    input.signedUrlTtlSeconds === undefined ? undefined : requiredNumber(input, "signedUrlTtlSeconds", 1);
  if (signedUrlTtlSeconds !== undefined && (!Number.isSafeInteger(signedUrlTtlSeconds) || signedUrlTtlSeconds > 900)) {
    throw new DomainError("VALIDATION_FAILED", "signed media download URL TTL must be an integer between 1 and 900 seconds");
  }
  return {
    assetId,
    classification,
    retentionDays,
    encrypted,
    deletionTargets,
    ...(signedUrlTtlSeconds === undefined ? {} : { signedUrlTtlSeconds }),
    lifecycleState: "scheduled",
  };
}

function providerRoute(input: JsonObject): JsonObject {
  const providerId = requiredString(input, "providerId");
  const modelVersion = requiredString(input, "modelVersion");
  const region = requiredString(input, "region");
  const purpose = requiredString(input, "purpose");
  const health = assertKnownState(requiredString(input, "health"), ["healthy", "degraded", "disabled"] as const, "health");
  const retentionPolicy = assertKnownState(
    requiredString(input, "retentionPolicy"),
    ["zero_retention", "contracted_retention"] as const,
    "retentionPolicy",
  );
  const allowedForMinors = requiredBoolean(input, "allowedForMinors");
  const isMinor = requiredBoolean(input, "isMinor");
  if (health !== "healthy" || (isMinor && !allowedForMinors)) {
    throw new DomainError("VALIDATION_FAILED", "provider is not eligible for this route");
  }
  const priceUnit = input.priceUnit === undefined ? undefined : requiredString(input, "priceUnit");
  if (priceUnit !== undefined && priceUnit !== "minor_unit") {
    throw new DomainError("VALIDATION_FAILED", "provider priceUnit must be minor_unit; major currency units are forbidden");
  }
  const priceMinorPerUnit =
    input.priceMinorPerUnit === undefined ? undefined : requiredNumber(input, "priceMinorPerUnit", 0);
  if (priceMinorPerUnit !== undefined && !Number.isSafeInteger(priceMinorPerUnit)) {
    throw new DomainError("VALIDATION_FAILED", "provider priceMinorPerUnit must be a non-negative safe integer");
  }
  const currency = input.currency === undefined ? undefined : requiredString(input, "currency");
  if (currency !== undefined && !/^[A-Z]{3}$/.test(currency)) {
    throw new DomainError("VALIDATION_FAILED", "provider currency must be an ISO-4217 uppercase code");
  }
  const supportsDeletion = input.supportsDeletion === undefined ? true : requiredBoolean(input, "supportsDeletion");
  if (!supportsDeletion) {
    throw new DomainError("VALIDATION_FAILED", "participant media provider routes must support verifiable asset deletion");
  }
  const trainingUseAllowed = input.trainingUseAllowed === undefined ? false : requiredBoolean(input, "trainingUseAllowed");
  if (trainingUseAllowed) {
    const productTrainingFeatureEnabled =
      input.productTrainingFeatureEnabled === undefined ? false : requiredBoolean(input, "productTrainingFeatureEnabled");
    const independentRevocableTrainingConsent =
      input.independentRevocableTrainingConsent === undefined
        ? false
        : requiredBoolean(input, "independentRevocableTrainingConsent");
    if (!productTrainingFeatureEnabled || !independentRevocableTrainingConsent) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "user media cannot be routed to training-enabled providers without an active product feature and independent revocable consent",
      );
    }
  }
  const failoverRegions =
    input.failoverRegions === undefined ? undefined : stringList(input, "failoverRegions", { min: 1, unique: true });
  if (failoverRegions !== undefined && failoverRegions.some((candidateRegion) => candidateRegion !== region)) {
    throw new DomainError("VALIDATION_FAILED", "provider failover cannot cross regional data-residency boundaries");
  }
  const qualityTier =
    input.qualityTier === undefined
      ? undefined
      : assertKnownState(requiredString(input, "qualityTier"), ["preview", "standard", "hd", "print"] as const, "qualityTier");
  const templateId = input.templateId === undefined ? undefined : requiredString(input, "templateId");
  const experimentGroup = input.experimentGroup === undefined ? undefined : requiredString(input, "experimentGroup");

  return {
    providerId,
    modelVersion,
    region,
    purpose,
    health,
    retentionPolicy,
    allowedForMinors,
    isMinor,
    supportsDeletion,
    trainingUseAllowed,
    ...(priceUnit === undefined ? {} : { priceUnit }),
    ...(priceMinorPerUnit === undefined ? {} : { priceMinorPerUnit }),
    ...(currency === undefined ? {} : { currency }),
    ...(failoverRegions === undefined ? {} : { failoverRegions }),
    ...(qualityTier === undefined ? {} : { qualityTier }),
    ...(templateId === undefined ? {} : { templateId }),
    ...(experimentGroup === undefined ? {} : { experimentGroup }),
  };
}

function durableWorkflow(input: JsonObject): JsonObject {
  const workflowId = requiredString(input, "workflowId");
  const workflowType = requiredString(input, "workflowType");
  const state = assertKnownState(requiredString(input, "state"), ["planned", "running", "compensating", "completed", "failed"] as const, "state");
  const activities = stringList(input, "activities", { min: 1, unique: true });
  const compensationPlan = requireNonEmptyObject(input, "compensationPlan");
  const retryLimit = requiredNumber(input, "retryLimit", 0);
  if (
    !Number.isSafeInteger(retryLimit) ||
    retryLimit > 10 ||
    state === "completed" ||
    state === "failed" ||
    state === "compensating"
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      "new workflow intent requires a bounded retry policy and must start in planned or running state",
    );
  }
  const definitionVersion =
    input.definitionVersion === undefined ? undefined : requiredNumber(input, "definitionVersion", 1);
  if (definitionVersion !== undefined && !Number.isSafeInteger(definitionVersion)) {
    throw new DomainError("VALIDATION_FAILED", "workflow definitionVersion must be a positive safe integer");
  }
  const timeoutMs = input.timeoutMs === undefined ? undefined : requiredNumber(input, "timeoutMs", 100);
  if (timeoutMs !== undefined && (!Number.isSafeInteger(timeoutMs) || timeoutMs > 3_600_000)) {
    throw new DomainError("VALIDATION_FAILED", "workflow timeoutMs must be a bounded safe integer");
  }
  const heartbeatMs = input.heartbeatMs === undefined ? undefined : requiredNumber(input, "heartbeatMs", 50);
  if (heartbeatMs !== undefined && !Number.isSafeInteger(heartbeatMs)) {
    throw new DomainError("VALIDATION_FAILED", "workflow heartbeatMs must be a positive safe integer");
  }
  if (timeoutMs !== undefined && heartbeatMs !== undefined && heartbeatMs >= timeoutMs) {
    throw new DomainError("VALIDATION_FAILED", "workflow heartbeatMs must be strictly less than timeoutMs");
  }
  if (input.allowNonDeterministicClock === true) {
    throw new DomainError("VALIDATION_FAILED", "durable workflow logic cannot use unrecorded wall-clock or random sources");
  }
  const idempotencyKey = input.idempotencyKey === undefined ? undefined : requiredString(input, "idempotencyKey");
  return {
    workflowId,
    workflowType,
    state,
    activities,
    compensationPlan,
    retryLimit,
    ...(definitionVersion === undefined ? {} : { definitionVersion }),
    ...(timeoutMs === undefined ? {} : { timeoutMs }),
    ...(heartbeatMs === undefined ? {} : { heartbeatMs }),
    ...(idempotencyKey === undefined ? {} : { idempotencyKey }),
  };
}

const definitions: readonly DomainCapabilityDefinition[] = [
  defineCapability("B01", SKILL, "configureArchitecture", architecture, {
    permission: "platform.architecture.manage",
    mode: "resource", collection: "platform.architectures", recordIdField: "repositoryId",
  }),
  defineCapability("B02", SKILL, "publishContracts", contracts, {
    permission: "platform.contract.publish",
    mode: "resource", collection: "platform.contract-releases", recordIdField: "contractVersion",
  }),
  defineCapability("B03", SKILL, "publishConsentPolicyCatalog", consentPolicyCatalogPublication, {
    permission: "consent-policy:publish",
    mode: "resource",
    collection: "identity.consent-policy-catalogs",
    recordIdField: "catalogSha256",
    serverConsentPolicyMetadata: true,
  }),
  defineCapability("B04", SKILL, "recordConsent", consentRecord, { mode: "consent-write" }),
  defineCapability("B05", SKILL, "scheduleMediaLifecycle", mediaLifecycle, {
    permission: "media.lifecycle.manage", mode: "external-command", collection: "media.lifecycle-commands", recordIdField: "assetId",
  }),
  defineCapability("B12", SKILL, "registerProviderRoute", providerRoute, {
    permission: "provider.route.manage", mode: "resource", collection: "providers.routes", recordIdField: "providerId",
  }),
  defineCapability("B13", SKILL, "startDurableWorkflow", durableWorkflow, {
    permission: "workflow.start", mode: "external-command", collection: "workflows.start-commands", recordIdField: "workflowId",
  }),
];

export function registerBootstrappingLifeTimeMachinePlatformCapabilities(registry: CapabilityRegistry): void {
  registerDefinitions(registry, definitions);
}

export const bootstrappingLifeTimeMachinePlatformCoverage = definitions.length;
