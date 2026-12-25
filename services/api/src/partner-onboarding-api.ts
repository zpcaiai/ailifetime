import {
  PartnerError,
  PartnerOnboardingService,
  sha256,
  stableJson,
  type BrandAsset,
  type CandidatePartnerConfiguration,
  type PartnerApplication,
  type PartnerApprovalDomain,
  type PartnerEnvironmentName,
  type PartnerSettlementRepository,
} from "@ltm/partner-channel-platform";
import { DomainError, hasPermission, type ActorContext } from "@ltm/core";

const PARTNER_SIDE_OR_CONSUMER_ROLES = new Set([
  "partner_admin",
  "partner_employee",
  "studio_operator",
  "consumer",
  "anonymous_guest",
  "guest",
]);

function plainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(
  record: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(record)) {
    if (!allowedSet.has(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requiredString(value: unknown, label: string, maxLength = 512): string {
  if (typeof value !== "string" || value.trim() === "" || value.length > maxLength) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a non-empty string`);
  }
  return value.trim();
}

function stringArray(value: unknown, label: string): readonly string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || item.trim() === "")) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an array of non-empty strings`);
  }
  return value.map((item) => String(item).trim());
}

function mapOnboardingError(error: unknown): never {
  if (error instanceof DomainError) throw error;
  if (error instanceof PartnerError) {
    if (/CREDENTIAL_PEPPER_UNCONFIGURED/.test(error.message)) {
      throw new DomainError("CONFIGURATION_INVALID", error.message);
    }
    if (/IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/.test(error.message)) {
      throw new DomainError("IDEMPOTENCY_CONFLICT", error.message);
    }
    switch (error.code) {
      case "VALIDATION":
        throw new DomainError("VALIDATION_FAILED", error.message);
      case "AUTHORIZATION":
        throw new DomainError("AUTH_FORBIDDEN", error.message);
      case "NOT_FOUND":
        throw new DomainError("RESOURCE_NOT_FOUND", error.message);
      case "CONFLICT":
        throw new DomainError("VERSION_CONFLICT", error.message);
      case "RATE_LIMIT":
        throw new DomainError("PROCESSING_RESTRICTED", error.message, { httpStatus: 429 });
      case "DEPENDENCY":
        throw new DomainError("DEPENDENCY_UNAVAILABLE", error.message, { retryable: true });
    }
  }
  throw error;
}

function requirePartnerOnboardingWriteRole(context: ActorContext): void {
  const allowed = context.roles.some((r) =>
    ["partner_admin", "platform_admin", "service_account"].includes(r),
  );
  if (!allowed && !hasPermission(context, "partner.tenant.manage")) {
    throw new DomainError("AUTH_FORBIDDEN", "Partner onboarding mutation requires partner_admin or platform_admin");
  }
}

function requirePartnerOnboardingReadRole(context: ActorContext): void {
  if (
    context.roles.some((r) => ["consumer", "anonymous_guest", "guest", "studio_operator"].includes(r as string)) &&
    !context.roles.some((r) =>
      [
        "partner_admin",
        "partner_employee",
        "platform_admin",
        "privacy_officer",
        "finance_operator",
        "moderator",
        "support_agent",
        "auditor",
        "service_account",
      ].includes(r),
    )
  ) {
    throw new DomainError("AUTH_FORBIDDEN", "Principal lacks partner onboarding read authority");
  }
  const allowed = context.roles.some((r) =>
    [
      "partner_admin",
      "partner_employee",
      "platform_admin",
      "privacy_officer",
      "finance_operator",
      "moderator",
      "support_agent",
      "auditor",
      "service_account",
    ].includes(r),
  );
  if (!allowed) {
    throw new DomainError("AUTH_FORBIDDEN", "Principal lacks partner onboarding read authority");
  }
}

/**
 * D03 Hardening: Partner principals (partner_admin, partner_employee, studio_operator) and consumers
 * are unconditionally barred from approving any production launch-gate domain, regardless of permission claims.
 * Only internal platform governance principals may approve their designated domain.
 */
function authorizeApprovalDomain(context: ActorContext, domain: PartnerApprovalDomain): void {
  for (const role of context.roles) {
    if (PARTNER_SIDE_OR_CONSUMER_ROLES.has(role as string)) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "PARTNER_SELF_APPROVAL_FORBIDDEN: partner principals cannot self-approve production onboarding launch gates",
      );
    }
  }
  const roles = new Set(context.roles);
  if (domain === "security" && (roles.has("moderator") || roles.has("platform_admin"))) return;
  if (domain === "privacy" && (roles.has("privacy_officer") || roles.has("platform_admin"))) return;
  if (domain === "finance" && (roles.has("finance_operator") || roles.has("platform_admin"))) return;
  if (domain === "business" && (roles.has("platform_admin") || roles.has("support_agent"))) return;
  throw new DomainError(
    "AUTH_FORBIDDEN",
    `Principal lacks internal platform governance authority to approve onboarding domain '${domain}'`,
  );
}

function requireOnboardingIdempotencyKey(idempotencyKey: string | undefined): string {
  if (typeof idempotencyKey !== "string" || idempotencyKey.trim() === "" || idempotencyKey.length > 200) {
    throw new DomainError("IDEMPOTENCY_CONFLICT", "Idempotency-Key header is required for partner onboarding mutations");
  }
  return idempotencyKey.trim();
}

function parseDossierInput(tenantId: string, rawBody: unknown): PartnerApplication {
  const body = plainObject(rawBody, "partner onboarding application body");
  assertAllowedKeys(
    body,
    [
      "id",
      "tenantId",
      "partnerId",
      "registrationNumber",
      "legalEntity",
      "contacts",
      "settlementProfileReference",
      "dataRole",
      "processingPurposes",
      "regions",
      "subprocessors",
      "slaId",
      "allowedScenarios",
      "dpa",
      "contract",
    ],
    "partner onboarding application body",
  );
  if (body.tenantId !== undefined && body.tenantId !== tenantId) {
    throw new DomainError("TENANT_SCOPE_MISMATCH", "application tenantId must match server-resolved tenant scope");
  }
  const dataRole = requiredString(body.dataRole, "dataRole", 64);
  if (!["processor", "controller", "joint_controller"].includes(dataRole)) {
    throw new DomainError("VALIDATION_FAILED", "dataRole must be processor, controller, or joint_controller");
  }
  const contractObj = plainObject(body.contract, "contract");
  assertAllowedKeys(
    contractObj,
    [
      "contractId",
      "version",
      "sourceAuthority",
      "signedDocumentSha256",
      "products",
      "models",
      "retentionDays",
      "crossBorderAllowed",
      "brands",
      "feeScheduleId",
      "refundPolicyId",
      "terminationDays",
      "bundleConsentWithInsuranceOrRetirement",
    ],
    "contract",
  );
  const sourceAuthorityRaw =
    contractObj.sourceAuthority === undefined
      ? undefined
      : requiredString(contractObj.sourceAuthority, "contract.sourceAuthority", 64);
  if (
    sourceAuthorityRaw !== undefined &&
    !["signed_contract", "sales_verbal_promise", "unsigned_draft"].includes(sourceAuthorityRaw)
  ) {
    throw new DomainError("VALIDATION_FAILED", "contract.sourceAuthority is invalid");
  }

  let dpa: PartnerApplication["dpa"];
  if (body.dpa !== undefined && body.dpa !== null) {
    const dpaObj = plainObject(body.dpa, "dpa");
    assertAllowedKeys(dpaObj, ["signed", "version", "signedAt", "documentSha256", "signatory"], "dpa");
    if (typeof dpaObj.signed !== "boolean") {
      throw new DomainError("VALIDATION_FAILED", "dpa.signed must be a boolean");
    }
    dpa = {
      signed: dpaObj.signed,
      version: requiredString(dpaObj.version, "dpa.version", 64),
      signedAt: requiredString(dpaObj.signedAt, "dpa.signedAt", 64),
      documentSha256: requiredString(dpaObj.documentSha256, "dpa.documentSha256", 128),
      signatory: requiredString(dpaObj.signatory, "dpa.signatory", 200),
    };
  }

  return {
    id: requiredString(body.id, "id", 128),
    tenantId,
    ...(typeof body.partnerId === "string" && body.partnerId.trim() !== "" ? { partnerId: body.partnerId.trim() } : {}),
    ...(typeof body.registrationNumber === "string" && body.registrationNumber.trim() !== ""
      ? { registrationNumber: body.registrationNumber.trim() }
      : {}),
    legalEntity: requiredString(body.legalEntity, "legalEntity", 256),
    contacts: stringArray(body.contacts, "contacts"),
    settlementProfileReference: requiredString(body.settlementProfileReference, "settlementProfileReference", 128),
    dataRole: dataRole as PartnerApplication["dataRole"],
    processingPurposes: stringArray(body.processingPurposes, "processingPurposes"),
    regions: stringArray(body.regions, "regions"),
    subprocessors: body.subprocessors === undefined ? [] : stringArray(body.subprocessors, "subprocessors"),
    slaId: requiredString(body.slaId, "slaId", 128),
    allowedScenarios: stringArray(body.allowedScenarios, "allowedScenarios"),
    ...(dpa === undefined ? {} : { dpa }),
    contract: {
      ...(typeof contractObj.contractId === "string" ? { contractId: contractObj.contractId.trim() } : {}),
      version: requiredString(contractObj.version, "contract.version", 64),
      ...(sourceAuthorityRaw === undefined
        ? {}
        : { sourceAuthority: sourceAuthorityRaw as "signed_contract" | "sales_verbal_promise" | "unsigned_draft" }),
      ...(typeof contractObj.signedDocumentSha256 === "string"
        ? { signedDocumentSha256: contractObj.signedDocumentSha256.trim() }
        : {}),
      products: stringArray(contractObj.products, "contract.products"),
      models: stringArray(contractObj.models, "contract.models"),
      retentionDays: typeof contractObj.retentionDays === "number" ? contractObj.retentionDays : 0,
      crossBorderAllowed: Boolean(contractObj.crossBorderAllowed),
      brands: stringArray(contractObj.brands, "contract.brands"),
      feeScheduleId: requiredString(contractObj.feeScheduleId, "contract.feeScheduleId", 128),
      refundPolicyId: requiredString(contractObj.refundPolicyId, "contract.refundPolicyId", 128),
      terminationDays: typeof contractObj.terminationDays === "number" ? contractObj.terminationDays : 0,
      ...(typeof contractObj.bundleConsentWithInsuranceOrRetirement === "boolean"
        ? { bundleConsentWithInsuranceOrRetirement: contractObj.bundleConsentWithInsuranceOrRetirement }
        : {}),
    },
  };
}

/**
 * D04 Hardening: Synchronizes legacy `/v1/capabilities/B32` invocations as sandbox-only drafts without
 * ever fabricating a signed DPA or signed contract digest, and without overwriting an existing application.
 */
export async function syncB32CapabilityToDurableOnboarding(
  repository: PartnerSettlementRepository,
  context: ActorContext,
  payload: Record<string, unknown>,
  clock?: () => Date,
  partnerCredentialPepper?: string,
): Promise<void> {
  const svc = new PartnerOnboardingService({
    ...(clock === undefined ? {} : { now: clock }),
    ...(partnerCredentialPepper === undefined ? {} : { credentialPepper: partnerCredentialPepper }),
  });
  try {
    await svc.hydrateFromRepository(repository, context.tenantId);
    const partnerId =
      typeof payload.partnerId === "string" && payload.partnerId.trim() !== ""
        ? payload.partnerId.trim()
        : `partner-${context.tenantId}`;
    const applicationId = `b32-${partnerId}`;
    if (svc.hasApplication(applicationId)) {
      return;
    }
    const contractVersion =
      typeof payload.contractVersion === "string" && payload.contractVersion.trim() !== ""
        ? payload.contractVersion.trim()
        : "1.0.0";
    const legalEntity =
      typeof payload.legalEntityId === "string" && payload.legalEntityId.trim() !== ""
        ? payload.legalEntityId.trim()
        : partnerId;
    const dataPurposes =
      Array.isArray(payload.dataPurposes) && payload.dataPurposes.length > 0
        ? payload.dataPurposes.map(String)
        : ["age_transformation"];

    svc.registerSandboxCapabilityDraft({
      id: applicationId,
      tenantId: context.tenantId,
      partnerId,
      legalEntity,
      contacts: [`compliance@${partnerId}.partner.invalid`],
      settlementProfileReference: `settlement_ref_${partnerId}`,
      dataRole: "processor",
      processingPurposes: dataPurposes,
      regions: ["GLOBAL"],
      subprocessors: [],
      slaId: "sla-standard",
      allowedScenarios: ["partner_portal"],
      contract: {
        version: contractVersion,
        products: ["illustrative_timeline"],
        models: ["seedream-illustrative"],
        retentionDays: 30,
        crossBorderAllowed: false,
        brands: [partnerId],
        feeScheduleId: "fees-standard",
        refundPolicyId: "refund-standard",
        terminationDays: 30,
      },
    });
    await svc.persistToRepository(repository, context.tenantId);
  } catch (error) {
    mapOnboardingError(error);
  }
}

export interface PartnerOnboardingHttpDispatchInput {
  readonly method: string;
  readonly path: string;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly repository: PartnerSettlementRepository;
  readonly now?: () => Date;
  readonly partnerCredentialPepper?: string;
}

export async function handlePartnerOnboardingRequest(
  input: PartnerOnboardingHttpDispatchInput,
): Promise<Readonly<{ status: number; data: unknown }> | undefined> {
  const { method, path, context, repository } = input;
  const resolvedPepper = input.partnerCredentialPepper ?? process.env.LTM_PARTNER_CREDENTIAL_PEPPER?.trim();
  const svc = new PartnerOnboardingService({
    ...(input.now === undefined ? {} : { now: input.now }),
    ...(resolvedPepper === undefined ? {} : { credentialPepper: resolvedPepper }),
  });

  try {
    await svc.hydrateFromRepository(repository, context.tenantId);

    // 1. POST /v1/partners/onboarding/applications (B32-R01 & B32-R02 dossier + DPA + signed contract)
    if (path === "/v1/partners/onboarding/applications" && method === "POST") {
      requirePartnerOnboardingWriteRole(context);
      const idemKey = requireOnboardingIdempotencyKey(input.idempotencyKey);
      const rawBody = await input.readBody();
      const requestSha256 = sha256(stableJson({ method, path, actorId: context.actorId, body: rawBody }));
      const scopeKey = `${method}:${path}:${idemKey}`;
      const cached = svc.lookupIdempotency(context.tenantId, scopeKey, requestSha256);
      if (cached !== undefined) {
        return { status: cached.status, data: cached.response };
      }
      const dossier = parseDossierInput(context.tenantId, rawBody);
      const created = svc.submitDossier(dossier);
      svc.recordIdempotency(context.tenantId, {
        scopeKey,
        requestSha256,
        status: 201,
        response: created,
      });
      await svc.persistToRepository(repository, context.tenantId);
      return { status: 201, data: created };
    }

    // 2. GET /v1/partners/onboarding/applications/:applicationId
    const getAppMatch = /^\/v1\/partners\/onboarding\/applications\/([A-Za-z0-9._:-]+)$/u.exec(path);
    if (getAppMatch?.[1] !== undefined && method === "GET") {
      requirePartnerOnboardingReadRole(context);
      const appId = decodeURIComponent(getAppMatch[1]);
      return { status: 200, data: svc.getApplication(appId) };
    }

    // 3. POST /v1/partners/onboarding/applications/:applicationId/configurations/validate (B32-R02 contract-vs-config gate)
    const configMatch =
      /^\/v1\/partners\/onboarding\/applications\/([A-Za-z0-9._:-]+)\/configurations\/validate$/u.exec(path);
    if (configMatch?.[1] !== undefined && method === "POST") {
      requirePartnerOnboardingWriteRole(context);
      const idemKey = requireOnboardingIdempotencyKey(input.idempotencyKey);
      const appId = decodeURIComponent(configMatch[1]);
      const rawBody = await input.readBody();
      const requestSha256 = sha256(stableJson({ method, path, actorId: context.actorId, body: rawBody }));
      const scopeKey = `${method}:${path}:${idemKey}`;
      const cached = svc.lookupIdempotency(context.tenantId, scopeKey, requestSha256);
      if (cached !== undefined) {
        return { status: cached.status, data: cached.response };
      }
      const body = plainObject(rawBody, "partner configuration body");
      assertAllowedKeys(
        body,
        [
          "configVersion",
          "sourceAuthority",
          "products",
          "models",
          "regions",
          "brands",
          "retentionDays",
          "crossBorderTransferEnabled",
          "feeScheduleId",
          "refundPolicyId",
          "terminationNoticeDays",
          "bundleConsentWithInsuranceOrRetirement",
        ],
        "partner configuration body",
      );
      const sourceAuthority = requiredString(body.sourceAuthority, "sourceAuthority", 64);
      if (!["signed_contract", "sales_verbal_promise", "manual_override"].includes(sourceAuthority)) {
        throw new DomainError("VALIDATION_FAILED", "sourceAuthority is invalid");
      }
      const candidate: CandidatePartnerConfiguration = {
        configVersion: typeof body.configVersion === "number" ? body.configVersion : 1,
        sourceAuthority: sourceAuthority as CandidatePartnerConfiguration["sourceAuthority"],
        products: stringArray(body.products, "products"),
        models: stringArray(body.models, "models"),
        regions: stringArray(body.regions, "regions"),
        brands: stringArray(body.brands, "brands"),
        retentionDays: typeof body.retentionDays === "number" ? body.retentionDays : 0,
        crossBorderTransferEnabled: Boolean(body.crossBorderTransferEnabled),
        feeScheduleId: requiredString(body.feeScheduleId, "feeScheduleId", 128),
        refundPolicyId: requiredString(body.refundPolicyId, "refundPolicyId", 128),
        terminationNoticeDays: typeof body.terminationNoticeDays === "number" ? body.terminationNoticeDays : 0,
        ...(typeof body.bundleConsentWithInsuranceOrRetirement === "boolean"
          ? { bundleConsentWithInsuranceOrRetirement: body.bundleConsentWithInsuranceOrRetirement }
          : {}),
      };
      const machinePolicy = svc.validateAndActivateConfiguration(appId, candidate);
      const responsePayload = {
        applicationId: appId,
        activatedConfiguration: candidate,
        machinePolicy,
      };
      svc.recordIdempotency(context.tenantId, {
        scopeKey,
        requestSha256,
        status: 200,
        response: responsePayload,
      });
      await svc.persistToRepository(repository, context.tenantId);
      return { status: 200, data: responsePayload };
    }

    // 4. POST /v1/partners/onboarding/applications/:applicationId/brand-assets (B32-R03 & D02 SVG/PNG safety & AI label lock)
    const brandMatch = /^\/v1\/partners\/onboarding\/applications\/([A-Za-z0-9._:-]+)\/brand-assets$/u.exec(path);
    if (brandMatch?.[1] !== undefined && method === "POST") {
      requirePartnerOnboardingWriteRole(context);
      const idemKey = requireOnboardingIdempotencyKey(input.idempotencyKey);
      const appId = decodeURIComponent(brandMatch[1]);
      const rawBody = await input.readBody();
      const requestSha256 = sha256(stableJson({ method, path, actorId: context.actorId, body: rawBody }));
      const scopeKey = `${method}:${path}:${idemKey}`;
      const cached = svc.lookupIdempotency(context.tenantId, scopeKey, requestSha256);
      if (cached !== undefined) {
        return { status: cached.status, data: cached.response };
      }
      const body = plainObject(rawBody, "brand asset body");
      assertAllowedKeys(
        body,
        [
          "id",
          "mimeType",
          "bytesSha256",
          "malwareScanSha256",
          "copyrightDeclared",
          "altText",
          "width",
          "height",
          "contrastRatio",
          "contentBase64",
          "attemptsToOverrideAiLabel",
          "attemptsToOverrideTrustNotice",
        ],
        "brand asset body",
      );
      const mimeType = requiredString(body.mimeType, "mimeType", 64);
      if (mimeType !== "image/svg+xml" && mimeType !== "image/png") {
        throw new DomainError("VALIDATION_FAILED", "brand asset mimeType must be image/svg+xml or image/png");
      }
      if (
        typeof body.copyrightDeclared !== "boolean" ||
        typeof body.attemptsToOverrideAiLabel !== "boolean" ||
        typeof body.attemptsToOverrideTrustNotice !== "boolean" ||
        typeof body.width !== "number" ||
        typeof body.height !== "number" ||
        typeof body.contrastRatio !== "number" ||
        !Number.isFinite(body.contrastRatio) ||
        typeof body.contentBase64 !== "string" ||
        body.contentBase64.trim() === ""
      ) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "brand asset requires copyrightDeclared, width, height, contrastRatio, contentBase64, attemptsToOverrideAiLabel, and attemptsToOverrideTrustNotice",
        );
      }
      const asset: BrandAsset = {
        id: requiredString(body.id, "id", 128),
        mimeType,
        bytesSha256: requiredString(body.bytesSha256, "bytesSha256", 128),
        malwareScanSha256: requiredString(body.malwareScanSha256, "malwareScanSha256", 128),
        copyrightDeclared: body.copyrightDeclared,
        altText: requiredString(body.altText, "altText", 500),
        width: body.width,
        height: body.height,
        contrastRatio: body.contrastRatio,
        contentBase64: body.contentBase64,
        attemptsToOverrideAiLabel: body.attemptsToOverrideAiLabel,
        attemptsToOverrideTrustNotice: body.attemptsToOverrideTrustNotice,
      };
      const verifiedAsset = svc.inspectAndRegisterBrandAsset(appId, asset);
      const responsePayload = {
        applicationId: appId,
        assetReceiptSha256: verifiedAsset.assetReceiptSha256,
        brandAsset: verifiedAsset,
      };
      svc.recordIdempotency(context.tenantId, {
        scopeKey,
        requestSha256,
        status: 201,
        response: responsePayload,
      });
      await svc.persistToRepository(repository, context.tenantId);
      return { status: 201, data: responsePayload };
    }

    // 5. POST /v1/partners/onboarding/applications/:applicationId/approvals (B32-R04 & D03 4-domain independent internal approvals)
    const approvalMatch = /^\/v1\/partners\/onboarding\/applications\/([A-Za-z0-9._:-]+)\/approvals$/u.exec(path);
    if (approvalMatch?.[1] !== undefined && method === "POST") {
      const idemKey = requireOnboardingIdempotencyKey(input.idempotencyKey);
      const appId = decodeURIComponent(approvalMatch[1]);
      const rawBody = await input.readBody();
      const body = plainObject(rawBody, "onboarding approval body");
      if (body.approverId !== undefined) {
        throw new DomainError(
          "VALIDATION_FAILED",
          "approverId is server-resolved from the authenticated principal and must not be client-supplied",
        );
      }
      assertAllowedKeys(body, ["domain"], "onboarding approval body");
      const domainRaw = requiredString(body.domain, "domain", 32);
      if (!["security", "privacy", "finance", "business"].includes(domainRaw)) {
        throw new DomainError("VALIDATION_FAILED", "domain must be security, privacy, finance, or business");
      }
      const domain = domainRaw as PartnerApprovalDomain;
      authorizeApprovalDomain(context, domain);
      const requestSha256 = sha256(stableJson({ method, path, actorId: context.actorId, body: rawBody }));
      const scopeKey = `${method}:${path}:${idemKey}`;
      const cached = svc.lookupIdempotency(context.tenantId, scopeKey, requestSha256);
      if (cached !== undefined) {
        return { status: cached.status, data: cached.response };
      }
      const approvals = svc.approve(appId, domain, context.actorId);
      const responsePayload = { applicationId: appId, approvals };
      svc.recordIdempotency(context.tenantId, {
        scopeKey,
        requestSha256,
        status: 200,
        response: responsePayload,
      });
      await svc.persistToRepository(repository, context.tenantId);
      return { status: 200, data: responsePayload };
    }

    // 6. POST /v1/partners/onboarding/applications/:applicationId/environments/:env/credentials/:action (issue | rotate | verify)
    const credMatch =
      /^\/v1\/partners\/onboarding\/applications\/([A-Za-z0-9._:-]+)\/environments\/(sandbox|pilot|production)\/credentials\/(issue|rotate|verify)$/u.exec(
        path,
      );
    if (credMatch?.[1] !== undefined && credMatch[2] !== undefined && credMatch[3] !== undefined && method === "POST") {
      const appId = decodeURIComponent(credMatch[1]);
      const env = credMatch[2] as PartnerEnvironmentName;
      const action = credMatch[3];

      if (action === "issue") {
        requirePartnerOnboardingWriteRole(context);
        const idemKey = requireOnboardingIdempotencyKey(input.idempotencyKey);
        const rawBody = await input.readBody();
        const body = plainObject(rawBody, "credential issue body");
        assertAllowedKeys(body, [], "credential issue body");
        const requestSha256 = sha256(stableJson({ method, path, actorId: context.actorId, body: rawBody }));
        const scopeKey = `${method}:${path}:${idemKey}`;
        svc.lookupIdempotency(context.tenantId, scopeKey, requestSha256);
        const issued = svc.issueEnvironmentCredential(appId, env);
        svc.recordIdempotency(context.tenantId, {
          scopeKey,
          requestSha256,
          status: 201,
          oneTimeSecretMeta: {
            operation: "issue",
            applicationId: appId,
            environment: env,
            keyId: issued.keyId,
            keyVersion: issued.keyVersion,
          },
        });
        await svc.persistToRepository(repository, context.tenantId);
        return { status: 201, data: issued };
      }

      if (action === "rotate") {
        requirePartnerOnboardingWriteRole(context);
        const idemKey = requireOnboardingIdempotencyKey(input.idempotencyKey);
        const rawBody = await input.readBody();
        const body = plainObject(rawBody, "credential rotation body");
        assertAllowedKeys(body, ["reason"], "credential rotation body");
        const requestSha256 = sha256(stableJson({ method, path, actorId: context.actorId, body: rawBody }));
        const scopeKey = `${method}:${path}:${idemKey}`;
        svc.lookupIdempotency(context.tenantId, scopeKey, requestSha256);
        const reason = requiredString(body.reason, "reason", 500);
        const rotated = svc.rotateEnvironmentCredential(appId, env, reason);
        svc.recordIdempotency(context.tenantId, {
          scopeKey,
          requestSha256,
          status: 200,
          oneTimeSecretMeta: {
            operation: "rotate",
            applicationId: appId,
            environment: env,
            keyId: rotated.keyId,
            keyVersion: rotated.keyVersion,
          },
        });
        await svc.persistToRepository(repository, context.tenantId);
        return { status: 200, data: rotated };
      }

      requirePartnerOnboardingReadRole(context);
      requireOnboardingIdempotencyKey(input.idempotencyKey);
      const body = plainObject(await input.readBody(), "credential verification body");
      assertAllowedKeys(body, ["secret"], "credential verification body");
      const secret = requiredString(body.secret, "secret", 512);
      const verified = svc.verifyEnvironmentCredential(appId, env, secret);
      return { status: 200, data: verified };
    }

    // 7. POST | GET /v1/partners/onboarding/applications/:applicationId/launch-packs (B32-R05 versioned launch packs)
    const launchPackMatch =
      /^\/v1\/partners\/onboarding\/applications\/([A-Za-z0-9._:-]+)\/launch-packs$/u.exec(path);
    if (launchPackMatch?.[1] !== undefined && (method === "POST" || method === "GET")) {
      const appId = decodeURIComponent(launchPackMatch[1]);
      if (method === "GET") {
        requirePartnerOnboardingReadRole(context);
        return { status: 200, data: { applicationId: appId, launchPacks: svc.listLaunchPacks(appId) } };
      }
      requirePartnerOnboardingWriteRole(context);
      const idemKey = requireOnboardingIdempotencyKey(input.idempotencyKey);
      const rawBody = await input.readBody();
      const requestSha256 = sha256(stableJson({ method, path, actorId: context.actorId, body: rawBody }));
      const scopeKey = `${method}:${path}:${idemKey}`;
      const cached = svc.lookupIdempotency(context.tenantId, scopeKey, requestSha256);
      if (cached !== undefined) {
        return { status: cached.status, data: cached.response };
      }
      const body = plainObject(rawBody, "launch pack body");
      assertAllowedKeys(
        body,
        ["dataInventorySha256", "supportPath", "testAccountReference", "rollbackPlanSha256", "rollbackSteps"],
        "launch pack body",
      );
      const pack = svc.launchPack({
        applicationId: appId,
        dataInventorySha256: requiredString(body.dataInventorySha256, "dataInventorySha256", 128),
        supportPath: requiredString(body.supportPath, "supportPath", 500),
        testAccountReference: requiredString(body.testAccountReference, "testAccountReference", 128),
        rollbackPlanSha256: requiredString(body.rollbackPlanSha256, "rollbackPlanSha256", 128),
        ...(body.rollbackSteps === undefined ? {} : { rollbackSteps: stringArray(body.rollbackSteps, "rollbackSteps") }),
      });
      svc.recordIdempotency(context.tenantId, {
        scopeKey,
        requestSha256,
        status: 201,
        response: pack,
      });
      await svc.persistToRepository(repository, context.tenantId);
      return { status: 201, data: pack };
    }

    return undefined;
  } catch (error) {
    mapOnboardingError(error);
  }
}
