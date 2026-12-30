import { DomainError } from "./errors.js";
import type {
  ActorContext,
  AuthorizationResource,
  IdentityPrincipalKind,
  PermissionDecision,
  PrivilegedAdminApprovalInput,
  PrivilegedAdminOperation,
  Role,
} from "./types.js";

export const MAX_STEP_UP_TTL_MS = 15 * 60_000;

export const IDENTITY_PRINCIPAL_KINDS: readonly IdentityPrincipalKind[] = Object.freeze([
  "consumer",
  "anonymous_guest",
  "partner_employee",
  "platform_operations",
  "support_agent",
  "moderator",
  "finance_operator",
  "service_account",
]);

export const ANONYMOUS_GUEST_ALLOWED_ACTIONS: readonly string[] = Object.freeze([
  "record:create",
  "record:read",
  "record:update",
  "consent:grant:self",
  "consent:read:self",
  "audit:append",
]);

const ROLE_PERMISSIONS: Readonly<Record<Role, readonly string[]>> = {
  consumer: [
    "record:create",
    "record:read",
    "record:update",
    "record:delete",
    "consent:grant:self",
    "consent:withdraw:self",
    "consent:read:self",
    "rights-request:create",
    "rights-request:read:self",
    "support.ticket.create",
    "audit:append",
  ],
  household_admin: ["record:*", "consent:read", "audit:append"],
  guardian: [
    "record:*",
    "consent:*",
    "rights-request:create",
    "rights-request:read:self",
    "minor:data:manage",
    "minor:public-share:restricted",
    "audit:append",
  ],
  partner_employee: ["record:create", "record:read", "record:update", "consent:read", "audit:append"],
  partner_admin: ["record:*", "consent:read", "event:receive", "outbox:read", "audit:append"],
  studio_operator: ["record:create", "record:read", "record:update", "consent:read", "audit:append"],
  support_agent: [
    "record:read",
    "record:update",
    "consent:read",
    "rights-request:read:any",
    "admin:customer-impersonation",
    "admin:refund-approve",
    "audit:append",
  ],
  moderator: ["record:read", "record:update", "audit:append"],
  privacy_officer: [
    "record:*",
    "consent:*",
    "rights-request:create",
    "rights-request:read:any",
    "rights-request:review",
    "rights-request:escalate",
    "admin:bulk-export",
    "admin:data-deletion",
    "audit:read",
    "audit:append",
  ],
  finance_operator: [
    "record:read",
    "ledger:*",
    "admin:refund-approve",
    "admin:settlement-adjust",
    "audit:append",
  ],
  platform_admin: ["*"],
  auditor: [
    "record:read",
    "consent:read",
    "ledger:read",
    "audit:read",
    "outbox:read",
    "evidence:read",
    "admin:bulk-export",
  ],
  service_account: [],
};

const PROHIBITED_PURPOSES = new Set([
  "credit_decision",
  "employment_decision",
  "insurance_eligibility",
  "insurance_pricing",
  "insurance_underwriting",
  "medical_diagnosis",
  "medical_treatment",
  "wealth_prediction",
]);

const PARTNER_SCOPED_ROLES = new Set<Role>(["partner_employee", "partner_admin", "studio_operator"]);
const PERMISSION_ACTION_FORMAT = /^[a-z][a-z0-9._:-]{1,159}$/;
const STRICT_UTC_ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/;

export interface PrivilegedOperationPolicy {
  readonly operation: PrivilegedAdminOperation;
  readonly requiredPermission: string;
  readonly allowedRoles: readonly Role[];
  readonly allowedPurposes: readonly string[];
}

export const PRIVILEGED_ADMIN_OPERATIONS: Readonly<Record<PrivilegedAdminOperation, PrivilegedOperationPolicy>> =
  Object.freeze({
    bulk_export: {
      operation: "bulk_export",
      requiredPermission: "admin:bulk-export",
      allowedRoles: ["privacy_officer", "auditor", "platform_admin"],
      allowedPurposes: ["privacy_compliance", "audit_export", "product_operation"],
    },
    customer_impersonation: {
      operation: "customer_impersonation",
      requiredPermission: "admin:customer-impersonation",
      allowedRoles: ["support_agent", "platform_admin"],
      allowedPurposes: ["customer_support", "product_operation"],
    },
    refund_approval: {
      operation: "refund_approval",
      requiredPermission: "admin:refund-approve",
      allowedRoles: ["finance_operator", "support_agent", "platform_admin"],
      allowedPurposes: ["commerce", "finance_operations", "customer_support", "product_operation"],
    },
    data_deletion: {
      operation: "data_deletion",
      requiredPermission: "admin:data-deletion",
      allowedRoles: ["privacy_officer", "platform_admin"],
      allowedPurposes: ["data_deletion", "privacy_compliance", "product_operation"],
    },
    settlement_adjustment: {
      operation: "settlement_adjustment",
      requiredPermission: "admin:settlement-adjust",
      allowedRoles: ["finance_operator", "platform_admin"],
      allowedPurposes: ["finance_operations", "partner_settlement", "product_operation"],
    },
  });

function permissionMatches(granted: string, requested: string): boolean {
  if (granted === "*" || granted === requested) {
    return true;
  }
  if (!granted.endsWith("*")) {
    return false;
  }
  return requested.startsWith(granted.slice(0, -1));
}

export function resolveIdentityPrincipalKind(context: ActorContext): IdentityPrincipalKind {
  if (context.identityKind !== undefined) {
    if (!(IDENTITY_PRINCIPAL_KINDS as readonly string[]).includes(context.identityKind)) {
      throw new DomainError("AUTH_FORBIDDEN", "Unknown identity principal kind");
    }
    if (context.roles.includes("service_account") && context.identityKind !== "service_account") {
      throw new DomainError("AUTH_FORBIDDEN", "Service account principals cannot masquerade as human identity kinds");
    }
    if (
      context.identityKind === "anonymous_guest" &&
      (context.roles.length !== 1 || context.roles[0] !== "consumer")
    ) {
      throw new DomainError("AUTH_FORBIDDEN", "Anonymous guest principals cannot hold elevated roles");
    }
    return context.identityKind;
  }
  if (context.roles.includes("service_account")) return "service_account";
  if (context.roles.includes("platform_admin") || context.roles.includes("privacy_officer") || context.roles.includes("auditor")) {
    return "platform_operations";
  }
  if (context.roles.includes("finance_operator")) return "finance_operator";
  if (context.roles.includes("moderator")) return "moderator";
  if (context.roles.includes("support_agent")) return "support_agent";
  if (context.roles.some((role) => PARTNER_SCOPED_ROLES.has(role))) return "partner_employee";
  return "consumer";
}

export function assertConsumerUiAccessAllowed(context: ActorContext): void {
  validateContext(context);
  const kind = resolveIdentityPrincipalKind(context);
  if (kind === "service_account" || context.roles.includes("service_account")) {
    throw new DomainError("AUTH_FORBIDDEN", "Service accounts are forbidden from logging into consumer UI surfaces");
  }
}

export function effectivePermissions(context: ActorContext): readonly string[] {
  const kind = resolveIdentityPrincipalKind(context);
  const rolePermissions = context.roles.flatMap((role) => ROLE_PERMISSIONS[role] ?? []);
  const combined = [...new Set([...rolePermissions, ...(context.permissions ?? [])])];
  if (kind === "anonymous_guest") {
    const allowedSet = new Set(ANONYMOUS_GUEST_ALLOWED_ACTIONS);
    return combined.filter((permission) => allowedSet.has(permission));
  }
  return combined;
}

export function hasPermission(context: ActorContext, action: string): boolean {
  if (!PERMISSION_ACTION_FORMAT.test(action)) {
    return false;
  }
  return effectivePermissions(context).some((permission) => permissionMatches(permission, action));
}

export function validateContext(context: ActorContext): void {
  if (context.actorId.trim().length === 0 || context.tenantId.trim().length === 0) {
    throw new DomainError("AUTH_UNAUTHENTICATED", "A server-resolved actor and tenant are required");
  }
  if (context.roles.length === 0) {
    throw new DomainError("AUTH_FORBIDDEN", "The actor has no assigned role");
  }
  if (context.purpose.trim().length === 0) {
    throw new DomainError("PURPOSE_REQUIRED", "A data-use purpose is required");
  }
  if (context.requestId.trim().length === 0) {
    throw new DomainError("VALIDATION_FAILED", "A request ID is required");
  }
  const normalizedPurpose = context.purpose.trim().toLowerCase().replaceAll(/[^a-z0-9]+/g, "_");
  if (PROHIBITED_PURPOSES.has(normalizedPurpose)) {
    throw new DomainError("AUTH_FORBIDDEN", "The requested purpose is prohibited by product policy");
  }
  resolveIdentityPrincipalKind(context);
  if (context.partnerId !== undefined && context.partnerId.trim().length === 0) {
    throw new DomainError("AUTH_FORBIDDEN", "partnerId context cannot be empty when supplied");
  }
}

function parseUtcMs(value: string, label: string): number {
  if (!STRICT_UTC_ISO.test(value)) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} must be an ISO-8601 UTC timestamp`);
  }
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) {
    throw new DomainError("AUTH_FORBIDDEN", `${label} is invalid`);
  }
  return parsed;
}

function assertFreshShortLivedStepUp(context: ActorContext, now: Date): void {
  if (context.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", "Step-up authentication is required for this action");
  }
  if (context.stepUpExpiresAt !== undefined) {
    const expiresAtMs = parseUtcMs(context.stepUpExpiresAt, "stepUpExpiresAt");
    if (expiresAtMs <= now.getTime()) {
      throw new DomainError("AUTH_FORBIDDEN", "Short-lived step-up authorization context has expired");
    }
    if (expiresAtMs - now.getTime() > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", "Step-up authorization context exceeds maximum short-lived TTL");
    }
    if (context.stepUpIssuedAt !== undefined) {
      const issuedAtMs = parseUtcMs(context.stepUpIssuedAt, "stepUpIssuedAt");
      if (issuedAtMs > now.getTime() + 5_000 || expiresAtMs <= issuedAtMs || expiresAtMs - issuedAtMs > MAX_STEP_UP_TTL_MS) {
        throw new DomainError("AUTH_FORBIDDEN", "Step-up authorization window is invalid or exceeds short-lived TTL");
      }
    }
  } else if (context.stepUpIssuedAt !== undefined) {
    const issuedAtMs = parseUtcMs(context.stepUpIssuedAt, "stepUpIssuedAt");
    if (issuedAtMs > now.getTime() + 5_000 || now.getTime() - issuedAtMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", "Short-lived step-up authorization context has expired");
    }
  }
}

export function authorize(
  context: ActorContext,
  action: string,
  resource: AuthorizationResource = {},
  now: Date = new Date(),
): void {
  validateContext(context);
  if (!PERMISSION_ACTION_FORMAT.test(action)) {
    throw new DomainError("AUTH_FORBIDDEN", "Unknown or malformed permission action is denied by default");
  }
  if (resource.requireResourceContext === true && (resource.tenantId === undefined || resource.tenantId.trim().length === 0)) {
    throw new DomainError("AUTH_FORBIDDEN", "Resource tenant context is required and cannot be omitted");
  }
  if (resource.tenantId !== undefined && resource.tenantId !== context.tenantId) {
    throw new DomainError("TENANT_SCOPE_MISMATCH", "The resource is outside the authenticated tenant");
  }
  if (!hasPermission(context, action)) {
    throw new DomainError("AUTH_FORBIDDEN", `Permission ${action} is required`);
  }
  if (resource.ownerActorId !== undefined && resource.ownerActorId !== null && context.roles.includes("consumer")) {
    if (resource.ownerActorId !== context.actorId && !hasPermission(context, `${action}:any`)) {
      throw new DomainError("AUTH_FORBIDDEN", "Consumers may access only resources they own");
    }
  }
  if (
    resource.partnerId !== undefined &&
    resource.partnerId !== null &&
    !context.roles.includes("platform_admin") &&
    context.roles.some((role) => PARTNER_SCOPED_ROLES.has(role))
  ) {
    if (context.partnerId === undefined || context.partnerId !== resource.partnerId) {
      throw new DomainError("AUTH_FORBIDDEN", "Partner principal is outside the resource partner boundary");
    }
  }
  if (resource.containsMinor === true && !hasPermission(context, "minor:data:manage")) {
    throw new DomainError("AUTH_FORBIDDEN", "Managing a minor's data requires a verified guardian role");
  }
  if (resource.containsMinor === true && context.guardianVerified !== true) {
    throw new DomainError("GUARDIAN_VERIFICATION_REQUIRED", "Verified guardian context is required");
  }
  if (resource.sensitive === true) {
    assertFreshShortLivedStepUp(context, now);
  }
}

export function evaluatePermissionDecision(
  context: ActorContext,
  action: string,
  resource: AuthorizationResource,
  now: Date = new Date(),
): PermissionDecision {
  const strictResource: AuthorizationResource = {
    ...resource,
    requireResourceContext: resource.requireResourceContext ?? true,
  };
  try {
    authorize(context, action, strictResource, now);
    return Object.freeze({
      allowed: true,
      actorId: context.actorId,
      tenantId: context.tenantId,
      action,
      identityKind: resolveIdentityPrincipalKind(context),
      reasonCode: "AUTHORIZED",
    });
  } catch (error) {
    if (error instanceof DomainError) {
      return Object.freeze({
        allowed: false,
        actorId: context.actorId,
        tenantId: context.tenantId,
        action,
        identityKind: context.roles.includes("service_account") ? "service_account" : "consumer",
        reasonCode: error.code,
      });
    }
    throw error;
  }
}

export function validatePrivilegedAdminApproval(input: PrivilegedAdminApprovalInput): Readonly<{
  operation: PrivilegedAdminOperation;
  requiredPermission: string;
  tenantId: string;
  targetResourceId: string;
  proposerActorId: string;
  approverActorId: string;
  reason: string;
  ticketId: string;
}> {
  const policy = PRIVILEGED_ADMIN_OPERATIONS[input.operation];
  if (policy === undefined) {
    throw new DomainError("AUTH_FORBIDDEN", "Unknown privileged operation is denied by default");
  }
  const now = input.now ?? new Date();
  const reason = input.reason.trim();
  const ticketId = input.ticketId.trim();
  const targetResourceId = input.targetResourceId.trim();
  if (reason.length < 8 || reason.length > 500 || /[\u0000-\u001f\u007f]/.test(reason)) {
    throw new DomainError("VALIDATION_FAILED", "Privileged operations require an explicit auditable reason (8-500 chars)");
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{3,127}$/.test(ticketId)) {
    throw new DomainError("VALIDATION_FAILED", "Privileged operations require a valid case or ticket identifier");
  }
  if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{1,255}$/.test(targetResourceId)) {
    throw new DomainError("VALIDATION_FAILED", "Privileged operations require a valid targetResourceId");
  }
  if (input.resourceTenantId.trim().length === 0) {
    throw new DomainError("AUTH_FORBIDDEN", "Privileged operations require explicit resourceTenantId");
  }

  for (const [label, actor] of [
    ["proposer", input.proposer],
    ["approver", input.approver],
  ] as const) {
    if (
      resolveIdentityPrincipalKind(actor) === "anonymous_guest" ||
      resolveIdentityPrincipalKind(actor) === "service_account" ||
      actor.roles.includes("service_account")
    ) {
      throw new DomainError("AUTH_FORBIDDEN", `Privileged ${label} must be an interactive authorized human operator`);
    }
    if (!actor.roles.some((role) => policy.allowedRoles.includes(role))) {
      throw new DomainError("AUTH_FORBIDDEN", `Privileged ${label} lacks least-privilege role for ${input.operation}`);
    }
    if (!policy.allowedPurposes.includes(actor.purpose)) {
      throw new DomainError("AUTH_FORBIDDEN", `Privileged ${label} purpose ${actor.purpose} is not permitted for ${input.operation}`);
    }
    authorize(
      actor,
      policy.requiredPermission,
      {
        tenantId: input.resourceTenantId,
        sensitive: true,
        requireResourceContext: true,
      },
      now,
    );
  }

  if (input.proposer.actorId === input.approver.actorId) {
    throw new DomainError("AUTH_FORBIDDEN", "Two-person review requires an independent approver distinct from the proposer");
  }

  return Object.freeze({
    operation: input.operation,
    requiredPermission: policy.requiredPermission,
    tenantId: input.resourceTenantId,
    targetResourceId,
    proposerActorId: input.proposer.actorId,
    approverActorId: input.approver.actorId,
    reason,
    ticketId,
  });
}
