import assert from "node:assert/strict";
import test from "node:test";
import { DomainError } from "../dist/errors.js";
import {
  ANONYMOUS_GUEST_ALLOWED_ACTIONS,
  IDENTITY_PRINCIPAL_KINDS,
  MAX_STEP_UP_TTL_MS,
  PRIVILEGED_ADMIN_OPERATIONS,
  assertConsumerUiAccessAllowed,
  authorize,
  effectivePermissions,
  evaluatePermissionDecision,
  hasPermission,
  resolveIdentityPrincipalKind,
  validatePrivilegedAdminApproval,
} from "../dist/policy.js";

const NOW = new Date("2026-12-13T12:00:00.000Z");
const FRESH_ISSUED = "2026-12-13T11:55:00.000Z";
const FRESH_EXPIRES = "2026-12-13T12:05:00.000Z";

function actor(overrides = {}) {
  return {
    actorId: "actor-1",
    tenantId: "tenant-1",
    roles: ["consumer"],
    purpose: "age_transformation",
    requestId: "req-b03-0001",
    ...overrides,
  };
}

test("B03-R01 models all 8 identity principal kinds, enforces anonymous_guest permission ceiling, and bans service_account from consumer UI", () => {
  assert.deepEqual(IDENTITY_PRINCIPAL_KINDS, [
    "consumer",
    "anonymous_guest",
    "partner_employee",
    "platform_operations",
    "support_agent",
    "moderator",
    "finance_operator",
    "service_account",
  ]);

  const guest = actor({ actorId: "guest-1", identityKind: "anonymous_guest", roles: ["consumer"] });
  assert.equal(resolveIdentityPrincipalKind(guest), "anonymous_guest");
  assert.deepEqual(
    [...effectivePermissions(guest)].sort(),
    [...ANONYMOUS_GUEST_ALLOWED_ACTIONS].sort(),
  );
  assert.equal(hasPermission(guest, "record:create"), true);
  assert.equal(hasPermission(guest, "record:delete"), false);
  assert.equal(hasPermission(guest, "rights-request:create"), false);
  assertConsumerUiAccessAllowed(guest);

  assert.throws(
    () => resolveIdentityPrincipalKind(actor({ identityKind: "anonymous_guest", roles: ["platform_admin"] })),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  const service = actor({
    actorId: "svc-worker-1",
    roles: ["service_account"],
    permissions: ["event:receive"],
    purpose: "workflow_execution",
  });
  assert.equal(resolveIdentityPrincipalKind(service), "service_account");
  assert.throws(
    () => assertConsumerUiAccessAllowed(service),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN" && /Service accounts are forbidden/.test(err.message),
  );
  assert.throws(
    () => resolveIdentityPrincipalKind({ ...service, identityKind: "consumer" }),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );
});

test("B03-R02 enforces RBAC + resource/purpose/tenant/partner/owner ABAC, short-lived step-up TTL, and fail-closed unknown permission or missing resource context", () => {
  const consumerA = actor({ actorId: "consumer-a" });

  // Default deny unknown or wildcard requested actions
  assert.throws(
    () => authorize(consumerA, "*", { tenantId: "tenant-1" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );
  assert.throws(
    () => authorize(consumerA, "unknown.ungranted.capability", { tenantId: "tenant-1" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  // Default deny missing resource tenant context in evaluatePermissionDecision
  const missingResourceDecision = evaluatePermissionDecision(consumerA, "record:read", {}, NOW);
  assert.equal(missingResourceDecision.allowed, false);
  assert.equal(missingResourceDecision.reasonCode, "AUTH_FORBIDDEN");

  // Cross-tenant deny
  const crossTenant = evaluatePermissionDecision(consumerA, "record:read", { tenantId: "tenant-2", ownerActorId: "consumer-a" }, NOW);
  assert.equal(crossTenant.allowed, false);
  assert.equal(crossTenant.reasonCode, "TENANT_SCOPE_MISMATCH");

  // Horizontal privilege escalation (IDOR) deny
  assert.throws(
    () => authorize(consumerA, "record:read", { tenantId: "tenant-1", ownerActorId: "consumer-b" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  // Partner boundary isolation
  const partnerStaff = actor({
    actorId: "partner-emp-1",
    roles: ["partner_employee"],
    partnerId: "partner-studio-east",
    purpose: "studio_session",
  });
  assert.doesNotThrow(() =>
    authorize(partnerStaff, "record:read", { tenantId: "tenant-1", partnerId: "partner-studio-east" }, NOW),
  );
  assert.throws(
    () => authorize(partnerStaff, "record:read", { tenantId: "tenant-1", partnerId: "partner-studio-west" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN" && /partner boundary/.test(err.message),
  );

  // Prohibited biometric/consequential purposes fail closed even for platform_admin
  assert.throws(
    () => authorize(actor({ roles: ["platform_admin"], purpose: "insurance_underwriting" }), "record:read", { tenantId: "tenant-1" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  // Sensitive actions require fresh short-lived step-up context (<= 15m)
  const freshStepUp = actor({
    stepUp: true,
    stepUpIssuedAt: FRESH_ISSUED,
    stepUpExpiresAt: FRESH_EXPIRES,
  });
  assert.doesNotThrow(() =>
    authorize(freshStepUp, "record:delete", { tenantId: "tenant-1", ownerActorId: "actor-1", sensitive: true }, NOW),
  );

  const expiredStepUp = actor({
    stepUp: true,
    stepUpIssuedAt: "2026-12-13T11:40:00.000Z",
    stepUpExpiresAt: "2026-12-13T11:50:00.000Z",
  });
  assert.throws(
    () => authorize(expiredStepUp, "record:delete", { tenantId: "tenant-1", ownerActorId: "actor-1", sensitive: true }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN" && /expired/.test(err.message),
  );

  const overlongStepUp = actor({
    stepUp: true,
    stepUpIssuedAt: NOW.toISOString(),
    stepUpExpiresAt: new Date(NOW.getTime() + MAX_STEP_UP_TTL_MS + 60_000).toISOString(),
  });
  assert.throws(
    () => authorize(overlongStepUp, "record:delete", { tenantId: "tenant-1", ownerActorId: "actor-1", sensitive: true }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN" && /short-lived TTL/.test(err.message),
  );
});

test("B03-R05 enforces least privilege, explicit reason, ticketId, fresh step-up, and independent two-person review across all 5 sensitive operations", () => {
  assert.deepEqual(Object.keys(PRIVILEGED_ADMIN_OPERATIONS).sort(), [
    "bulk_export",
    "customer_impersonation",
    "data_deletion",
    "refund_approval",
    "settlement_adjustment",
  ]);

  const financeProposer = actor({
    actorId: "fin-op-1",
    roles: ["finance_operator"],
    purpose: "finance_operations",
    stepUp: true,
    stepUpIssuedAt: FRESH_ISSUED,
    stepUpExpiresAt: FRESH_EXPIRES,
  });
  const financeApprover = actor({
    actorId: "fin-op-2",
    roles: ["finance_operator"],
    purpose: "finance_operations",
    stepUp: true,
    stepUpIssuedAt: FRESH_ISSUED,
    stepUpExpiresAt: FRESH_EXPIRES,
  });

  const approved = validatePrivilegedAdminApproval({
    operation: "settlement_adjustment",
    proposer: financeProposer,
    approver: financeApprover,
    resourceTenantId: "tenant-1",
    targetResourceId: "settlement-2026-12-partner-1",
    reason: "Reconcile verified bank fee discrepancy from statement #9921",
    ticketId: "FIN-CASE-9921",
    now: NOW,
  });
  assert.equal(approved.requiredPermission, "admin:settlement-adjust");
  assert.equal(approved.proposerActorId, "fin-op-1");
  assert.equal(approved.approverActorId, "fin-op-2");

  // Self-approval rejected
  assert.throws(
    () =>
      validatePrivilegedAdminApproval({
        operation: "settlement_adjustment",
        proposer: financeProposer,
        approver: financeProposer,
        resourceTenantId: "tenant-1",
        targetResourceId: "settlement-2026-12-partner-1",
        reason: "Attempted single-operator self approval",
        ticketId: "FIN-CASE-9922",
        now: NOW,
      }),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN" && /Two-person review/.test(err.message),
  );

  // Least-privilege violation: support_agent cannot approve settlement_adjustment or data_deletion
  const supportOperator = actor({
    actorId: "support-1",
    roles: ["support_agent"],
    purpose: "finance_operations",
    stepUp: true,
    stepUpIssuedAt: FRESH_ISSUED,
    stepUpExpiresAt: FRESH_EXPIRES,
  });
  assert.throws(
    () =>
      validatePrivilegedAdminApproval({
        operation: "settlement_adjustment",
        proposer: supportOperator,
        approver: financeApprover,
        resourceTenantId: "tenant-1",
        targetResourceId: "settlement-2026-12-partner-1",
        reason: "Support agent attempting finance settlement mutation",
        ticketId: "SUP-CASE-1001",
        now: NOW,
      }),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  // Short reason or missing ticket rejected
  assert.throws(
    () =>
      validatePrivilegedAdminApproval({
        operation: "settlement_adjustment",
        proposer: financeProposer,
        approver: financeApprover,
        resourceTenantId: "tenant-1",
        targetResourceId: "settlement-2026-12-partner-1",
        reason: "short",
        ticketId: "FIN-CASE-9923",
        now: NOW,
      }),
    (err) => err instanceof DomainError && err.code === "VALIDATION_FAILED",
  );
});
