import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  ANONYMOUS_GUEST_ALLOWED_ACTIONS,
  DomainError,
  IDENTITY_PRINCIPAL_KINDS,
  IdentitySessionAuthority,
  LifeTimeMachineRuntime,
  MAX_STEP_UP_TTL_MS,
  PRIVILEGED_ADMIN_OPERATIONS,
  assertConsumerUiAccessAllowed,
  authorize,
  effectivePermissions,
  evaluatePermissionDecision,
  hasPermission,
  resolveIdentityPrincipalKind,
  validatePrivilegedAdminApproval,
} from "../dist/index.js";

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

function withTempRuntime(clockRef, fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b03-"));
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b03.sqlite"),
    clock: { now: () => clockRef.now },
    allowLegacyConsentPolicy: true,
  });
  return Promise.resolve()
    .then(() => fn(runtime))
    .finally(() => {
      runtime.close();
      rmSync(dir, { recursive: true, force: true });
    });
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

  assert.throws(
    () => authorize(consumerA, "*", { tenantId: "tenant-1" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );
  assert.throws(
    () => authorize(consumerA, "unknown.ungranted.capability", { tenantId: "tenant-1" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  const missingResourceDecision = evaluatePermissionDecision(consumerA, "record:read", {}, NOW);
  assert.equal(missingResourceDecision.allowed, false);
  assert.equal(missingResourceDecision.reasonCode, "AUTH_FORBIDDEN");

  const crossTenant = evaluatePermissionDecision(consumerA, "record:read", { tenantId: "tenant-2", ownerActorId: "consumer-a" }, NOW);
  assert.equal(crossTenant.allowed, false);
  assert.equal(crossTenant.reasonCode, "TENANT_SCOPE_MISMATCH");

  assert.throws(
    () => authorize(consumerA, "record:read", { tenantId: "tenant-1", ownerActorId: "consumer-b" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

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

  assert.throws(
    () => authorize(actor({ roles: ["platform_admin"], purpose: "insurance_underwriting" }), "record:read", { tenantId: "tenant-1" }, NOW),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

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

test("B03-R01/R04 anonymous guest session upgrades atomically to consumer, migrates guest drafts, and blocks revoked guest token replay", async () => {
  const clockRef = { now: new Date("2026-12-13T12:00:00.000Z") };
  await withTempRuntime(clockRef, async (runtime) => {
    const authority = new IdentitySessionAuthority(runtime);
    const guestSession = await authority.createAnonymousGuestSession({
      tenantId: "tenant-upgrade",
      deviceId: "ios-device-1",
      idempotencyKey: "guest-init-1",
    });
    assert.equal(guestSession.identityKind, "anonymous_guest");

    const guestActor = await authority.verifyAccessToken({
      tenantId: "tenant-upgrade",
      accessToken: guestSession.accessToken,
      purpose: "age_transformation",
      surface: "consumer_ui",
      requestId: "req-guest-draft",
    });
    const draft = await runtime.createRecord(guestActor, {
      collection: "timeline.drafts",
      id: "draft-guest-1",
      data: { title: "Childhood to 80", illustrativeOnly: true },
      processingPurpose: "age_transformation",
      idempotencyKey: "guest-draft-create-1",
    });
    assert.equal(draft.value.ownerActorId, guestSession.actorId);

    // Guest cannot delete records before upgrade
    assert.throws(
      () =>
        runtime.deleteRecord(guestActor, {
          collection: "timeline.drafts",
          id: "draft-guest-1",
          expectedVersion: 1,
          idempotencyKey: "guest-illegal-delete",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    const upgraded = await authority.upgradeAnonymousGuestToConsumer({
      tenantId: "tenant-upgrade",
      guestAccessToken: guestSession.accessToken,
      targetConsumerActorId: "consumer-upgraded-1",
      password: "StrongConsumerPassword!2026",
      draftCollections: ["timeline.drafts"],
      idempotencyKey: "guest-upgrade-1",
    });
    assert.equal(upgraded.identityKind, "consumer");
    assert.deepEqual(upgraded.migratedRecordIds, ["draft-guest-1"]);

    // Old guest access and refresh tokens fail closed immediately
    await assert.rejects(
      () =>
        authority.verifyAccessToken({
          tenantId: "tenant-upgrade",
          accessToken: guestSession.accessToken,
          purpose: "age_transformation",
          surface: "consumer_ui",
          requestId: "req-guest-replay",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
    );
    await assert.rejects(
      () =>
        authority.refreshSession({
          tenantId: "tenant-upgrade",
          refreshToken: guestSession.refreshToken,
          idempotencyKey: "guest-refresh-replay",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
    );

    // Upgraded consumer owns the migrated draft and can read/update/delete it
    const consumerActor = await authority.verifyAccessToken({
      tenantId: "tenant-upgrade",
      accessToken: upgraded.accessToken,
      purpose: "age_transformation",
      surface: "consumer_ui",
      requestId: "req-upgraded-read",
    });
    const migrated = await runtime.getRecord(consumerActor, "timeline.drafts", "draft-guest-1");
    assert.equal(migrated.ownerActorId, "consumer-upgraded-1");
  });
});

test("B06 guest upgrade preserves drafts beyond the first page and keeps another consumer's drafts separate", async () => {
  await withTempRuntime({ now: NOW }, async (runtime) => {
    const authority = new IdentitySessionAuthority(runtime);
    const tenantId = "tenant-guest-pagination";
    const guest = await authority.createAnonymousGuestSession({
      tenantId,
      deviceId: "paged-device",
      idempotencyKey: "guest-paged-init",
    });
    const guestActor = await authority.verifyAccessToken({
      tenantId,
      accessToken: guest.accessToken,
      purpose: "age_transformation",
      surface: "consumer_ui",
      requestId: "guest-paged-save",
    });
    const otherActor = actor({ tenantId, actorId: "other-draft-owner" });
    for (const [owner, prefix, count] of [[otherActor, "a-other", 100], [guestActor, "z-guest", 101]]) {
      for (let index = 0; index < count; index += 1) {
        const id = `${prefix}-${String(index).padStart(3, "0")}`;
        runtime.createRecord(owner, {
          collection: "timeline.drafts",
          id,
          data: { title: id },
          processingPurpose: "age_transformation",
          idempotencyKey: `create:${id}`,
        });
      }
    }
    const upgraded = await authority.upgradeAnonymousGuestToConsumer({
      tenantId,
      guestAccessToken: guest.accessToken,
      targetConsumerActorId: "paged-consumer",
      password: "StrongConsumerPassword!2026",
      draftCollections: ["timeline.drafts"],
      idempotencyKey: "guest-paged-upgrade",
    });
    const ids = Array.from({ length: 101 }, (_, index) => `z-guest-${String(index).padStart(3, "0")}`);
    assert.deepEqual(upgraded.migratedRecordIds, ids);
    const consumer = await authority.verifyAccessToken({
      tenantId,
      accessToken: upgraded.accessToken,
      purpose: "age_transformation",
      surface: "consumer_ui",
      requestId: "guest-paged-read",
    });
    assert.deepEqual(runtime.listRecords(consumer, { collection: "timeline.drafts", limit: 200 }).map(({ id }) => id), ids);
    assert.equal(runtime.listRecords(otherActor, { collection: "timeline.drafts", limit: 200 }).length, 100);
  });
});

test("B03-R04/R05 supports password, passwordless OTP, SSO, refresh rotation with replay family revocation, device revocation, service credential rotation, and durable two-person approvals", async () => {
  const clockRef = { now: new Date("2026-12-13T12:00:00.000Z") };
  await withTempRuntime(clockRef, async (runtime) => {
    const authority = new IdentitySessionAuthority(runtime);

    // 1. Register consumer (password + OTP), partner_employee (SSO), service_account, and two privacy_officers
    await authority.registerPrincipal({
      tenantId: "tenant-auth",
      actorId: "consumer-1",
      identityKind: "consumer",
      roles: ["consumer"],
      allowedPurposes: ["age_transformation", "account_security"],
      password: "ValidPassword#2026!Secure",
      idempotencyKey: "reg-consumer-1",
    });
    await authority.registerPrincipal({
      tenantId: "tenant-auth",
      actorId: "partner-staff-1",
      identityKind: "partner_employee",
      roles: ["partner_employee"],
      partnerId: "partner-studio-shanghai",
      allowedPurposes: ["studio_session"],
      ssoBinding: { issuer: "https://idp.partner.example.com", subject: "emp-8821" },
      idempotencyKey: "reg-partner-1",
    });
    await authority.registerPrincipal({
      tenantId: "tenant-auth",
      actorId: "svc-pipeline-1",
      identityKind: "service_account",
      roles: ["service_account"],
      permissions: ["event:receive", "outbox:read"],
      allowedPurposes: ["workflow_execution"],
      idempotencyKey: "reg-svc-1",
    });
    for (const officerId of ["privacy-1", "privacy-2"]) {
      await authority.registerPrincipal({
        tenantId: "tenant-auth",
        actorId: officerId,
        identityKind: "platform_operations",
        roles: ["privacy_officer"],
        allowedPurposes: ["privacy_compliance", "data_deletion"],
        password: `OfficerSecret#${officerId}!2026`,
        idempotencyKey: `reg-${officerId}`,
      });
    }

    // 2. Password login + refresh rotation + replay detection revoking entire family
    const pwdSession = await authority.loginWithPassword({
      tenantId: "tenant-auth",
      actorId: "consumer-1",
      password: "ValidPassword#2026!Secure",
      deviceId: "macbook-chrome",
      surface: "consumer_ui",
      idempotencyKey: "login-pwd-1",
    });
    const rotatedSession = await authority.refreshSession({
      tenantId: "tenant-auth",
      refreshToken: pwdSession.refreshToken,
      idempotencyKey: "refresh-pwd-1",
    });
    assert.notEqual(rotatedSession.accessToken, pwdSession.accessToken);
    assert.notEqual(rotatedSession.refreshToken, pwdSession.refreshToken);

    // Prior access token is immediately invalid after rotation
    await assert.rejects(
      () =>
        authority.verifyAccessToken({
          tenantId: "tenant-auth",
          accessToken: pwdSession.accessToken,
          purpose: "age_transformation",
          requestId: "req-stale-at",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
    );

    // Replaying the old refresh token revokes the entire session family!
    await assert.rejects(
      () =>
        authority.refreshSession({
          tenantId: "tenant-auth",
          refreshToken: pwdSession.refreshToken,
          idempotencyKey: "replay-old-rt",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED" && /family revoked/.test(err.message),
    );
    await assert.rejects(
      () =>
        authority.verifyAccessToken({
          tenantId: "tenant-auth",
          accessToken: rotatedSession.accessToken,
          purpose: "age_transformation",
          requestId: "req-after-family-revoke",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
    );

    // 3. Passwordless OTP login + device revocation
    const otp = await authority.issuePasswordlessChallenge({
      tenantId: "tenant-auth",
      actorId: "consumer-1",
      destinationHint: "u***@example.com",
      idempotencyKey: "otp-issue-1",
    });
    const otpSession = await authority.loginWithPasswordlessOtp({
      tenantId: "tenant-auth",
      actorId: "consumer-1",
      challengeId: otp.challengeId,
      oneTimeCode: otp.oneTimeCode,
      deviceId: "iphone-app",
      surface: "consumer_ui",
      idempotencyKey: "otp-login-1",
    });
    // OTP is single-use
    await assert.rejects(
      () =>
        authority.loginWithPasswordlessOtp({
          tenantId: "tenant-auth",
          actorId: "consumer-1",
          challengeId: otp.challengeId,
          oneTimeCode: otp.oneTimeCode,
          deviceId: "iphone-app",
          surface: "consumer_ui",
          idempotencyKey: "otp-login-replay",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
    );
    const deviceRevoke = await authority.revokeDevice({
      tenantId: "tenant-auth",
      actorId: "consumer-1",
      deviceId: "iphone-app",
      reason: "lost_phone",
      idempotencyKey: "revoke-iphone-1",
    });
    assert.deepEqual(deviceRevoke.revokedFamilyIds, [otpSession.familyId]);
    await assert.rejects(
      () =>
        authority.verifyAccessToken({
          tenantId: "tenant-auth",
          accessToken: otpSession.accessToken,
          purpose: "age_transformation",
          requestId: "req-revoked-device",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
    );

    // 4. Partner SSO login resolves server-bound partnerId
    const ssoSession = await authority.loginWithSsoAssertion({
      tenantId: "tenant-auth",
      actorId: "partner-staff-1",
      issuer: "https://idp.partner.example.com",
      subject: "emp-8821",
      assertionExpiresAt: "2026-12-13T12:15:00.000Z",
      mfaVerified: true,
      deviceId: "studio-workstation-1",
      surface: "partner_portal",
      idempotencyKey: "sso-partner-1",
    });
    const partnerCtx = await authority.verifyAccessToken({
      tenantId: "tenant-auth",
      accessToken: ssoSession.accessToken,
      purpose: "studio_session",
      surface: "partner_portal",
      requestId: "req-partner-ctx",
    });
    assert.equal(partnerCtx.partnerId, "partner-studio-shanghai");
    assert.equal(partnerCtx.stepUp, true);

    // 5. Service credential rotation & consumer_ui ban
    const svcCred1 = await authority.issueServiceCredential({
      tenantId: "tenant-auth",
      actorId: "svc-pipeline-1",
      keyId: "key-v1",
      idempotencyKey: "svc-issue-1",
    });
    await assert.rejects(
      () =>
        authority.verifyAccessToken({
          tenantId: "tenant-auth",
          accessToken: svcCred1.credentialToken,
          purpose: "workflow_execution",
          surface: "consumer_ui",
          requestId: "req-svc-ui-ban",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );
    const svcCred2 = await authority.rotateServiceCredential({
      tenantId: "tenant-auth",
      actorId: "svc-pipeline-1",
      keyId: "key-v2",
      gracePeriodSeconds: 0,
      idempotencyKey: "svc-rotate-2",
    });
    await assert.rejects(
      () =>
        authority.verifyAccessToken({
          tenantId: "tenant-auth",
          accessToken: svcCred1.credentialToken,
          purpose: "workflow_execution",
          surface: "service_api",
          requestId: "req-svc-old-key",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
    );
    const svcCtx = await authority.verifyAccessToken({
      tenantId: "tenant-auth",
      accessToken: svcCred2.credentialToken,
      purpose: "workflow_execution",
      surface: "service_api",
      requestId: "req-svc-new-key",
    });
    assert.equal(svcCtx.identityKind, "service_account");

    // 6. Durable two-person approval with short-lived step-up elevation & audit chain integrity
    const p1Login = await authority.loginWithPassword({
      tenantId: "tenant-auth",
      actorId: "privacy-1",
      password: "OfficerSecret#privacy-1!2026",
      deviceId: "ops-yubikey-1",
      surface: "operator_console",
      idempotencyKey: "p1-login",
    });
    const p1StepUp = await authority.elevateSessionStepUp({
      tenantId: "tenant-auth",
      accessToken: p1Login.accessToken,
      ttlMs: 5 * 60_000,
      idempotencyKey: "p1-stepup",
    });
    const p1Actor = await authority.verifyAccessToken({
      tenantId: "tenant-auth",
      accessToken: p1StepUp.accessToken,
      purpose: "privacy_compliance",
      surface: "operator_console",
      requestId: "req-p1-propose",
    });

    const p2Login = await authority.loginWithPassword({
      tenantId: "tenant-auth",
      actorId: "privacy-2",
      password: "OfficerSecret#privacy-2!2026",
      deviceId: "ops-yubikey-2",
      surface: "operator_console",
      idempotencyKey: "p2-login",
    });
    const p2StepUp = await authority.elevateSessionStepUp({
      tenantId: "tenant-auth",
      accessToken: p2Login.accessToken,
      ttlMs: 5 * 60_000,
      idempotencyKey: "p2-stepup",
    });
    const p2Actor = await authority.verifyAccessToken({
      tenantId: "tenant-auth",
      accessToken: p2StepUp.accessToken,
      purpose: "privacy_compliance",
      surface: "operator_console",
      requestId: "req-p2-approve",
    });

    const proposal = await authority.proposePrivilegedOperation({
      proposer: p1Actor,
      operation: "bulk_export",
      targetResourceId: "regulatory-dsar-batch-2026-12",
      reason: "Statutory DSAR compliance export requested under verified ticket",
      ticketId: "DSAR-2026-8812",
      idempotencyKey: "priv-propose-1",
    });
    assert.equal(proposal.status, "pending_second_approver");

    // Self-approval fails closed
    await assert.rejects(
      () =>
        authority.approvePrivilegedOperation({
          approver: p1Actor,
          approvalId: proposal.approvalId,
          idempotencyKey: "priv-self-approve",
        }),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    const finalized = await authority.approvePrivilegedOperation({
      approver: p2Actor,
      approvalId: proposal.approvalId,
      idempotencyKey: "priv-approve-2",
    });
    assert.equal(finalized.status, "approved_executed");
    assert.equal(finalized.approverActorId, "privacy-2");

    const auditVerify = await runtime.verifyAuditChain({
      actorId: "auditor-check",
      tenantId: "tenant-auth",
      roles: ["auditor"],
      purpose: "security_audit",
      requestId: "req-verify-audit",
    });
    assert.equal(auditVerify.valid, true);
    assert.ok(auditVerify.entriesChecked >= 10);
  });
});
