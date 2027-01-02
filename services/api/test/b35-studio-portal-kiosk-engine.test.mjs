import assert from "node:assert/strict";
import test from "node:test";

import {
  B35DomainError,
  evaluateB35KioskOperation,
  signB35CustomerApprovalToken,
  validateB35StoreMetricsSnapshot,
  validateB35StudioConfig,
  validateB35StudioSessionIntake,
  verifyB35CustomerApproval,
} from "../dist/b35-studio-portal-kiosk-engine.js";

test("B35-R01: rejects wrong-customer batch upload and personal device raw download", () => {
  assert.throws(
    () =>
      validateB35StudioSessionIntake({
        sessionId: "sess-1",
        tenantId: "t1",
        studioId: "st-1",
        customerActorId: "cust-A",
        photographerActorId: "photo-1",
        uploadedCustomerId: "cust-B",
        participants: [{ participantId: "p1", isAdult: true, consented: true, purpose: "studio_session" }],
        staffRequestsRawDownloadToPersonalDevice: false,
        templateIds: ["tpl-1"],
      }),
    (err) => err instanceof B35DomainError && err.code === "B35_CUSTOMER_MISMATCH",
  );
  assert.throws(
    () =>
      validateB35StudioSessionIntake({
        sessionId: "sess-1",
        tenantId: "t1",
        studioId: "st-1",
        customerActorId: "cust-A",
        photographerActorId: "photo-1",
        uploadedCustomerId: "cust-A",
        participants: [{ participantId: "p1", isAdult: true, consented: true, purpose: "studio_session" }],
        staffRequestsRawDownloadToPersonalDevice: true,
        templateIds: ["tpl-1"],
      }),
    (err) => err instanceof B35DomainError && err.code === "B35_RAW_DOWNLOAD_TO_PERSONAL_DEVICE_FORBIDDEN",
  );
  const ok = validateB35StudioSessionIntake({
    sessionId: "sess-1",
    tenantId: "t1",
    studioId: "st-1",
    customerActorId: "cust-A",
    photographerActorId: "photo-1",
    uploadedCustomerId: "cust-A",
    participants: [{ participantId: "p1", isAdult: true, consented: true, purpose: "studio_session" }],
    staffRequestsRawDownloadToPersonalDevice: false,
    templateIds: ["tpl-1"],
  });
  assert.equal(ok.allowed, true);
});

test("B35-R02: forbids photographer confirming for adult customer and requires scoped revocable showcase consent", () => {
  const secret = "b35-approval-secret";
  const nowMs = Date.parse("2026-12-31T12:00:00.000Z");
  const expiresAtMs = nowMs + 3600_000;
  const token = signB35CustomerApprovalToken({
    sessionId: "sess-1",
    tenantId: "t1",
    customerActorId: "cust-A",
    expiresAtMs,
    secret,
  });

  assert.throws(
    () =>
      verifyB35CustomerApproval(
        {
          sessionId: "sess-1",
          tenantId: "t1",
          customerActorId: "cust-A",
          actingActorId: "photo-1",
          actingRole: "photographer",
          action: "approve",
          approvalTokenHex: token,
          expectedExpiresAtMs: expiresAtMs,
          nowMs,
        },
        secret,
      ),
    (err) => err instanceof B35DomainError && err.code === "B35_STAFF_CONFIRMATION_FORBIDDEN",
  );

  assert.throws(
    () =>
      verifyB35CustomerApproval(
        {
          sessionId: "sess-1",
          tenantId: "t1",
          customerActorId: "cust-A",
          actingActorId: "cust-A",
          actingRole: "customer",
          action: "consent_showcase",
          showcaseChannelScope: null,
          showcaseRevocable: false,
          approvalTokenHex: token,
          expectedExpiresAtMs: expiresAtMs,
          nowMs,
        },
        secret,
      ),
    (err) => err instanceof B35DomainError && err.code === "B35_SHOWCASE_CONSENT_SCOPE_REQUIRED",
  );

  const rejectedMember = verifyB35CustomerApproval(
    {
      sessionId: "sess-1",
      tenantId: "t1",
      customerActorId: "cust-A",
      actingActorId: "cust-A",
      actingRole: "customer",
      action: "reject_member",
      targetParticipantId: "fam-2",
      approvalTokenHex: token,
      expectedExpiresAtMs: expiresAtMs,
      nowMs,
    },
    secret,
  );
  assert.equal(rejectedMember.accepted, true);
  assert.equal(rejectedMember.action, "reject_member");
  assert.equal(rejectedMember.targetParticipantId, "fam-2");
});

test("B35-R03: kiosk blocks offline operation, cached previous customer photos, and remote revocation", () => {
  const nowMs = Date.parse("2026-12-31T12:00:00.000Z");
  const bad = evaluateB35KioskOperation(
    {
      deviceId: "kiosk-01",
      paired: true,
      pairingExpiresAtMs: nowMs + 60_000,
      online: false,
      remoteRevoked: false,
      cachedPreviousCustomerPhotoCount: 2,
      screenPrivacyEnabled: false,
    },
    nowMs,
  );
  assert.equal(bad.allowed, false);
  assert.ok(bad.reasonCodes.includes("KIOSK_OFFLINE_OPERATION_RESTRICTED"));
  assert.ok(bad.reasonCodes.includes("KIOSK_PREVIOUS_CUSTOMER_CACHE_NOT_WIPED"));
  assert.ok(bad.reasonCodes.includes("KIOSK_SCREEN_PRIVACY_REQUIRED"));
});

test("B35-R04 & R05: forbids disabling AI/privacy/consent and forbids facial results in staff profiles", () => {
  assert.throws(
    () =>
      validateB35StudioConfig({
        studioId: "st-1",
        brandName: "Studio X",
        packageIds: ["pkg-1"],
        commissionBps: 1500,
        aiLabelEnabled: false,
        privacyNoticeEnabled: true,
        consentGateEnabled: true,
      }),
    (err) => err instanceof B35DomainError && err.code === "B35_MANDATORY_SAFEGUARD_CANNOT_BE_DISABLED",
  );
  assert.throws(
    () =>
      validateB35StoreMetricsSnapshot({
        studioId: "st-1",
        funnelVisits: 100,
        completedOrders: 25,
        failedJobs: 2,
        avgWaitSeconds: 45,
        aovCents: 29900,
        refundCount: 1,
        healthyDevices: 4,
        totalDevices: 4,
        staffProfileContainsFacialResult: true,
      }),
    (err) => err instanceof B35DomainError && err.code === "B35_FACIAL_RESULT_IN_STAFF_PROFILE_FORBIDDEN",
  );
  const ok = validateB35StoreMetricsSnapshot({
    studioId: "st-1",
    funnelVisits: 100,
    completedOrders: 25,
    failedJobs: 2,
    avgWaitSeconds: 45,
    aovCents: 29900,
    refundCount: 1,
    healthyDevices: 4,
    totalDevices: 4,
    staffProfileContainsFacialResult: false,
  });
  assert.equal(ok.conversionBps, 2500);
});
