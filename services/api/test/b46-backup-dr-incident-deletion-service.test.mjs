import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { LifeTimeMachineRuntime } from "@ltm/core";
import {
  B10_EXPORTS_COLLECTION,
  B10_INVALIDATION_RECEIPTS_COLLECTION,
  B10_SHARES_COLLECTION,
} from "../dist/b10-export-share-service.js";
import { B21_SHARES_COLLECTION } from "../dist/b21-child-safeguards-service.js";
import { B28_DELIVERY_ASSETS_COLLECTION } from "../dist/b28-orders-digital-delivery-service.js";
import { B44_VENDORS_COLLECTION } from "../dist/b44-privacy-security-compliance-service.js";
import {
  B46_BACKUP_DOMAINS,
  computeB46VendorReceiptSignatureHmac,
} from "../dist/b46-backup-dr-incident-deletion-engine.js";
import {
  B46_SNAPSHOTS_COLLECTION,
  createB46BackupDrIncidentDeletionService,
} from "../dist/b46-backup-dr-incident-deletion-service.js";

function makeAdminActor(actorId = "ops_admin_alpha", overrides = {}, nowMs = Date.parse("2027-01-10T09:00:00.000Z")) {
  return {
    actorId,
    tenantId: "tenant_b46_svc",
    identityKind: "platform_operations",
    roles: ["platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose: "product_operation",
    requestId: `req-b46-${Math.random().toString(36).slice(2, 8)}`,
    stepUp: true,
    stepUpIssuedAt: new Date(nowMs - 60_000).toISOString(),
    stepUpExpiresAt: new Date(nowMs + 10 * 60_000).toISOString(),
    ...overrides,
  };
}

function makeSystemActor(tenantId = "tenant_b46_svc") {
  return {
    actorId: "svc_seed_b46",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose: "product_operation",
    requestId: "req-b46-seed",
    stepUp: true,
  };
}

function buildValidDomains(encryptionKeyId) {
  return B46_BACKUP_DOMAINS.map((domain, idx) => ({
    domain,
    rpoMinutes: 15,
    rtoMinutes: 60,
    encryptedAtRest: true,
    encryptedInTransit: true,
    encryptionAlgorithm: "AES-256-GCM",
    encryptionKeyId,
    primaryStorageZone: `prod-zone-a-${idx}`,
    backupIsolationZone: `dr-vault-zone-b-${idx}`,
    immutableObjectLock: true,
    retentionDays: domain === "object_manifest" ? 14 : 90,
    containsSensitiveMediaReferences: domain === "object_manifest",
    sensitiveMediaMaxRetentionDays: domain === "object_manifest" ? 14 : null,
    recoveryOwnerRole: "platform_admin",
    onCallTeam: "sre-recovery-tier1",
  }));
}

test("B46 service enforces RBAC/purpose/step-up before Idempotency-Key and runs 6-domain catalog + encrypted snapshot + tombstone auto-replay + key-loss fail-closed", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b46-svc-1-"));
  let currentMs = Date.parse("2027-01-10T09:00:00.000Z");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "runtime.sqlite"),
    clock: { now: () => new Date(currentMs) },
    allowLegacyConsentPolicy: true,
  });
  try {
    const svc = createB46BackupDrIncidentDeletionService(runtime, {
      now: () => new Date(currentMs),
      appEnvironment: "staging",
    });

    // 1. Consumer / anonymous / missing step-up rejected with 403 BEFORE 409 Idempotency-Key
    await assert.rejects(
      () =>
        svc.registerBackupEncryptionKey(
          makeAdminActor("consumer_1", {
            identityKind: "customer_account",
            roles: ["consumer"],
          }, currentMs),
          {},
          undefined, // intentionally missing Idempotency-Key
        ),
      (err) => err.code === "AUTH_FORBIDDEN",
    );

    await assert.rejects(
      () =>
        svc.registerBackupEncryptionKey(
          makeAdminActor("ops_no_stepup", { stepUp: false }, currentMs),
          {},
          undefined,
        ),
      (err) => err.code === "AUTH_FORBIDDEN",
    );

    const adminA = makeAdminActor("ops_admin_alpha", {}, currentMs);

    // 2. Register active backup key + idempotent replay
    const keyRes1 = await svc.registerBackupEncryptionKey(
      adminA,
      {
        keyId: "b46_key_primary_v1",
        caseTicketId: "OPS-B46-101",
        reason: "Provision primary AES-256-GCM backup key",
      },
      "idem-b46-key-001",
    );
    assert.equal(keyRes1.replayed, false);
    assert.equal(keyRes1.value.keyState, "active");
    assert.equal("keyMaterialHex" in keyRes1.value, false);

    const keyResReplay = await svc.registerBackupEncryptionKey(
      adminA,
      {
        keyId: "b46_key_primary_v1",
        caseTicketId: "OPS-B46-101",
        reason: "Provision primary AES-256-GCM backup key",
      },
      "idem-b46-key-001",
    );
    assert.equal(keyResReplay.replayed, true);

    // 3. Constraint 1: Catalog rejecting >35 days on object_manifest
    await assert.rejects(
      () =>
        svc.upsertBackupCatalog(
          adminA,
          {
            catalogId: "b46_catalog_default_v1",
            domains: buildValidDomains("b46_key_primary_v1").map((d) =>
              d.domain === "object_manifest"
                ? { ...d, retentionDays: 60, sensitiveMediaMaxRetentionDays: 60 }
                : d,
            ),
            caseTicketId: "OPS-B46-102",
            reason: "Attempt excessive photo retention",
          },
          "idem-b46-cat-bad",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "SENSITIVE_MEDIA_INDEFINITE_BACKUP_FORBIDDEN",
    );

    const catRes = await svc.upsertBackupCatalog(
      adminA,
      {
        catalogId: "b46_catalog_default_v1",
        domains: buildValidDomains("b46_key_primary_v1"),
        caseTicketId: "OPS-B46-103",
        reason: "Approve compliant 14-day sensitive media backup catalog",
      },
      "idem-b46-cat-ok",
    );
    assert.equal(catRes.value.domains.object_manifest.sensitiveMediaMaxRetentionDays, 14);

    // Seed live media intake + B05 deletion receipt + balanced ledger entry
    const sys = makeSystemActor();
    await runtime.createRecord(sys, {
      collection: "media.intake-results",
      id: "asset_keep_1",
      processingPurpose: "product_operation",
      ownerActorId: "user_keep_1",
      participantIds: [],
      data: { malwareState: "clean", sha256: "a".repeat(64), participantIds: ["part_keep_1"] },
      idempotencyKey: "seed-intake-1",
    });
    await runtime.createRecord(sys, {
      collection: "media.intake-results",
      id: "asset_b05_erased",
      processingPurpose: "product_operation",
      ownerActorId: "user_keep_1",
      participantIds: [],
      data: { malwareState: "clean", sha256: "b".repeat(64), participantIds: ["part_keep_1"] },
      idempotencyKey: "seed-intake-2",
    });
    await runtime.postLedgerTransaction({ ...sys, purpose: "finance_operations" }, {
      transactionId: "tx_b46_balanced_1",
      sourceType: "order_payment",
      sourceId: "ord_b46_1",
      description: "Balanced order settlement",
      idempotencyKey: "seed-ledger-1",
      lines: [
        { accountCode: "cash_clearing", direction: "debit", amountMinor: 9900, currency: "CNY" },
        { accountCode: "deferred_revenue", direction: "credit", amountMinor: 9900, currency: "CNY" },
      ],
    });

    // 4. Capture encrypted backup snapshot BEFORE user deletion and B05 media deletion
    const snapRes = await svc.captureEncryptedBackupSnapshot(
      adminA,
      {
        snapshotId: "snap_pre_erasure_1",
        users: [
          { userId: "user_keep_1", participantIds: ["part_keep_1"], status: "active" },
          { userId: "user_erased_2", participantIds: ["part_erased_2"], status: "active" },
        ],
        shares: [
          {
            shareId: "shr_erased_2",
            sourceBatch: "B10",
            ownerActorId: "user_erased_2",
            participantIds: ["part_erased_2"],
            assetIds: [],
            providerId: "vendor_cdn_x",
            status: "active",
          },
        ],
        caseTicketId: "OPS-B46-104",
        reason: "Scheduled pre-erasure encrypted backup snapshot",
      },
      "idem-b46-snap-1",
    );
    assert.equal(snapRes.value.containsSensitiveMedia, true);
    assert.equal(snapRes.value.status, "retained_encrypted");

    // Verify stored record in SQLite contains AES-256-GCM ciphertext and NO plaintext user IDs
    const rawStoredSnap = await runtime.getRecord(
      sys,
      B46_SNAPSHOTS_COLLECTION,
      "snap_pre_erasure_1",
    );
    assert.equal(typeof rawStoredSnap.data.ciphertextBase64, "string");
    assert.equal(JSON.stringify(rawStoredSnap.data).includes("user_erased_2"), false);

    // 5. After snapshot capture: user_erased_2 requests deletion tombstone AND asset_b05_erased gets B05 deletion receipt
    currentMs += 60_000;
    const adminFresh = makeAdminActor("ops_admin_alpha", {}, currentMs);
    await svc.registerDeletionTombstone(
      adminFresh,
      {
        tombstoneId: "ts_user_erased_2",
        subjectKind: "user",
        targetUserIds: ["user_erased_2"],
        targetParticipantIds: ["part_erased_2"],
        requiredVendorIds: ["vendor_cdn_x"],
        caseTicketId: "DSR-B46-201",
        reason: "Account erasure request after snapshot capture",
      },
      "idem-b46-ts-1",
    );
    await runtime.createRecord(sys, {
      collection: "media.deletion-receipts",
      id: "asset_b05_erased",
      processingPurpose: "product_operation",
      ownerActorId: "user_keep_1",
      participantIds: [],
      data: { assetId: "asset_b05_erased", purgedAt: new Date(currentMs).toISOString() },
      idempotencyKey: "seed-b05-del-1",
    });

    // 6. Constraint 3: Clean-room restore drill rejects production_live or live messaging/charging
    await assert.rejects(
      () =>
        svc.runCleanRoomRestoreDrill(
          adminFresh,
          {
            snapshotId: "snap_pre_erasure_1",
            drillEnvironment: "production_live",
            caseTicketId: "OPS-B46-105",
            reason: "Unsafe prod restore drill",
          },
          "idem-b46-drill-prod",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "DRILL_PRODUCTION_SIDE_EFFECT_FORBIDDEN",
    );

    // 7. Negative Case 2: Skipping tombstone replay triggers resurrection quarantine (409)
    await assert.rejects(
      () =>
        svc.runCleanRoomRestoreDrill(
          adminFresh,
          {
            snapshotId: "snap_pre_erasure_1",
            skipTombstoneReplayForFaultTest: true,
            caseTicketId: "OPS-B46-106",
            reason: "Fault probe for resurrection detector",
          },
          "idem-b46-drill-resurrect",
        ),
      (err) =>
        err.code === "VERSION_CONFLICT" &&
        err.details?.reasonCode === "DELETED_ENTITY_RESURRECTION_DETECTED",
    );

    // 8. Normal clean-room restore drill auto-replays both B46 tombstone and B05 deletion receipt & verifies 5-way consistency!
    const drillOk = await svc.runCleanRoomRestoreDrill(
      adminFresh,
      {
        drillId: "drill_cleanroom_01",
        snapshotId: "snap_pre_erasure_1",
        drillEnvironment: "clean_room_sandbox",
        observedRestoreDurationSeconds: 90,
        caseTicketId: "OPS-B46-107",
        reason: "Weekly clean-room 5-way consistency restore drill",
      },
      "idem-b46-drill-ok",
    );
    assert.equal(drillOk.value.status, "passed");
    assert.equal(drillOk.value.tombstoneReplay.scrubbedUsersCount, 1);
    assert.equal(drillOk.value.tombstoneReplay.scrubbedObjectsCount, 1);
    assert.equal(drillOk.value.tombstoneReplay.scrubbedSharesCount, 1);
    assert.equal(drillOk.value.restoredCounts.activeUsersCount, 1);
    assert.equal(drillOk.value.restoredCounts.activeObjectsCount, 1);
    assert.equal(drillOk.value.fiveWayConsistency.ledgerBalanced, true);
    assert.equal(drillOk.value.fiveWayConsistency.eventsAndWorkflowsConsistent, true);

    // 9. Negative Case 1: Backup encryption key lost/shredded -> restore drill fails closed with 503
    await svc.shredOrMarkBackupKeyLost(
      adminFresh,
      "b46_key_primary_v1",
      {
        markAssociatedSnapshotsCryptoShredded: false,
        caseTicketId: "OPS-B46-108",
        reason: "Simulate KMS key loss drill",
      },
      "idem-b46-key-shred",
    );
    await assert.rejects(
      () =>
        svc.runCleanRoomRestoreDrill(
          adminFresh,
          {
            drillId: "drill_after_key_loss",
            snapshotId: "snap_pre_erasure_1",
            caseTicketId: "OPS-B46-109",
            reason: "Verify fail-closed behavior after key loss",
          },
          "idem-b46-drill-keylost",
        ),
      (err) =>
        err.code === "DEPENDENCY_UNAVAILABLE" &&
        err.httpStatus === 503 &&
        err.details?.reasonCode === "BACKUP_ENCRYPTION_KEY_UNAVAILABLE",
    );
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("B46 service executes Negative Case 3 vendor-leak batch share revocation, forensic least-privilege + hold-protected expiry purge, vendor HMAC receipts, and 5 two-person SoD switches", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b46-svc-2-"));
  let currentMs = Date.parse("2027-01-12T10:00:00.000Z");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "runtime.sqlite"),
    clock: { now: () => new Date(currentMs) },
    allowLegacyConsentPolicy: true,
  });
  try {
    const svc = createB46BackupDrIncidentDeletionService(runtime, {
      now: () => new Date(currentMs),
    });
    const sys = makeSystemActor();

    // Seed active B10 share, B10 export, B21 restricted share, B28 delivery asset, and B44 vendor for 'vendor_leak_cdn'
    await runtime.createRecord({ ...sys, purpose: "sharing" }, {
      collection: B10_SHARES_COLLECTION,
      id: "b10_share_leak_1",
      processingPurpose: "sharing",
      ownerActorId: "cust_1",
      participantIds: [],
      data: {
        shareId: "b10_share_leak_1",
        ownerActorId: "cust_1",
        participantIds: ["cust_1"],
        sourceAssetId: "asset_del_9",
        exportId: "b10_exp_1",
        workId: "work_1",
        shortCode: "sc_leak_1",
        providerId: "vendor_leak_cdn",
        status: "active",
      },
      idempotencyKey: "seed-b10-shr",
    });
    await runtime.createRecord({ ...sys, purpose: "sharing" }, {
      collection: B10_EXPORTS_COLLECTION,
      id: "b10_exp_1",
      processingPurpose: "sharing",
      ownerActorId: "cust_1",
      participantIds: [],
      data: {
        exportId: "b10_exp_1",
        ownerActorId: "cust_1",
        participantIds: ["cust_1"],
        sourceAssetId: "asset_del_9",
        providerId: "vendor_leak_cdn",
        status: "active",
      },
      idempotencyKey: "seed-b10-exp",
    });
    await runtime.createRecord({ ...sys, purpose: "child_safeguarding" }, {
      collection: B21_SHARES_COLLECTION,
      id: "b21_share_leak_1",
      processingPurpose: "child_safeguarding",
      ownerActorId: "guard_1",
      participantIds: [],
      data: {
        shareId: "b21_share_leak_1",
        guardianActorId: "guard_1",
        minorParticipantId: "minor_1",
        providerId: "vendor_leak_cdn",
        status: "active",
      },
      idempotencyKey: "seed-b21-shr",
    });
    await runtime.createRecord(sys, {
      collection: B28_DELIVERY_ASSETS_COLLECTION,
      id: "b28_asset_leak_1",
      processingPurpose: "product_operation",
      ownerActorId: "cust_1",
      participantIds: [],
      data: {
        assetId: "b28_asset_leak_1",
        orderId: "ord_1",
        participantIds: ["cust_1"],
        providerId: "vendor_leak_cdn",
        status: "active",
      },
      idempotencyKey: "seed-b28-ast",
    });
    await runtime.createRecord({ ...sys, purpose: "compliance_audit" }, {
      collection: B44_VENDORS_COLLECTION,
      id: "vendor_leak_cdn",
      processingPurpose: "compliance_audit",
      ownerActorId: "ops_admin_alpha",
      participantIds: [],
      data: {
        vendorId: "vendor_leak_cdn",
        onboardingStatus: "approved_active",
      },
      idempotencyKey: "seed-b44-vnd",
    });

    const adminA = makeAdminActor("ops_admin_alpha", {}, currentMs);
    const privacyB = makeAdminActor(
      "privacy_officer_beta",
      { roles: ["privacy_officer"] },
      currentMs,
    );

    // 1. Open provider/vendor leak incident & contain with batch share revocation (Negative Case 3)
    const incOpen = await svc.openIncident(
      adminA,
      {
        incidentId: "inc_vendor_leak_01",
        category: "provider",
        severity: "sev0_critical",
        title: "Subprocessor CDN token exposure",
        summary: "Detected unauthorized edge log access at subprocessor vendor_leak_cdn",
        affectedProviderId: "vendor_leak_cdn",
        customerNotificationRequired: true,
        caseTicketId: "SEC-INC-901",
      },
      "idem-b46-inc-open",
    );
    assert.equal(incOpen.value.state, "detected");

    const incContain = await svc.transitionIncident(
      adminA,
      "inc_vendor_leak_01",
      {
        targetState: "contained",
        containmentActions: ["Rotated edge signing secret", "Revoked vendor_leak_cdn shares"],
        revokeAffectedShares: true,
      },
      "idem-b46-inc-contain",
    );
    assert.equal(incContain.value.incident.state, "contained");
    assert.equal(incContain.value.batchRevocationSummary.revokedB10SharesCount, 1);
    assert.equal(incContain.value.batchRevocationSummary.revokedB10ExportsCount, 1);
    assert.equal(incContain.value.batchRevocationSummary.revokedB21RestrictedSharesCount, 1);
    assert.equal(incContain.value.batchRevocationSummary.revokedB28DeliveryAssetsCount, 1);
    assert.equal(incContain.value.batchRevocationSummary.totalRevokedCount, 4);

    // Verify B10 share, B10 invalidation receipt, B21 share, B28 asset, and B44 vendor were all updated in DB!
    const b10After = await runtime.getRecord(sys, B10_SHARES_COLLECTION, "b10_share_leak_1");
    assert.equal(b10After.data.status, "revoked");
    assert.ok(b10After.data.latestInvalidationReceiptId);
    const b10Rcpt = await runtime.getRecord(
      sys,
      B10_INVALIDATION_RECEIPTS_COLLECTION,
      b10After.data.latestInvalidationReceiptId,
    );
    assert.equal(b10Rcpt.data.embedFrameDisabled, true);
    const b21After = await runtime.getRecord(sys, B21_SHARES_COLLECTION, "b21_share_leak_1");
    assert.equal(b21After.data.status, "revoked");
    const b28After = await runtime.getRecord(
      sys,
      B28_DELIVERY_ASSETS_COLLECTION,
      "b28_asset_leak_1",
    );
    assert.equal(b28After.data.status, "revoked_consent");
    const b44VendorAfter = await runtime.getRecord(
      sys,
      B44_VENDORS_COLLECTION,
      "vendor_leak_cdn",
    );
    assert.equal(b44VendorAfter.data.onboardingStatus, "suspended_incident");

    // 2. Capture forensic copy with bounded legal hold & strict least-privilege allowlist (Constraint 2)
    const holdExpIso = new Date(currentMs + 10 * 86_400_000).toISOString();
    const destroyIso = new Date(currentMs + 3 * 86_400_000).toISOString();
    const forRes = await svc.captureForensicCopy(
      adminA,
      "inc_vendor_leak_01",
      {
        forensicCopyId: "for_leak_01",
        legalHoldId: "LH-2027-901",
        legalHoldAuthority: "Chief Privacy Counsel",
        legalHoldExpiresAtIso: holdExpIso,
        destroyAtIso: destroyIso,
        allowedActorIds: ["ops_admin_alpha", "privacy_officer_beta"],
        evidenceSummary: {
          accessLogDigestSha256: "c".repeat(64),
          impactedEdgePopCount: 2,
        },
        caseTicketId: "SEC-INC-901",
        reason: "Preserve sanitized edge forensic digest under legal hold",
      },
      "idem-b46-for-1",
    );
    assert.equal(forRes.value.status, "held_active");

    // Un-allowlisted platform_admin or auditor is denied access (403 FORENSIC_LEAST_PRIVILEGE_DENIED)!
    const outsiderAdmin = makeAdminActor("ops_admin_outsider", {}, currentMs);
    await assert.rejects(
      () => svc.getForensicCopy(outsiderAdmin, "for_leak_01"),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "FORENSIC_LEAST_PRIVILEGE_DENIED",
    );

    // Allowlisted privacy_officer can read forensic copy
    const readFor = await svc.getForensicCopy(privacyB, "for_leak_01");
    assert.equal(readFor.forensicCopyId, "for_leak_01");

    // Complete incident notification -> postmortem -> closed
    await svc.transitionIncident(
      adminA,
      "inc_vendor_leak_01",
      {
        targetState: "notified",
        notificationChannels: ["in_app_security_notice", "email_affected_owners"],
      },
      "idem-b46-inc-notify",
    );
    await svc.transitionIncident(
      adminA,
      "inc_vendor_leak_01",
      {
        targetState: "postmortem_completed",
        postmortemSummary: "Edge log IAM role lacked POP boundary restriction; remediated with mTLS",
        rootCauseCode: "VENDOR_EDGE_IAM_MISCONFIG",
        preventativeActionItems: ["Enforce per-POP signed token binding", "Quarterly vendor audit"],
      },
      "idem-b46-inc-pm",
    );
    const closedInc = await svc.transitionIncident(
      adminA,
      "inc_vendor_leak_01",
      { targetState: "closed" },
      "idem-b46-inc-close",
    );
    assert.equal(closedInc.value.incident.state, "closed");

    // 3. Tombstone + HMAC Vendor Deletion Receipt + Lifecycle Purge + Verification Report (B46-R04)
    const keyRes = await svc.registerBackupEncryptionKey(
      adminA,
      { keyId: "b46_key_purge_v1", caseTicketId: "OPS-201", reason: "Key for expiry test" },
      "idem-b46-kp1",
    );
    assert.equal(keyRes.value.keyState, "active");
    await svc.upsertBackupCatalog(
      adminA,
      {
        catalogId: "b46_catalog_default_v1",
        domains: buildValidDomains("b46_key_purge_v1"),
        caseTicketId: "OPS-202",
        reason: "Catalog for expiry test",
      },
      "idem-b46-cp1",
    );
    await svc.captureEncryptedBackupSnapshot(
      adminA,
      {
        snapshotId: "snap_short_ttl_1",
        retentionDays: 2,
        objects: [
          {
            assetId: "asset_del_9",
            ownerActorId: "cust_1",
            participantIds: ["cust_1"],
            classification: "sensitive_facial_media",
          },
        ],
        caseTicketId: "OPS-203",
        reason: "2-day retention snapshot",
      },
      "idem-b46-sp1",
    );

    currentMs += 10_000;
    const adminT2 = makeAdminActor("ops_admin_alpha", {}, currentMs);
    await svc.registerDeletionTombstone(
      adminT2,
      {
        tombstoneId: "ts_asset_del_9",
        subjectKind: "media_asset",
        targetAssetIds: ["asset_del_9"],
        requiredVendorIds: ["vendor_leak_cdn"],
        caseTicketId: "DSR-909",
        reason: "Customer deleted source photo asset_del_9",
      },
      "idem-b46-ts9",
    );

    // Report is initially 'pending_vendor_receipts'
    const rep1 = await svc.getDeletionVerificationReport(adminT2, "ts_asset_del_9");
    assert.equal(rep1.overallStatus, "pending_vendor_receipts");

    // Provision vendor HMAC secret & submit cryptographically signed vendor deletion receipt
    const vendorSecretHex = "42".repeat(32);
    await svc.provisionVendorDeletionSigningSecret(
      adminT2,
      {
        vendorId: "vendor_leak_cdn",
        signingSecretHex: vendorSecretHex,
        caseTicketId: "OPS-204",
        reason: "Provision vendor deletion HMAC secret",
      },
      "idem-b46-vsec",
    );
    const vendorOccurredAt = new Date(currentMs + 1_000).toISOString();
    const validHmac = computeB46VendorReceiptSignatureHmac({
      vendorSigningSecretHex: vendorSecretHex,
      tenantId: "tenant_b46_svc",
      tombstoneId: "ts_asset_del_9",
      vendorId: "vendor_leak_cdn",
      deletedAssetIds: ["asset_del_9"],
      deletedParticipantIds: [],
      purgedObjectCount: 3,
      vendorOccurredAt,
    });
    await svc.recordVendorDeletionReceipt(
      adminT2,
      "ts_asset_del_9",
      {
        vendorId: "vendor_leak_cdn",
        deletedAssetIds: ["asset_del_9"],
        purgedObjectCount: 3,
        vendorOccurredAt,
        signatureHmacSha256: validHmac,
      },
      "idem-b46-vrcpt",
    );

    // Now vendor is verified, pre-tombstone snapshot still retained -> 'pending_backup_expiry'
    const rep2 = await svc.getDeletionVerificationReport(adminT2, "ts_asset_del_9");
    assert.equal(rep2.overallStatus, "pending_backup_expiry");

    // Advance clock +4 days: snapshot (2d) and forensic destroyAt (3d) have passed,
    // BUT forensic legalHoldExpiresAt (10d) is STILL ACTIVE!
    currentMs += 4 * 86_400_000;
    const adminDay4 = makeAdminActor("ops_admin_alpha", {}, currentMs);
    const purge1 = await svc.purgeExpiredBackupsAndForensics(
      adminDay4,
      { caseTicketId: "OPS-205", reason: "Daily lifecycle purge run day 4" },
      "idem-b46-purge-d4",
    );
    assert.equal(purge1.value.destroyedSnapshotsCount, 1);
    assert.equal(purge1.value.destroyedForensicCopiesCount, 0);
    assert.equal(purge1.value.skippedActiveLegalHoldForensicCount, 1);

    // Verification report now reaches 'fully_verified'!
    const rep3 = await svc.getDeletionVerificationReport(adminDay4, "ts_asset_del_9");
    assert.equal(rep3.overallStatus, "fully_verified");
    assert.equal(rep3.expiredSensitiveBackupsPurged, true);

    // Advance clock past legalHoldExpiresAt (+7 more days) -> purge destroys expired forensic copy!
    currentMs += 7 * 86_400_000;
    const adminDay11 = makeAdminActor("ops_admin_alpha", {}, currentMs);
    const privacyDay11 = makeAdminActor(
      "privacy_officer_beta",
      { roles: ["privacy_officer"] },
      currentMs,
    );
    const purge2 = await svc.purgeExpiredBackupsAndForensics(
      adminDay11,
      { caseTicketId: "OPS-206", reason: "Lifecycle purge after legal hold expiry" },
      "idem-b46-purge-d11",
    );
    assert.equal(purge2.value.destroyedForensicCopiesCount, 1);

    await assert.rejects(
      () => svc.getForensicCopy(privacyDay11, "for_leak_01"),
      (err) => err.code === "EVIDENCE_EXPIRED" && err.httpStatus === 410,
    );

    // 4. B46-R05: Two-Person SoD Emergency Switches across all 5 switch kinds
    const switchSpecs = [
      { switchKind: "dr_failover", targetRegionOrCluster: "dr-standby-tokyo-b" },
      { switchKind: "read_only_mode" },
      { switchKind: "provider_disable", targetProviderId: "vendor_leak_cdn" },
      { switchKind: "global_share_revocation" },
      { switchKind: "payment_protection" },
    ];

    // Service account cannot bypass two-person human control
    await assert.rejects(
      () =>
        svc.proposeEmergencySwitchChange(
          sys,
          {
            switchKind: "read_only_mode",
            targetActive: true,
            caseTicketId: "OPS-SW-0",
            reason: "Service account bypass attempt",
          },
          "idem-b46-sw-svc",
        ),
      (err) =>
        err.code === "AUTH_FORBIDDEN" &&
        err.details?.reasonCode === "HUMAN_TWO_PERSON_CONTROL_REQUIRED",
    );

    for (let i = 0; i < switchSpecs.length; i += 1) {
      const spec = switchSpecs[i];
      const prop = await svc.proposeEmergencySwitchChange(
        adminDay11,
        {
          proposalId: `sw_prop_${i + 1}`,
          ...spec,
          targetActive: true,
          executionMode: "drill",
          caseTicketId: `OPS-SW-${i + 1}`,
          reason: `Quarterly two-person drill for ${spec.switchKind}`,
        },
        `idem-b46-sw-prop-${i + 1}`,
      );
      assert.equal(prop.value.status, "pending_second_approver");

      // Self-approval by proposer MUST fail with 403 TWO_PERSON_SOD_VIOLATION!
      if (i === 0) {
        await assert.rejects(
          () =>
            svc.approveAndExecuteEmergencySwitchChange(
              adminDay11,
              prop.value.proposalId,
              { approvalNote: "Attempting self-approval" },
              "idem-b46-sw-self",
            ),
          (err) =>
            err.code === "AUTH_FORBIDDEN" &&
            err.details?.reasonCode === "TWO_PERSON_SOD_VIOLATION",
        );
      }

      const approved = await svc.approveAndExecuteEmergencySwitchChange(
        privacyDay11,
        prop.value.proposalId,
        { approvalNote: `Second operator verified ${spec.switchKind}` },
        `idem-b46-sw-app-${i + 1}`,
      );
      assert.equal(approved.value.proposal.status, "executed");
      assert.equal(approved.value.proposal.approverActorId, "privacy_officer_beta");
    }

    const finalSwitches = await svc.getEmergencySwitchState(adminDay11);
    assert.equal(finalSwitches.drFailover.active, true);
    assert.equal(finalSwitches.drFailover.activeCluster, "dr-standby-tokyo-b");
    assert.equal(finalSwitches.readOnlyMode.active, true);
    assert.deepEqual(finalSwitches.disabledProviders, ["vendor_leak_cdn"]);
    assert.equal(finalSwitches.globalShareRevocation.active, true);
    assert.equal(finalSwitches.paymentProtection.active, true);

    // 5. S336R1 Adversarial Audit Hardening Assertions (A1: unexpected vendor / incomplete asset coverage, A2: post-erasure snapshot suppression, A3: closed incident forensic lock)
    await assert.rejects(
      () =>
        svc.captureForensicCopy(
          adminDay11,
          "inc_vendor_leak_01",
          {
            forensicCopyId: "for_after_close_rej",
            legalHoldId: "LH-CLOSED-1",
            legalHoldAuthority: "Privacy Counsel",
            legalHoldExpiresAtIso: new Date(currentMs + 5 * 86_400_000).toISOString(),
            destroyAtIso: new Date(currentMs + 2 * 86_400_000).toISOString(),
            allowedActorIds: ["ops_admin_alpha"],
            evidenceSummary: { digest: "d".repeat(64) },
            caseTicketId: "SEC-INC-901",
            reason: "Attempt forensic attachment after incident closed",
          },
          "idem-b46-for-closed-rej",
        ),
      (err) => err.code === "VERSION_CONFLICT" && err.details?.reasonCode === "INCIDENT_ALREADY_CLOSED",
    );

    const incompleteOccurredAt = new Date(currentMs + 2_000).toISOString();
    const incompleteSig = computeB46VendorReceiptSignatureHmac({
      vendorSigningSecretHex: vendorSecretHex,
      tenantId: "tenant_b46_svc",
      tombstoneId: "ts_asset_del_9",
      vendorId: "vendor_leak_cdn",
      deletedAssetIds: [], // missing asset_del_9!
      deletedParticipantIds: [],
      purgedObjectCount: 0,
      vendorOccurredAt: incompleteOccurredAt,
    });
    await assert.rejects(
      () =>
        svc.recordVendorDeletionReceipt(
          adminDay11,
          "ts_asset_del_9",
          {
            receiptId: "rcpt_incomplete_rej",
            vendorId: "vendor_leak_cdn",
            deletedAssetIds: [],
            purgedObjectCount: 0,
            vendorOccurredAt: incompleteOccurredAt,
            signatureHmacSha256: incompleteSig,
          },
          "idem-b46-vrcpt-incomplete",
        ),
      (err) =>
        err.code === "PROCESSING_RESTRICTED" &&
        err.details?.reasonCode === "INCOMPLETE_VENDOR_DELETION_COVERAGE",
    );

    // Post-erasure snapshot automatically suppresses already-tombstoned asset_del_9 at capture time!
    await svc.captureEncryptedBackupSnapshot(
      adminDay11,
      {
        snapshotId: "snap_post_erasure_clean",
        objects: [
          {
            assetId: "asset_del_9",
            ownerActorId: "cust_1",
            participantIds: ["cust_1"],
            classification: "sensitive_facial_media",
          },
          {
            assetId: "asset_fresh_live_10",
            ownerActorId: "cust_live_10",
            participantIds: ["cust_live_10"],
            classification: "business_document",
          },
        ],
        caseTicketId: "OPS-210",
        reason: "Post-erasure snapshot must exclude tombstoned asset_del_9",
      },
      "idem-b46-snap-post-erasure",
    );
    const postErasureDrill = await svc.runCleanRoomRestoreDrill(
      adminDay11,
      {
        drillId: "drill_post_erasure_clean",
        snapshotId: "snap_post_erasure_clean",
        skipTombstoneReplayForFaultTest: true, // Even WITHOUT replay, asset_del_9 was never packed into post-erasure snapshot!
        caseTicketId: "OPS-211",
        reason: "Verify post-erasure snapshot contains zero tombstoned assets",
      },
      "idem-b46-drill-post-erasure",
    );
    assert.equal(postErasureDrill.value.status, "passed");
    assert.equal(postErasureDrill.value.restoredCounts.activeObjectsCount, 1);
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
