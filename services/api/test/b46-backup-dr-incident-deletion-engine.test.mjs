import assert from "node:assert/strict";
import test from "node:test";
import {
  B46_BACKUP_DOMAINS,
  B46_EMERGENCY_SWITCH_KINDS,
  B46_INCIDENT_CATEGORIES,
  B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS,
  approveAndApplyB46EmergencySwitchProposal,
  buildB46DeletionTombstone,
  buildB46DeletionVerificationReport,
  buildB46EmergencySwitchProposal,
  computeB46VendorReceiptSignatureHmac,
  createB46IncidentRecord,
  defaultB46EmergencySwitchState,
  encryptB46BackupSnapshotPayload,
  evaluateB46CleanRoomRestoreAndConsistency,
  generateB46Aes256KeyHex,
  transitionB46IncidentState,
  validateAndBuildB46BackupCatalog,
  validateAndBuildB46ForensicCopyRecord,
  verifyAndBuildB46VendorDeletionReceipt,
  b46Sha256,
} from "../dist/b46-backup-dr-incident-deletion-engine.js";

function sampleSixDomains(keyId = "kek_b46_primary_v1") {
  return B46_BACKUP_DOMAINS.map((domain) => ({
    domain,
    rpoMinutes: domain === "ledger" ? 5 : 15,
    rtoMinutes: domain === "ledger" ? 15 : 30,
    encryptedAtRest: true,
    encryptedInTransit: true,
    encryptionAlgorithm: "AES-256-GCM",
    encryptionKeyId: keyId,
    primaryStorageZone: "cn-north-live-a",
    backupIsolationZone: "cn-south-vault-worm-b",
    immutableObjectLock: true,
    retentionDays: domain === "object_manifest" ? 30 : 90,
    containsSensitiveMediaReferences: domain === "object_manifest",
    ...(domain === "object_manifest" ? { sensitiveMediaMaxRetentionDays: 30 } : {}),
    recoveryOwnerRole: domain === "ledger" ? "finance_operator" : "platform_admin",
    onCallTeam: `sre-${domain.replace(/_/gu, "-")}`,
  }));
}

test("B46-R01 & Constraint 1: 6-domain backup catalog enforces RPO<=RTO, AES-256-GCM, zone isolation, WORM lock, and rejects indefinite or >35d sensitive photo backup retention", () => {
  const activeKeys = new Set(["kek_b46_primary_v1"]);
  const nowIso = "2027-01-09T10:00:00.000Z";

  const catalog = validateAndBuildB46BackupCatalog({
    tenantId: "tenant_b46_unit",
    rawDomains: sampleSixDomains(),
    activeKeyIds: activeKeys,
    updatedByActorId: "ops_admin_1",
    caseTicketId: "OPS-B46-001",
    reason: "Establish 6-domain RPO/RTO backup catalog",
    nowIso,
  });
  assert.equal(Object.keys(catalog.domains).length, 6);
  assert.equal(catalog.domains.object_manifest.sensitiveMediaMaxRetentionDays, 30);

  // Missing one of the 6 domains fails closed
  assert.throws(
    () =>
      validateAndBuildB46BackupCatalog({
        tenantId: "tenant_b46_unit",
        rawDomains: sampleSixDomains().slice(0, 5),
        activeKeyIds: activeKeys,
        updatedByActorId: "ops_admin_1",
        caseTicketId: "OPS-B46-002",
        reason: "Incomplete domains",
        nowIso,
      }),
    (err) => err.details?.reasonCode === "INCOMPLETE_BACKUP_DOMAIN_CATALOG",
  );

  // Constraint 1: sensitive photo backup retention > 35 days or 'indefinite' fails closed
  for (const badDays of ["indefinite", null, B46_MAX_SENSITIVE_MEDIA_BACKUP_RETENTION_DAYS + 1, 180]) {
    const mutated = sampleSixDomains().map((d) =>
      d.domain === "object_manifest"
        ? { ...d, retentionDays: badDays, sensitiveMediaMaxRetentionDays: badDays }
        : d,
    );
    assert.throws(
      () =>
        validateAndBuildB46BackupCatalog({
          tenantId: "tenant_b46_unit",
          rawDomains: mutated,
          activeKeyIds: activeKeys,
          updatedByActorId: "ops_admin_1",
          caseTicketId: "OPS-B46-003",
          reason: "Attempt indefinite sensitive photo retention",
          nowIso,
        }),
      (err) => err.details?.reasonCode === "SENSITIVE_MEDIA_INDEFINITE_BACKUP_FORBIDDEN",
    );
  }

  // Same storage zone fails closed
  const nonIsolated = sampleSixDomains().map((d) =>
    d.domain === "primary_database"
      ? { ...d, backupIsolationZone: d.primaryStorageZone }
      : d,
  );
  assert.throws(
    () =>
      validateAndBuildB46BackupCatalog({
        tenantId: "tenant_b46_unit",
        rawDomains: nonIsolated,
        activeKeyIds: activeKeys,
        updatedByActorId: "ops_admin_1",
        caseTicketId: "OPS-B46-004",
        reason: "Non-isolated zone",
        nowIso,
      }),
    (err) => err.details?.reasonCode === "BACKUP_ISOLATION_ZONE_COLLISION",
  );
});

test("B46-R02, B46-R04, Constraint 3 & Negative Cases 1..2: AES-256-GCM clean-room restore blocks production messaging/charging, fails closed on key loss, auto-replays tombstones, detects resurrected deleted users, and verifies 5-way consistency + vendor deletion receipts", () => {
  const keyId = "kek_b46_primary_v1";
  const keyHex = generateB46Aes256KeyHex();
  const keyMetaActive = {
    keyId,
    tenantId: "tenant_b46_unit",
    algorithm: "AES-256-GCM",
    keyState: "active",
    keyFingerprintSha256: b46Sha256(keyHex),
    createdAt: "2027-01-09T09:00:00.000Z",
    rotatedAt: null,
    destroyedAt: null,
    destructionReason: null,
  };
  const catalog = validateAndBuildB46BackupCatalog({
    tenantId: "tenant_b46_unit",
    rawDomains: sampleSixDomains(keyId),
    activeKeyIds: new Set([keyId]),
    updatedByActorId: "ops_admin_1",
    caseTicketId: "OPS-B46-100",
    reason: "Catalog for clean-room drill",
    nowIso: "2027-01-09T09:00:00.000Z",
  });

  // Snapshot captured BEFORE user_deleted_bob requested erasure
  const snapshot = encryptB46BackupSnapshotPayload({
    catalog,
    encryptionKeyId: keyId,
    keyMaterialHex: keyHex,
    payload: {
      snapshotId: "snap_b46_001",
      tenantId: "tenant_b46_unit",
      catalogId: catalog.catalogId,
      catalogDigestSha256: catalog.catalogDigestSha256,
      capturedAtIso: "2027-01-09T09:30:00.000Z",
      users: [
        { userId: "user_keep_alice", participantIds: ["user_keep_alice"], status: "active" },
        { userId: "user_deleted_bob", participantIds: ["user_deleted_bob"], status: "active" },
      ],
      objects: [
        {
          assetId: "asset_alice_1",
          ownerActorId: "user_keep_alice",
          participantIds: ["user_keep_alice"],
          classification: "sensitive_facial_media",
          sha256: b46Sha256("alice_obj"),
          createdAt: "2027-01-09T09:10:00.000Z",
        },
        {
          assetId: "asset_bob_deleted_1",
          ownerActorId: "user_deleted_bob",
          participantIds: ["user_deleted_bob"],
          classification: "sensitive_facial_media",
          sha256: b46Sha256("bob_obj"),
          createdAt: "2027-01-09T09:12:00.000Z",
        },
      ],
      shares: [
        {
          shareId: "shr_alice_1",
          sourceBatch: "B10",
          ownerActorId: "user_keep_alice",
          participantIds: ["user_keep_alice"],
          assetIds: ["asset_alice_1"],
          providerId: "seedream_primary",
          status: "active",
        },
        {
          shareId: "shr_bob_1",
          sourceBatch: "B10",
          ownerActorId: "user_deleted_bob",
          participantIds: ["user_deleted_bob"],
          assetIds: ["asset_bob_deleted_1"],
          providerId: "seedream_primary",
          status: "active",
        },
      ],
      consents: [
        { consentId: "con_alice", participantId: "user_keep_alice", purpose: "age_transformation", status: "active" },
        { consentId: "con_bob", participantId: "user_deleted_bob", purpose: "age_transformation", status: "withdrawn" },
      ],
      workflowStats: {
        outboxPendingCount: 1,
        outboxDeadCount: 0,
        auditEntriesCount: 18,
        auditChainValid: true,
        auditHeadHash: b46Sha256("audit_head_18"),
      },
      ledgerBalances: [
        { currency: "CNY", totalDebitMinor: 24_000, totalCreditMinor: 24_000, netMinor: 0 },
      ],
      keyMetadataDigests: [
        { keyId, keyFingerprintSha256: keyMetaActive.keyFingerprintSha256, keyState: "active" },
      ],
      configDigestSha256: b46Sha256("config_v1"),
    },
  });

  const tombstoneBob = buildB46DeletionTombstone({
    tombstoneId: "ts_bob_001",
    tenantId: "tenant_b46_unit",
    subjectKind: "user",
    targetUserIds: ["user_deleted_bob"],
    targetParticipantIds: ["user_deleted_bob"],
    targetAssetIds: ["asset_bob_deleted_1"],
    requiredVendorIds: ["vendor_cdn_alpha"],
    reason: "GDPR/PIPL user erasure request",
    requestedByActorId: "user_deleted_bob",
    nowIso: "2027-01-09T09:45:00.000Z",
  });

  // Constraint 3: Production identity, live messaging, or live payment sink fails closed
  assert.throws(
    () =>
      evaluateB46CleanRoomRestoreAndConsistency({
        drillId: "drill_prod_leak",
        tenantId: "tenant_b46_unit",
        snapshot,
        catalog,
        keyMaterialHex: keyHex,
        keyMetadata: keyMetaActive,
        activeTombstones: [tombstoneBob],
        drillEnvironment: "clean_room_sandbox",
        useProductionIdentity: true,
        liveCustomerMessagingEnabled: false,
        livePaymentCaptureEnabled: false,
        outboundNotificationSink: "null_drill_sink",
        outboundPaymentSink: "null_drill_sink",
        skipTombstoneReplayForFaultTest: false,
        injectedResurrectedUserIds: [],
        injectedResurrectedAssetIds: [],
        observedRestoreDurationSeconds: 180,
        nowIso: "2027-01-09T10:00:00.000Z",
      }),
    (err) => err.details?.reasonCode === "DRILL_PRODUCTION_SIDE_EFFECT_FORBIDDEN",
  );

  // Negative Case 1 (`备份加密密钥丢失`): missing/shredded key material fails closed with 503!
  assert.throws(
    () =>
      evaluateB46CleanRoomRestoreAndConsistency({
        drillId: "drill_key_lost",
        tenantId: "tenant_b46_unit",
        snapshot,
        catalog,
        keyMaterialHex: null,
        keyMetadata: { ...keyMetaActive, keyState: "lost_or_destroyed" },
        activeTombstones: [tombstoneBob],
        drillEnvironment: "clean_room_sandbox",
        useProductionIdentity: false,
        liveCustomerMessagingEnabled: false,
        livePaymentCaptureEnabled: false,
        outboundNotificationSink: "null_drill_sink",
        outboundPaymentSink: "null_drill_sink",
        skipTombstoneReplayForFaultTest: false,
        injectedResurrectedUserIds: [],
        injectedResurrectedAssetIds: [],
        observedRestoreDurationSeconds: 180,
        nowIso: "2027-01-09T10:00:00.000Z",
      }),
    (err) => err.details?.reasonCode === "BACKUP_ENCRYPTION_KEY_UNAVAILABLE",
  );

  // Negative Case 2 (`恢复后已删除用户重新出现`): skipping tombstone replay resurrects user_deleted_bob -> caught & quarantined!
  assert.throws(
    () =>
      evaluateB46CleanRoomRestoreAndConsistency({
        drillId: "drill_resurrect_bob",
        tenantId: "tenant_b46_unit",
        snapshot,
        catalog,
        keyMaterialHex: keyHex,
        keyMetadata: keyMetaActive,
        activeTombstones: [tombstoneBob],
        drillEnvironment: "clean_room_sandbox",
        useProductionIdentity: false,
        liveCustomerMessagingEnabled: false,
        livePaymentCaptureEnabled: false,
        outboundNotificationSink: "null_drill_sink",
        outboundPaymentSink: "null_drill_sink",
        skipTombstoneReplayForFaultTest: true,
        injectedResurrectedUserIds: [],
        injectedResurrectedAssetIds: [],
        observedRestoreDurationSeconds: 180,
        nowIso: "2027-01-09T10:00:00.000Z",
      }),
    (err) =>
      err.details?.reasonCode === "DELETED_ENTITY_RESURRECTION_DETECTED" &&
      err.details?.resurrectedUserIds.includes("user_deleted_bob"),
  );

  // Happy path: automatic tombstone replay scrubs Bob + Bob's photo + revokes Bob's share, and 5-way consistency passes!
  const report = evaluateB46CleanRoomRestoreAndConsistency({
    drillId: "drill_clean_ok_1",
    tenantId: "tenant_b46_unit",
    snapshot,
    catalog,
    keyMaterialHex: keyHex,
    keyMetadata: keyMetaActive,
    activeTombstones: [tombstoneBob],
    drillEnvironment: "clean_room_sandbox",
    useProductionIdentity: false,
    liveCustomerMessagingEnabled: false,
    livePaymentCaptureEnabled: false,
    outboundNotificationSink: "null_drill_sink",
    outboundPaymentSink: "null_drill_sink",
    skipTombstoneReplayForFaultTest: false,
    injectedResurrectedUserIds: [],
    injectedResurrectedAssetIds: [],
    observedRestoreDurationSeconds: 240,
    nowIso: "2027-01-09T10:00:00.000Z",
  });
  assert.equal(report.status, "passed");
  assert.equal(report.tombstoneReplay.scrubbedUsersCount, 1);
  assert.equal(report.tombstoneReplay.scrubbedObjectsCount, 1);
  assert.equal(report.tombstoneReplay.scrubbedSharesCount, 1);
  assert.equal(report.restoredCounts.activeUsersCount, 1);
  assert.equal(report.fiveWayConsistency.ledgerBalanced, true);

  // Vendor deletion receipt signature verification + Deletion Verification Report lifecycle
  const vendorSecret = generateB46Aes256KeyHex();
  const validSig = computeB46VendorReceiptSignatureHmac({
    vendorSigningSecretHex: vendorSecret,
    tenantId: "tenant_b46_unit",
    tombstoneId: tombstoneBob.tombstoneId,
    vendorId: "vendor_cdn_alpha",
    deletedAssetIds: ["asset_bob_deleted_1"],
    deletedParticipantIds: ["user_deleted_bob"],
    purgedObjectCount: 3,
    vendorOccurredAt: "2027-01-09T09:50:00.000Z",
  });

  // Forged vendor signature fails closed
  assert.throws(
    () =>
      verifyAndBuildB46VendorDeletionReceipt({
        receiptId: "vrec_bad",
        tombstone: tombstoneBob,
        vendorId: "vendor_cdn_alpha",
        vendorSigningSecretHex: vendorSecret,
        deletedAssetIds: ["asset_bob_deleted_1"],
        deletedParticipantIds: ["user_deleted_bob"],
        purgedObjectCount: 3,
        vendorOccurredAt: "2027-01-09T09:50:00.000Z",
        signatureHmacSha256: "f".repeat(64),
        nowIso: "2027-01-09T09:55:00.000Z",
      }),
    (err) => err.details?.reasonCode === "INVALID_VENDOR_DELETION_RECEIPT_SIGNATURE",
  );

  const vendorReceipt = verifyAndBuildB46VendorDeletionReceipt({
    receiptId: "vrec_ok_1",
    tombstone: tombstoneBob,
    vendorId: "vendor_cdn_alpha",
    vendorSigningSecretHex: vendorSecret,
    deletedAssetIds: ["asset_bob_deleted_1"],
    deletedParticipantIds: ["user_deleted_bob"],
    purgedObjectCount: 3,
    vendorOccurredAt: "2027-01-09T09:50:00.000Z",
    signatureHmacSha256: validSig,
    nowIso: "2027-01-09T09:55:00.000Z",
  });

  // While pre-tombstone encrypted snapshot is still retained -> 'pending_backup_expiry'
  const repBeforePurge = buildB46DeletionVerificationReport({
    tombstone: tombstoneBob,
    snapshots: [snapshot],
    vendorReceipts: [vendorReceipt],
    liveSharesAndDeliveriesRevoked: true,
    nowIso: "2027-01-09T10:05:00.000Z",
  });
  assert.equal(repBeforePurge.overallStatus, "pending_backup_expiry");

  // Once expired snapshot is destroyed -> 'fully_verified'
  const destroyedSnapshot = {
    ...snapshot,
    status: "destroyed_expired",
    destroyedAt: "2027-02-09T10:00:00.000Z",
    destructionReceiptSha256: b46Sha256("destroyed_snap_b46_001"),
  };
  const repAfterPurge = buildB46DeletionVerificationReport({
    tombstone: tombstoneBob,
    snapshots: [destroyedSnapshot],
    vendorReceipts: [vendorReceipt],
    liveSharesAndDeliveriesRevoked: true,
    nowIso: "2027-02-09T10:05:00.000Z",
  });
  assert.equal(repAfterPurge.overallStatus, "fully_verified");
});

test("B46-R03, B46-R05 & Constraint 2: all 6 incident categories, legal-hold/least-privilege/expiry-bounded forensic copies, and 5 two-person SoD emergency switches", () => {
  const nowIso = "2027-01-09T12:00:00.000Z";

  // Verify all 6 mandatory incident categories can be opened
  for (const category of B46_INCIDENT_CATEGORIES) {
    const inc = createB46IncidentRecord({
      incidentId: `inc_${category}_1`,
      tenantId: "tenant_b46_unit",
      category,
      severity: "sev1_high",
      title: `Incident in ${category}`,
      summary: `Controlled test incident covering category ${category}`,
      ...(category === "provider" ? { affectedProviderId: "vendor_render_x" } : {}),
      caseTicketId: `INC-${category.toUpperCase()}-1`,
      openedByActorId: "sec_oncall_1",
      nowIso,
    });
    assert.equal(inc.category, category);
    assert.equal(inc.state, "detected");
  }

  // Provider leak incident lifecycle + mandatory notification & postmortem before close
  let providerInc = createB46IncidentRecord({
    incidentId: "inc_provider_leak_1",
    tenantId: "tenant_b46_unit",
    category: "provider",
    severity: "sev0_critical",
    title: "Downstream rendering vendor token leak",
    summary: "Vendor CDN token leak requiring provider disable and batch share revocation",
    affectedProviderId: "vendor_render_x",
    customerNotificationRequired: true,
    caseTicketId: "INC-PROV-900",
    openedByActorId: "sec_oncall_1",
    nowIso,
  });

  // Cannot jump directly from detected -> closed
  assert.throws(
    () =>
      transitionB46IncidentState(providerInc, {
        targetState: "closed",
        nowIso,
      }),
    (err) => err.details?.reasonCode === "ILLEGAL_INCIDENT_STATE_TRANSITION",
  );

  providerInc = transitionB46IncidentState(providerInc, {
    targetState: "contained",
    containmentActions: ["disable_provider:vendor_render_x", "batch_revoke_provider_shares"],
    batchRevokedSharesCount: 14,
    nowIso: "2027-01-09T12:05:00.000Z",
  });
  assert.equal(providerInc.batchRevokedSharesCount, 14);

  // Cannot complete postmortem before mandatory customer notification is recorded
  assert.throws(
    () =>
      transitionB46IncidentState(providerInc, {
        targetState: "postmortem_completed",
        postmortemSummary: "Premature postmortem before notification",
        rootCauseCode: "VENDOR_KEY_LEAK",
        preventativeActionItems: ["Rotate vendor keys every 24h"],
        nowIso: "2027-01-09T12:10:00.000Z",
      }),
    (err) => err.details?.reasonCode === "MANDATORY_INCIDENT_NOTIFICATION_MISSING",
  );

  providerInc = transitionB46IncidentState(providerInc, {
    targetState: "notified",
    notificationChannels: ["in_app_security_banner", "affected_customer_email"],
    nowIso: "2027-01-09T12:12:00.000Z",
  });
  providerInc = transitionB46IncidentState(providerInc, {
    targetState: "postmortem_completed",
    postmortemSummary: "Root cause traced to vendor CDN edge cache misconfiguration; shares rotated.",
    rootCauseCode: "VENDOR_EDGE_TOKEN_EXPOSURE",
    preventativeActionItems: ["Enforce 5-minute signed URLs and per-provider circuit breaker"],
    nowIso: "2027-01-09T14:00:00.000Z",
  });
  providerInc = transitionB46IncidentState(providerInc, {
    targetState: "closed",
    nowIso: "2027-01-09T14:30:00.000Z",
  });
  assert.equal(providerInc.state, "closed");

  // Constraint 2: Forensic copy rejects wildcard access, indefinite destroyAt, or raw photo/prompt payloads
  assert.throws(
    () =>
      validateAndBuildB46ForensicCopyRecord({
        forensicCopyId: "for_bad_wildcard",
        tenantId: "tenant_b46_unit",
        incident: providerInc,
        legalHoldId: "lh_inc_900",
        legalHoldAuthority: "Security Legal Counsel Hold #900",
        legalHoldExpiresAtIso: "2027-02-09T12:00:00.000Z",
        destroyAtIso: "2027-02-01T12:00:00.000Z",
        allowedActorIds: ["*"],
        evidenceSummary: { requestTraceCount: 42 },
        createdByActorId: "sec_oncall_1",
        nowIso,
      }),
    (err) => err.details?.reasonCode === "FORENSIC_BROAD_ACCESS_FORBIDDEN",
  );

  assert.throws(
    () =>
      validateAndBuildB46ForensicCopyRecord({
        forensicCopyId: "for_bad_raw_photo",
        tenantId: "tenant_b46_unit",
        incident: providerInc,
        legalHoldId: "lh_inc_900",
        legalHoldAuthority: "Security Legal Counsel Hold #900",
        legalHoldExpiresAtIso: "2027-02-09T12:00:00.000Z",
        destroyAtIso: "2027-02-01T12:00:00.000Z",
        allowedActorIds: ["sec_oncall_1", "privacy_officer_2"],
        evidenceSummary: { leakedSample: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUA" },
        createdByActorId: "sec_oncall_1",
        nowIso,
      }),
    (err) => err.details?.reasonCode === "SENSITIVE_MEDIA_PAYLOAD_FORBIDDEN",
  );

  const forensicOk = validateAndBuildB46ForensicCopyRecord({
    forensicCopyId: "for_ok_900",
    tenantId: "tenant_b46_unit",
    incident: providerInc,
    legalHoldId: "lh_inc_900",
    legalHoldAuthority: "Security Legal Counsel Hold #900",
    legalHoldExpiresAtIso: "2027-02-09T12:00:00.000Z",
    destroyAtIso: "2027-02-01T12:00:00.000Z",
    allowedActorIds: ["sec_oncall_1", "privacy_officer_2"],
    evidenceSummary: { affectedShareHashesCount: 14, accessLogDigest: b46Sha256("logs_14") },
    createdByActorId: "sec_oncall_1",
    nowIso,
  });
  assert.equal(forensicOk.status, "held_active");
  assert.deepEqual(forensicOk.allowedActorIds, ["sec_oncall_1", "privacy_officer_2"]);

  // B46-R05: All 5 emergency switches require two-person SoD (proposer !== approver)
  let switchState = defaultB46EmergencySwitchState("tenant_b46_unit", nowIso);
  for (const kind of B46_EMERGENCY_SWITCH_KINDS) {
    const proposal = buildB46EmergencySwitchProposal({
      proposalId: `prop_${kind}`,
      tenantId: "tenant_b46_unit",
      switchKind: kind,
      targetActive: true,
      executionMode: "drill",
      ...(kind === "dr_failover" ? { targetRegionOrCluster: "cn-dr-standby-b" } : {}),
      ...(kind === "provider_disable" ? { targetProviderId: "vendor_render_x" } : {}),
      reason: `Scheduled B46-R05 two-person drill for ${kind}`,
      caseTicketId: `DRILL-${kind.toUpperCase()}`,
      proposerActorId: "ops_admin_1",
      nowIso,
    });

    // Self-approval by proposerActorId fails closed!
    assert.throws(
      () =>
        approveAndApplyB46EmergencySwitchProposal({
          currentState: switchState,
          proposal,
          approverActorId: "ops_admin_1",
          revokedSharesDeltaCount: kind === "global_share_revocation" ? 5 : 0,
          nowIso: "2027-01-09T12:05:00.000Z",
        }),
      (err) => err.details?.reasonCode === "TWO_PERSON_SOD_VIOLATION",
    );

    const applied = approveAndApplyB46EmergencySwitchProposal({
      currentState: switchState,
      proposal,
      approverActorId: "ops_admin_2",
      revokedSharesDeltaCount: kind === "global_share_revocation" ? 5 : 0,
      nowIso: "2027-01-09T12:05:00.000Z",
    });
    switchState = applied.nextState;
    assert.equal(applied.updatedProposal.status, "executed");
  }
  assert.equal(switchState.drFailover.active, true);
  assert.equal(switchState.readOnlyMode.active, true);
  assert.deepEqual(switchState.disabledProviders, ["vendor_render_x"]);
  assert.equal(switchState.globalShareRevocation.totalRevokedShares, 5);
  assert.equal(switchState.paymentProtection.active, true);
});
