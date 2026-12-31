import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  canonicalJson,
  signExternalEvidence,
} from "@ltm/core";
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
  B46_INCIDENT_CATEGORIES,
  computeB46VendorReceiptSignatureHmac,
} from "../dist/b46-backup-dr-incident-deletion-engine.js";
import { B46_SNAPSHOTS_COLLECTION } from "../dist/b46-backup-dr-incident-deletion-service.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  opsAdminA: "b46-pg-ops-admin-a-0000001",
  privacyOfficerB: "b46-pg-privacy-officer-b-02",
  opsOutsiderAdmin: "b46-pg-outsider-admin-00003",
  financeOperator: "b46-pg-finance-operator-004",
  adminNoStepUp: "b46-pg-admin-nostepup-00005",
  auditorReadOnly: "b46-pg-auditor-readonly-006",
  partnerAdminBlocked: "b46-pg-partner-blocked-0007",
  consumerBlocked: "b46-pg-consumer-blocked-008",
  anonGuest: "b46-pg-anonymous-guest-0009",
  tenantBAdmin: "b46-pg-tenant-b-admin-00010",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

function buildValidCatalogDomains(encryptionKeyId) {
  return B46_BACKUP_DOMAINS.map((domain, idx) => ({
    domain,
    rpoMinutes: 15,
    rtoMinutes: 60,
    encryptedAtRest: true,
    encryptedInTransit: true,
    encryptionAlgorithm: "AES-256-GCM",
    encryptionKeyId,
    primaryStorageZone: `pg-prod-zone-a-${idx}`,
    backupIsolationZone: `pg-dr-vault-b-${idx}`,
    immutableObjectLock: true,
    retentionDays: domain === "object_manifest" ? 14 : 90,
    containsSensitiveMediaReferences: domain === "object_manifest",
    sensitiveMediaMaxRetentionDays: domain === "object_manifest" ? 14 : null,
    recoveryOwnerRole: "platform_admin",
    onCallTeam: "sre-dr-oncall",
  }));
}

test(
  "B46 PostgreSQL 17 FORCE RLS + Live HTTP E2E: B46-R01..R05, Constraints 1..3, Negative Cases 1..3 (Lost Backup Encryption Key, Resurrected Deleted User After Restore, Vendor Leak Batch Share Revocation), Forensic Least-Privilege & Legal-Hold Purge, Vendor HMAC Receipts, 5 Two-Person SoD Switches, Fencing, Cross-Tenant RLS, Legacy /v1/capabilities/B46, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B46 PostgreSQL 17 HTTP verification",
    );

    let currentMs = Date.parse("2027-01-15T09:00:00.000Z");
    const clock = () => new Date(currentMs);
    const futureExp = "2027-08-15T09:00:00.000Z";

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const publicPem = publicKey.export({ format: "pem", type: "spki" }).toString();
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();

    const trustedRecoveryAuditorKey = {
      keyId: `b46-pg17-recaud-key-${randomUUID().slice(0, 8)}`,
      issuer: "recovery-auditor-authority",
      provider: "recovery-auditor:dr-auditor-01",
      algorithm: "Ed25519",
      publicKeyPem: publicPem,
      allowedScopes: ["ltm-evidence:v1:*"],
      allowedEnvironments: ["sandbox"],
    };

    const connectRuntime = (appName) =>
      PostgresLifeTimeMachineRuntime.connect({
        connectionString,
        poolMax: 20,
        connectionTimeoutMs: 30_000,
        allowLegacyConsentPolicy: true,
        applicationName: appName,
        trustedEvidenceKeys: [trustedRecoveryAuditorKey],
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
        maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
        clock: { now: clock },
      });

    let runtime = await connectRuntime("ltm-b46-pg17-primary");
    const registry = createCapabilityRegistry();
    const b46LegacyPerm = registry.get("B46").permission;

    const tenantA = `tenant-b46-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b46-b-${randomUUID().slice(0, 12)}`;

    const OPS_ADMIN_A = "b46-pg-ops-admin-alpha";
    const PRIVACY_OFFICER_B = "b46-pg-privacy-beta";
    const OPS_OUTSIDER = "b46-pg-ops-outsider";

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.opsAdminA,
          actorId: OPS_ADMIN_A,
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          permissions: ["*", "outbox:read", b46LegacyPerm],
          allowedPurposes: [
            "product_operation",
            "compliance_audit",
            "privacy_rights",
            "safety_moderation",
            "finance_operations",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.privacyOfficerB,
          actorId: PRIVACY_OFFICER_B,
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["privacy_officer"],
          permissions: ["record:read", "record:create", "record:update", "audit:read", "audit:append"],
          allowedPurposes: ["product_operation", "compliance_audit", "privacy_rights"],
          stepUp: true,
        },
        {
          token: TOKENS.opsOutsiderAdmin,
          actorId: OPS_OUTSIDER,
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          permissions: ["*"],
          allowedPurposes: ["product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.financeOperator,
          actorId: "b46-pg-fin-op",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["finance_operator"],
          permissions: ["record:read"],
          allowedPurposes: ["finance_operations", "product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.adminNoStepUp,
          actorId: "b46-pg-admin-nostepup",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          permissions: ["*"],
          allowedPurposes: ["product_operation"],
          stepUp: false,
        },
        {
          token: TOKENS.auditorReadOnly,
          actorId: "b46-pg-auditor",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["auditor"],
          permissions: ["record:read", "outbox:read"],
          allowedPurposes: ["compliance_audit", "product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.partnerAdminBlocked,
          actorId: "b46-pg-partner",
          tenantId: tenantA,
          partnerId: "partner_studio_1",
          identityKind: "partner_employee",
          roles: ["partner_admin"],
          permissions: ["record:read"],
          allowedPurposes: ["product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.consumerBlocked,
          actorId: "b46-pg-consumer",
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer"],
          permissions: ["record:read", "record:create"],
          allowedPurposes: ["product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b46-pg-anon",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          permissions: ["record:read"],
          allowedPurposes: ["product_operation"],
        },
        {
          token: TOKENS.tenantBAdmin,
          actorId: "b46-pg-tb-admin",
          tenantId: tenantB,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          permissions: ["*"],
          allowedPurposes: ["product_operation"],
          stepUp: true,
        },
      ]);

    const startHttpServer = async (rt) => {
      const srv = createApiServer({
        runtime: rt,
        authenticator: buildAuthenticator(),
        capabilityRegistry: registry,
        staticDirectory: null,
        appEnvironment: "test",
        clock,
      });
      srv.listen(0, "127.0.0.1");
      await once(srv, "listening");
      const addr = srv.address();
      return { server: srv, baseUrl: `http://127.0.0.1:${addr.port}` };
    };

    let { server, baseUrl } = await startHttpServer(runtime);
    const closeServer = async (srv) =>
      new Promise((resolve) => {
        srv.close(() => resolve());
      });

    t.after(async () => {
      await closeServer(server).catch(() => {});
      await runtime.close().catch(() => {});
    });

    async function callHttp(
      method,
      path,
      {
        token = TOKENS.opsAdminA,
        purpose = "product_operation",
        idem,
        body,
        extraHeaders = {},
      } = {},
    ) {
      const headers = {
        authorization: `Bearer ${token}`,
        "x-purpose": purpose,
        ...(idem === undefined ? {} : { "idempotency-key": idem }),
        ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...extraHeaders,
      };
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      const text = await res.text();
      let json = null;
      try {
        json = JSON.parse(text);
      } catch {
        json = { raw: text };
      }
      return { status: res.status, headers: res.headers, json };
    }

    // -------------------------------------------------------------------------
    // 1. Verify PostgreSQL 17 FORCE ROW LEVEL SECURITY on core tables
    // -------------------------------------------------------------------------
    const pgPool = new pg.Pool({ connectionString, max: 2 });
    t.after(async () => {
      await pgPool.end().catch(() => {});
    });
    const rlsRes = await pgPool.query(
      `SELECT relname, relrowsecurity, relforcerowsecurity
       FROM pg_class
       WHERE relname IN ('records', 'consents', 'outbox', 'outbox_events')`,
    );
    assert.ok(rlsRes.rows.length >= 2);
    for (const row of rlsRes.rows) {
      assert.equal(row.relrowsecurity, true, `${row.relname} must enable RLS`);
      assert.equal(row.relforcerowsecurity, true, `${row.relname} must enable FORCE RLS`);
    }

    // -------------------------------------------------------------------------
    // 2. Pre-route Auth, Role, Step-Up & Anti-Oracle Ordering (403 BEFORE 409/404!)
    // -------------------------------------------------------------------------
    assert.equal(
      (await callHttp("POST", "/v1/operations/b46/keys", { token: TOKENS.anonGuest, body: {} }))
        .status,
      403,
    );
    assert.equal(
      (
        await callHttp("GET", "/v1/operations/b46/policy", {
          extraHeaders: { "x-actor-id": "spoofed-root" },
        })
      ).status,
      403,
    );
    assert.equal(
      (
        await callHttp("POST", "/v1/operations/b46/nonexistent-probe", {
          token: TOKENS.consumerBlocked,
          body: {},
        })
      ).status,
      403,
    );
    assert.equal(
      (
        await callHttp("GET", "/v1/operations/b46/policy", {
          token: TOKENS.partnerAdminBlocked,
        })
      ).status,
      403,
    );
    assert.equal(
      (
        await callHttp("POST", "/v1/operations/b46/keys", {
          token: TOKENS.auditorReadOnly,
          purpose: "compliance_audit",
          body: {},
        })
      ).status,
      403,
    );
    const noStepUpRes = await callHttp("POST", "/v1/operations/b46/keys", {
      token: TOKENS.adminNoStepUp,
      body: {},
    });
    assert.equal(noStepUpRes.status, 403);
    assert.equal(noStepUpRes.json.error.details?.reasonCode, "STEP_UP_REQUIRED");

    const policyRes = await callHttp("GET", "/v1/operations/b46/policy", {
      token: TOKENS.auditorReadOnly,
      purpose: "compliance_audit",
    });
    assert.equal(policyRes.status, 200);
    assert.equal(policyRes.headers.get("cache-control"), "private, no-store, must-revalidate");
    assert.match(policyRes.headers.get("x-robots-tag") ?? "", /noindex/);
    assert.equal(policyRes.json.data.backupDomains.length, 6);
    assert.equal(policyRes.json.data.incidentCategories.length, 6);
    assert.equal(policyRes.json.data.emergencySwitchKinds.length, 5);
    assert.equal(policyRes.json.data.maxSensitiveMediaBackupRetentionDays, 35);

    // -------------------------------------------------------------------------
    // 3. B46-R01 + Constraint 1: Keyring, 6-Domain Catalog & Sensitive Retention Cap
    // -------------------------------------------------------------------------
    const key1 = await callHttp("POST", "/v1/operations/b46/keys", {
      idem: "idem_pg_b46_key_01",
      body: {
        keyId: "pg_b46_key_primary_v1",
        caseTicketId: "PG-B46-101",
        reason: "Provision primary AES-256-GCM backup key",
      },
    });
    assert.equal(key1.status, 201);
    assert.equal(key1.json.data.keyState, "active");
    assert.equal("keyMaterialHex" in key1.json.data, false);

    const key1Replay = await callHttp("POST", "/v1/operations/b46/keys", {
      idem: "idem_pg_b46_key_01",
      body: {
        keyId: "pg_b46_key_primary_v1",
        caseTicketId: "PG-B46-101",
        reason: "Provision primary AES-256-GCM backup key",
      },
    });
    assert.equal(key1Replay.status, 200);
    assert.equal(key1Replay.headers.get("x-idempotency-replayed"), "true");

    // Constraint 1: Reject >35d sensitive photo retention & non-isolated backup zone
    const badRetentionCat = await callHttp("POST", "/v1/operations/b46/catalogs", {
      idem: "idem_pg_b46_cat_over35",
      body: {
        catalogId: "b46_catalog_default_v1",
        domains: buildValidCatalogDomains("pg_b46_key_primary_v1").map((d) =>
          d.domain === "object_manifest"
            ? { ...d, retentionDays: 45, sensitiveMediaMaxRetentionDays: 45 }
            : d,
        ),
        caseTicketId: "PG-B46-102",
        reason: "Attempt 45-day sensitive photo backup retention",
      },
    });
    assert.equal(badRetentionCat.status, 422);
    assert.equal(
      badRetentionCat.json.error.details?.reasonCode,
      "SENSITIVE_MEDIA_INDEFINITE_BACKUP_FORBIDDEN",
    );

    const badZoneCat = await callHttp("POST", "/v1/operations/b46/catalogs", {
      idem: "idem_pg_b46_cat_samezone",
      body: {
        catalogId: "b46_catalog_default_v1",
        domains: buildValidCatalogDomains("pg_b46_key_primary_v1").map((d) =>
          d.domain === "ledger"
            ? { ...d, backupIsolationZone: d.primaryStorageZone }
            : d,
        ),
        caseTicketId: "PG-B46-103",
        reason: "Attempt same-zone non-isolated backup",
      },
    });
    assert.equal(badZoneCat.status, 422);
    assert.equal(
      badZoneCat.json.error.details?.reasonCode,
      "BACKUP_ISOLATION_ZONE_COLLISION",
    );

    const goodCat = await callHttp("POST", "/v1/operations/b46/catalogs", {
      idem: "idem_pg_b46_cat_ok",
      body: {
        catalogId: "b46_catalog_default_v1",
        domains: buildValidCatalogDomains("pg_b46_key_primary_v1"),
        caseTicketId: "PG-B46-104",
        reason: "Approve compliant 14-day sensitive media backup catalog",
      },
    });
    assert.equal(goodCat.status, 201);
    assert.equal(
      goodCat.json.data.domains.object_manifest.sensitiveMediaMaxRetentionDays,
      14,
    );

    // -------------------------------------------------------------------------
    // 4. B46-R02 + B46-R04 + Constraint 3 + Negative Cases 1 & 2:
    //    Encrypted Snapshot, Tombstone Auto-Replay, Resurrection Quarantine & Key Loss
    // -------------------------------------------------------------------------
    const svcSeeder = {
      actorId: "svc-b46-pg-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*"],
      purpose: "product_operation",
      requestId: "req-b46-pg-seed",
      stepUp: true,
    };

    await runtime.createRecord(svcSeeder, {
      collection: "media.intake-results",
      id: "pg_asset_keep_1",
      processingPurpose: "product_operation",
      ownerActorId: "pg_user_keep_1",
      participantIds: [],
      data: { malwareState: "clean", sha256: "1".repeat(64), participantIds: ["pg_part_keep_1"] },
      idempotencyKey: "pg_seed_intake_1",
    });
    await runtime.createRecord(svcSeeder, {
      collection: "media.intake-results",
      id: "pg_asset_b05_erased",
      processingPurpose: "product_operation",
      ownerActorId: "pg_user_keep_1",
      participantIds: [],
      data: { malwareState: "clean", sha256: "2".repeat(64), participantIds: ["pg_part_keep_1"] },
      idempotencyKey: "pg_seed_intake_2",
    });
    await runtime.postLedgerTransaction(
      { ...svcSeeder, purpose: "finance_operations" },
      {
        transactionId: "pg_tx_b46_balanced_1",
        sourceType: "order_payment",
        sourceId: "pg_ord_1",
        description: "Balanced order settlement in PG17",
        idempotencyKey: "pg_seed_ledger_1",
        lines: [
          { accountCode: "cash_clearing", direction: "debit", amountMinor: 12800, currency: "CNY" },
          { accountCode: "deferred_revenue", direction: "credit", amountMinor: 12800, currency: "CNY" },
        ],
      },
    );

    // Reject raw base64 photo bytes inside backup snapshot payload
    const rawPhotoSnapRej = await callHttp("POST", "/v1/operations/b46/snapshots", {
      idem: "idem_pg_b46_snap_rawphoto_rej",
      body: {
        reason: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAUA",
        caseTicketId: "PG-B46-105",
      },
    });
    assert.equal(rawPhotoSnapRej.status, 422);

    const snap1 = await callHttp("POST", "/v1/operations/b46/snapshots", {
      idem: "idem_pg_b46_snap_1",
      body: {
        snapshotId: "pg_snap_pre_erasure_1",
        users: [
          { userId: "pg_user_keep_1", participantIds: ["pg_part_keep_1"], status: "active" },
          { userId: "pg_user_erased_2", participantIds: ["pg_part_erased_2"], status: "active" },
        ],
        shares: [
          {
            shareId: "pg_shr_erased_2",
            sourceBatch: "B10",
            ownerActorId: "pg_user_erased_2",
            participantIds: ["pg_part_erased_2"],
            assetIds: [],
            providerId: "vendor_cdn_leak_pg",
            status: "active",
          },
        ],
        caseTicketId: "PG-B46-106",
        reason: "Pre-erasure encrypted backup snapshot",
      },
    });
    assert.equal(snap1.status, 201);
    assert.equal(snap1.json.data.containsSensitiveMedia, true);
    assert.equal(snap1.json.data.status, "retained_encrypted");
    assert.equal("ciphertextBase64" in snap1.json.data, false);

    // Confirm raw PG17 record holds AES-256-GCM ciphertext and zero plaintext user IDs!
    const rawPgSnap = await runtime.getRecord(
      svcSeeder,
      B46_SNAPSHOTS_COLLECTION,
      "pg_snap_pre_erasure_1",
    );
    assert.equal(typeof rawPgSnap.data.ciphertextBase64, "string");
    assert.equal(JSON.stringify(rawPgSnap.data).includes("pg_user_erased_2"), false);

    // Register post-snapshot deletion tombstone + B05 media deletion receipt
    currentMs += 60_000;
    const tsUser = await callHttp("POST", "/v1/operations/b46/tombstones", {
      idem: "idem_pg_b46_ts_user2",
      body: {
        tombstoneId: "pg_ts_user_erased_2",
        subjectKind: "user",
        targetUserIds: ["pg_user_erased_2"],
        targetParticipantIds: ["pg_part_erased_2"],
        requiredVendorIds: ["vendor_cdn_leak_pg"],
        caseTicketId: "PG-DSR-201",
        reason: "Customer requested full account erasure after backup snapshot",
      },
    });
    assert.equal(tsUser.status, 201);

    await runtime.createRecord(svcSeeder, {
      collection: "media.deletion-receipts",
      id: "pg_asset_b05_erased",
      processingPurpose: "product_operation",
      ownerActorId: "pg_user_keep_1",
      participantIds: [],
      data: { assetId: "pg_asset_b05_erased", purgedAt: clock().toISOString() },
      idempotencyKey: "pg_seed_b05_del_1",
    });

    // Constraint 3: Block production_live or live messaging/charging on restore drill
    const prodDrillRej = await callHttp("POST", "/v1/operations/b46/restore-drills", {
      idem: "idem_pg_b46_drill_prod_rej",
      body: {
        snapshotId: "pg_snap_pre_erasure_1",
        drillEnvironment: "production_live",
        caseTicketId: "PG-B46-107",
        reason: "Unsafe prod restore drill attempt",
      },
    });
    assert.equal(prodDrillRej.status, 422);
    assert.equal(
      prodDrillRej.json.error.details?.reasonCode,
      "DRILL_PRODUCTION_SIDE_EFFECT_FORBIDDEN",
    );

    const liveChargeDrillRej = await callHttp("POST", "/v1/operations/b46/restore-drills", {
      idem: "idem_pg_b46_drill_charge_rej",
      body: {
        snapshotId: "pg_snap_pre_erasure_1",
        livePaymentCaptureEnabled: true,
        caseTicketId: "PG-B46-108",
        reason: "Unsafe payment capture restore drill attempt",
      },
    });
    assert.equal(liveChargeDrillRej.status, 422);

    // Negative Case 2: Deleted user reappears after restore -> 409 quarantine!
    const resurrectRej = await callHttp("POST", "/v1/operations/b46/restore-drills", {
      idem: "idem_pg_b46_drill_resurrect_rej",
      body: {
        snapshotId: "pg_snap_pre_erasure_1",
        skipTombstoneReplayForFaultTest: true,
        caseTicketId: "PG-B46-109",
        reason: "Resurrection detector fault probe",
      },
    });
    assert.equal(resurrectRej.status, 409);
    assert.equal(
      resurrectRej.json.error.details?.reasonCode,
      "DELETED_ENTITY_RESURRECTION_DETECTED",
    );

    // Clean-Room Restore Drill succeeds with auto-tombstone replay & 5-way consistency!
    const drillOk = await callHttp("POST", "/v1/operations/b46/restore-drills", {
      idem: "idem_pg_b46_drill_ok",
      body: {
        drillId: "pg_drill_cleanroom_01",
        snapshotId: "pg_snap_pre_erasure_1",
        drillEnvironment: "clean_room_sandbox",
        observedRestoreDurationSeconds: 75,
        caseTicketId: "PG-B46-110",
        reason: "Scheduled clean-room 5-way consistency restore drill",
      },
    });
    assert.equal(drillOk.status, 201);
    assert.equal(drillOk.json.data.status, "passed");
    assert.equal(drillOk.json.data.tombstoneReplay.scrubbedUsersCount, 1);
    assert.equal(drillOk.json.data.tombstoneReplay.scrubbedObjectsCount, 1);
    assert.equal(drillOk.json.data.tombstoneReplay.scrubbedSharesCount, 1);
    assert.equal(drillOk.json.data.fiveWayConsistency.databaseConsistent, true);
    assert.equal(drillOk.json.data.fiveWayConsistency.objectManifestConsistent, true);
    assert.equal(drillOk.json.data.fiveWayConsistency.eventsAndWorkflowsConsistent, true);
    assert.equal(drillOk.json.data.fiveWayConsistency.ledgerBalanced, true);
    assert.equal(drillOk.json.data.fiveWayConsistency.permissionsAndConsentsConsistent, true);

    // Negative Case 1: Backup encryption key lost/shredded -> restore drill fails closed with 503!
    const shredKey1 = await callHttp(
      "POST",
      "/v1/operations/b46/keys/pg_b46_key_primary_v1/shred",
      {
        idem: "idem_pg_b46_key_shred_1",
        body: {
          markAssociatedSnapshotsCryptoShredded: false,
          caseTicketId: "PG-B46-111",
          reason: "Simulate backup encryption key loss drill",
        },
      },
    );
    assert.equal(shredKey1.status, 200);
    assert.equal(shredKey1.json.data.keyState, "lost_or_destroyed");

    const drillAfterKeyLoss = await callHttp("POST", "/v1/operations/b46/restore-drills", {
      idem: "idem_pg_b46_drill_keylost",
      body: {
        drillId: "pg_drill_after_key_loss",
        snapshotId: "pg_snap_pre_erasure_1",
        caseTicketId: "PG-B46-112",
        reason: "Verify fail-closed 503 when backup encryption key is lost",
      },
    });
    assert.equal(drillAfterKeyLoss.status, 503);
    assert.equal(
      drillAfterKeyLoss.json.error.details?.reasonCode,
      "BACKUP_ENCRYPTION_KEY_UNAVAILABLE",
    );

    // -------------------------------------------------------------------------
    // 5. B46-R03 + Constraint 2 + Negative Case 3:
    //    All 6 Incident Categories, Vendor-Leak Batch Share Revocation & Forensic Legal-Hold Rules
    // -------------------------------------------------------------------------
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "pg_b10_share_leak_1",
        processingPurpose: "sharing",
        ownerActorId: "pg_cust_1",
        participantIds: [],
        data: {
          shareId: "pg_b10_share_leak_1",
          ownerActorId: "pg_cust_1",
          participantIds: ["pg_cust_1"],
          sourceAssetId: "pg_asset_del_9",
          exportId: "pg_b10_exp_1",
          workId: "pg_work_1",
          shortCode: "pg_sc_1",
          providerId: "vendor_cdn_leak_pg",
          status: "active",
        },
        idempotencyKey: "pg_seed_b10_shr",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "pg_b10_exp_1",
        processingPurpose: "sharing",
        ownerActorId: "pg_cust_1",
        participantIds: [],
        data: {
          exportId: "pg_b10_exp_1",
          ownerActorId: "pg_cust_1",
          participantIds: ["pg_cust_1"],
          sourceAssetId: "pg_asset_del_9",
          providerId: "vendor_cdn_leak_pg",
          status: "active",
        },
        idempotencyKey: "pg_seed_b10_exp",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "child_safeguarding" },
      {
        collection: B21_SHARES_COLLECTION,
        id: "pg_b21_share_leak_1",
        processingPurpose: "child_safeguarding",
        ownerActorId: "pg_guard_1",
        participantIds: [],
        data: {
          shareId: "pg_b21_share_leak_1",
          guardianActorId: "pg_guard_1",
          minorParticipantId: "pg_minor_1",
          providerId: "vendor_cdn_leak_pg",
          status: "active",
        },
        idempotencyKey: "pg_seed_b21_shr",
      },
    );
    await runtime.createRecord(svcSeeder, {
      collection: B28_DELIVERY_ASSETS_COLLECTION,
      id: "pg_b28_asset_leak_1",
      processingPurpose: "product_operation",
      ownerActorId: "pg_cust_1",
      participantIds: [],
      data: {
        assetId: "pg_b28_asset_leak_1",
        orderId: "pg_ord_1",
        participantIds: ["pg_cust_1"],
        providerId: "vendor_cdn_leak_pg",
        status: "active",
      },
      idempotencyKey: "pg_seed_b28_ast",
    });
    await runtime.createRecord(
      { ...svcSeeder, purpose: "compliance_audit" },
      {
        collection: B44_VENDORS_COLLECTION,
        id: "vendor_cdn_leak_pg",
        processingPurpose: "compliance_audit",
        ownerActorId: OPS_ADMIN_A,
        participantIds: [],
        data: {
          vendorId: "vendor_cdn_leak_pg",
          onboardingStatus: "approved_active",
        },
        idempotencyKey: "pg_seed_b44_vnd",
      },
    );

    // Open incidents across all 6 mandatory categories (privacy, security, payment, provider, content_abuse, mass_quality)
    for (const cat of B46_INCIDENT_CATEGORIES) {
      if (cat === "provider") continue;
      const catRes = await callHttp("POST", "/v1/operations/b46/incidents", {
        idem: `idem_pg_b46_inc_cat_${cat}`,
        body: {
          incidentId: `pg_inc_cat_${cat}`,
          category: cat,
          severity: "sev2_medium",
          title: `Operational ${cat} drill`,
          summary: `Verify B46-R03 workflow coverage for ${cat}`,
          caseTicketId: `PG-INC-${cat.toUpperCase()}`,
        },
      });
      assert.equal(catRes.status, 201);
      assert.equal(catRes.json.data.category, cat);
    }

    const leakInc = await callHttp("POST", "/v1/operations/b46/incidents", {
      idem: "idem_pg_b46_inc_leak",
      body: {
        incidentId: "pg_inc_vendor_leak_01",
        category: "provider",
        severity: "sev0_critical",
        title: "Vendor CDN signed link leak",
        summary: "Subprocessor vendor_cdn_leak_pg edge cache token leak requiring batch share revocation",
        affectedProviderId: "vendor_cdn_leak_pg",
        customerNotificationRequired: true,
        caseTicketId: "PG-SEC-901",
      },
    });
    assert.equal(leakInc.status, 201);

    const containLeak = await callHttp(
      "POST",
      "/v1/operations/b46/incidents/pg_inc_vendor_leak_01/transitions",
      {
        idem: "idem_pg_b46_inc_contain",
        body: {
          targetState: "contained",
          containmentActions: ["Revoked CDN signing key", "Batch-revoked all vendor shares"],
          revokeAffectedShares: true,
        },
      },
    );
    assert.equal(containLeak.status, 200);
    assert.equal(containLeak.json.data.batchRevocationSummary.totalRevokedCount, 4);

    // Confirm B10 share + invalidation receipt, B21 share, B28 delivery asset, and B44 vendor status in PG17!
    const pgB10ShareAfter = await runtime.getRecord(
      { ...svcSeeder, purpose: "sharing" },
      B10_SHARES_COLLECTION,
      "pg_b10_share_leak_1",
    );
    assert.equal(pgB10ShareAfter.data.status, "revoked");
    const pgB10Rcpt = await runtime.getRecord(
      svcSeeder,
      B10_INVALIDATION_RECEIPTS_COLLECTION,
      pgB10ShareAfter.data.latestInvalidationReceiptId,
    );
    assert.equal(pgB10Rcpt.data.embedFrameDisabled, true);
    const pgB21After = await runtime.getRecord(
      { ...svcSeeder, purpose: "child_safeguarding" },
      B21_SHARES_COLLECTION,
      "pg_b21_share_leak_1",
    );
    assert.equal(pgB21After.data.status, "revoked");
    const pgB28After = await runtime.getRecord(
      svcSeeder,
      B28_DELIVERY_ASSETS_COLLECTION,
      "pg_b28_asset_leak_1",
    );
    assert.equal(pgB28After.data.status, "revoked_consent");
    const pgB44VendorAfter = await runtime.getRecord(
      { ...svcSeeder, purpose: "compliance_audit" },
      B44_VENDORS_COLLECTION,
      "vendor_cdn_leak_pg",
    );
    assert.equal(pgB44VendorAfter.data.onboardingStatus, "suspended_incident");

    // Constraint 2: Reject wildcard '*' forensic access & indefinite hold
    const holdExpIso = new Date(currentMs + 10 * 86_400_000).toISOString();
    const destroyIso = new Date(currentMs + 3 * 86_400_000).toISOString();
    const badWildcardForensic = await callHttp(
      "POST",
      "/v1/operations/b46/incidents/pg_inc_vendor_leak_01/forensics",
      {
        idem: "idem_pg_b46_for_wildcard_rej",
        body: {
          legalHoldId: "LH-PG-901",
          legalHoldAuthority: "Privacy Counsel",
          legalHoldExpiresAtIso: holdExpIso,
          destroyAtIso: destroyIso,
          allowedActorIds: ["*"],
          evidenceSummary: { logDigest: "3".repeat(64) },
          caseTicketId: "PG-SEC-901",
          reason: "Attempt wildcard forensic access",
        },
      },
    );
    assert.equal(badWildcardForensic.status, 422);
    assert.equal(
      badWildcardForensic.json.error.details?.reasonCode,
      "FORENSIC_BROAD_ACCESS_FORBIDDEN",
    );

    const forensicOk = await callHttp(
      "POST",
      "/v1/operations/b46/incidents/pg_inc_vendor_leak_01/forensics",
      {
        idem: "idem_pg_b46_for_ok",
        body: {
          forensicCopyId: "pg_for_leak_01",
          legalHoldId: "LH-PG-901",
          legalHoldAuthority: "Chief Legal & Privacy Counsel",
          legalHoldExpiresAtIso: holdExpIso,
          destroyAtIso: destroyIso,
          allowedActorIds: [OPS_ADMIN_A, PRIVACY_OFFICER_B],
          evidenceSummary: { edgePopDigestSha256: "3".repeat(64), impactedPops: 2 },
          caseTicketId: "PG-SEC-901",
          reason: "Capture sanitized edge access log digest under legal hold",
        },
      },
    );
    assert.equal(forensicOk.status, 201);

    // Outsider platform_admin and auditor are denied forensic access (403 FORENSIC_LEAST_PRIVILEGE_DENIED)!
    const outsiderReadRej = await callHttp(
      "GET",
      "/v1/operations/b46/forensics/pg_for_leak_01",
      { token: TOKENS.opsOutsiderAdmin },
    );
    assert.equal(outsiderReadRej.status, 403);
    assert.equal(
      outsiderReadRej.json.error.details?.reasonCode,
      "FORENSIC_LEAST_PRIVILEGE_DENIED",
    );

    const allowlistedReadOk = await callHttp(
      "GET",
      "/v1/operations/b46/forensics/pg_for_leak_01",
      { token: TOKENS.privacyOfficerB },
    );
    assert.equal(allowlistedReadOk.status, 200);

    // Finish incident workflow: notified -> postmortem_completed -> closed
    assert.equal(
      (
        await callHttp(
          "POST",
          "/v1/operations/b46/incidents/pg_inc_vendor_leak_01/transitions",
          {
            idem: "idem_pg_b46_inc_notify",
            body: {
              targetState: "notified",
              notificationChannels: ["in_app_banner", "security_email"],
            },
          },
        )
      ).status,
      200,
    );
    assert.equal(
      (
        await callHttp(
          "POST",
          "/v1/operations/b46/incidents/pg_inc_vendor_leak_01/transitions",
          {
            idem: "idem_pg_b46_inc_pm",
            body: {
              targetState: "postmortem_completed",
              postmortemSummary: "Subprocessor edge signing policy tightened with POP mTLS binding",
              rootCauseCode: "EDGE_CDN_TOKEN_SCOPE",
              preventativeActionItems: ["Enforce POP-bound mTLS", "Automated hourly token rotation"],
            },
          },
        )
      ).status,
      200,
    );
    const incClosed = await callHttp(
      "POST",
      "/v1/operations/b46/incidents/pg_inc_vendor_leak_01/transitions",
      {
        idem: "idem_pg_b46_inc_close",
        body: { targetState: "closed" },
      },
    );
    assert.equal(incClosed.status, 200);
    assert.equal(incClosed.json.data.incident.state, "closed");

    // -------------------------------------------------------------------------
    // 6. B46-R04: Vendor HMAC Deletion Receipts, Lifecycle Purge & Verification Report
    // -------------------------------------------------------------------------
    await callHttp("POST", "/v1/operations/b46/keys", {
      idem: "idem_pg_b46_key_02",
      body: {
        keyId: "pg_b46_key_v2",
        caseTicketId: "PG-B46-201",
        reason: "Provision rotated active key v2",
      },
    });
    await callHttp("POST", "/v1/operations/b46/catalogs", {
      idem: "idem_pg_b46_cat_v2",
      body: {
        catalogId: "b46_catalog_default_v1",
        domains: buildValidCatalogDomains("pg_b46_key_v2"),
        caseTicketId: "PG-B46-202",
        reason: "Rebind catalog to active key v2",
      },
    });
    const shortTtlSnap = await callHttp("POST", "/v1/operations/b46/snapshots", {
      idem: "idem_pg_b46_snap_short",
      body: {
        snapshotId: "pg_snap_2day_ttl",
        retentionDays: 2,
        objects: [
          {
            assetId: "pg_asset_del_9",
            ownerActorId: "pg_cust_1",
            participantIds: ["pg_cust_1"],
            classification: "sensitive_facial_media",
          },
        ],
        caseTicketId: "PG-B46-203",
        reason: "2-day sensitive snapshot for purge proof",
      },
    });
    assert.equal(shortTtlSnap.status, 201);

    currentMs += 10_000;
    const tsAsset9 = await callHttp("POST", "/v1/operations/b46/tombstones", {
      idem: "idem_pg_b46_ts_asset9",
      body: {
        tombstoneId: "pg_ts_asset_del_9",
        subjectKind: "media_asset",
        targetAssetIds: ["pg_asset_del_9"],
        requiredVendorIds: ["vendor_cdn_leak_pg"],
        caseTicketId: "PG-DSR-209",
        reason: "Customer deleted photo pg_asset_del_9",
      },
    });
    assert.equal(tsAsset9.status, 201);

    const verRep1 = await callHttp(
      "GET",
      "/v1/operations/b46/tombstones/pg_ts_asset_del_9/verification-report",
    );
    assert.equal(verRep1.status, 200);
    assert.equal(verRep1.json.data.overallStatus, "pending_vendor_receipts");

    const vendorSecretHex = "55".repeat(32);
    const vSecRes = await callHttp("POST", "/v1/operations/b46/vendors/secrets", {
      idem: "idem_pg_b46_vsec_1",
      body: {
        vendorId: "vendor_cdn_leak_pg",
        signingSecretHex: vendorSecretHex,
        caseTicketId: "PG-B46-204",
        reason: "Provision vendor HMAC secret",
      },
    });
    assert.equal(vSecRes.status, 201);
    assert.equal("signingSecretHex" in vSecRes.json.data, false);

    // Forged vendor HMAC signature is rejected with 403!
    const vendorOccurredAt = new Date(currentMs + 1_000).toISOString();
    const forgedRcpt = await callHttp(
      "POST",
      "/v1/operations/b46/tombstones/pg_ts_asset_del_9/vendor-receipts",
      {
        idem: "idem_pg_b46_vrcpt_forged",
        body: {
          vendorId: "vendor_cdn_leak_pg",
          deletedAssetIds: ["pg_asset_del_9"],
          purgedObjectCount: 2,
          vendorOccurredAt,
          signatureHmacSha256: "f".repeat(64),
        },
      },
    );
    assert.equal(forgedRcpt.status, 403);
    assert.equal(
      forgedRcpt.json.error.details?.reasonCode,
      "INVALID_VENDOR_DELETION_RECEIPT_SIGNATURE",
    );

    const validHmac = computeB46VendorReceiptSignatureHmac({
      vendorSigningSecretHex: vendorSecretHex,
      tenantId: tenantA,
      tombstoneId: "pg_ts_asset_del_9",
      vendorId: "vendor_cdn_leak_pg",
      deletedAssetIds: ["pg_asset_del_9"],
      deletedParticipantIds: [],
      purgedObjectCount: 2,
      vendorOccurredAt,
    });
    const validRcpt = await callHttp(
      "POST",
      "/v1/operations/b46/tombstones/pg_ts_asset_del_9/vendor-receipts",
      {
        idem: "idem_pg_b46_vrcpt_valid",
        body: {
          vendorId: "vendor_cdn_leak_pg",
          deletedAssetIds: ["pg_asset_del_9"],
          purgedObjectCount: 2,
          vendorOccurredAt,
          signatureHmacSha256: validHmac,
        },
      },
    );
    assert.equal(validRcpt.status, 201);

    // Advance +15 days so both pre-tombstone snapshots (14d and 2d) AND forensic legal hold (10d) expire!
    // First test day 4: 2-day snapshot expires while 10-day forensic legal hold protects pg_for_leak_01!
    currentMs += 4 * 86_400_000;
    const purgeDay4 = await callHttp("POST", "/v1/operations/b46/lifecycle/purge-expired", {
      idem: "idem_pg_b46_purge_d4",
      body: { caseTicketId: "PG-B46-205", reason: "Lifecycle purge day 4" },
    });
    assert.equal(purgeDay4.status, 200);
    assert.equal(purgeDay4.json.data.destroyedSnapshotsCount, 1);
    assert.equal(purgeDay4.json.data.destroyedForensicCopiesCount, 0);
    assert.equal(purgeDay4.json.data.skippedActiveLegalHoldForensicCount, 1);

    // Advance +11 more days (total +15 days): 14-day snapshot AND 10-day forensic legal hold both expire and purge!
    currentMs += 11 * 86_400_000;
    const purgeDay15 = await callHttp("POST", "/v1/operations/b46/lifecycle/purge-expired", {
      idem: "idem_pg_b46_purge_d15",
      body: { caseTicketId: "PG-B46-206", reason: "Lifecycle purge day 15" },
    });
    assert.equal(purgeDay15.status, 200);
    assert.equal(purgeDay15.json.data.destroyedSnapshotsCount, 1);
    assert.equal(purgeDay15.json.data.destroyedForensicCopiesCount, 1);

    const verRepFull = await callHttp(
      "GET",
      "/v1/operations/b46/tombstones/pg_ts_asset_del_9/verification-report",
    );
    assert.equal(verRepFull.status, 200);
    assert.equal(verRepFull.json.data.overallStatus, "fully_verified");
    assert.equal(verRepFull.json.data.expiredSensitiveBackupsPurged, true);

    const destroyedForensicGet = await callHttp(
      "GET",
      "/v1/operations/b46/forensics/pg_for_leak_01",
      { token: TOKENS.privacyOfficerB },
    );
    assert.equal(destroyedForensicGet.status, 410);

    // -------------------------------------------------------------------------
    // 7. B46-R05: Five Two-Person SoD Emergency Switches
    // -------------------------------------------------------------------------
    // Finance operator cannot propose dr_failover (only payment_protection)
    const finDrForbidden = await callHttp(
      "POST",
      "/v1/operations/b46/switches/proposals",
      {
        token: TOKENS.financeOperator,
        purpose: "finance_operations",
        idem: "idem_pg_b46_sw_fin_forbid",
        body: {
          switchKind: "dr_failover",
          targetActive: true,
          targetRegionOrCluster: "dr-tokyo-b",
          caseTicketId: "PG-SW-00",
          reason: "Unauthorized finance failover attempt",
        },
      },
    );
    assert.equal(finDrForbidden.status, 403);

    const switchSpecs = [
      { switchKind: "dr_failover", targetRegionOrCluster: "dr-standby-osaka-b" },
      { switchKind: "read_only_mode" },
      { switchKind: "provider_disable", targetProviderId: "vendor_cdn_leak_pg" },
      { switchKind: "global_share_revocation" },
      { switchKind: "payment_protection" },
    ];

    for (let i = 0; i < switchSpecs.length; i += 1) {
      const spec = switchSpecs[i];
      const propRes = await callHttp("POST", "/v1/operations/b46/switches/proposals", {
        token:
          spec.switchKind === "payment_protection"
            ? TOKENS.financeOperator
            : TOKENS.opsAdminA,
        idem: `idem_pg_b46_sw_prop_${i + 1}`,
        body: {
          proposalId: `pg_sw_prop_${i + 1}`,
          ...spec,
          targetActive: true,
          executionMode: "drill",
          caseTicketId: `PG-SW-${i + 1}`,
          reason: `Quarterly two-person drill for ${spec.switchKind}`,
        },
      });
      assert.equal(propRes.status, 201);

      if (i === 0) {
        // Self-approval by proposer MUST fail with 403 TWO_PERSON_SOD_VIOLATION!
        const selfAppRej = await callHttp(
          "POST",
          `/v1/operations/b46/switches/proposals/pg_sw_prop_1/approve`,
          {
            token: TOKENS.opsAdminA,
            idem: "idem_pg_b46_sw_self_rej",
            body: { approvalNote: "Self approval attempt" },
          },
        );
        assert.equal(selfAppRej.status, 403);
        assert.equal(
          selfAppRej.json.error.details?.reasonCode,
          "TWO_PERSON_SOD_VIOLATION",
        );
      }

      const appRes = await callHttp(
        "POST",
        `/v1/operations/b46/switches/proposals/pg_sw_prop_${i + 1}/approve`,
        {
          token: TOKENS.privacyOfficerB,
          idem: `idem_pg_b46_sw_app_${i + 1}`,
          body: { approvalNote: `Second operator verified ${spec.switchKind}` },
        },
      );
      assert.equal(appRes.status, 200);
      assert.equal(appRes.json.data.proposal.status, "executed");
    }

    const switchesState = await callHttp("GET", "/v1/operations/b46/switches");
    assert.equal(switchesState.status, 200);
    assert.equal(switchesState.json.data.drFailover.active, true);
    assert.equal(switchesState.json.data.readOnlyMode.active, true);
    assert.deepEqual(switchesState.json.data.disabledProviders, ["vendor_cdn_leak_pg"]);
    assert.equal(switchesState.json.data.globalShareRevocation.active, true);
    assert.equal(switchesState.json.data.paymentProtection.active, true);

    // -------------------------------------------------------------------------
    // 8. Cross-Tenant PG17 RLS Isolation, Collection/Outbox Fencing,
    //    Legacy POST /v1/capabilities/B46, Audit Chain & Pool Restart Durability
    // -------------------------------------------------------------------------
    const tenantBIncGet = await callHttp(
      "GET",
      "/v1/operations/b46/incidents/pg_inc_vendor_leak_01",
      { token: TOKENS.tenantBAdmin },
    );
    assert.equal(tenantBIncGet.status, 404);

    const tenantBSnaps = await callHttp("GET", "/v1/operations/b46/snapshots", {
      token: TOKENS.tenantBAdmin,
    });
    assert.equal(tenantBSnaps.status, 200);
    assert.equal(tenantBSnaps.json.data.snapshots.length, 0);

    // Collection & Outbox Fencing via /v1/commands & /v1/queries
    for (const fencedCol of [
      "recovery.b46-backup-keyring",
      "recovery.b46-vendor-secrets",
      "recovery.b46-forensic-copies",
      "operations.recovery-drills",
    ]) {
      const cmdRej = await callHttp("POST", "/v1/commands", {
        idem: `idem_pg_b46_fence_${fencedCol}`,
        body: {
          command: "record.create",
          input: {
            collection: fencedCol,
            id: "forged_rec",
            processingPurpose: "product_operation",
            data: {},
          },
        },
      });
      assert.equal(cmdRej.status, 403, `${fencedCol} must reject /v1/commands write`);
    }

    const qryRej = await callHttp("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "recovery.b46-backup-keyring" },
      },
    });
    assert.equal(qryRej.status, 403);

    const outboxRes = await callHttp("POST", "/v1/queries", {
      body: { query: "outbox.list", input: { limit: 200 } },
    });
    assert.equal(outboxRes.status, 200);
    assert.equal(
      outboxRes.json.data.some((ev) =>
        String(ev.aggregateType).startsWith("recovery.b46-"),
      ),
      false,
    );

    // Legacy POST /v1/capabilities/B46 compatibility with Ed25519 external evidence
    const recoveryArtifactSha256 = sha256Of("b46-legacy-recovery-drill-artifact-v1");
    const legacyEvId = `ev_b46_legacy_${randomUUID().slice(0, 8)}`;
    const legacyInput = {
      drillId: "leg_b46_drill_01",
      recoveryState: "passed",
      deletionReplayState: "verified",
      integrityChecks: [
        "database_consistent",
        "object_manifest_consistent",
        "workflows_consistent",
        "ledger_balanced",
        "consents_consistent",
      ],
      externalEvidenceIds: [legacyEvId],
      secondApproverId: PRIVACY_OFFICER_B,
      recoveryProviderId: "dr-auditor-01",
      providerEnvironment: "sandbox",
      recoveryArtifactSha256,
    };
    const parsedLegacy = registry.get("B46").parseInput({
      actor: {
        actorId: OPS_ADMIN_A,
        tenantId: tenantA,
        identityKind: "platform_operations",
        roles: ["platform_admin"],
        permissions: [b46LegacyPerm],
        purpose: "product_operation",
        requestId: "req-parse-b46",
        stepUp: true,
      },
      idempotencyKey: "idem_pg_legacy_b46_01",
      input: legacyInput,
    });
    await runtime.registerExternalEvidence(svcSeeder, {
      evidence: signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: legacyEvId,
          tenantId: tenantA,
          issuer: trustedRecoveryAuditorKey.issuer,
          provider: trustedRecoveryAuditorKey.provider,
          environment: "sandbox",
          scope: String(parsedLegacy.evidenceScope),
          artifactSha256: recoveryArtifactSha256,
          issuedAt: clock().toISOString(),
          expiresAt: futureExp,
          nonce: `nonce_b46_leg_${legacyEvId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedRecoveryAuditorKey.keyId,
        },
        privatePem,
      ),
      idempotencyKey: `reg_${legacyEvId}`,
    });

    const legacyB46Res = await callHttp("POST", "/v1/capabilities/B46", {
      idem: "idem_pg_legacy_b46_01",
      body: legacyInput,
    });
    assert.equal(legacyB46Res.status, 200);
    assert.equal(legacyB46Res.json.data.batchId, "B46");
    assert.equal(legacyB46Res.json.data.recordId, "leg_b46_drill_01");

    const auditVerify = await runtime.verifyAuditChain(svcSeeder);
    assert.equal(auditVerify.valid, true);

    // Close HTTP server & PG17 pool, reconnect fresh PG17 pool, and verify durable state survives!
    await closeServer(server);
    await runtime.close();
    runtime = await connectRuntime("ltm-b46-pg17-restarted");
    ({ server, baseUrl } = await startHttpServer(runtime));

    const drillsAfterRestart = await callHttp("GET", "/v1/operations/b46/restore-drills");
    assert.equal(drillsAfterRestart.status, 200);
    assert.equal(drillsAfterRestart.json.data.drills.length, 1);
    assert.equal(drillsAfterRestart.json.data.drills[0].drillId, "pg_drill_cleanroom_01");
    assert.equal(drillsAfterRestart.json.data.drills[0].status, "passed");

    const switchesAfterRestart = await callHttp("GET", "/v1/operations/b46/switches");
    assert.equal(switchesAfterRestart.status, 200);
    assert.equal(switchesAfterRestart.json.data.drFailover.activeCluster, "dr-standby-osaka-b");
    assert.equal(switchesAfterRestart.json.data.paymentProtection.active, true);
  },
);
