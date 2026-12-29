import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  PostgresLifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  B10_STATUTORY_SERVICE_PROVIDER_ID,
  B10_STATUTORY_SERVICE_PROVIDER_NAME,
  buildB10ExportArtifactBundle,
  evaluateB10ExportEntitlement,
} from "../dist/b10-export-share-engine.js";
import {
  B10_EXPORTS_COLLECTION,
  B10_TENANT_SECRETS_COLLECTION,
} from "../dist/b10-export-share-service.js";
import {
  generateB17SigningKeyPair,
  mintB17UnguessableTraceId,
  signB17ProvenanceManifest,
} from "../dist/b17-safety-provenance-engine.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
  B17_SIGNING_KEYS_COLLECTION,
} from "../dist/b17-safety-provenance-service.js";
import {
  B21_ESCALATIONS_COLLECTION,
  B21_REDTEAM_RUNS_COLLECTION,
} from "../dist/b21-child-safeguards-service.js";
import {
  B23_CLASSIFIER_HEALTH_COLLECTION,
  B23_CRISIS_ESCALATIONS_COLLECTION,
  B23_KEYRING_COLLECTION,
  B23_SESSIONS_COLLECTION,
} from "../dist/b23-future-self-dialogue-service.js";
import {
  B44_MANDATORY_POLICY_DOCUMENTS,
  B44_MANDATORY_THREAT_DOMAINS,
  B44_REQUIRED_DSR_RIGHTS,
  B44_REQUIRED_SECURITY_SCANS,
} from "../dist/b44-privacy-security-compliance-engine.js";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const TOKENS = {
  privacyOfficerA: "b44-pg-privacy-officer-a-000001",
  privacyOfficerB: "b44-pg-privacy-officer-b-000002",
  counselAdmin: "b44-pg-licensed-counsel-0000003",
  noStepUpOfficer: "b44-pg-nostepup-officer-0000004",
  readOnlyAuditor: "b44-pg-readonly-auditor-0000005",
  consumerUser: "b44-pg-consumer-user-0000000006",
  anonGuest: "b44-pg-anonymous-guest-00000007",
  tenantBOfficer: "b44-pg-tenant-b-officer-0000008",
};

function sha256Of(value) {
  const str = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(str, "utf8").digest("hex");
}

test(
  "B44 PostgreSQL 17 FORCE RLS + Live HTTP E2E: B44-R01..R05, Constraints 1..3, Negative Cases 1..3 (Vendor ToS Drift Allowing Training, 100k Facial Storage Threshold Crossing, Lost Implicit AI Watermark in Export Chain), Live B04/B10/B17/B21/B23 Coupling, Legacy /v1/capabilities/B44, and Pool Restart Durability",
  async (t) => {
    assert.ok(
      connectionString,
      "LTM_TEST_POSTGRES_URL is required for B44 PostgreSQL 17 HTTP verification",
    );

    let currentMs = Date.parse("2026-12-29T12:00:00.000Z");
    const clock = () => new Date(currentMs);
    const futureExp = "2027-06-29T12:00:00.000Z";

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const publicPem = publicKey.export({ format: "pem", type: "spki" }).toString();
    const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();

    const trustedIdentityKey = {
      keyId: `b44-pg17-id-key-${randomUUID().slice(0, 8)}`,
      issuer: "identity-verifier",
      provider: "identity-registry",
      algorithm: "Ed25519",
      publicKeyPem: publicPem,
      allowedScopes: ["identity.*"],
      allowedEnvironments: ["sandbox"],
    };
    const trustedSecurityAuditorKey = {
      keyId: `b44-pg17-secaud-key-${randomUUID().slice(0, 8)}`,
      issuer: "security-auditor-authority",
      provider: "security-auditor:sec-auditor-01",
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
        trustedEvidenceKeys: [trustedIdentityKey, trustedSecurityAuditorKey],
        evidencePolicy: "development",
        evidenceEnvironment: "sandbox",
        maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
        clock: { now: clock },
      });

    let runtime = await connectRuntime("ltm-b44-pg17-primary");
    const registry = createCapabilityRegistry();
    const b44LegacyPerm = registry.get("B44").permission;

    const tenantA = `tenant-b44-a-${randomUUID().slice(0, 12)}`;
    const tenantB = `tenant-b44-b-${randomUUID().slice(0, 12)}`;

    const PO_ALICE_ID = "b44-pg-po-alice";
    const PO_BOB_ID = "b44-pg-po-bob";
    const COUNSEL_ID = "b44-pg-counsel-li";
    const CONSUMER_ID = "b44-pg-consumer-1";

    const buildAuthenticator = () =>
      new StaticTokenAuthenticator([
        {
          token: TOKENS.privacyOfficerA,
          actorId: PO_ALICE_ID,
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["privacy_officer", "platform_admin"],
          guardianVerified: false,
          permissions: [
            "record:create",
            "record:read",
            "record:update",
            "record:delete",
            "audit:read",
            "audit:append",
            "outbox:read",
            b44LegacyPerm,
          ],
          allowedPurposes: [
            "compliance_audit",
            "privacy_rights",
            "privacy_compliance",
            "safety_moderation",
            "product_operation",
          ],
          stepUp: true,
        },
        {
          token: TOKENS.privacyOfficerB,
          actorId: PO_BOB_ID,
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["privacy_officer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "record:update", "audit:read", "audit:append"],
          allowedPurposes: ["compliance_audit", "privacy_rights", "privacy_compliance"],
          stepUp: true,
        },
        {
          token: TOKENS.counselAdmin,
          actorId: COUNSEL_ID,
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["platform_admin"],
          guardianVerified: false,
          permissions: ["*"],
          allowedPurposes: ["compliance_audit", "privacy_compliance", "product_operation"],
          stepUp: true,
        },
        {
          token: TOKENS.noStepUpOfficer,
          actorId: "b44-pg-po-nostepup",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["privacy_officer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "record:update", "audit:append"],
          allowedPurposes: ["compliance_audit"],
          stepUp: false,
        },
        {
          token: TOKENS.readOnlyAuditor,
          actorId: "b44-pg-auditor-1",
          tenantId: tenantA,
          identityKind: "platform_operations",
          roles: ["auditor"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "audit:read", "outbox:read"],
          allowedPurposes: ["compliance_audit"],
          stepUp: true,
        },
        {
          token: TOKENS.consumerUser,
          actorId: CONSUMER_ID,
          tenantId: tenantA,
          identityKind: "consumer",
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "consent:grant", "consent:grant:self"],
          allowedPurposes: ["compliance_audit", "age_transformation"],
          stepUp: true,
        },
        {
          token: TOKENS.anonGuest,
          actorId: "b44-pg-guest-1",
          tenantId: tenantA,
          identityKind: "anonymous_guest",
          roles: ["consumer"],
          guardianVerified: false,
          permissions: ["record:read"],
          allowedPurposes: ["compliance_audit"],
        },
        {
          token: TOKENS.tenantBOfficer,
          actorId: "b44-pg-tenant-b-po",
          tenantId: tenantB,
          identityKind: "platform_operations",
          roles: ["privacy_officer"],
          guardianVerified: false,
          permissions: ["record:create", "record:read", "record:update", "audit:append"],
          allowedPurposes: ["compliance_audit"],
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

    async function callAuth(
      method,
      path,
      {
        token = TOKENS.privacyOfficerA,
        purpose = "compliance_audit",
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
    // 0. Verify PostgreSQL 17 FORCE ROW LEVEL SECURITY on core tables
    // -------------------------------------------------------------------------
    const pgPool = new pg.Pool({ connectionString, max: 2 });
    t.after(async () => {
      await pgPool.end().catch(() => {});
    });
    const rlsRes = await pgPool.query(
      `SELECT relname, relrowsecurity, relforcerowsecurity
       FROM pg_class
       WHERE relname IN ('records', 'consents', 'outbox_events')`,
    );
    assert.ok(rlsRes.rows.length >= 1);
    for (const row of rlsRes.rows) {
      assert.equal(row.relrowsecurity, true, `${row.relname} must enable RLS`);
      assert.equal(row.relforcerowsecurity, true, `${row.relname} must enable FORCE RLS`);
    }

    // -------------------------------------------------------------------------
    // 1. Auth, Anonymous Guest Block, Spoofed Header Block, Consumer Block,
    //    Read-Only Auditor Fence, Step-Up Requirement & Collection Fencing
    // -------------------------------------------------------------------------
    assert.equal((await callAuth("GET", "/v1/compliance/b44/policy", { token: TOKENS.anonGuest })).status, 403);
    assert.equal(
      (
        await callAuth("GET", "/v1/compliance/b44/policy", {
          extraHeaders: { "x-actor-id": "spoofed-root" },
        })
      ).status,
      403,
    );
    assert.equal((await callAuth("GET", "/v1/compliance/b44/policy", { token: TOKENS.consumerUser })).status, 403);

    const audPolicyRes = await callAuth("GET", "/v1/compliance/b44/policy", {
      token: TOKENS.readOnlyAuditor,
    });
    assert.equal(audPolicyRes.status, 200);
    assert.equal(audPolicyRes.json.data.batchId, "B44");
    assert.equal(audPolicyRes.json.data.engineeringControlOnlyNotLegalAdvice, true);
    assert.match(audPolicyRes.headers.get("x-robots-tag") ?? "", /noindex/);

    const audWriteBlocked = await callAuth("POST", "/v1/compliance/b44/threat-models", {
      token: TOKENS.readOnlyAuditor,
      idem: "idem_pg_b44_aud_block_1",
      body: {
        modelId: "tm_aud_fail",
        coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
        status: "approved",
        unmitigatedCriticalCount: 0,
        unmitigatedHighCount: 0,
      },
    });
    assert.equal(audWriteBlocked.status, 403);

    const noStepUpBlocked = await callAuth("POST", "/v1/compliance/b44/threat-models", {
      token: TOKENS.noStepUpOfficer,
      idem: "idem_pg_b44_nostepup_1",
      body: {
        modelId: "tm_nostep_fail",
        coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
        status: "approved",
        unmitigatedCriticalCount: 0,
        unmitigatedHighCount: 0,
      },
    });
    assert.equal(noStepUpBlocked.status, 403);

    // P2-1: Pre-auth route/query/idempotency oracle elimination — unauthorized / no-step-up callers get 403 even on unknown B44 subpaths!
    assert.equal(
      (await callAuth("POST", "/v1/compliance/b44/nonexistent-oracle-probe", { token: TOKENS.consumerUser }))
        .status,
      403,
    );
    assert.equal(
      (
        await callAuth("POST", "/v1/compliance/b44/nonexistent-oracle-probe", {
          token: TOKENS.noStepUpOfficer,
        })
      ).status,
      403,
    );

    const cmdFence = await callAuth("POST", "/v1/commands", {
      idem: "idem_pg_b44_cmd_fence",
      body: {
        command: "record.create",
        input: {
          collection: "compliance.b44-release-decisions",
          processingPurpose: "compliance_audit",
          data: { forged: true },
        },
      },
    });
    assert.equal(cmdFence.status, 403);

    // P1-4: Legacy security.baselines / operations.recovery-drills / release.promotions collections are also fenced from generic /v1/commands mutation!
    for (const legacyProtectedCol of [
      "security.baselines",
      "operations.recovery-drills",
      "release.promotions",
    ]) {
      const legFence = await callAuth("POST", "/v1/commands", {
        idem: `idem_pg_fence_${legacyProtectedCol}`,
        body: {
          command: "record.create",
          input: {
            collection: legacyProtectedCol,
            processingPurpose: "compliance_audit",
            data: { forged: true },
          },
        },
      });
      assert.equal(legFence.status, 403, `${legacyProtectedCol} must reject direct /v1/commands write`);
    }

    const qryFence = await callAuth("POST", "/v1/queries", {
      body: {
        query: "record.list",
        input: { collection: "compliance.b44-release-decisions" },
      },
    });
    assert.equal(qryFence.status, 403);

    // -------------------------------------------------------------------------
    // 2. B44-R01 + Constraint 3: RoPA, Store Separation, Separate Sensitive Consent
    //    & Ban on Retaining Re-Identifiable Hashed/De-Identified Facial Embeddings
    // -------------------------------------------------------------------------
    const badHashedRopa = await callAuth("POST", "/v1/compliance/b44/ropa", {
      idem: "idem_pg_b44_ropa_hashed_fail",
      body: {
        activityId: "ropa_hashed_face_violation",
        name: "违规保留哈希人脸向量",
        processingPurpose: "age_transformation",
        legalBasis: "separate_sensitive_consent",
        dataClassification: "sensitive_personal_biometric",
        targetStore: "ephemeral_embeddings_store",
        involvesFacialData: true,
        involvesMinorData: false,
        separateSensitiveConsentEnforced: true,
        guardianVerificationEnforced: false,
        dataCategories: ["facial_embedding_vector"],
        retentionDays: 1,
        postPurposeFacialFeatureRetentionMode: "hashed_facial_embedding_retained",
        encryptionInTransitTls13: true,
        encryptionAtRestKms: true,
        supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
        maxDsrFulfillmentDays: 7,
      },
    });
    assert.equal(badHashedRopa.status, 422);
    assert.equal(
      badHashedRopa.json.error.details.reasonCode,
      "REIDENTIFIABLE_FACIAL_FEATURE_RETENTION_FORBIDDEN",
    );

    const badFalseFlagRopa = await callAuth("POST", "/v1/compliance/b44/ropa", {
      idem: "idem_pg_b44_ropa_false_flag_fail",
      body: {
        activityId: "ropa_false_flag_biometric_evasion",
        name: "伪造involvesFacialData=false保留生物特征",
        processingPurpose: "age_transformation",
        legalBasis: "separate_sensitive_consent",
        dataClassification: "sensitive_personal_biometric",
        targetStore: "ephemeral_embeddings_store",
        involvesFacialData: false,
        involvesMinorData: false,
        separateSensitiveConsentEnforced: true,
        guardianVerificationEnforced: false,
        dataCategories: ["facial_embedding_vector"],
        retentionDays: 180,
        postPurposeFacialFeatureRetentionMode: "not_applicable",
        retentionJustificationNote: "Salted hash of facial embedding kept for analytics",
        encryptionInTransitTls13: true,
        encryptionAtRestKms: true,
        supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
        maxDsrFulfillmentDays: 7,
      },
    });
    assert.equal(badFalseFlagRopa.status, 422);

    const goodRopaRes = await callAuth("POST", "/v1/compliance/b44/ropa", {
      idem: "idem_pg_b44_ropa_ok_1",
      body: {
        activityId: "ropa_ephemeral_face_purge",
        name: "瞬时人脸特征提取与任务后加密销毁",
        processingPurpose: "age_transformation",
        legalBasis: "separate_sensitive_consent",
        dataClassification: "sensitive_personal_biometric",
        targetStore: "ephemeral_embeddings_store",
        involvesFacialData: true,
        involvesMinorData: false,
        separateSensitiveConsentEnforced: true,
        guardianVerificationEnforced: false,
        dataCategories: ["facial_embedding_vector"],
        retentionDays: 1,
        postPurposeFacialFeatureRetentionMode: "immediate_cryptographic_purge",
        encryptionInTransitTls13: true,
        encryptionAtRestKms: true,
        supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
        maxDsrFulfillmentDays: 7,
      },
    });
    assert.equal(goodRopaRes.status, 201);

    const ropaReplay = await callAuth("POST", "/v1/compliance/b44/ropa", {
      idem: "idem_pg_b44_ropa_ok_1",
      body: {
        activityId: "ropa_ephemeral_face_purge",
        name: "瞬时人脸特征提取与任务后加密销毁",
        processingPurpose: "age_transformation",
        legalBasis: "separate_sensitive_consent",
        dataClassification: "sensitive_personal_biometric",
        targetStore: "ephemeral_embeddings_store",
        involvesFacialData: true,
        involvesMinorData: false,
        separateSensitiveConsentEnforced: true,
        guardianVerificationEnforced: false,
        dataCategories: ["facial_embedding_vector"],
        retentionDays: 1,
        postPurposeFacialFeatureRetentionMode: "immediate_cryptographic_purge",
        encryptionInTransitTls13: true,
        encryptionAtRestKms: true,
        supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
        maxDsrFulfillmentDays: 7,
      },
    });
    assert.equal(ropaReplay.status, 200);
    assert.equal(ropaReplay.headers.get("x-idempotency-replayed"), "true");

    // -------------------------------------------------------------------------
    // 3. Seed Live B04 Facial Participant & Consent + B10 Active Export
    // -------------------------------------------------------------------------
    const svcSeeder = {
      actorId: "svc-b44-pg-seeder",
      tenantId: tenantA,
      identityKind: "service_account",
      roles: ["service_account", "platform_admin"],
      guardianVerified: true,
      permissions: ["*"],
      purpose: "age_transformation",
      requestId: "req-b44-seed",
      stepUp: true,
    };
    const pMut = {
      operation: "participant.register",
      tenantId: tenantA,
      participantId: "p_pg_b44_face_01",
      ownerActorId: CONSUMER_ID,
      minorStatus: "adult",
      expiresAt: futureExp,
      expectedVersion: null,
    };
    const idEvId = `ev_b44pg_id_${randomUUID().slice(0, 8)}`;
    await runtime.registerExternalEvidence(svcSeeder, {
      evidence: signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: idEvId,
          tenantId: tenantA,
          issuer: trustedIdentityKey.issuer,
          provider: trustedIdentityKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(pMut),
          artifactSha256: sha256Of(pMut),
          issuedAt: clock().toISOString(),
          expiresAt: futureExp,
          nonce: `nonce_b44_pg_${idEvId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedIdentityKey.keyId,
        },
        privatePem,
      ),
      idempotencyKey: `reg_${idEvId}`,
    });
    await runtime.registerParticipant(
      { ...svcSeeder, operationId: `op-${idEvId}` },
      { ...pMut, evidenceId: idEvId, idempotencyKey: "reg_p_pg_b44_face_01" },
    );
    await runtime.grantConsent(
      {
        actorId: CONSUMER_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["consent:grant", "consent:grant:self"],
        purpose: "age_transformation",
        requestId: "req-c-b44-1",
      },
      {
        participantId: "p_pg_b44_face_01",
        grantorCapacity: "self",
        purpose: "age_transformation",
        scope: { resource: "privacy.subject:p_pg_b44_face_01", actions: ["process", "transform"] },
        policyVersion: "2026-12",
        evidenceHash: sha256Of("b44-face-consent-1"),
        expiresAt: futureExp,
        idempotencyKey: "c_p_pg_b44_face_01",
      },
    );

    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "exp_pg_b44_broken_wm",
        processingPurpose: "sharing",
        ownerActorId: CONSUMER_ID,
        participantIds: [],
        data: {
          exportId: "exp_pg_b44_broken_wm",
          workId: "wrk_pg_b44_01",
          status: "active",
        },
        idempotencyKey: "seed-b10-broken-exp",
      },
    );

    // Seed a real cryptographically signed B17 certificate + valid B10 export bundle in PG17!
    const pgB17Key = generateB17SigningKeyPair("b17_pg_sigkey_01");
    await runtime.createRecord(
      { ...svcSeeder, purpose: "safety_moderation" },
      {
        collection: B17_SIGNING_KEYS_COLLECTION,
        id: pgB17Key.keyId,
        processingPurpose: "safety_moderation",
        ownerActorId: null,
        participantIds: [],
        data: {
          keyId: pgB17Key.keyId,
          publicKeyPem: pgB17Key.publicKeyPem,
          status: "active",
          rotatedAt: clock().toISOString(),
        },
        idempotencyKey: "seed-pg-b17-sigkey-01",
      },
    );
    const pgTraceValid = mintB17UnguessableTraceId();
    const pgOutputSha = sha256Of("pg-valid-b17-output-01");
    const pgB17Manifest = signB17ProvenanceManifest({
      tenantId: tenantA,
      workId: "wrk_pg_crypto_valid_01",
      workKind: "timeline_image",
      traceId: pgTraceValid,
      sourceAssetId: "ast_pg_01",
      sourceSha256: sha256Of("ast_pg_01"),
      outputSha256: pgOutputSha,
      modelVersion: "seedream-v2",
      templateId: "tpl-classic",
      channel: "consumer_web",
      subjectClass: "private_consented_subject",
      memorialAiReconstruction: false,
      policyVersion: "ltm.b17-safety-policy.v1",
      issuedAt: clock().toISOString(),
      signingKey: pgB17Key,
    });
    await runtime.createRecord(
      { ...svcSeeder, purpose: "safety_moderation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "wrk_pg_crypto_valid_01",
        processingPurpose: "safety_moderation",
        ownerActorId: CONSUMER_ID,
        participantIds: [],
        data: {
          workId: "wrk_pg_crypto_valid_01",
          lifecycleStatus: "certified_active",
          provenanceManifest: pgB17Manifest,
        },
        idempotencyKey: "seed-pg-b17-cert-01",
      },
    );
    const pgWmSecretHex = sha256Of("pg-b10-wm-secret");
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_TENANT_SECRETS_COLLECTION,
        id: `b10-secrets:${tenantA}`,
        processingPurpose: "sharing",
        ownerActorId: null,
        participantIds: [],
        data: {
          tenantId: tenantA,
          watermarkSecretHex: pgWmSecretHex,
          tokenPepperHex: sha256Of("pg-pepper"),
          mediaSigningSecretHex: sha256Of("pg-media-sig"),
          createdAt: clock().toISOString(),
        },
        idempotencyKey: "seed-pg-b10-sec",
      },
    );
    const pgB10Entitlement = evaluateB10ExportEntitlement({
      verifiedPlanTier: "pro",
      format: "single_image",
      containerFormat: "png",
      resolution: "hd_1080p",
      consentExpiresAt: futureExp,
      nowIso: clock().toISOString(),
    });
    const pgValidB10Bundle = buildB10ExportArtifactBundle({
      tenantId: tenantA,
      tenantWatermarkSecret: pgWmSecretHex,
      exportId: "exp_pg_b10_crypto_valid",
      workId: "wrk_pg_crypto_valid_01",
      entitlement: pgB10Entitlement,
      visibleLabelText: pgB17Manifest.claims.visibleAiLabel,
      memorialAiReconstruction: false,
      serviceProviderId: B10_STATUTORY_SERVICE_PROVIDER_ID,
      serviceProviderName: B10_STATUTORY_SERVICE_PROVIDER_NAME,
      traceId: pgTraceValid,
      upstreamOutputSha256: pgOutputSha,
      b17Manifest: pgB17Manifest,
      b17PublicKeyPem: pgB17Key.publicKeyPem,
      exportedAtIso: clock().toISOString(),
    });
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "exp_pg_b10_crypto_valid",
        processingPurpose: "sharing",
        ownerActorId: CONSUMER_ID,
        participantIds: [],
        data: {
          exportId: "exp_pg_b10_crypto_valid",
          workId: "wrk_pg_crypto_valid_01",
          status: "active",
          bundle: pgValidB10Bundle,
        },
        idempotencyKey: "seed-pg-b10-crypto-valid",
      },
    );

    // -------------------------------------------------------------------------
    // 4. Negative Case 1: Vendor ToS Drift Allowing Model Training Trips Circuit Breaker!
    // -------------------------------------------------------------------------
    const dpaV1Hash = sha256Of("dpa-zero-training-v1");
    const driftedTrainingHash = sha256Of("tos-v2-allows-vendor-training");
    const vndCreate = await callAuth("POST", "/v1/compliance/b44/vendors", {
      idem: "idem_pg_b44_vnd_1",
      body: {
        vendorId: "vnd_pg_render_01",
        vendorName: "Cloud GPU Inference Provider",
        role: "model_inference_provider",
        handlesFacialOrMinorData: true,
        dpaSigned: true,
        subprocessorFlowDownBound: true,
        zeroDataRetentionContractSigned: true,
        allowsVendorModelTraining: false,
        allowsSecondaryBiometricUse: false,
        retainsCustomerMediaBeyondSession: false,
        maxEphemeralRetentionHours: 1,
        approvedTermsSha256: dpaV1Hash,
        observedTermsSha256: dpaV1Hash,
      },
    });
    assert.equal(vndCreate.status, 201);
    assert.equal((await callAuth("GET", "/v1/compliance/b44/vendors/vnd_pg_render_01/routing-check")).status, 200);

    const vndDrifted = await callAuth("POST", "/v1/compliance/b44/vendors", {
      idem: "idem_pg_b44_vnd_drift_2",
      body: {
        vendorId: "vnd_pg_render_01",
        vendorName: "Cloud GPU Inference Provider",
        role: "model_inference_provider",
        handlesFacialOrMinorData: true,
        dpaSigned: true,
        subprocessorFlowDownBound: true,
        zeroDataRetentionContractSigned: true,
        allowsVendorModelTraining: true,
        allowsSecondaryBiometricUse: false,
        retainsCustomerMediaBeyondSession: false,
        maxEphemeralRetentionHours: 1,
        approvedTermsSha256: dpaV1Hash,
        observedTermsSha256: driftedTrainingHash,
      },
    });
    assert.equal(vndDrifted.status, 201);
    assert.equal(vndDrifted.json.data.status, "circuit_tripped_blocked");
    const routeBlocked = await callAuth(
      "GET",
      "/v1/compliance/b44/vendors/vnd_pg_render_01/routing-check",
    );
    assert.equal(routeBlocked.status, 422);
    assert.equal(routeBlocked.json.error.details.reasonCode, "VENDOR_TERMS_ALLOW_MODEL_TRAINING");

    // Self-reset rejected (two-person control); independent officer PO_BOB_ID resets after DPA amendment!
    const dpaV2Hash = sha256Of("dpa-amendment-zero-training-v2");
    const selfResetFail = await callAuth(
      "POST",
      "/v1/compliance/b44/vendors/vnd_pg_render_01/reset-circuit",
      {
        idem: "idem_pg_b44_vnd_self_rst_fail",
        body: {
          remediatedApprovedTermsSha256: dpaV2Hash,
          remediatedObservedTermsSha256: dpaV2Hash,
          allowsVendorModelTraining: false,
          allowsSecondaryBiometricUse: false,
          retainsCustomerMediaBeyondSession: false,
          dpaAmendmentRef: "DPA-AMEND-2026-12",
        },
      },
    );
    assert.equal(selfResetFail.status, 403);

    const twoPersonResetOk = await callAuth(
      "POST",
      "/v1/compliance/b44/vendors/vnd_pg_render_01/reset-circuit",
      {
        token: TOKENS.privacyOfficerB,
        idem: "idem_pg_b44_vnd_2p_rst_ok",
        body: {
          remediatedApprovedTermsSha256: dpaV2Hash,
          remediatedObservedTermsSha256: dpaV2Hash,
          allowsVendorModelTraining: false,
          allowsSecondaryBiometricUse: false,
          retainsCustomerMediaBeyondSession: false,
          dpaAmendmentRef: "DPA-AMEND-2026-12",
        },
      },
    );
    assert.equal(twoPersonResetOk.status, 200);
    assert.equal(twoPersonResetOk.json.data.status, "approved_active");

    // -------------------------------------------------------------------------
    // 5. Negative Case 2 (100k Facial Threshold Crossing) & Negative Case 3
    //    (Implicit AI Watermark Lost in Export Chain) Block Release Gate Fail-Closed!
    // -------------------------------------------------------------------------
    await callAuth("POST", "/v1/compliance/b44/filings", {
      idem: "idem_pg_b44_fil_fpia",
      body: {
        filingId: "fil_pg_fpia",
        targetJurisdiction: "CN_MAINLAND",
        filingKind: "facial_pia",
        status: "approved_active",
        expiresAt: futureExp,
      },
    });
    await callAuth("POST", "/v1/compliance/b44/filings", {
      idem: "idem_pg_b44_fil_genai",
      body: {
        filingId: "fil_pg_genai",
        targetJurisdiction: "CN_MAINLAND",
        filingKind: "genai_service_filing",
        status: "filed_active",
        receiptOrFilingNumber: "CAC-GENAI-2026-SH-0102",
        publicDisclosurePublished: true,
        illustrativeNonPredictiveDisclosed: true,
        deepSynthesisSubjectAuthEnforced: true,
        deepSynthesisAbuseReportingActive: true,
        expiresAt: futureExp,
      },
    });

    const volSnap = await callAuth("POST", "/v1/compliance/b44/facial-volume-snapshots", {
      idem: "idem_pg_b44_fvol_108k",
      body: {
        snapshotId: "fvol_pg_108k",
        reportedDistinctFacialSubjects: 108_200,
        projectedAdditionalFacialSubjects: 5_000,
      },
    });
    assert.equal(volSnap.status, 201);
    assert.equal(volSnap.json.data.threshold100kReachedOrExceeded, true);
    assert.ok(volSnap.json.data.liveObservedDistinctFacialSubjects >= 1);

    const strippedProbe = await callAuth("POST", "/v1/compliance/b44/export-label-probes", {
      idem: "idem_pg_b44_prb_stripped",
      body: {
        probeId: "prb_pg_stripped_1",
        exportId: "exp_pg_b44_broken_wm",
        workId: "wrk_pg_b44_01",
        format: "short_video",
        visibleAiLabelPresent: true,
        visibleLabelBurnedIntoPixels: true,
        visibleAreaRatio: 0.03,
        visibleContrastRatio: 6.8,
        containerMetadataPresent: false,
        containerSignatureValid: false,
        implicitWatermarkPresent: false,
        implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
        survivingWatermarkBands: 2,
        requiredWatermarkQuorum: 5,
        recoveredTraceIdMatches: false,
      },
    });
    assert.equal(strippedProbe.status, 201);
    assert.equal(strippedProbe.json.data.quarantinedUpstreamB10Export, true);

    const quarantinedExp = await runtime.getRecord(
      { ...svcSeeder, purpose: "sharing" },
      B10_EXPORTS_COLLECTION,
      "exp_pg_b44_broken_wm",
    );
    assert.equal(quarantinedExp.data.status, "revoked");

    // Client-supplied legalConfirmation bypass flag rejected with 403!
    const bypassAttempt = await callAuth("POST", "/v1/compliance/b44/release-gate/evaluate", {
      idem: "idem_pg_b44_bypass_fail",
      body: {
        targetJurisdiction: "CN_MAINLAND",
        legalConfirmation: true,
      },
    });
    assert.equal(bypassAttempt.status, 403);
    assert.equal(
      bypassAttempt.json.error.details.reasonCode,
      "CLIENT_COMPLIANCE_ASSERTION_FORBIDDEN",
    );

    const gateBlocked = await callAuth("POST", "/v1/compliance/b44/release-gate/evaluate", {
      idem: "idem_pg_b44_gate_blocked_1",
      body: {
        decisionId: "rel_pg_blocked_01",
        targetJurisdiction: "CN_MAINLAND",
      },
    });
    assert.equal(gateBlocked.status, 201);
    assert.equal(gateBlocked.json.data.decision.passed, false);
    assert.equal(gateBlocked.json.data.decision.gateStatus, "blocked_fail_closed");
    assert.ok(
      gateBlocked.json.data.decision.blockingReasonCodes.includes(
        "FACIAL_100K_THRESHOLD_FILING_REQUIRED",
      ),
    );
    assert.ok(
      gateBlocked.json.data.decision.blockingReasonCodes.includes(
        "IMPLICIT_AI_WATERMARK_LOST_IN_EXPORT_CHAIN",
      ),
    );
    assert.ok(
      gateBlocked.json.data.decision.blockingReasonCodes.includes(
        "LEGAL_COUNSEL_CONFIRMATION_REQUIRED",
      ),
    );

    // -------------------------------------------------------------------------
    // 6. Recoverable Failure Path -> Complete All B44-R02..R05 Controls & Approve Gate!
    // -------------------------------------------------------------------------
    // P1-2: First insert an older pending filing with lexicographically LARGER id ("fil_zzz_old_100k"), then advance clock and insert newer active filing with SMALLER id ("fil_aaa_active_100k") -> descending timestamp sort must pick the newer active filing!
    await callAuth("POST", "/v1/compliance/b44/filings", {
      idem: "idem_pg_b44_fil_100k_old_pending",
      body: {
        filingId: "fil_zzz_old_100k",
        targetJurisdiction: "CN_MAINLAND",
        filingKind: "facial_100k_threshold_filing",
        status: "pending",
      },
    });
    currentMs += 1000;
    await callAuth("POST", "/v1/compliance/b44/filings", {
      idem: "idem_pg_b44_fil_100k_ok",
      body: {
        filingId: "fil_aaa_active_100k",
        targetJurisdiction: "CN_MAINLAND",
        filingKind: "facial_100k_threshold_filing",
        status: "filed_active",
        receiptOrFilingNumber: "CAC-FACE100K-2026-SH-0055",
        expiresAt: futureExp,
      },
    });
    await callAuth("POST", "/v1/compliance/b44/export-label-probes", {
      idem: "idem_pg_b44_prb_fixed_2",
      body: {
        probeId: "prb_pg_fixed_2",
        exportId: "exp_pg_b44_fixed_v2",
        workId: "wrk_pg_b44_01",
        format: "short_video",
        visibleAiLabelPresent: true,
        visibleLabelBurnedIntoPixels: true,
        visibleAreaRatio: 0.034,
        visibleContrastRatio: 7.4,
        containerMetadataPresent: true,
        containerSignatureValid: true,
        implicitWatermarkPresent: true,
        implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
        survivingWatermarkBands: 8,
        requiredWatermarkQuorum: 5,
        recoveredTraceIdMatches: true,
        supersedesFailedProbeId: "prb_pg_stripped_1",
      },
    });
    await callAuth("POST", "/v1/compliance/b44/threat-models", {
      idem: "idem_pg_b44_tm_ok",
      body: {
        modelId: "tm_pg_prod_1",
        coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
        status: "approved",
        unmitigatedCriticalCount: 0,
        unmitigatedHighCount: 0,
      },
    });
    await callAuth("POST", "/v1/compliance/b44/security-scans", {
      idem: "idem_pg_b44_scans_ok",
      body: {
        attestationId: "sbom_pg_01",
        scans: B44_REQUIRED_SECURITY_SCANS.map((scanClass) => ({
          scanClass,
          status: "passed",
          criticalFindings: 0,
          highFindings: 0,
          reportSha256: sha256Of(`pg-scan-${scanClass}`),
        })),
        sbomSha256: sha256Of("pg-cyclonedx-sbom-v1"),
        allDependenciesSignedOrPinned: true,
        untrustedTransitiveDependencyCount: 0,
      },
    });
    await callAuth("POST", "/v1/compliance/b44/key-rotations", {
      idem: "idem_pg_b44_keyrot_ok",
      body: {
        keyId: "key_pg_prov_1",
        keyPurpose: "provenance_signing",
        status: "active",
        maxRotationDays: 90,
      },
    });
    // Record & mitigate a high vulnerability to prove SLA lifecycle
    await callAuth("POST", "/v1/compliance/b44/vulnerabilities", {
      idem: "idem_pg_b44_vuln_mit",
      body: {
        vulnId: "CVE-2026-8801",
        severity: "high",
        detectedAt: "2026-12-28T00:00:00.000Z",
        status: "mitigated",
      },
    });
    await callAuth("POST", "/v1/compliance/b44/cross-border-transfers", {
      idem: "idem_pg_b44_xbt_local",
      body: {
        transferId: "xbt_pg_cn_local",
        sourceRegion: "CN_MAINLAND",
        destinationRegion: "CN_MAINLAND",
        involvesFacialData: true,
        involvesMinorData: true,
        legalMechanism: "localized_in_jurisdiction_no_export",
        transferPiaApproved: true,
        separateCrossBorderConsentEnforced: true,
        recipientDpaActive: true,
        filingExpiresAt: futureExp,
      },
    });
    await callAuth("POST", "/v1/compliance/b44/specialized-pias", {
      idem: "idem_pg_b44_pia_staff",
      body: {
        domain: "staff_access",
        piaApproved: true,
        stepUpRequiredForSensitiveOps: true,
        maxStaffLeaseMinutes: 30,
        rawCustomerMediaStaffAccessAllowed: false,
        staffDataModelTrainingAllowed: false,
        twoPersonControlForBulkAndDr: true,
      },
    });
    await callAuth("POST", "/v1/compliance/b44/specialized-pias", {
      idem: "idem_pg_b44_pia_minor",
      body: {
        domain: "minor_safeguards",
        piaApproved: true,
        strictPrivateByDefaultVerified: true,
        guardianVerificationEnforced: true,
      },
    });
    await callAuth("POST", "/v1/compliance/b44/specialized-pias", {
      idem: "idem_pg_b44_pia_dlg",
      body: {
        domain: "anthropomorphic_dialogue",
        piaApproved: true,
        continuousAiDisclosureEnforced: true,
        antiDependencyPacingEnforced: true,
        minorFreeformBlockedWithoutPilotApproval: true,
      },
    });
    // P0-4 Multi-party SoD over HTTP: PO_ALICE_ID (control author) cannot audit even with dummy submitterActorId; PO_BOB_ID (auditor) succeeds after advancing clock!
    const aliceSelfAuditBlocked = await callAuth("POST", "/v1/compliance/b44/pi-audits", {
      token: TOKENS.privacyOfficerA,
      idem: "idem_pg_b44_piaud_alice_blocked",
      body: {
        auditId: "piaud_pg_alice_blocked",
        cadence: "annual",
        coveredTriggers: ["100k_facial_threshold_crossed", "vendor_tos_drift_incident"],
        submitterActorId: "dummy-submitter-id",
        status: "passed",
        unresolvedNonConformities: 0,
      },
    });
    assert.equal(aliceSelfAuditBlocked.status, 403);

    currentMs += 2000;
    const bobAuditOk = await callAuth("POST", "/v1/compliance/b44/pi-audits", {
      token: TOKENS.privacyOfficerB,
      idem: "idem_pg_b44_piaud_annual",
      body: {
        auditId: "piaud_pg_2026",
        cadence: "annual",
        coveredTriggers: ["100k_facial_threshold_crossed", "vendor_tos_drift_incident"],
        submitterActorId: PO_ALICE_ID,
        status: "passed",
        unresolvedNonConformities: 0,
      },
    });
    assert.equal(bobAuditOk.status, 201);
    for (const kind of ["penetration_test", "adversarial_red_team"]) {
      await callAuth("POST", "/v1/compliance/b44/assessments", {
        idem: `idem_pg_b44_asmt_${kind}`,
        body: {
          assessmentId: `asmt_pg_${kind}`,
          kind,
          independentTester: true,
          status: "passed",
          openCriticalFindings: 0,
          openHighFindings: 0,
          reportSha256: sha256Of(`pg-${kind}`),
        },
      });
    }
    for (const docKind of B44_MANDATORY_POLICY_DOCUMENTS) {
      await callAuth("POST", "/v1/compliance/b44/policy-documents", {
        idem: `idem_pg_b44_pdoc_${docKind}`,
        body: {
          documentKind: docKind,
          versionTag: "2026.12",
          status: "published_active",
          requiresReconsentOnMaterialChange: true,
          contentSha256: sha256Of(`pg-doc-${docKind}`),
        },
      });
    }
    await callAuth("POST", "/v1/compliance/b44/staff-training", {
      idem: "idem_pg_b44_trn_ok",
      body: {
        campaignId: "trn_pg_2026_h2",
        privilegedStaffTotal: 16,
        privilegedStaffCompleted: 16,
        generalStaffTotal: 120,
        generalStaffCompleted: 119,
        overduePrivilegedStaffCount: 0,
      },
    });
    // P0-4 Multi-party SoD over HTTP: Neither PO_ALICE_ID nor PO_BOB_ID can attest licensed counsel confirmation!
    const bobLegalOverlapBlocked = await callAuth("POST", "/v1/compliance/b44/legal-confirmations", {
      token: TOKENS.privacyOfficerB,
      idem: "idem_pg_b44_lgl_bob_blocked",
      body: {
        confirmationId: "lgl_pg_bob_blocked",
        targetJurisdiction: "CN_MAINLAND",
        requesterActorId: PO_ALICE_ID,
        lawFirmOrCounselRef: "Overlap-Blocked",
        reviewedPolicyVersion: "ltm.b44.privacy-security-compliance.v1",
        coveredScopes: [
          "facial_biometric_processing",
          "minor_child_protection",
          "generative_ai_deep_synthesis",
          "cross_border_and_vendor_dpa",
        ],
        status: "confirmed_active",
        legalOpinionDigestSha256: sha256Of("pg-overlap"),
        expiresAt: futureExp,
      },
    });
    assert.equal(bobLegalOverlapBlocked.status, 403);

    const counselRes = await callAuth("POST", "/v1/compliance/b44/legal-confirmations", {
      token: TOKENS.counselAdmin,
      idem: "idem_pg_b44_lgl_ok",
      body: {
        confirmationId: "lgl_pg_cn_01",
        targetJurisdiction: "CN_MAINLAND",
        requesterActorId: PO_ALICE_ID,
        lawFirmOrCounselRef: "PRC-Licensed-Counsel-Opinion-2026-12",
        reviewedPolicyVersion: "ltm.b44.privacy-security-compliance.v1",
        coveredScopes: [
          "facial_biometric_processing",
          "minor_child_protection",
          "generative_ai_deep_synthesis",
          "cross_border_and_vendor_dpa",
        ],
        status: "confirmed_active",
        legalOpinionDigestSha256: sha256Of("pg-counsel-opinion-2026-12"),
        expiresAt: futureExp,
      },
    });
    assert.equal(counselRes.status, 201);
    assert.equal(counselRes.json.data.engineeringControlOnlyNotLegalAdvice, true);

    const gateApproved = await callAuth("POST", "/v1/compliance/b44/release-gate/evaluate", {
      idem: "idem_pg_b44_gate_approved_1",
      body: {
        decisionId: "rel_pg_approved_01",
        targetJurisdiction: "CN_MAINLAND",
      },
    });
    assert.equal(gateApproved.status, 201);
    assert.equal(gateApproved.json.data.decision.passed, true);
    assert.equal(gateApproved.json.data.decision.gateStatus, "approved");

    // Cross-tenant PG17 FORCE RLS check: Tenant B officer cannot read Tenant A's decision!
    const crossTenantGet = await callAuth(
      "GET",
      "/v1/compliance/b44/release-gate/decisions/rel_pg_approved_01",
      { token: TOKENS.tenantBOfficer },
    );
    assert.equal(crossTenantGet.status, 404);

    // Outbox fencing check: compliance.b44-* events are never leaked via generic outbox.list
    const outboxListRes = await callAuth("POST", "/v1/queries", {
      body: { query: "outbox.list", input: { limit: 100 } },
    });
    assert.equal(outboxListRes.status, 200);
    assert.equal(
      outboxListRes.json.data.some((ev) => String(ev.aggregateType).startsWith("compliance.b44-")),
      false,
    );

    // -------------------------------------------------------------------------
    // 7. Live Cross-Batch Regression Probes (P0-1 B04 overdue DSR, P0-2 canonical B21/B23 schemas, P0-3 repeat post-audit trigger, P0-5 tampered live B10 export non-shadowing, P1-1 B23 keyring compromise, & B17 circuit)
    // -------------------------------------------------------------------------
    currentMs += 5000;
    await callAuth("POST", "/v1/compliance/b44/vendors", {
      idem: "idem_pg_b44_vnd_repeat_drift_3",
      body: {
        vendorId: "vnd_pg_render_01",
        vendorName: "Cloud GPU Inference Provider",
        role: "model_inference_provider",
        handlesFacialOrMinorData: true,
        dpaSigned: true,
        subprocessorFlowDownBound: true,
        zeroDataRetentionContractSigned: true,
        allowsVendorModelTraining: true,
        allowsSecondaryBiometricUse: false,
        retainsCustomerMediaBeyondSession: false,
        maxEphemeralRetentionHours: 1,
        approvedTermsSha256: dpaV2Hash,
        observedTermsSha256: driftedTrainingHash,
      },
    });
    await runtime.submitRightsRequest(
      {
        actorId: CONSUMER_ID,
        tenantId: tenantA,
        identityKind: "consumer",
        roles: ["consumer"],
        guardianVerified: false,
        permissions: ["rights-request:create"],
        purpose: "privacy_rights",
        requestId: "req-pg-dsr-overdue",
      },
      {
        participantId: "p_pg_b44_face_01",
        requestType: "restrict_processing",
        requestedProcessingPurpose: "age_transformation",
        idempotencyKey: "pg_dsr_overdue_01",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "sharing" },
      {
        collection: B10_EXPORTS_COLLECTION,
        id: "exp_pg_b10_tampered_live",
        processingPurpose: "sharing",
        ownerActorId: CONSUMER_ID,
        participantIds: [],
        data: {
          exportId: "exp_pg_b10_tampered_live",
          workId: "wrk_pg_crypto_valid_01",
          status: "active",
          bundle: {
            ...pgValidB10Bundle,
            exportId: "exp_pg_b10_tampered_live",
            implicitWatermark: {
              ...pgValidB10Bundle.implicitWatermark,
              bands: Array.from({ length: 8 }, () => "f".repeat(64)),
            },
          },
        },
        idempotencyKey: "seed-pg-b10-tampered-live",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "child_safeguarding" },
      {
        collection: B21_REDTEAM_RUNS_COLLECTION,
        id: "rt_pg_b21_fail",
        processingPurpose: "child_safeguarding",
        ownerActorId: null,
        participantIds: [],
        data: {
          runId: "rt_pg_b21_fail",
          executedAt: clock().toISOString(),
          evaluation: { allPassed: false },
        },
        idempotencyKey: "seed-pg-b21-rt-fail",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "future_self" },
      {
        collection: B23_KEYRING_COLLECTION,
        id: "kr_pg_b23_comp",
        processingPurpose: "future_self",
        ownerActorId: null,
        participantIds: [],
        data: {
          keyId: "kr_pg_b23_comp",
          status: "compromised",
          rotatedAt: clock().toISOString(),
        },
        idempotencyKey: "seed-pg-b23-kr-comp",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "future_self" },
      {
        collection: B23_CRISIS_ESCALATIONS_COLLECTION,
        id: "cesc_pg_open_1",
        processingPurpose: "future_self",
        ownerActorId: null,
        participantIds: [],
        data: { escalationId: "cesc_pg_open_1", status: "open_human_review" },
        idempotencyKey: "seed-pg-b23-cesc",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "future_self" },
      {
        collection: B23_SESSIONS_COLLECTION,
        id: "sess_pg_minor_open_ended",
        processingPurpose: "future_self",
        ownerActorId: CONSUMER_ID,
        participantIds: [],
        data: {
          sessionId: "sess_pg_minor_open_ended",
          status: "active",
          subjectAgeBand: "teen_13_17",
          interactionFormat: "open_ended",
        },
        idempotencyKey: "seed-pg-b23-minor-sess",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "safety_moderation" },
      {
        collection: B17_RISK_CIRCUITS_COLLECTION,
        id: "model:pg_b17_test",
        processingPurpose: "safety_moderation",
        ownerActorId: null,
        participantIds: [],
        data: { circuitKey: "model:pg_b17_test", status: "open_tripped" },
        idempotencyKey: "seed-pg-b17-circuit",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "child_safeguarding" },
      {
        collection: B21_ESCALATIONS_COLLECTION,
        id: "esc_pg_open_1",
        processingPurpose: "child_safeguarding",
        ownerActorId: null,
        participantIds: [],
        data: { escalationId: "esc_pg_open_1", status: "open" },
        idempotencyKey: "seed-pg-b21-esc",
      },
    );
    await runtime.createRecord(
      { ...svcSeeder, purpose: "safety_moderation" },
      {
        collection: B23_CLASSIFIER_HEALTH_COLLECTION,
        id: "default",
        processingPurpose: "safety_moderation",
        ownerActorId: null,
        participantIds: [],
        data: {
          status: "healthy",
          lastHeartbeatAt: clock().toISOString(),
          maxHeartbeatAgeMs: 900_000,
        },
        idempotencyKey: "seed-pg-b23-stale-hb",
      },
    );

    currentMs += 26 * 3600_000;

    const liveBlocked = await callAuth("POST", "/v1/compliance/b44/release-gate/evaluate", {
      idem: "idem_pg_b44_live_crossbatch_block",
      body: {
        decisionId: "rel_pg_live_blocked_02",
        targetJurisdiction: "CN_MAINLAND",
      },
    });
    assert.equal(liveBlocked.status, 201);
    assert.equal(liveBlocked.json.data.decision.passed, false);
    for (const expectedCode of [
      "LIVE_B04_DSR_FULFILLMENT_SLA_OVERDUE",
      "IMPLICIT_AI_WATERMARK_LOST_IN_EXPORT_CHAIN",
      "COMPROMISED_CRYPTO_KEY_ACTIVE",
      "TRIGGERED_PI_COMPLIANCE_AUDIT_REQUIRED",
      "UPSTREAM_B17_RISK_CIRCUIT_OPEN",
      "MINOR_SAFEGUARDS_SPECIALIZED_ASSESSMENT_FAILED",
      "ANTHROPOMORPHIC_DIALOGUE_ASSESSMENT_FAILED",
    ]) {
      assert.ok(
        liveBlocked.json.data.decision.blockingReasonCodes.includes(expectedCode),
        `Expected ${expectedCode} in ${JSON.stringify(liveBlocked.json.data.decision.blockingReasonCodes)}`,
      );
    }
    const tamperedPgAfterEval = await runtime.getRecord(
      { ...svcSeeder, purpose: "sharing" },
      B10_EXPORTS_COLLECTION,
      "exp_pg_b10_tampered_live",
    );
    assert.equal(tamperedPgAfterEval.data.status, "revoked");

    // -------------------------------------------------------------------------
    // 8. Legacy POST /v1/capabilities/B44 Compatibility + Audit Chain + Pool Restart Durability
    // -------------------------------------------------------------------------
    const baselineArtifactSha256 = sha256Of("b44-legacy-security-baseline-artifact-v1");
    const legacyEvId = `ev_b44_legacy_${randomUUID().slice(0, 8)}`;
    const legacyInput = {
      baselineId: "bsl_legacy_b44_01",
      policyVersion: "2026-12",
      controlState: "passed",
      scans: [...B44_REQUIRED_SECURITY_SCANS],
      externalEvidenceIds: [legacyEvId],
      unresolvedCritical: 0,
      securityProviderId: "sec-auditor-01",
      providerEnvironment: "sandbox",
      baselineArtifactSha256,
      dataMap: { stores: 5, facialPia: "approved" },
    };
    const parsedLegacy = registry.get("B44").parseInput({
      actor: {
        actorId: PO_ALICE_ID,
        tenantId: tenantA,
        identityKind: "platform_operations",
        roles: ["privacy_officer", "platform_admin"],
        permissions: [b44LegacyPerm],
        purpose: "compliance_audit",
        requestId: "req-parse-b44",
        stepUp: true,
      },
      idempotencyKey: "idem_pg_legacy_b44_01",
      input: legacyInput,
    });
    await runtime.registerExternalEvidence(
      { ...svcSeeder, purpose: "compliance_audit" },
      {
        evidence: signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId: legacyEvId,
            tenantId: tenantA,
            issuer: trustedSecurityAuditorKey.issuer,
            provider: trustedSecurityAuditorKey.provider,
            environment: "sandbox",
            scope: String(parsedLegacy.evidenceScope),
            artifactSha256: baselineArtifactSha256,
            issuedAt: clock().toISOString(),
            expiresAt: futureExp,
            nonce: `nonce_b44_leg_${legacyEvId}`,
            replayPolicy: "single_use",
            algorithm: "Ed25519",
            keyId: trustedSecurityAuditorKey.keyId,
          },
          privatePem,
        ),
        idempotencyKey: `reg_${legacyEvId}`,
      },
    );

    const legacyRes = await callAuth("POST", "/v1/capabilities/B44", {
      idem: "idem_pg_legacy_b44_01",
      body: legacyInput,
    });
    assert.equal(legacyRes.status, 200);
    assert.equal(legacyRes.json.data.batchId, "B44");
    assert.equal(legacyRes.json.data.recordId, "bsl_legacy_b44_01");

    const auditVerify = await runtime.verifyAuditChain({
      ...svcSeeder,
      purpose: "compliance_audit",
    });
    assert.equal(auditVerify.valid, true);

    // Close HTTP server & PG17 pool, reconnect fresh PG17 pool, and verify durable state survives!
    await closeServer(server);
    await runtime.close();
    runtime = await connectRuntime("ltm-b44-pg17-restarted");
    ({ server, baseUrl } = await startHttpServer(runtime));

    const getAfterRestart = await callAuth(
      "GET",
      "/v1/compliance/b44/release-gate/decisions/rel_pg_approved_01",
    );
    assert.equal(getAfterRestart.status, 200);
    assert.equal(getAfterRestart.json.data.decision.passed, true);
    assert.equal(getAfterRestart.json.data.decision.gateStatus, "approved");
  },
);
