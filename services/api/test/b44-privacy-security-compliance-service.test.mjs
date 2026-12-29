import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  LifeTimeMachineRuntime,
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
import { B19_GRAPHS_COLLECTION } from "../dist/b19-family-graph-service.js";
import { B20_SCENES_COLLECTION } from "../dist/b20-multi-person-scenes-service.js";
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
  b44Sha256,
} from "../dist/b44-privacy-security-compliance-engine.js";
import { B44PrivacySecurityComplianceService } from "../dist/b44-privacy-security-compliance-service.js";

test("B44 durable compliance service: role/step-up/separation-of-duties guards, Negative Cases 1..3, live B04/B10/B17/B21/B23 coupling, and audit chain integrity", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b44-svc-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const publicPem = publicKey.export({ format: "pem", type: "spki" }).toString();
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedKey = {
    keyId: "b44-test-ev-key",
    algorithm: "Ed25519",
    publicKeyPem: publicPem,
    issuer: "identity-verifier",
    provider: "identity-registry",
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  let currentMs = Date.parse("2026-12-29T12:00:00.000Z");
  const clock = () => new Date(currentMs);

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b44.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
  });
  t.after(() => runtime.close());

  const b44 = new B44PrivacySecurityComplianceService(runtime, { now: clock });
  const tenantId = "tenant_b44_unit";

  const privacyOfficerA = {
    actorId: "po_alice",
    tenantId,
    identityKind: "platform_operations",
    roles: ["privacy_officer"],
    guardianVerified: false,
    permissions: ["record:create", "record:read", "record:update", "audit:append", "audit:read"],
    purpose: "compliance_audit",
    requestId: "req-po-a",
    stepUp: true,
    stepUpExpiresAt: "2026-12-29T12:14:00.000Z",
  };
  const privacyOfficerB = {
    ...privacyOfficerA,
    actorId: "po_bob_independent",
    requestId: "req-po-b",
  };
  const licensedCounselAttestor = {
    ...privacyOfficerA,
    actorId: "counsel_li_prc",
    roles: ["platform_admin"],
    permissions: ["*"],
    requestId: "req-counsel",
  };
  const readOnlyAuditor = {
    actorId: "aud_readonly",
    tenantId,
    identityKind: "platform_operations",
    roles: ["auditor"],
    guardianVerified: false,
    permissions: ["record:read", "audit:read"],
    purpose: "compliance_audit",
    requestId: "req-aud",
    stepUp: true,
  };
  const consumerActor = {
    actorId: "usr_consumer_1",
    tenantId,
    identityKind: "consumer",
    roles: ["consumer"],
    guardianVerified: false,
    permissions: ["record:read", "record:create"],
    purpose: "compliance_audit",
    requestId: "req-usr",
  };
  const noStepUpOfficer = {
    ...privacyOfficerA,
    stepUp: false,
  };

  // 1. Auth, read-only auditor fence, consumer block, and step-up enforcement
  await assert.rejects(
    () => b44.getPolicyAndDataMap(consumerActor),
    (err) => err.code === "AUTH_FORBIDDEN",
  );
  const policyView = await b44.getPolicyAndDataMap(readOnlyAuditor);
  assert.equal(policyView.batchId, "B44");
  assert.equal(policyView.engineeringControlOnlyNotLegalAdvice, true);

  await assert.rejects(
    () =>
      b44.upsertThreatModel(
        readOnlyAuditor,
        {
          modelId: "tm_1",
          coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
          status: "approved",
          unmitigatedCriticalCount: 0,
          unmitigatedHighCount: 0,
        },
        "idem_aud_block_01",
      ),
    (err) => err.code === "AUTH_FORBIDDEN",
  );
  await assert.rejects(
    () =>
      b44.upsertThreatModel(
        noStepUpOfficer,
        {
          modelId: "tm_1",
          coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
          status: "approved",
          unmitigatedCriticalCount: 0,
          unmitigatedHighCount: 0,
        },
        "idem_nostepup_01",
      ),
    (err) => err.code === "AUTH_FORBIDDEN",
  );

  // 2. B44-R01 + Constraint 3 + P0-6: Reject hashed/salted facial retention, involvesFacialData:false biometric evasion, & wrong store; accept cryptographic purge RoPA
  await assert.rejects(
    () =>
      b44.upsertRopaActivity(
        privacyOfficerA,
        {
          activityId: "ropa_bad_hashed_face",
          name: "违规保留哈希人脸特征",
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
        "idem_ropa_bad_01",
      ),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode === "REIDENTIFIABLE_FACIAL_FEATURE_RETENTION_FORBIDDEN",
  );

  await assert.rejects(
    () =>
      b44.upsertRopaActivity(
        privacyOfficerA,
        {
          activityId: "ropa_bad_false_flag_evasion",
          name: "伪造involvesFacialData=false绕过生物特征保留期限",
          processingPurpose: "age_transformation",
          legalBasis: "separate_sensitive_consent",
          dataClassification: "sensitive_personal_biometric",
          targetStore: "ephemeral_embeddings_store",
          involvesFacialData: false,
          involvesMinorData: false,
          separateSensitiveConsentEnforced: true,
          guardianVerificationEnforced: false,
          dataCategories: ["facial_embedding_vector"],
          retentionDays: 365,
          postPurposeFacialFeatureRetentionMode: "not_applicable",
          retentionJustificationNote: "Retaining salted hash of facial embedding for dedup",
          encryptionInTransitTls13: true,
          encryptionAtRestKms: true,
          supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
          maxDsrFulfillmentDays: 7,
        },
        "idem_ropa_bad_evasion_02",
      ),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.blockingReasonCodes?.includes(
        "FACIAL_DATA_FLAG_MISMATCH_MUST_DECLARE_INVOLVES_FACIAL",
      ) &&
      err.details?.blockingReasonCodes?.includes(
        "FACIAL_EMBEDDING_RETENTION_EXCEEDS_EPHEMERAL_WINDOW",
      ) &&
      err.details?.blockingReasonCodes?.includes(
        "REIDENTIFIABLE_FACIAL_FEATURE_RETENTION_FORBIDDEN",
      ),
  );

  await assert.rejects(
    () =>
      b44.upsertRopaActivity(
        privacyOfficerA,
        {
          activityId: "ropa_bad_facial_in_relational",
          name: "违规将人脸数据写入业务关系库",
          processingPurpose: "age_transformation",
          legalBasis: "separate_sensitive_consent",
          dataClassification: "sensitive_personal_biometric",
          targetStore: "business_relational_store",
          involvesFacialData: true,
          involvesMinorData: false,
          separateSensitiveConsentEnforced: true,
          guardianVerificationEnforced: false,
          dataCategories: ["facial_landmark"],
          retentionDays: 1,
          postPurposeFacialFeatureRetentionMode: "immediate_cryptographic_purge",
          encryptionInTransitTls13: true,
          encryptionAtRestKms: true,
          supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
          maxDsrFulfillmentDays: 7,
        },
        "idem_ropa_bad_store_03",
      ),
    (err) =>
      err.code === "PROCESSING_RESTRICTED" &&
      err.details?.reasonCode ===
        "FACIAL_MEDIA_OR_EMBEDDINGS_IN_BUSINESS_RELATIONAL_STORE_FORBIDDEN",
  );

  await b44.upsertRopaActivity(
    privacyOfficerA,
    {
      activityId: "ropa_good_face",
      name: "人像年龄变换与即时特征销毁",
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
    "idem_ropa_good_01",
  );

  // 3. Seed live B04 facial participant & consent so countLiveDistinctFacialSubjects > 0
  const svcSeeder = {
    actorId: "svc_b44_seeder",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-seed",
    stepUp: true,
  };
  const fut = "2027-06-29T12:00:00.000Z";
  const pMut = {
    operation: "participant.register",
    tenantId,
    participantId: "p_face_01",
    ownerActorId: "usr_consumer_1",
    minorStatus: "adult",
    expiresAt: fut,
    expectedVersion: null,
  };
  const evId = `ev_${randomUUID().slice(0, 8)}`;
  await runtime.registerExternalEvidence(svcSeeder, {
    evidence: signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId: evId,
        tenantId,
        issuer: trustedKey.issuer,
        provider: trustedKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(pMut),
        artifactSha256: b44Sha256(pMut),
        issuedAt: clock().toISOString(),
        expiresAt: fut,
        nonce: `nonce_b44_unit_${evId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedKey.keyId,
      },
      privatePem,
    ),
    idempotencyKey: `reg_${evId}`,
  });
  await runtime.registerParticipant(
    { ...svcSeeder, operationId: `op_${evId}` },
    { ...pMut, evidenceId: evId, idempotencyKey: "reg_p_face_01" },
  );
  await runtime.grantConsent(
    {
      actorId: "usr_consumer_1",
      tenantId,
      identityKind: "consumer",
      roles: ["consumer"],
      guardianVerified: false,
      permissions: ["consent:grant", "consent:grant:self"],
      purpose: "age_transformation",
      requestId: "req-c1",
    },
    {
      participantId: "p_face_01",
      grantorCapacity: "self",
      purpose: "age_transformation",
      scope: { resource: "privacy.subject:p_face_01", actions: ["process", "transform"] },
      policyVersion: "2026-12",
      evidenceHash: b44Sha256("c1"),
      expiresAt: fut,
      idempotencyKey: "c_p_face_01",
    },
  );

  // Seed live B19 graph + B20 scene participants to verify P1-3 multi-collection facial subject counting
  await runtime.createRecord(
    { ...svcSeeder, purpose: "family_scene" },
    {
      collection: B19_GRAPHS_COLLECTION,
      id: "fg_b44_unit_1",
      processingPurpose: "family_scene",
      ownerActorId: "usr_consumer_1",
      participantIds: [],
      data: {
        graphId: "fg_b44_unit_1",
        participants: [{ participantId: "p_face_01" }, { participantId: "p_face_b19_02" }],
      },
      idempotencyKey: "seed_b19_graph_1",
    },
  );
  await runtime.createRecord(
    { ...svcSeeder, purpose: "family_scene" },
    {
      collection: B20_SCENES_COLLECTION,
      id: "scn_b44_unit_1",
      processingPurpose: "family_scene",
      ownerActorId: "usr_consumer_1",
      participantIds: [],
      data: {
        sceneId: "scn_b44_unit_1",
        participantIds: ["p_face_01", "p_face_b20_03"],
      },
      idempotencyKey: "seed_b20_scene_1",
    },
  );

  // Seed a real cryptographically signed B17 certificate + B10 export bundle so live B10 export verification runs real Ed25519 + 8-band HMAC verification!
  const b17Key = generateB17SigningKeyPair("b17_unit_sigkey_01");
  await runtime.createRecord(
    { ...svcSeeder, purpose: "safety_moderation" },
    {
      collection: B17_SIGNING_KEYS_COLLECTION,
      id: b17Key.keyId,
      processingPurpose: "safety_moderation",
      ownerActorId: null,
      participantIds: [],
      data: {
        keyId: b17Key.keyId,
        publicKeyPem: b17Key.publicKeyPem,
        status: "active",
        rotatedAt: clock().toISOString(),
      },
      idempotencyKey: "seed_b17_sigkey_01",
    },
  );
  const b17TraceValid = mintB17UnguessableTraceId();
  const validOutputSha = b44Sha256("valid-b17-work-output-01");
  const validB17Manifest = signB17ProvenanceManifest({
    tenantId,
    workId: "wrk_crypto_valid_01",
    workKind: "timeline_image",
    traceId: b17TraceValid,
    sourceAssetId: "ast_unit_01",
    sourceSha256: b44Sha256("ast_unit_01"),
    outputSha256: validOutputSha,
    modelVersion: "seedream-v2",
    templateId: "tpl-classic",
    channel: "consumer_web",
    subjectClass: "private_consented_subject",
    memorialAiReconstruction: false,
    policyVersion: "ltm.b17-safety-policy.v1",
    issuedAt: clock().toISOString(),
    signingKey: b17Key,
  });
  await runtime.createRecord(
    { ...svcSeeder, purpose: "safety_moderation" },
    {
      collection: B17_CERTIFICATES_COLLECTION,
      id: "wrk_crypto_valid_01",
      processingPurpose: "safety_moderation",
      ownerActorId: "usr_consumer_1",
      participantIds: [],
      data: {
        workId: "wrk_crypto_valid_01",
        lifecycleStatus: "certified_active",
        provenanceManifest: validB17Manifest,
      },
      idempotencyKey: "seed_b17_cert_valid_01",
    },
  );
  const tenantWmSecretHex = b44Sha256("b10-unit-wm-secret");
  await runtime.createRecord(
    { ...svcSeeder, purpose: "sharing" },
    {
      collection: B10_TENANT_SECRETS_COLLECTION,
      id: `b10-secrets:${tenantId}`,
      processingPurpose: "sharing",
      ownerActorId: null,
      participantIds: [],
      data: {
        tenantId,
        watermarkSecretHex: tenantWmSecretHex,
        tokenPepperHex: b44Sha256("pepper"),
        mediaSigningSecretHex: b44Sha256("media-sig"),
        createdAt: clock().toISOString(),
      },
      idempotencyKey: "seed_b10_tenant_sec",
    },
  );
  const b10Entitlement = evaluateB10ExportEntitlement({
    verifiedPlanTier: "pro",
    format: "single_image",
    containerFormat: "png",
    resolution: "hd_1080p",
    consentExpiresAt: fut,
    nowIso: clock().toISOString(),
  });
  const validB10Bundle = buildB10ExportArtifactBundle({
    tenantId,
    tenantWatermarkSecret: tenantWmSecretHex,
    exportId: "exp_b10_crypto_valid",
    workId: "wrk_crypto_valid_01",
    entitlement: b10Entitlement,
    visibleLabelText: validB17Manifest.claims.visibleAiLabel,
    memorialAiReconstruction: false,
    serviceProviderId: B10_STATUTORY_SERVICE_PROVIDER_ID,
    serviceProviderName: B10_STATUTORY_SERVICE_PROVIDER_NAME,
    traceId: b17TraceValid,
    upstreamOutputSha256: validOutputSha,
    b17Manifest: validB17Manifest,
    b17PublicKeyPem: b17Key.publicKeyPem,
    exportedAtIso: clock().toISOString(),
  });
  await runtime.createRecord(
    { ...svcSeeder, purpose: "sharing" },
    {
      collection: B10_EXPORTS_COLLECTION,
      id: "exp_b10_crypto_valid",
      processingPurpose: "sharing",
      ownerActorId: "usr_consumer_1",
      participantIds: [],
      data: {
        exportId: "exp_b10_crypto_valid",
        workId: "wrk_crypto_valid_01",
        status: "active",
        bundle: validB10Bundle,
      },
      idempotencyKey: "seed_exp_b10_crypto_valid",
    },
  );

  // 4. Negative Case 1: Vendor ToS drift allowing training trips circuit breaker & blocks routing + self-reset!
  const goodTosHash = b44Sha256("dpa-zero-training-v1");
  const badTosHash = b44Sha256("tos-v2-allows-training");
  await b44.upsertVendorSubprocessor(
    privacyOfficerA,
    {
      vendorId: "vnd_cloud_gpu",
      vendorName: "GPU Render Subprocessor",
      role: "model_inference_provider",
      handlesFacialOrMinorData: true,
      dpaSigned: true,
      subprocessorFlowDownBound: true,
      zeroDataRetentionContractSigned: true,
      allowsVendorModelTraining: false,
      allowsSecondaryBiometricUse: false,
      retainsCustomerMediaBeyondSession: false,
      maxEphemeralRetentionHours: 1,
      approvedTermsSha256: goodTosHash,
      observedTermsSha256: goodTosHash,
    },
    "idem_vnd_good_01",
  );
  const routeOk = await b44.assertVendorRoutingAllowed(privacyOfficerA, "vnd_cloud_gpu");
  assert.equal(routeOk.trafficAllowed, true);

  const tripped = await b44.upsertVendorSubprocessor(
    privacyOfficerA,
    {
      vendorId: "vnd_cloud_gpu",
      vendorName: "GPU Render Subprocessor",
      role: "model_inference_provider",
      handlesFacialOrMinorData: true,
      dpaSigned: true,
      subprocessorFlowDownBound: true,
      zeroDataRetentionContractSigned: true,
      allowsVendorModelTraining: true, // ToS drift allows training!
      allowsSecondaryBiometricUse: false,
      retainsCustomerMediaBeyondSession: false,
      maxEphemeralRetentionHours: 1,
      approvedTermsSha256: goodTosHash,
      observedTermsSha256: badTosHash,
    },
    "idem_vnd_drift_01",
  );
  assert.equal(tripped.value.status, "circuit_tripped_blocked");
  assert.equal(tripped.value.evaluation.trafficAllowed, false);
  await assert.rejects(
    () => b44.assertVendorRoutingAllowed(privacyOfficerA, "vnd_cloud_gpu"),
    (err) => err.code === "PROCESSING_RESTRICTED",
  );

  // Same officer cannot self-reset tripped vendor circuit (two-person control!)
  const fixedTosHash = b44Sha256("dpa-amendment-zero-training-v2");
  await assert.rejects(
    () =>
      b44.resetTrippedVendorCircuit(
        privacyOfficerA,
        "vnd_cloud_gpu",
        {
          remediatedApprovedTermsSha256: fixedTosHash,
          remediatedObservedTermsSha256: fixedTosHash,
          allowsVendorModelTraining: false,
          allowsSecondaryBiometricUse: false,
          retainsCustomerMediaBeyondSession: false,
          dpaAmendmentRef: "DPA-AMEND-2026-12",
        },
        "idem_vnd_self_reset_fail",
      ),
    (err) => err.code === "AUTH_FORBIDDEN",
  );

  const resetOk = await b44.resetTrippedVendorCircuit(
    privacyOfficerB,
    "vnd_cloud_gpu",
    {
      remediatedApprovedTermsSha256: fixedTosHash,
      remediatedObservedTermsSha256: fixedTosHash,
      allowsVendorModelTraining: false,
      allowsSecondaryBiometricUse: false,
      retainsCustomerMediaBeyondSession: false,
      dpaAmendmentRef: "DPA-AMEND-2026-12",
    },
    "idem_vnd_two_person_reset_ok",
  );
  assert.equal(resetOk.value.status, "approved_active");

  // 5. Negative Case 3: Export implicit AI watermark lost in export chain quarantines live B10 export & blocks gate!
  await runtime.createRecord(
    { ...svcSeeder, purpose: "sharing" },
    {
      collection: B10_EXPORTS_COLLECTION,
      id: "exp_b10_live_broken",
      processingPurpose: "sharing",
      ownerActorId: "usr_consumer_1",
      participantIds: [],
      data: {
        exportId: "exp_b10_live_broken",
        workId: "wrk_01",
        status: "active",
      },
      idempotencyKey: "seed_exp_broken",
    },
  );
  const brokenProbe = await b44.recordExportDualLabelProbe(
    privacyOfficerA,
    {
      probeId: "prb_broken_wm_1",
      exportId: "exp_b10_live_broken",
      workId: "wrk_01",
      format: "short_video",
      visibleAiLabelPresent: true,
      visibleLabelBurnedIntoPixels: true,
      visibleAreaRatio: 0.03,
      visibleContrastRatio: 6.5,
      containerMetadataPresent: false,
      containerSignatureValid: false,
      implicitWatermarkPresent: false,
      implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
      survivingWatermarkBands: 1,
      requiredWatermarkQuorum: 5,
      recoveredTraceIdMatches: false,
    },
    "idem_prb_broken_1",
  );
  assert.equal(brokenProbe.value.quarantinedUpstreamB10Export, true);
  const b10AfterQuar = await runtime.getRecord(
    { ...svcSeeder, purpose: "sharing" },
    B10_EXPORTS_COLLECTION,
    "exp_b10_live_broken",
  );
  assert.equal(b10AfterQuar.data.status, "revoked");

  // 6. Negative Case 2: Record 102,500 facial subjects WITHOUT 100k CAC filing -> release gate fails closed!
  await b44.upsertRegulatoryFiling(
    privacyOfficerA,
    {
      filingId: "fil_facial_pia_cn",
      targetJurisdiction: "CN_MAINLAND",
      filingKind: "facial_pia",
      status: "approved_active",
      expiresAt: fut,
    },
    "idem_fil_fpia",
  );
  await b44.upsertRegulatoryFiling(
    privacyOfficerA,
    {
      filingId: "fil_genai_cn",
      targetJurisdiction: "CN_MAINLAND",
      filingKind: "genai_service_filing",
      status: "filed_active",
      receiptOrFilingNumber: "CAC-GENAI-2026-0091",
      publicDisclosurePublished: true,
      illustrativeNonPredictiveDisclosed: true,
      deepSynthesisSubjectAuthEnforced: true,
      deepSynthesisAbuseReportingActive: true,
      expiresAt: fut,
    },
    "idem_fil_genai",
  );
  const volSnapUnit = await b44.recordFacialSubjectVolumeSnapshot(
    privacyOfficerA,
    {
      snapshotId: "fvol_102k",
      reportedDistinctFacialSubjects: 102_500,
      projectedAdditionalFacialSubjects: 5_000,
    },
    "idem_fvol_102k",
  );
  // P1-3: live distinct facial subjects counts B04 + B19 + B20 (>= 3 distinct subjects)
  assert.ok(volSnapUnit.value.liveObservedDistinctFacialSubjects >= 3);

  const blockedGate1 = await b44.evaluateAndRecordReleaseGate(
    privacyOfficerA,
    {
      decisionId: "rel_blocked_01",
      targetJurisdiction: "CN_MAINLAND",
    },
    "idem_rel_blocked_01",
  );
  assert.equal(blockedGate1.value.decision.passed, false);
  assert.ok(
    blockedGate1.value.decision.blockingReasonCodes.includes(
      "FACIAL_100K_THRESHOLD_FILING_REQUIRED",
    ),
  );
  assert.ok(
    blockedGate1.value.decision.blockingReasonCodes.includes(
      "IMPLICIT_AI_WATERMARK_LOST_IN_EXPORT_CHAIN",
    ),
  );
  assert.ok(
    blockedGate1.value.decision.blockingReasonCodes.includes(
      "TRIGGERED_PI_COMPLIANCE_AUDIT_REQUIRED",
    ),
  );

  // 7. Complete all B44-R02..R05 controls (100k filing, remediated export probe, 7 scans+SBOM, threat model, key rotation, PIAs, annual+triggered PI audit, pentest/red-team, policies, training, independent counsel) -> PASS!
  await b44.upsertRegulatoryFiling(
    privacyOfficerA,
    {
      filingId: "fil_100k_cn",
      targetJurisdiction: "CN_MAINLAND",
      filingKind: "facial_100k_threshold_filing",
      status: "filed_active",
      receiptOrFilingNumber: "CAC-FACE100K-2026-0088",
      expiresAt: fut,
    },
    "idem_fil_100k",
  );
  // P0-5: Superseding a failed probe with a mismatched workId is rejected!
  await assert.rejects(
    () =>
      b44.recordExportDualLabelProbe(
        privacyOfficerA,
        {
          probeId: "prb_wrong_workid",
          exportId: "exp_b10_wrong_work",
          workId: "wrk_completely_different",
          format: "short_video",
          visibleAiLabelPresent: true,
          visibleLabelBurnedIntoPixels: true,
          visibleAreaRatio: 0.035,
          visibleContrastRatio: 7.2,
          containerMetadataPresent: true,
          containerSignatureValid: true,
          implicitWatermarkPresent: true,
          implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
          survivingWatermarkBands: 7,
          requiredWatermarkQuorum: 5,
          recoveredTraceIdMatches: true,
          supersedesFailedProbeId: "prb_broken_wm_1",
        },
        "idem_prb_wrong_work",
      ),
    (err) => err.code === "VALIDATION_FAILED",
  );

  await b44.recordExportDualLabelProbe(
    privacyOfficerA,
    {
      probeId: "prb_remediated_wm_2",
      exportId: "exp_b10_fixed_v2",
      workId: "wrk_01",
      format: "short_video",
      visibleAiLabelPresent: true,
      visibleLabelBurnedIntoPixels: true,
      visibleAreaRatio: 0.035,
      visibleContrastRatio: 7.2,
      containerMetadataPresent: true,
      containerSignatureValid: true,
      implicitWatermarkPresent: true,
      implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
      survivingWatermarkBands: 7,
      requiredWatermarkQuorum: 5,
      recoveredTraceIdMatches: true,
      supersedesFailedProbeId: "prb_broken_wm_1",
    },
    "idem_prb_fixed_2",
  );
  await b44.upsertThreatModel(
    privacyOfficerA,
    {
      modelId: "tm_prod_v1",
      coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
      status: "approved",
      unmitigatedCriticalCount: 0,
      unmitigatedHighCount: 0,
    },
    "idem_tm_prod",
  );
  await b44.recordSecurityScanAndSbomBundle(
    privacyOfficerA,
    {
      attestationId: "sbom_att_01",
      scans: B44_REQUIRED_SECURITY_SCANS.map((scanClass) => ({
        scanClass,
        status: "passed",
        criticalFindings: 0,
        highFindings: 0,
        reportSha256: b44Sha256(`rep:${scanClass}`),
      })),
      sbomSha256: b44Sha256("sbom-v1"),
      allDependenciesSignedOrPinned: true,
      untrustedTransitiveDependencyCount: 0,
    },
    "idem_scans_sbom",
  );
  await b44.upsertKeyRotation(
    privacyOfficerA,
    {
      keyId: "key_prov_01",
      keyPurpose: "provenance_signing",
      status: "active",
      maxRotationDays: 90,
    },
    "idem_key_rot",
  );
  await b44.upsertCrossBorderTransfer(
    privacyOfficerA,
    {
      transferId: "xbt_cn_local",
      sourceRegion: "CN_MAINLAND",
      destinationRegion: "CN_MAINLAND",
      involvesFacialData: true,
      involvesMinorData: true,
      legalMechanism: "localized_in_jurisdiction_no_export",
      transferPiaApproved: true,
      separateCrossBorderConsentEnforced: true,
      recipientDpaActive: true,
      filingExpiresAt: fut,
    },
    "idem_xbt_local",
  );
  await b44.upsertSpecializedPia(
    privacyOfficerA,
    {
      domain: "staff_access",
      piaApproved: true,
      stepUpRequiredForSensitiveOps: true,
      maxStaffLeaseMinutes: 30,
      rawCustomerMediaStaffAccessAllowed: false,
      staffDataModelTrainingAllowed: false,
      twoPersonControlForBulkAndDr: true,
    },
    "idem_pia_staff",
  );
  await b44.upsertSpecializedPia(
    privacyOfficerA,
    {
      domain: "minor_safeguards",
      piaApproved: true,
      strictPrivateByDefaultVerified: true,
      guardianVerificationEnforced: true,
    },
    "idem_pia_minor",
  );
  await b44.upsertSpecializedPia(
    privacyOfficerA,
    {
      domain: "anthropomorphic_dialogue",
      piaApproved: true,
      continuousAiDisclosureEnforced: true,
      antiDependencyPacingEnforced: true,
      minorFreeformBlockedWithoutPilotApproval: true,
    },
    "idem_pia_dlg",
  );

  // P0-4 Multi-party SoD: Control author po_alice cannot audit even if passing dummy submitterActorId!
  await assert.rejects(
    () =>
      b44.recordPiComplianceAudit(
        privacyOfficerA,
        {
          auditId: "aud_self_fail",
          cadence: "annual",
          submitterActorId: "dummy_other_actor",
          status: "passed",
          unresolvedNonConformities: 0,
        },
        "idem_aud_self_fail",
      ),
    (err) => err.code === "AUTH_FORBIDDEN",
  );
  currentMs += 2000;
  await b44.recordPiComplianceAudit(
    privacyOfficerB,
    {
      auditId: "aud_annual_2026",
      cadence: "annual",
      coveredTriggers: ["100k_facial_threshold_crossed", "vendor_tos_drift_incident"],
      submitterActorId: "po_alice",
      status: "passed",
      unresolvedNonConformities: 0,
    },
    "idem_aud_annual_ok",
  );
  for (const kind of ["penetration_test", "adversarial_red_team"]) {
    await b44.recordPentestOrRedTeamReport(
      privacyOfficerA,
      {
        assessmentId: `asmt_${kind}`,
        kind,
        independentTester: true,
        status: "passed",
        openCriticalFindings: 0,
        openHighFindings: 0,
        reportSha256: b44Sha256(kind),
      },
      `idem_asmt_${kind}`,
    );
  }
  for (const docKind of B44_MANDATORY_POLICY_DOCUMENTS) {
    await b44.upsertPolicyDocumentVersion(
      privacyOfficerA,
      {
        documentKind: docKind,
        versionTag: "2026.12",
        status: "published_active",
        requiresReconsentOnMaterialChange: true,
        contentSha256: b44Sha256(docKind),
      },
      `idem_pdoc_${docKind}`,
    );
  }
  await b44.recordStaffTrainingSnapshot(
    privacyOfficerA,
    {
      campaignId: "trn_2026",
      privilegedStaffTotal: 12,
      privilegedStaffCompleted: 12,
      generalStaffTotal: 100,
      generalStaffCompleted: 100,
      overduePrivilegedStaffCount: 0,
    },
    "idem_trn_2026",
  );
  // P0-4 Multi-party SoD: Neither control author po_alice nor PI auditor po_bob can attest legal counsel signoff!
  await assert.rejects(
    () =>
      b44.recordLicensedCounselConfirmation(
        privacyOfficerA,
        {
          confirmationId: "lgl_self_fail",
          targetJurisdiction: "CN_MAINLAND",
          requesterActorId: "dummy_other_requester",
          lawFirmOrCounselRef: "Self",
          coveredScopes: ["facial_biometric_processing"],
          status: "confirmed_active",
          legalOpinionDigestSha256: b44Sha256("self"),
          expiresAt: fut,
        },
        "idem_lgl_self_fail",
      ),
    (err) => err.code === "AUTH_FORBIDDEN",
  );
  await assert.rejects(
    () =>
      b44.recordLicensedCounselConfirmation(
        privacyOfficerB,
        {
          confirmationId: "lgl_auditor_overlap_fail",
          targetJurisdiction: "CN_MAINLAND",
          requesterActorId: "po_alice",
          lawFirmOrCounselRef: "Overlap",
          coveredScopes: ["facial_biometric_processing"],
          status: "confirmed_active",
          legalOpinionDigestSha256: b44Sha256("overlap"),
          expiresAt: fut,
        },
        "idem_lgl_overlap_fail",
      ),
    (err) => err.code === "AUTH_FORBIDDEN",
  );
  await b44.recordLicensedCounselConfirmation(
    licensedCounselAttestor,
    {
      confirmationId: "lgl_cn_active_01",
      targetJurisdiction: "CN_MAINLAND",
      requesterActorId: "po_alice",
      lawFirmOrCounselRef: "PRC-Licensed-Law-Firm-2026-12",
      reviewedPolicyVersion: "ltm.b44.privacy-security-compliance.v1",
      coveredScopes: [
        "facial_biometric_processing",
        "minor_child_protection",
        "generative_ai_deep_synthesis",
        "cross_border_and_vendor_dpa",
      ],
      status: "confirmed_active",
      legalOpinionDigestSha256: b44Sha256("counsel-opinion-2026-12"),
      expiresAt: fut,
    },
    "idem_lgl_cn_ok",
  );

  const approvedGate = await b44.evaluateAndRecordReleaseGate(
    privacyOfficerA,
    {
      decisionId: "rel_approved_01",
      targetJurisdiction: "CN_MAINLAND",
    },
    "idem_rel_approved_01",
  );
  assert.equal(approvedGate.value.decision.passed, true);
  assert.equal(approvedGate.value.decision.gateStatus, "approved");
  assert.equal(approvedGate.value.decision.engineeringControlOnlyNotLegalAdvice, true);

  // 7b. P0-3 Post-Incident Temporal Ordering: A repeat vendor ToS drift AFTER aud_annual_2026 advances triggeredAt & blocks release until a new post-incident PI audit is completed!
  currentMs += 5000;
  await b44.upsertVendorSubprocessor(
    privacyOfficerA,
    {
      vendorId: "vnd_cloud_gpu",
      vendorName: "GPU Render Subprocessor",
      role: "model_inference_provider",
      handlesFacialOrMinorData: true,
      dpaSigned: true,
      subprocessorFlowDownBound: true,
      zeroDataRetentionContractSigned: true,
      allowsVendorModelTraining: true,
      allowsSecondaryBiometricUse: false,
      retainsCustomerMediaBeyondSession: false,
      maxEphemeralRetentionHours: 1,
      approvedTermsSha256: fixedTosHash,
      observedTermsSha256: badTosHash,
    },
    "idem_vnd_repeat_drift_02",
  );
  await b44.resetTrippedVendorCircuit(
    privacyOfficerB,
    "vnd_cloud_gpu",
    {
      remediatedApprovedTermsSha256: fixedTosHash,
      remediatedObservedTermsSha256: fixedTosHash,
      allowsVendorModelTraining: false,
      allowsSecondaryBiometricUse: false,
      retainsCustomerMediaBeyondSession: false,
      dpaAmendmentRef: "DPA-AMEND-2026-12-R2",
    },
    "idem_vnd_repeat_reset_02",
  );
  const postIncidentBlocked = await b44.evaluateAndRecordReleaseGate(
    privacyOfficerA,
    {
      decisionId: "rel_post_incident_blocked",
      targetJurisdiction: "CN_MAINLAND",
    },
    "idem_rel_post_incident_blocked",
  );
  assert.equal(postIncidentBlocked.value.decision.passed, false);
  assert.ok(
    postIncidentBlocked.value.decision.blockingReasonCodes.includes(
      "TRIGGERED_PI_COMPLIANCE_AUDIT_REQUIRED",
    ),
  );
  currentMs += 2000;
  await b44.recordPiComplianceAudit(
    privacyOfficerB,
    {
      auditId: "aud_post_incident_r2",
      cadence: "event_triggered",
      coveredTriggers: ["vendor_tos_drift_incident"],
      submitterActorId: "po_alice",
      status: "passed",
      unresolvedNonConformities: 0,
    },
    "idem_aud_post_incident_r2",
  );
  const reapprovedAfterPostAudit = await b44.evaluateAndRecordReleaseGate(
    privacyOfficerA,
    {
      decisionId: "rel_reapproved_02",
      targetJurisdiction: "CN_MAINLAND",
    },
    "idem_rel_reapproved_02",
  );
  assert.equal(reapprovedAfterPostAudit.value.decision.passed, true);

  // 7c. P0-5 Live B10 Cryptographic Non-Shadowing: Seed a tampered live B10 export AND a manual passing probe for the SAME exportId -> live tampered B10 export cannot be shadowed, blocks release, and is auto-quarantined!
  const tamperedB10Bundle = {
    ...validB10Bundle,
    exportId: "exp_b10_tampered_live",
    implicitWatermark: {
      ...validB10Bundle.implicitWatermark,
      bands: Array.from({ length: 8 }, () => "0".repeat(64)),
    },
  };
  await runtime.createRecord(
    { ...svcSeeder, purpose: "sharing" },
    {
      collection: B10_EXPORTS_COLLECTION,
      id: "exp_b10_tampered_live",
      processingPurpose: "sharing",
      ownerActorId: "usr_consumer_1",
      participantIds: [],
      data: {
        exportId: "exp_b10_tampered_live",
        workId: "wrk_crypto_valid_01",
        status: "active",
        bundle: tamperedB10Bundle,
      },
      idempotencyKey: "seed_exp_b10_tampered_live",
    },
  );
  await b44.recordExportDualLabelProbe(
    privacyOfficerA,
    {
      probeId: "prb_attempt_shadow_tampered",
      exportId: "exp_b10_tampered_live",
      workId: "wrk_crypto_valid_01",
      format: "single_image",
      visibleAiLabelPresent: true,
      visibleLabelBurnedIntoPixels: true,
      visibleAreaRatio: 0.04,
      visibleContrastRatio: 7.0,
      containerMetadataPresent: true,
      containerSignatureValid: true,
      implicitWatermarkPresent: true,
      implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
      survivingWatermarkBands: 8,
      requiredWatermarkQuorum: 5,
      recoveredTraceIdMatches: true,
    },
    "idem_prb_shadow_attempt",
  );
  const shadowBlocked = await b44.evaluateAndRecordReleaseGate(
    privacyOfficerA,
    {
      decisionId: "rel_b10_shadow_blocked",
      targetJurisdiction: "CN_MAINLAND",
    },
    "idem_rel_b10_shadow_blocked",
  );
  assert.equal(shadowBlocked.value.decision.passed, false);
  assert.ok(
    shadowBlocked.value.decision.blockingReasonCodes.includes(
      "IMPLICIT_AI_WATERMARK_LOST_IN_EXPORT_CHAIN",
    ),
  );
  const autoQuarantinedTampered = await runtime.getRecord(
    { ...svcSeeder, purpose: "sharing" },
    B10_EXPORTS_COLLECTION,
    "exp_b10_tampered_live",
  );
  assert.equal(autoQuarantinedTampered.data.status, "revoked");

  // 8. Live Cross-Batch Regression Probes (P0-1 B04 overdue DSR, P0-2 canonical B21/B23 schemas, P1-1 B23 keyring compromise non-shadowing, & B17 risk circuit)!
  await runtime.submitRightsRequest(
    {
      actorId: "usr_consumer_1",
      tenantId,
      identityKind: "consumer",
      roles: ["consumer"],
      guardianVerified: false,
      permissions: ["rights-request:create"],
      purpose: "privacy_rights",
      requestId: "req-dsr-1",
    },
    {
      participantId: "p_face_01",
      requestType: "restrict_processing",
      requestedProcessingPurpose: "age_transformation",
      idempotencyKey: "dsr_overdue_unit_1",
    },
  );
  await runtime.createRecord(
    { ...svcSeeder, purpose: "child_safeguarding" },
    {
      collection: B21_REDTEAM_RUNS_COLLECTION,
      id: "rt_b21_canonical_fail",
      processingPurpose: "child_safeguarding",
      ownerActorId: null,
      participantIds: [],
      data: {
        runId: "rt_b21_canonical_fail",
        executedAt: clock().toISOString(),
        evaluation: { allPassed: false },
      },
      idempotencyKey: "seed_b21_rt_fail",
    },
  );
  await runtime.createRecord(
    { ...svcSeeder, purpose: "future_self" },
    {
      collection: B23_KEYRING_COLLECTION,
      id: "kr_b23_comp_1",
      processingPurpose: "future_self",
      ownerActorId: null,
      participantIds: [],
      data: {
        keyId: "kr_b23_comp_1",
        status: "compromised",
        rotatedAt: clock().toISOString(),
      },
      idempotencyKey: "seed_b23_kr_comp",
    },
  );
  // Attempt to shadow compromised B23 key via manual B44 key rotation ledger -> must still fail closed!
  await b44.upsertKeyRotation(
    privacyOfficerA,
    {
      keyId: "b23kr:kr_b23_comp_1",
      keyPurpose: "dialogue_envelope_encryption",
      status: "active",
      maxRotationDays: 90,
    },
    "idem_shadow_b23kr_attempt",
  );
  await runtime.createRecord(
    { ...svcSeeder, purpose: "future_self" },
    {
      collection: B23_CRISIS_ESCALATIONS_COLLECTION,
      id: "cesc_open_1",
      processingPurpose: "future_self",
      ownerActorId: null,
      participantIds: [],
      data: { escalationId: "cesc_open_1", status: "open_human_review" },
      idempotencyKey: "seed_b23_cesc_open",
    },
  );
  await runtime.createRecord(
    { ...svcSeeder, purpose: "future_self" },
    {
      collection: B23_SESSIONS_COLLECTION,
      id: "sess_minor_open_ended_1",
      processingPurpose: "future_self",
      ownerActorId: "usr_consumer_1",
      participantIds: [],
      data: {
        sessionId: "sess_minor_open_ended_1",
        status: "active",
        subjectAgeBand: "teen_13_17",
        interactionFormat: "open_ended",
      },
      idempotencyKey: "seed_b23_minor_open_ended",
    },
  );
  await runtime.createRecord(
    { ...svcSeeder, purpose: "safety_moderation" },
    {
      collection: B17_RISK_CIRCUITS_COLLECTION,
      id: "model:v1",
      processingPurpose: "safety_moderation",
      ownerActorId: null,
      participantIds: [],
      data: { circuitKey: "model:v1", status: "open_tripped" },
      idempotencyKey: "seed_b17_open",
    },
  );
  await runtime.createRecord(
    { ...svcSeeder, purpose: "child_safeguarding" },
    {
      collection: B21_ESCALATIONS_COLLECTION,
      id: "esc_open_1",
      processingPurpose: "child_safeguarding",
      ownerActorId: null,
      participantIds: [],
      data: { escalationId: "esc_open_1", status: "open" },
      idempotencyKey: "seed_b21_esc",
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
      idempotencyKey: "seed_b23_stale_hb",
    },
  );

  // Advance clock +26h so both B04 restrict_processing DSR (24h SLA) and B23 classifier heartbeat (15m max age) become overdue!
  currentMs += 26 * 3600_000;
  const privacyOfficerAFreshStepUp = {
    ...privacyOfficerA,
    stepUpExpiresAt: new Date(currentMs + 10 * 60_000).toISOString(),
  };

  const liveUpstreamBlocked = await b44.evaluateAndRecordReleaseGate(
    privacyOfficerAFreshStepUp,
    {
      decisionId: "rel_live_upstream_blocked",
      targetJurisdiction: "CN_MAINLAND",
    },
    "idem_rel_live_upstream_blocked",
  );
  assert.equal(liveUpstreamBlocked.value.decision.passed, false);
  assert.ok(
    liveUpstreamBlocked.value.decision.blockingReasonCodes.includes(
      "LIVE_B04_DSR_FULFILLMENT_SLA_OVERDUE",
    ),
  );
  assert.ok(
    liveUpstreamBlocked.value.decision.blockingReasonCodes.includes(
      "COMPROMISED_CRYPTO_KEY_ACTIVE",
    ),
  );
  assert.ok(
    liveUpstreamBlocked.value.decision.blockingReasonCodes.includes(
      "UPSTREAM_B17_RISK_CIRCUIT_OPEN",
    ),
  );
  assert.ok(
    liveUpstreamBlocked.value.decision.blockingReasonCodes.includes(
      "MINOR_SAFEGUARDS_SPECIALIZED_ASSESSMENT_FAILED",
    ),
  );
  assert.ok(
    liveUpstreamBlocked.value.decision.blockingReasonCodes.includes(
      "ANTHROPOMORPHIC_DIALOGUE_ASSESSMENT_FAILED",
    ),
  );

  const chainCheck = await runtime.verifyAuditChain({
    ...svcSeeder,
    purpose: "compliance_audit",
  });
  assert.equal(chainCheck.valid, true);
});
