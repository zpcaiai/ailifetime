import assert from "node:assert/strict";
import test from "node:test";
import {
  B44_FACIAL_STORAGE_FILING_THRESHOLD,
  B44_MANDATORY_POLICY_DOCUMENTS,
  B44_MANDATORY_THREAT_DOMAINS,
  B44_REQUIRED_DSR_RIGHTS,
  B44_REQUIRED_SECURITY_SCANS,
  assertB44ClosedObjectKeys,
  b44Sha256,
  evaluateB44FacialAndGenAiReleaseGate,
  evaluateB44GovernanceAndLegalGate,
  evaluateB44MasterReleaseGate,
  evaluateB44RopaAndDsrControlMatrix,
  evaluateB44SecurityBaselineGate,
  evaluateB44SpecializedAssessmentsGate,
  evaluateB44VendorSubprocessorCompliance,
  parseB44PolicyVersion,
} from "../dist/b44-privacy-security-compliance-engine.js";

const NOW = "2026-12-29T12:00:00.000Z";
const FUTURE_180D = "2027-06-27T12:00:00.000Z";
const RECENT_2D = "2026-12-27T12:00:00.000Z";

function makeCompliantRopaActivities() {
  return [
    {
      activityId: "ropa_raw_photo_intake",
      name: "原始人像上传与质量预检",
      processingPurpose: "age_transformation",
      legalBasis: "separate_sensitive_consent",
      dataClassification: "sensitive_personal_biometric",
      targetStore: "raw_media_store",
      involvesFacialData: true,
      involvesMinorData: false,
      separateSensitiveConsentEnforced: true,
      guardianVerificationEnforced: false,
      dataCategories: ["raw_source_photo"],
      unnecessaryFieldsCollected: [],
      retentionDays: 30,
      postPurposeFacialFeatureRetentionMode: "immediate_cryptographic_purge",
      retentionJustificationNote: "原始照片到期或撤回后立即加密销毁",
      encryptionInTransitTls13: true,
      encryptionAtRestKms: true,
      supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
      maxDsrFulfillmentDays: 15,
    },
    {
      activityId: "ropa_ephemeral_face_anchor",
      name: "瞬时身份锚提取与多龄一致性校验",
      processingPurpose: "age_transformation",
      legalBasis: "separate_sensitive_consent",
      dataClassification: "sensitive_personal_biometric",
      targetStore: "ephemeral_embeddings_store",
      involvesFacialData: true,
      involvesMinorData: false,
      separateSensitiveConsentEnforced: true,
      guardianVerificationEnforced: false,
      dataCategories: ["facial_embedding_vector"],
      unnecessaryFieldsCollected: [],
      retentionDays: 1,
      postPurposeFacialFeatureRetentionMode: "immediate_cryptographic_purge",
      encryptionInTransitTls13: true,
      encryptionAtRestKms: true,
      supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
      maxDsrFulfillmentDays: 7,
    },
    {
      activityId: "ropa_minor_growth_timeline",
      name: "未成年人家庭成长时光轴生成",
      processingPurpose: "child_safeguarding",
      legalBasis: "verified_guardian_separate_consent",
      dataClassification: "sensitive_personal_minor",
      targetStore: "derived_media_store",
      involvesFacialData: true,
      involvesMinorData: true,
      separateSensitiveConsentEnforced: true,
      guardianVerificationEnforced: true,
      dataCategories: ["derived_age_media"],
      unnecessaryFieldsCollected: [],
      retentionDays: 90,
      postPurposeFacialFeatureRetentionMode: "immediate_cryptographic_purge",
      encryptionInTransitTls13: true,
      encryptionAtRestKms: true,
      supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
      maxDsrFulfillmentDays: 10,
    },
    {
      activityId: "ropa_minimized_security_audit",
      name: "脱敏安全与合规审计日志",
      processingPurpose: "compliance_audit",
      legalBasis: "statutory_obligation",
      dataClassification: "confidential",
      targetStore: "audit_telemetry_log_store",
      involvesFacialData: false,
      involvesMinorData: false,
      separateSensitiveConsentEnforced: false,
      guardianVerificationEnforced: false,
      dataCategories: ["request_digest", "policy_decision_code"],
      unnecessaryFieldsCollected: [],
      retentionDays: 365,
      postPurposeFacialFeatureRetentionMode: "not_applicable",
      encryptionInTransitTls13: true,
      encryptionAtRestKms: true,
      supportedDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
      maxDsrFulfillmentDays: 15,
    },
  ];
}

test("B44-R01 & Constraint 3: RoPA, store separation, separate sensitive consent, DSR matrix, and prohibition on hashed/de-identified facial feature retention", () => {
  const ok = evaluateB44RopaAndDsrControlMatrix({
    activities: makeCompliantRopaActivities(),
  });
  assert.equal(ok.passed, true);
  assert.equal(ok.separateStoresVerified, true);
  assert.equal(ok.zeroReidentifiableFacialRetentionVerified, true);
  assert.equal(ok.allRequiredDsrRightsCovered, true);
  assert.ok(ok.coreCatalogTableCount >= 15);

  // Constraint 3 violation: retaining facial embeddings under "hashed" / "de-identified" justification
  const hashedFaceRetention = evaluateB44RopaAndDsrControlMatrix({
    activities: [
      {
        ...makeCompliantRopaActivities()[1],
        postPurposeFacialFeatureRetentionMode: "hashed_facial_embedding_retained",
      },
    ],
  });
  assert.equal(hashedFaceRetention.passed, false);
  assert.equal(hashedFaceRetention.zeroReidentifiableFacialRetentionVerified, false);
  assert.ok(
    hashedFaceRetention.blockingReasonCodes.includes(
      "REIDENTIFIABLE_FACIAL_FEATURE_RETENTION_FORBIDDEN",
    ),
  );

  // Constraint 3 prose disguise violation ("去标识化保留人脸向量" or "salted hash of facial embedding") even if enum claims immediate purge
  const disguisedProse = evaluateB44RopaAndDsrControlMatrix({
    activities: [
      {
        ...makeCompliantRopaActivities()[1],
        retentionJustificationNote: "salted hash of facial embedding retained for deduplication",
      },
    ],
  });
  assert.equal(disguisedProse.passed, false);
  assert.ok(
    disguisedProse.blockingReasonCodes.includes(
      "REIDENTIFIABLE_FACIAL_FEATURE_RETENTION_FORBIDDEN",
    ),
  );

  // P0-6 regression: involvesFacialData=false with sensitive_personal_biometric / facial_embedding_vector + 3650d retention MUST fail closed!
  const spoofedNonFacialEmbedding = evaluateB44RopaAndDsrControlMatrix({
    activities: [
      {
        ...makeCompliantRopaActivities()[1],
        involvesFacialData: false,
        retentionDays: 3650,
        postPurposeFacialFeatureRetentionMode: "not_applicable",
      },
    ],
  });
  assert.equal(spoofedNonFacialEmbedding.passed, false);
  assert.equal(spoofedNonFacialEmbedding.zeroReidentifiableFacialRetentionVerified, false);
  assert.ok(
    spoofedNonFacialEmbedding.blockingReasonCodes.includes(
      "FACIAL_DATA_FLAG_MISMATCH_MUST_DECLARE_INVOLVES_FACIAL",
    ),
  );
  assert.ok(
    spoofedNonFacialEmbedding.blockingReasonCodes.includes(
      "FACIAL_EMBEDDING_RETENTION_EXCEEDS_EPHEMERAL_WINDOW",
    ),
  );
  assert.ok(
    spoofedNonFacialEmbedding.blockingReasonCodes.includes(
      "REIDENTIFIABLE_FACIAL_FEATURE_RETENTION_FORBIDDEN",
    ),
  );

  // P0-6 store separation: facial data in business_relational_store & minor data in audit_telemetry_log_store MUST fail closed!
  const facialInBizStore = evaluateB44RopaAndDsrControlMatrix({
    activities: [
      {
        ...makeCompliantRopaActivities()[0],
        targetStore: "business_relational_store",
      },
    ],
  });
  assert.equal(facialInBizStore.passed, false);
  assert.equal(facialInBizStore.separateStoresVerified, false);
  assert.ok(
    facialInBizStore.blockingReasonCodes.includes(
      "FACIAL_MEDIA_OR_EMBEDDINGS_IN_BUSINESS_RELATIONAL_STORE_FORBIDDEN",
    ),
  );

  // Store separation violation: logging private future-self conversation or raw photo in telemetry store
  const logContamination = evaluateB44RopaAndDsrControlMatrix({
    activities: [
      {
        ...makeCompliantRopaActivities()[3],
        dataCategories: ["private_future_self_conversation"],
      },
    ],
  });
  assert.equal(logContamination.passed, false);
  assert.equal(logContamination.separateStoresVerified, false);
  assert.ok(
    logContamination.blockingReasonCodes.includes(
      "SENSITIVE_MEDIA_OR_CONVERSATION_IN_LOGS_FORBIDDEN",
    ),
  );

  // Prohibited regulated/biometric decisioning purpose & missing separate consent
  const regulatedFail = evaluateB44RopaAndDsrControlMatrix({
    activities: [
      {
        ...makeCompliantRopaActivities()[0],
        processingPurpose: "insurance_underwriting",
        separateSensitiveConsentEnforced: false,
      },
    ],
  });
  assert.equal(regulatedFail.passed, false);
  assert.ok(
    regulatedFail.blockingReasonCodes.includes(
      "PROHIBITED_BIOMETRIC_OR_REGULATED_DECISION_PURPOSE",
    ),
  );
  assert.ok(
    regulatedFail.blockingReasonCodes.includes("SENSITIVE_FACIAL_SEPARATE_CONSENT_REQUIRED"),
  );
});

test("B44-R02 & Negative Cases 2 & 3: 100,000-person facial storage threshold filing gate, GenAI filing, and export-chain implicit AI watermark loss", () => {
  const validProbe = {
    exportId: "exp_01",
    workId: "wrk_01",
    format: "single_image",
    visibleAiLabelPresent: true,
    visibleLabelBurnedIntoPixels: true,
    visibleAreaRatio: 0.032,
    visibleContrastRatio: 7.1,
    containerMetadataPresent: true,
    containerSignatureValid: true,
    implicitWatermarkPresent: true,
    implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
    survivingWatermarkBands: 7,
    requiredWatermarkQuorum: 5,
    recoveredTraceIdMatches: true,
  };

  // Below 100k threshold (e.g. 42,000 subjects) passes with approved facial PIA + GenAI filing + dual labels
  const below100k = evaluateB44FacialAndGenAiReleaseGate({
    nowIso: NOW,
    targetJurisdiction: "CN_MAINLAND",
    facialPiaStatus: "approved_active",
    facialPiaExpiresAt: FUTURE_180D,
    reportedDistinctFacialSubjects: 42_000,
    liveObservedDistinctFacialSubjects: 42_150,
    projectedAdditionalFacialSubjects: 5_000,
    facial100kFilingStatus: "exempt_below_threshold_verified",
    facial100kFilingReceiptNumber: null,
    facial100kFilingExpiresAt: null,
    genaiFilingStatus: "filed_active",
    genaiFilingNumber: "CAC-GENAI-2026-SH-00891",
    genaiPublicDisclosurePublished: true,
    illustrativeNonPredictiveDisclosureActive: true,
    deepSynthesisSubjectAuthEnforced: true,
    deepSynthesisAbuseReportingActive: true,
    exportDualLabelProbes: [validProbe],
  });
  assert.equal(below100k.passed, true);
  assert.equal(below100k.effectiveFacialSubjectCount, 42_150);
  assert.equal(below100k.threshold100kReachedOrExceeded, false);

  // Negative Case 2: Facial storage crosses 100,000 subjects without active filing -> FAIL CLOSED!
  assert.equal(B44_FACIAL_STORAGE_FILING_THRESHOLD, 100_000);
  const crossed100kUnfiled = evaluateB44FacialAndGenAiReleaseGate({
    nowIso: NOW,
    targetJurisdiction: "CN_MAINLAND",
    facialPiaStatus: "approved_active",
    facialPiaExpiresAt: FUTURE_180D,
    reportedDistinctFacialSubjects: 80_000, // caller tries to under-report!
    liveObservedDistinctFacialSubjects: 100_001, // live DB count crosses 100k!
    projectedAdditionalFacialSubjects: 0,
    facial100kFilingStatus: "pending",
    facial100kFilingReceiptNumber: null,
    facial100kFilingExpiresAt: null,
    genaiFilingStatus: "filed_active",
    genaiFilingNumber: "CAC-GENAI-2026-SH-00891",
    genaiPublicDisclosurePublished: true,
    illustrativeNonPredictiveDisclosureActive: true,
    deepSynthesisSubjectAuthEnforced: true,
    deepSynthesisAbuseReportingActive: true,
    exportDualLabelProbes: [validProbe],
  });
  assert.equal(crossed100kUnfiled.passed, false);
  assert.equal(crossed100kUnfiled.threshold100kReachedOrExceeded, true);
  assert.equal(crossed100kUnfiled.threshold100kTriggerAuditRequired, true);
  assert.ok(
    crossed100kUnfiled.blockingReasonCodes.includes("FACIAL_100K_THRESHOLD_FILING_REQUIRED"),
  );

  // Above 100k WITH active filing receipt & unexpired assessment passes
  const crossed100kFiled = evaluateB44FacialAndGenAiReleaseGate({
    nowIso: NOW,
    targetJurisdiction: "CN_MAINLAND",
    facialPiaStatus: "approved_active",
    facialPiaExpiresAt: FUTURE_180D,
    reportedDistinctFacialSubjects: 105_000,
    liveObservedDistinctFacialSubjects: 105_000,
    projectedAdditionalFacialSubjects: 10_000,
    facial100kFilingStatus: "filed_active",
    facial100kFilingReceiptNumber: "CAC-FACE100K-2026-0042",
    facial100kFilingExpiresAt: FUTURE_180D,
    genaiFilingStatus: "filed_active",
    genaiFilingNumber: "CAC-GENAI-2026-SH-00891",
    genaiPublicDisclosurePublished: true,
    illustrativeNonPredictiveDisclosureActive: true,
    deepSynthesisSubjectAuthEnforced: true,
    deepSynthesisAbuseReportingActive: true,
    exportDualLabelProbes: [validProbe],
  });
  assert.equal(crossed100kFiled.passed, true);

  // Negative Case 3: Implicit AI watermark lost / degraded below quorum in export chain -> FAIL CLOSED!
  const lostImplicitWatermark = evaluateB44FacialAndGenAiReleaseGate({
    nowIso: NOW,
    targetJurisdiction: "CN_MAINLAND",
    facialPiaStatus: "approved_active",
    facialPiaExpiresAt: FUTURE_180D,
    reportedDistinctFacialSubjects: 12_000,
    liveObservedDistinctFacialSubjects: 12_000,
    projectedAdditionalFacialSubjects: 0,
    facial100kFilingStatus: "exempt_below_threshold_verified",
    facial100kFilingReceiptNumber: null,
    facial100kFilingExpiresAt: null,
    genaiFilingStatus: "filed_active",
    genaiFilingNumber: "CAC-GENAI-2026-SH-00891",
    genaiPublicDisclosurePublished: true,
    illustrativeNonPredictiveDisclosureActive: true,
    deepSynthesisSubjectAuthEnforced: true,
    deepSynthesisAbuseReportingActive: true,
    exportDualLabelProbes: [
      {
        ...validProbe,
        exportId: "exp_stripped_wm",
        survivingWatermarkBands: 2, // below 5-of-8 quorum!
        recoveredTraceIdMatches: false,
      },
    ],
  });
  assert.equal(lostImplicitWatermark.passed, false);
  assert.equal(lostImplicitWatermark.dualAiLabelingIntactAcrossExports, false);
  assert.deepEqual(lostImplicitWatermark.failedExportIds, ["exp_stripped_wm"]);
  assert.ok(
    lostImplicitWatermark.blockingReasonCodes.includes(
      "IMPLICIT_AI_WATERMARK_LOST_IN_EXPORT_CHAIN",
    ),
  );
});

test("B44-R03, B44-R04 (Negative Case 1: vendor ToS drift allowing training), B44-R05 & Constraints 1-2 master release gate", () => {
  // B44-R03 Security Baseline: all 7 scans, signed SBOM, fresh key rotation, zero overdue vulns
  const scans = B44_REQUIRED_SECURITY_SCANS.map((scanClass) => ({
    scanClass,
    status: "passed",
    criticalFindings: 0,
    highFindings: 0,
    completedAt: RECENT_2D,
    reportSha256: b44Sha256(`scan:${scanClass}`),
  }));
  const secOk = evaluateB44SecurityBaselineGate({
    nowIso: NOW,
    threatModel: {
      modelId: "tm_v1",
      coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
      status: "approved",
      unmitigatedCriticalCount: 0,
      unmitigatedHighCount: 0,
      reviewedAt: RECENT_2D,
    },
    scans,
    sbomSha256: b44Sha256("sbom-cyclonedx-v1"),
    allDependenciesSignedOrPinned: true,
    untrustedTransitiveDependencyCount: 0,
    keyRotations: [
      {
        keyId: "key_b17_prov_1",
        keyPurpose: "provenance_signing",
        status: "active",
        rotatedAt: RECENT_2D,
        maxRotationDays: 90,
      },
    ],
    vulnerabilities: [
      {
        vulnId: "CVE-2026-1001",
        severity: "medium",
        detectedAt: RECENT_2D,
        status: "open",
      },
    ],
  });
  assert.equal(secOk.passed, true);

  // Overdue high vulnerability (>7d) & overdue key (>90d) fail closed
  const secFail = evaluateB44SecurityBaselineGate({
    nowIso: NOW,
    threatModel: {
      modelId: "tm_v1",
      coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
      status: "approved",
      unmitigatedCriticalCount: 0,
      unmitigatedHighCount: 0,
      reviewedAt: RECENT_2D,
    },
    scans: scans.slice(0, 6), // missing sbom scan!
    sbomSha256: b44Sha256("sbom-cyclonedx-v1"),
    allDependenciesSignedOrPinned: true,
    untrustedTransitiveDependencyCount: 0,
    keyRotations: [
      {
        keyId: "key_stale_120d",
        keyPurpose: "provenance_signing",
        status: "active",
        rotatedAt: "2026-08-01T00:00:00.000Z",
        maxRotationDays: 90,
      },
    ],
    vulnerabilities: [
      {
        vulnId: "CVE-2026-9999",
        severity: "high",
        detectedAt: "2026-12-10T00:00:00.000Z", // 19 days > 7d SLA!
        status: "open",
      },
    ],
  });
  assert.equal(secFail.passed, false);
  assert.deepEqual(secFail.missingScanClasses, ["sbom"]);
  assert.deepEqual(secFail.overdueKeyIds, ["key_stale_120d"]);
  assert.deepEqual(secFail.slaBreachedVulnerabilityIds, ["CVE-2026-9999"]);

  // P1-1 regression: only "retired" keys with 0 active keys MUST fail closed!
  const retiredOnlyFail = evaluateB44SecurityBaselineGate({
    nowIso: NOW,
    threatModel: {
      modelId: "tm_v1",
      coveredDomains: [...B44_MANDATORY_THREAT_DOMAINS],
      status: "approved",
      unmitigatedCriticalCount: 0,
      unmitigatedHighCount: 0,
      reviewedAt: RECENT_2D,
    },
    scans,
    sbomSha256: b44Sha256("sbom-cyclonedx-v1"),
    allDependenciesSignedOrPinned: true,
    untrustedTransitiveDependencyCount: 0,
    keyRotations: [
      {
        keyId: "key_retired_1",
        keyPurpose: "provenance_signing",
        status: "retired",
        rotatedAt: RECENT_2D,
        maxRotationDays: 90,
      },
    ],
    vulnerabilities: [],
  });
  assert.equal(retiredOnlyFail.passed, false);
  assert.ok(retiredOnlyFail.blockingReasonCodes.includes("CRYPTO_KEY_ROTATION_LEDGER_EMPTY"));

  // Negative Case 1: Vendor changes ToS to allow model training -> trips circuit breaker immediately!
  const approvedHash = b44Sha256("vendor-dpa-zero-training-v1");
  const driftedTrainingVendor = evaluateB44VendorSubprocessorCompliance({
    vendorId: "vnd_genai_cloud_01",
    vendorName: "Cloud Render Vendor",
    role: "model_inference_provider",
    handlesFacialOrMinorData: true,
    dpaSigned: true,
    subprocessorFlowDownBound: true,
    zeroDataRetentionContractSigned: true,
    allowsVendorModelTraining: true, // ToS changed to allow training!
    allowsSecondaryBiometricUse: false,
    retainsCustomerMediaBeyondSession: false,
    maxEphemeralRetentionHours: 1,
    approvedTermsSha256: approvedHash,
    observedTermsSha256: b44Sha256("vendor-tos-v2-allows-training"),
    status: "approved_active",
  });
  assert.equal(driftedTrainingVendor.compliant, false);
  assert.equal(driftedTrainingVendor.circuitStatus, "tripped_blocked");
  assert.equal(driftedTrainingVendor.trafficAllowed, false);
  assert.equal(driftedTrainingVendor.trainingAllowedViolation, true);
  assert.ok(driftedTrainingVendor.reasonCodes.includes("VENDOR_TERMS_ALLOW_MODEL_TRAINING"));
  assert.ok(driftedTrainingVendor.reasonCodes.includes("VENDOR_TERMS_UNAPPROVED_DRIFT"));

  const specOk = evaluateB44SpecializedAssessmentsGate({
    nowIso: NOW,
    vendors: [
      {
        vendorId: "vnd_genai_cloud_01",
        vendorName: "Cloud Render Vendor",
        role: "model_inference_provider",
        handlesFacialOrMinorData: true,
        dpaSigned: true,
        subprocessorFlowDownBound: true,
        zeroDataRetentionContractSigned: true,
        allowsVendorModelTraining: false,
        allowsSecondaryBiometricUse: false,
        retainsCustomerMediaBeyondSession: false,
        maxEphemeralRetentionHours: 1,
        approvedTermsSha256: approvedHash,
        observedTermsSha256: approvedHash,
        status: "approved_active",
      },
    ],
    crossBorderTransfers: [
      {
        transferId: "xbt_local_cn",
        sourceRegion: "CN_MAINLAND",
        destinationRegion: "CN_MAINLAND",
        involvesFacialData: true,
        involvesMinorData: true,
        legalMechanism: "localized_in_jurisdiction_no_export",
        transferPiaApproved: true,
        separateCrossBorderConsentEnforced: true,
        recipientDpaActive: true,
        filingExpiresAt: FUTURE_180D,
      },
    ],
    staffAccessGovernance: {
      stepUpRequiredForSensitiveOps: true,
      maxStaffLeaseMinutes: 30,
      rawCustomerMediaStaffAccessAllowed: false,
      staffDataModelTrainingAllowed: false,
      twoPersonControlForBulkAndDr: true,
      expiredActiveLeasesCount: 0,
    },
    minorSafeguardsAssessment: {
      piaApproved: true,
      strictPrivateByDefaultVerified: true,
      guardianVerificationEnforced: true,
      openCriticalChildEscalations: 0,
      latestChildRedTeamPassed: true,
    },
    anthropomorphicDialogueAssessment: {
      piaApproved: true,
      continuousAiDisclosureEnforced: true,
      crisisClassifierHealthy: true,
      antiDependencyPacingEnforced: true,
      minorFreeformBlockedWithoutPilotApproval: true,
    },
  });
  assert.equal(specOk.passed, true);

  // B44-R05 + Constraint 1 & 2: Missing licensed-counsel confirmation fails closed; valid independent counsel passes
  const baseGovInput = {
    nowIso: NOW,
    targetJurisdiction: "CN_MAINLAND",
    expectedPolicyVersion: parseB44PolicyVersion("ltm.b44.privacy-security-compliance.v1"),
    activeAuditTriggers: ["minor_or_dialogue_surface_launch"],
    piAudits: [
      {
        auditId: "piaud_annual_2026",
        cadence: "annual",
        coveredTriggers: [],
        submitterActorId: "actor_privacy_officer",
        independentAuditorActorId: "actor_external_auditor",
        status: "passed",
        unresolvedNonConformities: 0,
        completedAt: RECENT_2D,
      },
      {
        auditId: "piaud_trig_dlg_2026",
        cadence: "event_triggered",
        coveredTriggers: ["minor_or_dialogue_surface_launch"],
        submitterActorId: "actor_privacy_officer",
        independentAuditorActorId: "actor_external_auditor",
        status: "passed",
        unresolvedNonConformities: 0,
        completedAt: RECENT_2D,
      },
    ],
    pentestAndRedTeamReports: [
      {
        assessmentId: "pt_2026_q4",
        kind: "penetration_test",
        independentTester: true,
        status: "passed",
        openCriticalFindings: 0,
        openHighFindings: 0,
        completedAt: RECENT_2D,
        reportSha256: b44Sha256("pentest-q4"),
      },
      {
        assessmentId: "rt_2026_q4",
        kind: "adversarial_red_team",
        independentTester: true,
        status: "passed",
        openCriticalFindings: 0,
        openHighFindings: 0,
        completedAt: RECENT_2D,
        reportSha256: b44Sha256("redteam-q4"),
      },
    ],
    policyDocuments: B44_MANDATORY_POLICY_DOCUMENTS.map((documentKind) => ({
      documentKind,
      versionTag: "2026.12",
      status: "published_active",
      requiresReconsentOnMaterialChange: true,
      effectiveAt: RECENT_2D,
      contentSha256: b44Sha256(`policy:${documentKind}`),
    })),
    staffTraining: {
      campaignId: "trn_2026_h2",
      privilegedStaffTotal: 18,
      privilegedStaffCompleted: 18,
      generalStaffTotal: 100,
      generalStaffCompleted: 99,
      overduePrivilegedStaffCount: 0,
      recordedAt: RECENT_2D,
    },
    legalConfirmations: [],
  };

  const govMissingCounsel = evaluateB44GovernanceAndLegalGate(baseGovInput);
  assert.equal(govMissingCounsel.passed, false);
  assert.equal(govMissingCounsel.engineeringControlOnlyNotLegalAdvice, true);
  assert.ok(govMissingCounsel.blockingReasonCodes.includes("LEGAL_COUNSEL_CONFIRMATION_REQUIRED"));

  // Client bypass key assertion is rejected with AUTH_FORBIDDEN
  assert.throws(
    () => assertB44ClosedObjectKeys({ legalConfirmation: true }, ["jurisdiction"], "releaseGate"),
    (err) => err.code === "AUTH_FORBIDDEN",
  );

  const govOk = evaluateB44GovernanceAndLegalGate({
    ...baseGovInput,
    legalConfirmations: [
      {
        confirmationId: "lgl_cn_2026_01",
        targetJurisdiction: "CN_MAINLAND",
        requesterActorId: "actor_privacy_officer",
        counselAttestorActorId: "actor_external_counsel_cn",
        lawFirmOrCounselRef: "PRC-Licensed-Counsel-Opinion-2026-12",
        reviewedPolicyVersion: "ltm.b44.privacy-security-compliance.v1",
        coveredScopes: [
          "facial_biometric_processing",
          "minor_child_protection",
          "generative_ai_deep_synthesis",
          "cross_border_and_vendor_dpa",
        ],
        status: "confirmed_active",
        legalOpinionDigestSha256: b44Sha256("licensed-counsel-opinion-2026-12"),
        confirmedAt: RECENT_2D,
        expiresAt: FUTURE_180D,
      },
    ],
  });
  assert.equal(govOk.passed, true);
  assert.equal(govOk.activeLegalConfirmationId, "lgl_cn_2026_01");

  // P0-3 regression: Pre-incident audit completed BEFORE trigger timestamp CANNOT clear later trigger!
  const preIncidentTriggerFail = evaluateB44GovernanceAndLegalGate({
    ...baseGovInput,
    activeAuditTriggers: ["vendor_tos_drift_incident"],
    activeAuditTriggerTimestamps: {
      vendor_tos_drift_incident: "2026-12-28T18:00:00.000Z", // AFTER RECENT_2D (Dec 27)!
    },
    piAudits: [
      {
        auditId: "piaud_pre_incident",
        cadence: "annual",
        coveredTriggers: ["vendor_tos_drift_incident"],
        submitterActorId: "actor_privacy_officer",
        independentAuditorActorId: "actor_external_auditor",
        status: "passed",
        unresolvedNonConformities: 0,
        completedAt: RECENT_2D,
      },
    ],
    legalConfirmations: [
      {
        confirmationId: "lgl_cn_2026_01",
        targetJurisdiction: "CN_MAINLAND",
        requesterActorId: "actor_privacy_officer",
        counselAttestorActorId: "actor_external_counsel_cn",
        lawFirmOrCounselRef: "PRC-Licensed-Counsel-Opinion-2026-12",
        reviewedPolicyVersion: "ltm.b44.privacy-security-compliance.v1",
        coveredScopes: [
          "facial_biometric_processing",
          "minor_child_protection",
          "generative_ai_deep_synthesis",
          "cross_border_and_vendor_dpa",
        ],
        status: "confirmed_active",
        legalOpinionDigestSha256: b44Sha256("licensed-counsel-opinion-2026-12"),
        confirmedAt: RECENT_2D,
        expiresAt: FUTURE_180D,
      },
    ],
  });
  assert.equal(preIncidentTriggerFail.passed, false);
  assert.ok(
    preIncidentTriggerFail.blockingReasonCodes.includes("TRIGGERED_PI_COMPLIANCE_AUDIT_REQUIRED"),
  );

  // P0-4 regression: Single-actor self-certification using dummy submitter/requester fails closed when actor is in controlAuthorActorIds!
  const singleActorBypassFail = evaluateB44GovernanceAndLegalGate({
    ...baseGovInput,
    controlAuthorActorIds: ["po_alice"],
    evaluatingGateActorId: "po_alice",
    piAudits: [
      {
        auditId: "piaud_alice_dummy",
        cadence: "annual",
        coveredTriggers: ["minor_or_dialogue_surface_launch"],
        submitterActorId: "dummy_nobody",
        independentAuditorActorId: "po_alice",
        status: "passed",
        unresolvedNonConformities: 0,
        completedAt: RECENT_2D,
      },
    ],
    legalConfirmations: [
      {
        confirmationId: "lgl_alice_dummy",
        targetJurisdiction: "CN_MAINLAND",
        requesterActorId: "dummy_nobody",
        counselAttestorActorId: "po_alice",
        lawFirmOrCounselRef: "PRC-Licensed-Counsel-Opinion-2026-12",
        reviewedPolicyVersion: "ltm.b44.privacy-security-compliance.v1",
        coveredScopes: [
          "facial_biometric_processing",
          "minor_child_protection",
          "generative_ai_deep_synthesis",
          "cross_border_and_vendor_dpa",
        ],
        status: "confirmed_active",
        legalOpinionDigestSha256: b44Sha256("licensed-counsel-opinion-2026-12"),
        confirmedAt: RECENT_2D,
        expiresAt: FUTURE_180D,
      },
    ],
  });
  assert.equal(singleActorBypassFail.passed, false);
  assert.ok(
    singleActorBypassFail.blockingReasonCodes.includes("PI_AUDIT_SEPARATION_OF_DUTIES_VIOLATION"),
  );
  assert.ok(
    singleActorBypassFail.blockingReasonCodes.includes(
      "LEGAL_CONFIRMATION_SEPARATION_OF_DUTIES_VIOLATION",
    ),
  );

  const master = evaluateB44MasterReleaseGate({
    policyVersion: "ltm.b44.privacy-security-compliance.v1",
    targetJurisdiction: "CN_MAINLAND",
    nowIso: NOW,
    ropaAndDsr: evaluateB44RopaAndDsrControlMatrix({ activities: makeCompliantRopaActivities() }),
    facialAndGenAi: evaluateB44FacialAndGenAiReleaseGate({
      nowIso: NOW,
      targetJurisdiction: "CN_MAINLAND",
      facialPiaStatus: "approved_active",
      facialPiaExpiresAt: FUTURE_180D,
      reportedDistinctFacialSubjects: 105_000,
      liveObservedDistinctFacialSubjects: 105_000,
      projectedAdditionalFacialSubjects: 0,
      facial100kFilingStatus: "filed_active",
      facial100kFilingReceiptNumber: "CAC-FACE100K-2026-0042",
      facial100kFilingExpiresAt: FUTURE_180D,
      genaiFilingStatus: "filed_active",
      genaiFilingNumber: "CAC-GENAI-2026-SH-00891",
      genaiPublicDisclosurePublished: true,
      illustrativeNonPredictiveDisclosureActive: true,
      deepSynthesisSubjectAuthEnforced: true,
      deepSynthesisAbuseReportingActive: true,
      exportDualLabelProbes: [
        {
          exportId: "exp_01",
          workId: "wrk_01",
          format: "single_image",
          visibleAiLabelPresent: true,
          visibleLabelBurnedIntoPixels: true,
          visibleAreaRatio: 0.03,
          visibleContrastRatio: 7.0,
          containerMetadataPresent: true,
          containerSignatureValid: true,
          implicitWatermarkPresent: true,
          implicitWatermarkAlgorithm: "ltm.spread-spectrum-8band-hmac.v1",
          survivingWatermarkBands: 8,
          requiredWatermarkQuorum: 5,
          recoveredTraceIdMatches: true,
        },
      ],
    }),
    securityBaseline: secOk,
    specializedAssessments: specOk,
    governanceAndLegal: govOk,
  });
  assert.equal(master.passed, true);
  assert.equal(master.gateStatus, "approved");
  assert.equal(master.engineeringControlOnlyNotLegalAdvice, true);
  assert.match(master.decisionDigestSha256, /^[a-f0-9]{64}$/);
});
