import assert from "node:assert/strict";
import test from "node:test";
import {
  B19_PROJECT_STAGES,
  b19Sha256,
  deriveB19DeterministicInvitationToken,
  evaluateB19FreezeRules,
  evaluateB19InvitationResponseStatus,
  evaluateB19RoleActionPermission,
  evaluateB19StageAuthorizationMatrix,
  mintB19ParticipantInvitationToken,
  normalizeAndHashB19Email,
  normalizeB19ParticipantConsentDecision,
  projectB19ParticipantRelatedWorks,
  validateB19DeclaredRelationshipEdge,
  validateB19MinimizedEvidencePackage,
  validateB19RoleLeaseAssignment,
  verifyB19ParticipantInvitationToken,
} from "../dist/b19-family-graph-engine.js";

const SECRET_HEX = "11".repeat(32);
const PEPPER_HEX = "22".repeat(32);
const NOW_ISO = "2026-12-26T10:00:00.000Z";

const adultAlice = {
  participantId: "part_alice",
  actorId: "actor_alice",
  ageStatus: "adult",
  displayLabel: "Alice",
  coGuardianQuorumMode: "all_guardians_required",
  status: "active",
};

const adultBob = {
  participantId: "part_bob",
  actorId: "actor_bob",
  ageStatus: "adult",
  displayLabel: "Bob",
  coGuardianQuorumMode: "all_guardians_required",
  status: "active",
};

const unregisteredCarol = {
  participantId: "part_carol",
  actorId: null,
  ageStatus: "adult",
  displayLabel: "Carol",
  coGuardianQuorumMode: "all_guardians_required",
  status: "invited_unregistered",
};

const minorLeo = {
  participantId: "part_leo",
  actorId: null,
  ageStatus: "minor",
  displayLabel: "Leo",
  coGuardianQuorumMode: "all_guardians_required",
  status: "active",
};

test("B19-R01: user-declared relationships reject biometric/surname/ad/insurance signals and require adult counterparty confirmation", () => {
  // Reject biometric similarity / surname inference / ad / insurance profiling
  for (const forbiddenField of [
    { faceSimilarityScore: 0.98 },
    { biometricEmbeddingSha: "a".repeat(64) },
    { surnameMatchProof: true },
    { adSegmentTag: "family_luxury" },
    { insurancePricingTier: "preferred" },
  ]) {
    assert.throws(
      () =>
        validateB19DeclaredRelationshipEdge({
          graphId: "fg_01",
          edgeId: "edge_bad",
          declaredByActorId: "actor_alice",
          fromParticipant: adultAlice,
          toParticipant: adultBob,
          relationshipType: "spouse",
          declarationBasis: "user_explicit_declaration",
          nowIso: NOW_ISO,
          rawDeclarationPayload: forbiddenField,
        }),
      /POLICY_REJECTED|prohibited|forbidden/i,
    );
  }

  // Adult-to-adult declaration never auto-confirms unilaterally (prevents forged relationships)
  const spouseEdge = validateB19DeclaredRelationshipEdge({
    graphId: "fg_01",
    edgeId: "edge_spouse_1",
    declaredByActorId: "actor_alice",
    fromParticipant: adultAlice,
    toParticipant: adultBob,
    relationshipType: "spouse",
    declarationBasis: "user_explicit_declaration",
    nowIso: NOW_ISO,
  });
  assert.equal(spouseEdge.status, "pending_counterparty_confirmation");
  assert.equal(spouseEdge.requiresCounterpartyConfirmation, true);
  assert.equal(spouseEdge.requiredConfirmingParticipantId, "part_bob");
  assert.equal(spouseEdge.adAndInsuranceProfilingForbidden, true);

  // Guardian-to-minor edge requires live verified B04 guardian authority
  assert.throws(
    () =>
      validateB19DeclaredRelationshipEdge({
        graphId: "fg_01",
        edgeId: "edge_guard_missing",
        declaredByActorId: "actor_alice",
        fromParticipant: adultAlice,
        toParticipant: minorLeo,
        relationshipType: "guardian",
        declarationBasis: "user_explicit_declaration",
        nowIso: NOW_ISO,
      }),
    /verified B04 guardian authority/i,
  );

  const guardianEdge = validateB19DeclaredRelationshipEdge({
    graphId: "fg_01",
    edgeId: "edge_guard_ok",
    declaredByActorId: "actor_alice",
    fromParticipant: adultAlice,
    toParticipant: minorLeo,
    relationshipType: "guardian",
    declarationBasis: "user_explicit_declaration",
    verifiedGuardianAuthorityId: "auth_b04_alice_leo",
    verifiedGuardianAuthorityExpiresAt: "2027-06-01T00:00:00.000Z",
    nowIso: NOW_ISO,
  });
  assert.equal(guardianEdge.status, "active_confirmed");
  assert.equal(guardianEdge.verifiedGuardianAuthorityId, "auth_b04_alice_leo");
});

test("B19-R02: unregistered invitation flow fails closed on non-response expiry and preserves service eligibility on reject/withdraw", () => {
  const minted = mintB19ParticipantInvitationToken({
    tenantId: "tenant_alpha",
    graphId: "fg_01",
    invitationId: "inv_carol_1",
    targetParticipantId: "part_carol",
    inviteeEmail: "Carol.User@example.com",
    proposedRole: "adult_participant",
    projectIds: ["proj_01"],
    requestedStages: ["generation", "print_fulfillment"],
    expiresInHours: 48,
    nowIso: NOW_ISO,
    inviteSecretHex: SECRET_HEX,
    emailPepperHex: PEPPER_HEX,
  });

  const carolEmail = normalizeAndHashB19Email("carol.user@example.com", PEPPER_HEX);
  const verified = verifyB19ParticipantInvitationToken({
    tenantId: "tenant_alpha",
    graphId: "fg_01",
    invitationId: "inv_carol_1",
    targetParticipantId: "part_carol",
    expectedEmailPepperMacHex: minted.emailPepperMacHex,
    responderEmailPepperMacHex: carolEmail.emailPepperMacHex,
    responderVerifiedAgeStatus: "adult",
    proposedRole: "adult_participant",
    expiresAt: minted.expiresAt,
    expectedTokenDigestSha256: minted.tokenDigestSha256,
    presentedToken: minted.inviteToken,
    invitationStatus: "pending",
    nowIso: "2026-12-27T10:00:00.000Z",
    inviteSecretHex: SECRET_HEX,
  });
  assert.equal(verified.valid, true);

  // Minor account cannot claim adult invitation
  assert.throws(
    () =>
      verifyB19ParticipantInvitationToken({
        tenantId: "tenant_alpha",
        graphId: "fg_01",
        invitationId: "inv_carol_1",
        targetParticipantId: "part_carol",
        expectedEmailPepperMacHex: minted.emailPepperMacHex,
        responderEmailPepperMacHex: carolEmail.emailPepperMacHex,
        responderVerifiedAgeStatus: "minor",
        proposedRole: "adult_participant",
        expiresAt: minted.expiresAt,
        expectedTokenDigestSha256: minted.tokenDigestSha256,
        presentedToken: minted.inviteToken,
        invitationStatus: "pending",
        nowIso: "2026-12-27T10:00:00.000Z",
        inviteSecretHex: SECRET_HEX,
      }),
    /verified adult account/i,
  );

  // Negative case 1: long-term non-response expires fail-closed with zero implied consent
  const expiredStatus = evaluateB19InvitationResponseStatus({
    currentStatus: "pending",
    expiresAt: minted.expiresAt,
    nowIso: "2026-12-30T00:00:00.000Z",
  });
  assert.equal(expiredStatus.effectiveStatus, "expired_no_response");
  assert.equal(expiredStatus.impliedConsentGranted, false);

  assert.throws(
    () =>
      verifyB19ParticipantInvitationToken({
        tenantId: "tenant_alpha",
        graphId: "fg_01",
        invitationId: "inv_carol_1",
        targetParticipantId: "part_carol",
        expectedEmailPepperMacHex: minted.emailPepperMacHex,
        responderEmailPepperMacHex: carolEmail.emailPepperMacHex,
        responderVerifiedAgeStatus: "adult",
        proposedRole: "adult_participant",
        expiresAt: minted.expiresAt,
        expectedTokenDigestSha256: minted.tokenDigestSha256,
        presentedToken: minted.inviteToken,
        invitationStatus: "pending",
        nowIso: "2026-12-30T00:00:00.000Z",
        inviteSecretHex: SECRET_HEX,
      }),
    /expired without response/i,
  );

  // Adult reject preserves independent service eligibility; household_admin cannot proxy adult consent
  assert.throws(
    () =>
      normalizeB19ParticipantConsentDecision({
        decisionId: "dec_proxy_attempt",
        projectId: "proj_01",
        graphId: "fg_01",
        participant: adultBob,
        grantorActorId: "actor_alice",
        grantorRole: "self_adult",
        decision: "accept",
        allowedStages: ["generation"],
        nowIso: NOW_ISO,
      }),
    /adult identifiable participant consent can only be decided by that adult/i,
  );

  const bobReject = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_bob_reject",
    projectId: "proj_01",
    graphId: "fg_01",
    participant: adultBob,
    grantorActorId: "actor_bob",
    grantorRole: "self_adult",
    decision: "reject",
    nowIso: NOW_ISO,
  });
  assert.equal(bobReject.independentServiceEligibilityPreserved, true);
  assert.equal(bobReject.serviceEligibilityImpact, "none");
  assert.deepEqual(bobReject.allowedStages, []);

  const bobRestricted = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_bob_restrict",
    projectId: "proj_01",
    graphId: "fg_01",
    participant: adultBob,
    grantorActorId: "actor_bob",
    grantorRole: "self_adult",
    decision: "restrict_purposes",
    allowedStages: ["generation", "print_fulfillment"],
    previousRecord: bobReject,
    nowIso: NOW_ISO,
  });
  assert.deepEqual(bobRestricted.allowedStages, ["generation", "print_fulfillment"]);

  const bobWithdrawn = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_bob_withdraw",
    projectId: "proj_01",
    graphId: "fg_01",
    participant: adultBob,
    grantorActorId: "actor_bob",
    grantorRole: "self_adult",
    decision: "withdraw",
    previousRecord: bobRestricted,
    nowIso: NOW_ISO,
  });
  // Rollback/cancel cannot resurrect withdrawn consent
  assert.throws(
    () =>
      normalizeB19ParticipantConsentDecision({
        decisionId: "dec_bob_resurrect",
        projectId: "proj_01",
        graphId: "fg_01",
        participant: adultBob,
        grantorActorId: "actor_bob",
        grantorRole: "self_adult",
        decision: "accept",
        allowedStages: ["generation"],
        previousRecord: bobWithdrawn,
        isRollbackOrCancelOperation: true,
        nowIso: NOW_ISO,
      }),
    /never resurrect withdrawn participant consent/i,
  );

  const works = projectB19ParticipantRelatedWorks({
    viewerParticipantId: "part_bob",
    items: [
      {
        workRefId: "work_1",
        sourceKind: "b19_project",
        projectId: "proj_01",
        title: "Three Generations Reunion",
        depictedParticipantIds: ["part_alice", "part_bob"],
        viewerDecision: bobRestricted,
        frozen: false,
      },
      {
        workRefId: "work_other",
        sourceKind: "b11_library_asset",
        projectId: null,
        title: "Alice Solo",
        depictedParticipantIds: ["part_alice"],
        viewerDecision: null,
        frozen: false,
      },
    ],
  });
  assert.equal(works.length, 1);
  assert.equal(works[0].workRefId, "work_1");
});

test("B19-R03 & B19-R04: independent role leases & 5-stage matrix enforce co-guardian conflict, minor statutory prohibitions, and TTL expiry", () => {
  // Independent role leases: photographer_agent <= 72h, temporary_collaborator <= 168h, household_admin cannot proxy adult consent
  assert.throws(
    () =>
      validateB19RoleLeaseAssignment({
        leaseId: "lease_photo_too_long",
        graphId: "fg_01",
        actorId: "actor_studio",
        actorVerifiedAgeStatus: "adult",
        role: "photographer_agent",
        targetParticipants: [],
        projectScopeIds: ["proj_01"],
        grantedByActorId: "actor_alice",
        nowIso: NOW_ISO,
        expiresAt: "2027-01-10T10:00:00.000Z",
      }),
    /exceeds maximum allowed 72 hours/i,
  );

  const photoLease = validateB19RoleLeaseAssignment({
    leaseId: "lease_photo_1",
    graphId: "fg_01",
    actorId: "actor_studio",
    actorVerifiedAgeStatus: "adult",
    role: "photographer_agent",
    targetParticipants: [],
    projectScopeIds: ["proj_01"],
    grantedByActorId: "actor_alice",
    nowIso: NOW_ISO,
    expiresAt: "2026-12-28T10:00:00.000Z",
  });

  const collabLease = validateB19RoleLeaseAssignment({
    leaseId: "lease_collab_1",
    graphId: "fg_01",
    actorId: "actor_studio",
    actorVerifiedAgeStatus: "adult",
    role: "temporary_collaborator",
    targetParticipants: [],
    projectScopeIds: ["proj_01"],
    grantedByActorId: "actor_alice",
    nowIso: NOW_ISO,
    expiresAt: "2026-12-31T10:00:00.000Z",
  });

  const adminLease = validateB19RoleLeaseAssignment({
    leaseId: "lease_admin_alice",
    graphId: "fg_01",
    actorId: "actor_alice",
    actorVerifiedAgeStatus: "adult",
    role: "household_admin",
    targetParticipants: [],
    projectScopeIds: [],
    grantedByActorId: "actor_alice",
    nowIso: NOW_ISO,
    expiresAt: "2027-06-01T00:00:00.000Z",
  });

  // At +60h, photographer_agent is expired while temporary_collaborator on the SAME actor remains active independently
  const afterPhotoExpiry = "2026-12-29T12:00:00.000Z";
  const intakeCheck = evaluateB19RoleActionPermission({
    leases: [photoLease, collabLease, adminLease],
    actorId: "actor_studio",
    action: "project:intake_prepare",
    projectId: "proj_01",
    nowIso: afterPhotoExpiry,
  });
  assert.equal(intakeCheck.allowed, false);
  assert.equal(intakeCheck.reasonCode, "ROLE_LEASE_EXPIRED_OR_REVOKED");

  const commentCheck = evaluateB19RoleActionPermission({
    leases: [photoLease, collabLease, adminLease],
    actorId: "actor_studio",
    action: "project:comment",
    projectId: "proj_01",
    nowIso: afterPhotoExpiry,
  });
  assert.equal(commentCheck.allowed, true);
  assert.equal(commentCheck.matchedRole, "temporary_collaborator");

  // household_admin can never proxy adult consent
  const proxyCheck = evaluateB19RoleActionPermission({
    leases: [adminLease],
    actorId: "actor_alice",
    action: "adult:proxy_consent",
    nowIso: NOW_ISO,
  });
  assert.equal(proxyCheck.allowed, false);
  assert.equal(proxyCheck.reasonCode, "ADULT_PROXY_CONSENT_FORBIDDEN");

  // Co-guardians Alice & Bob over minor Leo
  const cgAlice = validateB19RoleLeaseAssignment({
    leaseId: "lease_cg_alice",
    graphId: "fg_01",
    actorId: "actor_alice",
    actorVerifiedAgeStatus: "adult",
    role: "co_guardian",
    targetParticipants: [minorLeo],
    projectScopeIds: [],
    verifiedGuardianAuthorityId: "auth_alice_leo",
    verifiedGuardianAuthorityExpiresAt: "2027-06-01T00:00:00.000Z",
    grantedByActorId: "actor_alice",
    nowIso: NOW_ISO,
    expiresAt: "2027-05-01T00:00:00.000Z",
  });
  const cgBob = validateB19RoleLeaseAssignment({
    leaseId: "lease_cg_bob",
    graphId: "fg_01",
    actorId: "actor_bob",
    actorVerifiedAgeStatus: "adult",
    role: "co_guardian",
    targetParticipants: [minorLeo],
    projectScopeIds: [],
    verifiedGuardianAuthorityId: "auth_bob_leo",
    verifiedGuardianAuthorityExpiresAt: "2027-06-01T00:00:00.000Z",
    grantedByActorId: "actor_bob",
    nowIso: NOW_ISO,
    expiresAt: "2027-05-01T00:00:00.000Z",
  });

  const aliceSelfAccept = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_alice_self",
    projectId: "proj_01",
    graphId: "fg_01",
    participant: adultAlice,
    grantorActorId: "actor_alice",
    grantorRole: "self_adult",
    decision: "restrict_purposes",
    allowedStages: ["generation", "print_fulfillment", "partner_delivery"],
    nowIso: NOW_ISO,
  });

  const aliceGuardianDec = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_alice_leo",
    projectId: "proj_01",
    graphId: "fg_01",
    participant: minorLeo,
    grantorActorId: "actor_alice",
    grantorRole: "co_guardian",
    decision: "restrict_purposes",
    allowedStages: ["generation", "print_fulfillment"],
    nowIso: NOW_ISO,
  });

  // Negative Case 2: Bob (co-guardian) disagrees / rejects -> blocks generation with CO_GUARDIAN_CONFLICT_BLOCKED
  const bobGuardianReject = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_bob_leo_reject",
    projectId: "proj_01",
    graphId: "fg_01",
    participant: minorLeo,
    grantorActorId: "actor_bob",
    grantorRole: "co_guardian",
    decision: "reject",
    nowIso: NOW_ISO,
  });

  const conflictMatrix = evaluateB19StageAuthorizationMatrix({
    projectId: "proj_01",
    graphId: "fg_01",
    stage: "generation",
    requestingActorId: "actor_alice",
    requestingActorRoleLeases: [adminLease, cgAlice],
    participants: [
      {
        participant: adultAlice,
        invitationEffectiveStatus: "not_required",
        adultSelfDecision: aliceSelfAccept,
        activeGuardianLeases: [],
        guardianDecisionsByActorId: {},
        upstreamB04ConsentActive: true,
        upstreamB04GuardianAuthoritiesActiveByActorId: {},
      },
      {
        participant: minorLeo,
        invitationEffectiveStatus: "not_required",
        adultSelfDecision: null,
        activeGuardianLeases: [cgAlice, cgBob],
        guardianDecisionsByActorId: {
          actor_alice: aliceGuardianDec,
          actor_bob: bobGuardianReject,
        },
        upstreamB04ConsentActive: true,
        upstreamB04GuardianAuthoritiesActiveByActorId: {
          actor_alice: true,
          actor_bob: true,
        },
      },
    ],
    activeFreezes: [],
    unconfirmedOrContestedEdgesForProject: [],
    nowIso: NOW_ISO,
  });
  assert.equal(conflictMatrix.allowed, false);
  assert.ok(conflictMatrix.blockingReasonCodes.includes("CO_GUARDIAN_CONFLICT_BLOCKED"));

  // Once Bob also approves generation + print_fulfillment, generation & print_fulfillment pass,
  // while partner_delivery (restricted), public_sharing (minor statutory block), and marketing (minor statutory block) fail!
  const bobGuardianApprove = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_bob_leo_ok",
    projectId: "proj_01",
    graphId: "fg_01",
    participant: minorLeo,
    grantorActorId: "actor_bob",
    grantorRole: "co_guardian",
    decision: "restrict_purposes",
    allowedStages: ["generation", "print_fulfillment"],
    previousRecord: bobGuardianReject,
    nowIso: NOW_ISO,
  });

  const stageExpectations = {
    generation: true,
    print_fulfillment: true,
    partner_delivery: false,
    public_sharing: false,
    marketing: false,
  };
  for (const stage of B19_PROJECT_STAGES) {
    const res = evaluateB19StageAuthorizationMatrix({
      projectId: "proj_01",
      graphId: "fg_01",
      stage,
      requestingActorId: "actor_alice",
      requestingActorRoleLeases: [adminLease, cgAlice],
      participants: [
        {
          participant: adultAlice,
          invitationEffectiveStatus: "not_required",
          adultSelfDecision: aliceSelfAccept,
          activeGuardianLeases: [],
          guardianDecisionsByActorId: {},
          upstreamB04ConsentActive: true,
          upstreamB04GuardianAuthoritiesActiveByActorId: {},
        },
        {
          participant: minorLeo,
          invitationEffectiveStatus: "not_required",
          adultSelfDecision: null,
          activeGuardianLeases: [cgAlice, cgBob],
          guardianDecisionsByActorId: {
            actor_alice: aliceGuardianDec,
            actor_bob: bobGuardianApprove,
          },
          upstreamB04ConsentActive: true,
          upstreamB04GuardianAuthoritiesActiveByActorId: {
            actor_alice: true,
            actor_bob: true,
          },
        },
      ],
      activeFreezes: [],
      unconfirmedOrContestedEdgesForProject: [],
      nowIso: NOW_ISO,
    });
    assert.equal(res.allowed, stageExpectations[stage], `unexpected matrix result for stage ${stage}`);
  }
});

test("B19-R05: dispute, divorce, guardianship change & member exit freeze high-risk stages and enforce minimized digest-only evidence", () => {
  // Raw government ID / raw email / data URI in evidence is rejected
  assert.throws(
    () =>
      validateB19MinimizedEvidencePackage({
        evidenceClass: "identity_challenge_digest",
        evidenceDigestSha256: b19Sha256("forged-kinship-affidavit"),
        summaryCode: "FORGED_KINSHIP_CHALLENGE",
        caseTicketId: "CASE_2026_991",
        redactedIssuerCode: "ID_11010119900307881X",
      }),
    /government IDs|POLICY_REJECTED/i,
  );

  assert.throws(
    () =>
      validateB19MinimizedEvidencePackage({
        evidenceClass: "mutual_settlement_digest",
        evidenceDigestSha256: b19Sha256("divorce-settlement"),
        summaryCode: "DIVORCE_HOUSEHOLD_SEPARATION",
        caseTicketId: "CASE_2026_992",
        redactedIssuerCode: "lawyer@example.com",
      }),
    /raw email addresses/i,
  );

  // Substring email, raw URL, and hyphenated phone in redactedIssuerCode also fail closed (F-06)
  for (const badCode of [
    "Issuer: lawyer@example.com",
    "https://bucket.s3.amazonaws.com/divorce.pdf",
    "TEL_138-0013-8000",
  ]) {
    assert.throws(
      () =>
        validateB19MinimizedEvidencePackage({
          evidenceClass: "mutual_settlement_digest",
          evidenceDigestSha256: b19Sha256("divorce-settlement-2"),
          summaryCode: "DIVORCE_HOUSEHOLD_SEPARATION",
          caseTicketId: "CASE_2026_992B",
          redactedIssuerCode: badCode,
        }),
      /raw email|phone|URLs|canonical uppercase/i,
    );
  }

  // Deterministic HMAC invitation token derivation reproduces exact token without plaintext storage (F-06)
  const det1 = deriveB19DeterministicInvitationToken({
    tenantId: "tenant_alpha",
    graphId: "fg_01",
    invitationId: "inv_det_1",
    targetParticipantId: "part_carol",
    emailPepperMacHex: b19Sha256("carol-email-mac"),
    proposedRole: "adult_participant",
    expiresAt: "2026-12-28T10:00:00.000Z",
    inviteSecretHex: SECRET_HEX,
  });
  const det2 = deriveB19DeterministicInvitationToken({
    tenantId: "tenant_alpha",
    graphId: "fg_01",
    invitationId: "inv_det_1",
    targetParticipantId: "part_carol",
    emailPepperMacHex: b19Sha256("carol-email-mac"),
    proposedRole: "adult_participant",
    expiresAt: "2026-12-28T10:00:00.000Z",
    inviteSecretHex: SECRET_HEX,
  });
  assert.equal(det1.inviteToken, det2.inviteToken);

  const validEvidence = validateB19MinimizedEvidencePackage({
    evidenceClass: "notarized_guardianship_digest",
    evidenceDigestSha256: b19Sha256("notarized-guardianship-order-2026"),
    summaryCode: "GUARDIANSHIP_REASSIGNMENT",
    caseTicketId: "CASE_2026_993",
    redactedIssuerCode: "NOTARY_CN_SH_04",
  });
  assert.equal(validEvidence.caseTicketId, "CASE_2026_993");

  const divorcePlan = evaluateB19FreezeRules({
    trigger: "divorce_separation",
    involvesMinorOrForgedKinship: false,
  });
  assert.deepEqual(divorcePlan.frozenStages, [
    "public_sharing",
    "marketing",
    "print_fulfillment",
    "partner_delivery",
  ]);
  assert.equal(divorcePlan.requiresB10ShareRevocation, true);

  const guardianshipPlan = evaluateB19FreezeRules({
    trigger: "guardianship_change",
    involvesMinorOrForgedKinship: true,
  });
  assert.deepEqual(guardianshipPlan.frozenStages, B19_PROJECT_STAGES);
  assert.equal(guardianshipPlan.defersGuardianRevocationToAdjudication, true);

  // Pair-aware edge check: benign rejected secondary edge does not brick pair that has an active_confirmed edge (F-07)
  const alicePairAccept = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_alice_pair",
    projectId: "proj_pair",
    graphId: "fg_01",
    participant: adultAlice,
    grantorActorId: "actor_alice",
    grantorRole: "self_adult",
    decision: "accept",
    allowedStages: ["generation", "print_fulfillment"],
    nowIso: NOW_ISO,
  });
  const bobPairAccept = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_bob_pair",
    projectId: "proj_pair",
    graphId: "fg_01",
    participant: adultBob,
    grantorActorId: "actor_bob",
    grantorRole: "self_adult",
    decision: "accept",
    allowedStages: ["generation", "print_fulfillment"],
    nowIso: NOW_ISO,
  });
  const benignRejectedPairMatrix = evaluateB19StageAuthorizationMatrix({
    projectId: "proj_pair",
    graphId: "fg_01",
    stage: "print_fulfillment",
    requestingActorId: "actor_alice",
    requestingActorRoleLeases: [],
    participants: [
      {
        participant: adultAlice,
        invitationEffectiveStatus: "not_required",
        adultSelfDecision: alicePairAccept,
        activeGuardianLeases: [],
        guardianDecisionsByActorId: {},
        upstreamB04ConsentActive: true,
        upstreamB04GuardianAuthoritiesActiveByActorId: {},
      },
      {
        participant: adultBob,
        invitationEffectiveStatus: "not_required",
        adultSelfDecision: bobPairAccept,
        activeGuardianLeases: [],
        guardianDecisionsByActorId: {},
        upstreamB04ConsentActive: true,
        upstreamB04GuardianAuthoritiesActiveByActorId: {},
      },
    ],
    activeFreezes: [],
    projectRelationshipEdges: [
      {
        edgeId: "e_confirmed_sibling",
        fromParticipantId: "part_alice",
        toParticipantId: "part_bob",
        status: "active_confirmed",
      },
      {
        edgeId: "e_mistaken_parent_rejected",
        fromParticipantId: "part_bob",
        toParticipantId: "part_alice",
        status: "rejected_by_counterparty",
      },
    ],
    nowIso: NOW_ISO,
  });
  assert.equal(benignRejectedPairMatrix.allowed, true);

  // Active divorce freeze blocks print_fulfillment even when participant consent existed earlier
  const aliceAcceptAll = normalizeB19ParticipantConsentDecision({
    decisionId: "dec_alice_all",
    projectId: "proj_02",
    graphId: "fg_01",
    participant: adultAlice,
    grantorActorId: "actor_alice",
    grantorRole: "self_adult",
    decision: "accept",
    allowedStages: [...B19_PROJECT_STAGES],
    nowIso: NOW_ISO,
  });

  const frozenMatrix = evaluateB19StageAuthorizationMatrix({
    projectId: "proj_02",
    graphId: "fg_01",
    stage: "print_fulfillment",
    requestingActorId: "actor_alice",
    requestingActorRoleLeases: [],
    participants: [
      {
        participant: adultAlice,
        invitationEffectiveStatus: "not_required",
        adultSelfDecision: aliceAcceptAll,
        activeGuardianLeases: [],
        guardianDecisionsByActorId: {},
        upstreamB04ConsentActive: true,
        upstreamB04GuardianAuthoritiesActiveByActorId: {},
      },
    ],
    activeFreezes: [
      {
        freezeId: "frz_divorce_1",
        graphId: "fg_01",
        trigger: "divorce_separation",
        status: "active_frozen",
        affectedParticipantIds: ["part_alice", "part_bob"],
        affectedProjectIds: ["proj_02"],
        frozenStages: divorcePlan.frozenStages,
        blocksRoleEscalation: true,
      },
    ],
    unconfirmedOrContestedEdgesForProject: [],
    nowIso: NOW_ISO,
  });
  assert.equal(frozenMatrix.allowed, false);
  assert.ok(frozenMatrix.blockingReasonCodes.includes("FROZEN_BY_DIVORCE_SEPARATION"));
});
