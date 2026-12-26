import assert from "node:assert/strict";
import test from "node:test";
import {
  assertB11ClosedObjectKeys,
  assertB11NoAdultProxyMarketingOrPublicShare,
  buildB11AssetGovernanceCard,
  buildB11LayeredLibraryView,
  computeB11LibraryQuotaSummary,
  computeB11TenantScopedDedupKey,
  evaluateB11LifecycleTransitionRules,
  evaluateB11QuotaMutationAdmission,
  evaluateB11SharedDeletionConflict,
  mintB11HouseholdInvitationToken,
  validateB11ExplicitPersonAlias,
  verifyB11HouseholdInvitationAcceptance,
} from "../dist/b11-family-library-engine.js";

const NOW_ISO = "2026-12-26T02:00:00.000Z";

test("B11 engine 1: B11-R01 & B11-R03 — unified library strictly separates raw_media vs derived_work layers and builds complete asset governance cards", () => {
  const alias = validateB11ExplicitPersonAlias({
    aliasId: "alias-grandma-1",
    libraryScopeId: "hh-family-1",
    participantId: "part-grandma-1",
    displayAlias: "外婆（青年至百岁纪念）",
    explicitSubjectOrGuardianConfirmed: true,
    mergeBasis: "explicit_participant_consent",
  });
  assert.equal(alias.identityBindingMode, "explicit_participant_bound");

  const rawAsset = {
    assetId: "raw-photo-01",
    libraryScopeId: "hh-family-1",
    scopeKind: "household",
    layer: "raw_media",
    derivedKind: null,
    title: "1985 家庭合影原片",
    ownerActorId: "user-alice",
    uploaderActorId: "user-alice",
    participantIds: ["part-alice", "part-grandma-1"],
    projectId: null,
    sourceRawAssetId: null,
    versionNumber: 1,
    byteLength: 5 * 1024 * 1024,
    lifecycleState: "active",
    purposes: ["age_transformation", "family_library"],
    albumIds: [],
    favoritedByActorIds: ["user-alice"],
    boundOrders: [],
    activeShareIds: [],
    activeRetentionUntil: "2027-12-26T00:00:00.000Z",
    archiveRetentionUntil: "2028-12-26T00:00:00.000Z",
    createdAt: NOW_ISO,
  };

  const derivedWorkV1 = {
    assetId: "work-derived-v1",
    libraryScopeId: "hh-family-1",
    scopeKind: "household",
    layer: "derived_work",
    derivedKind: "certified_work",
    title: "外婆 20–90 岁艺术模拟 v1",
    ownerActorId: "user-alice",
    uploaderActorId: "user-alice",
    participantIds: ["part-grandma-1"],
    projectId: "proj-grandma-timeline",
    sourceRawAssetId: "raw-photo-01",
    versionNumber: 1,
    byteLength: 8 * 1024 * 1024,
    lifecycleState: "active",
    purposes: ["age_transformation", "family_library", "print_fulfillment"],
    albumIds: ["alb-spring-festival"],
    favoritedByActorIds: ["user-alice", "user-bob"],
    boundOrders: [{ orderId: "ord-print-1001", orderKind: "print", status: "paid" }],
    activeShareIds: ["shr-link-1"],
    activeRetentionUntil: "2027-12-26T00:00:00.000Z",
    archiveRetentionUntil: "2028-12-26T00:00:00.000Z",
    createdAt: NOW_ISO,
  };

  const derivedWorkV2 = {
    ...derivedWorkV1,
    assetId: "work-derived-v2",
    title: "外婆 20–90 岁艺术模拟精修版 v2",
    versionNumber: 2,
    boundOrders: [],
  };

  const quota = computeB11LibraryQuotaSummary({
    configuredPlanTier: "family_plus",
    planExpiresAtIso: "2027-06-01T00:00:00.000Z",
    nowIso: NOW_ISO,
    assets: [
      { assetId: rawAsset.assetId, dedupKey: "dk-1", byteLength: rawAsset.byteLength, lifecycleState: "active", boundOrders: [] },
      { assetId: derivedWorkV1.assetId, dedupKey: "dk-2", byteLength: derivedWorkV1.byteLength, lifecycleState: "active", boundOrders: derivedWorkV1.boundOrders },
      { assetId: derivedWorkV2.assetId, dedupKey: "dk-2", byteLength: derivedWorkV2.byteLength, lifecycleState: "active", boundOrders: [] },
    ],
  });
  assert.equal(quota.deduplicatedSavedBytes, 8 * 1024 * 1024);
  assert.deepEqual(quota.paidPrintHoldAssetIds, ["work-derived-v1"]);

  const view = buildB11LayeredLibraryView({
    libraryScopeId: "hh-family-1",
    scopeKind: "household",
    viewerActorId: "user-alice",
    assets: [rawAsset, derivedWorkV1, derivedWorkV2],
    personAliases: [alias],
    albums: [{ albumId: "alb-spring-festival", title: "春节团圆纪念册", assetIds: ["work-derived-v1", "work-derived-v2"] }],
    quota,
  });

  assert.equal(view.rawMediaLayer.storageGovernanceStore, "governed_raw_intake_store");
  assert.equal(view.rawMediaLayer.totalCount, 1);
  assert.equal(view.derivedWorksLayer.storageGovernanceStore, "governed_derived_artifact_store");
  assert.equal(view.derivedWorksLayer.totalCount, 2);
  assert.equal(view.projects.length, 1);
  assert.equal(view.projects[0].versionCount, 2);
  assert.equal(view.projects[0].latestVersion, 2);
  assert.equal(view.orders.length, 1);
  assert.equal(view.favoritesForActor.includes("raw-photo-01"), true);

  // Governance card on paid-print-bound shared asset blocks deletion while exposing purposes, targets, retention, consent & download
  const card = buildB11AssetGovernanceCard({
    asset: derivedWorkV1,
    householdMemberActorIds: ["user-alice", "user-bob"],
    consentStatuses: [{ participantId: "part-grandma-1", purpose: "age_transformation", status: "active" }],
    signedDownloadPath: "/v1/library/b11/assets/work-derived-v1/download?sig=abc",
  });
  assert.equal(card.retention.paidPrintOrderHoldActive, true);
  assert.equal(card.downloadEntrypoint.available, true);
  assert.equal(card.deletionEntrypoint.available, false);
  assert.equal(card.deletionEntrypoint.deletionMode, "blocked_by_paid_print_order");

  // Raw media also blocks download immediately when participant consent is withdrawn or upstream media is erased
  const rawWithdrawnCard = buildB11AssetGovernanceCard({
    asset: rawAsset,
    householdMemberActorIds: ["user-alice", "user-bob"],
    consentStatuses: [
      { participantId: "part-alice", purpose: "age_transformation", status: "active" },
      { participantId: "part-grandma-1", purpose: "age_transformation", status: "withdrawn" },
    ],
    signedDownloadPath: "/v1/library/b11/assets/raw-photo-01/download?sig=raw",
  });
  assert.equal(rawWithdrawnCard.downloadEntrypoint.available, false);
  assert.equal(rawWithdrawnCard.downloadEntrypoint.blockedReason, "PARTICIPANT_CONSENT_WITHDRAWN");

  const upstreamErasedCard = buildB11AssetGovernanceCard({
    asset: derivedWorkV2,
    householdMemberActorIds: ["user-alice", "user-bob"],
    consentStatuses: [{ participantId: "part-grandma-1", purpose: "age_transformation", status: "active" }],
    signedDownloadPath: "/v1/library/b11/assets/work-derived-v2/download?sig=v2",
    upstreamRevokedOrDeletedReason: "UPSTREAM_SAFETY_TAKEDOWN",
  });
  assert.equal(upstreamErasedCard.downloadEntrypoint.available, false);
  assert.equal(upstreamErasedCard.downloadEntrypoint.blockedReason, "UPSTREAM_SAFETY_TAKEDOWN");

  // Unshared solo asset in a multi-member household shows immediate_personal_delete (exact parity with /delete-requests)
  const soloInHouseholdCard = buildB11AssetGovernanceCard({
    asset: {
      ...rawAsset,
      assetId: "alice-solo-unshared",
      participantIds: ["part-alice"],
      favoritedByActorIds: ["user-alice"],
      albumIds: [],
    },
    householdMemberActorIds: ["user-alice", "user-bob"],
    consentStatuses: [{ participantId: "part-alice", purpose: "age_transformation", status: "active" }],
    signedDownloadPath: "/v1/library/b11/assets/alice-solo-unshared/download?sig=solo",
    viewingActorId: "user-alice",
    coParticipantOwnerActorIds: ["user-alice"],
  });
  assert.equal(soloInHouseholdCard.deletionEntrypoint.deletionMode, "immediate_personal_delete");
});

test("B11 engine 2: B11-R02, Constraint 1 & Negative Case 1 — blocks implicit surname/device/uploader auto-merge, blocks wrong-email invitation acceptance & forbids adult proxy consent for marketing/public sharing", () => {
  // 1. Implicit identity merge flags rejected at schema level and mergeBasis level
  for (const illegalKey of ["sameLastName", "sameDeviceId", "uploaderDeclaredSamePerson", "crossTenantDedupLookup"]) {
    assert.throws(
      () => assertB11ClosedObjectKeys({ [illegalKey]: true }, ["allowed"], "identityInput"),
      (err) => err?.code === "VALIDATION_FAILED" && err?.details?.catalogCode === "IMPLICIT_IDENTITY_MERGE_FORBIDDEN",
    );
  }
  assert.throws(
    () =>
      validateB11ExplicitPersonAlias({
        aliasId: "alias-bad",
        libraryScopeId: "hh-1",
        participantId: "part-1",
        displayAlias: "同姓自动合并",
        explicitSubjectOrGuardianConfirmed: true,
        mergeBasis: "same_surname_heuristic",
      }),
    (err) => err?.details?.catalogCode === "IMPLICIT_IDENTITY_MERGE_FORBIDDEN",
  );

  // 2. Negative Case 1 ("邀请发错邮箱"): wrong email account cannot accept invitation; revoked invitation returns 410
  const secretHex = "a".repeat(64);
  const minted = mintB11HouseholdInvitationToken({
    tenantId: "tenant-1",
    householdId: "hh-family-1",
    invitationId: "inv-001",
    inviteeEmail: "sister.intended@example.com",
    role: "editor",
    expiresAtIso: "2027-01-05T00:00:00.000Z",
    tenantInviteSecretHex: secretHex,
  });

  assert.throws(
    () =>
      verifyB11HouseholdInvitationAcceptance({
        rawInviteToken: minted.rawInviteToken,
        expectedTenantId: "tenant-1",
        expectedHouseholdId: "hh-family-1",
        expectedInvitationId: "inv-001",
        expectedRole: "editor",
        expectedExpiresAtIso: "2027-01-05T00:00:00.000Z",
        expectedTokenMacHex: minted.tokenMacHex,
        expectedInviteeEmailMacHex: minted.inviteeEmailMacHex,
        invitationStatus: "pending",
        acceptingActorVerifiedEmail: "wrong.stranger@example.com",
        tenantInviteSecretHex: secretHex,
        nowIso: NOW_ISO,
      }),
    (err) => err?.code === "AUTH_FORBIDDEN" && err?.details?.catalogCode === "INVITATION_EMAIL_MISMATCH",
  );

  assert.throws(
    () =>
      verifyB11HouseholdInvitationAcceptance({
        rawInviteToken: minted.rawInviteToken,
        expectedTenantId: "tenant-1",
        expectedHouseholdId: "hh-family-1",
        expectedInvitationId: "inv-001",
        expectedRole: "editor",
        expectedExpiresAtIso: "2027-01-05T00:00:00.000Z",
        expectedTokenMacHex: minted.tokenMacHex,
        expectedInviteeEmailMacHex: minted.inviteeEmailMacHex,
        invitationStatus: "revoked",
        acceptingActorVerifiedEmail: "sister.intended@example.com",
        tenantInviteSecretHex: secretHex,
        nowIso: NOW_ISO,
      }),
    (err) => err?.httpStatus === 410 && err?.details?.catalogCode === "INVITATION_REVOKED",
  );

  const okAccept = verifyB11HouseholdInvitationAcceptance({
    rawInviteToken: minted.rawInviteToken,
    expectedTenantId: "tenant-1",
    expectedHouseholdId: "hh-family-1",
    expectedInvitationId: "inv-001",
    expectedRole: "editor",
    expectedExpiresAtIso: "2027-01-05T00:00:00.000Z",
    expectedTokenMacHex: minted.tokenMacHex,
    expectedInviteeEmailMacHex: minted.inviteeEmailMacHex,
    invitationStatus: "pending",
    acceptingActorVerifiedEmail: "Sister.Intended@example.com",
    tenantInviteSecretHex: secretHex,
    nowIso: NOW_ISO,
  });
  assert.equal(okAccept.verified, true);

  // 3. Constraint 1: Adult member Alice CANNOT consent to marketing or public sharing on behalf of adult member Bob!
  assert.throws(
    () =>
      assertB11NoAdultProxyMarketingOrPublicShare({
        actingActorId: "user-alice",
        requestedAction: "marketing_opt_in",
        depictedParticipants: [
          {
            participantId: "part-alice",
            ownerActorId: "user-alice",
            minorStatus: "adult",
            activeSelfPurposes: ["marketing", "public_sharing"],
            activeGuardianPurposes: [],
            verifiedGuardianActorId: null,
          },
          {
            participantId: "part-bob",
            ownerActorId: "user-bob",
            minorStatus: "adult",
            activeSelfPurposes: ["age_transformation"],
            activeGuardianPurposes: [],
            verifiedGuardianActorId: null,
          },
        ],
      }),
    (err) => err?.code === "AUTH_FORBIDDEN" && err?.details?.catalogCode === "ADULT_PROXY_CONSENT_FORBIDDEN",
  );

  assert.throws(
    () =>
      assertB11NoAdultProxyMarketingOrPublicShare({
        actingActorId: "user-alice",
        requestedAction: "public_share_publish",
        depictedParticipants: [
          {
            participantId: "part-bob",
            ownerActorId: "user-bob",
            minorStatus: "adult",
            activeSelfPurposes: ["age_transformation"],
            activeGuardianPurposes: [],
            verifiedGuardianActorId: null,
          },
        ],
      }),
    (err) => err?.code === "AUTH_FORBIDDEN" && err?.details?.catalogCode === "ADULT_PROXY_CONSENT_FORBIDDEN",
  );

  // Private "sharing" consent does NOT satisfy "public_share_publish" even for actingActorId!
  assert.throws(
    () =>
      assertB11NoAdultProxyMarketingOrPublicShare({
        actingActorId: "user-alice",
        requestedAction: "public_share_publish",
        depictedParticipants: [
          {
            participantId: "part-alice",
            ownerActorId: "user-alice",
            minorStatus: "adult",
            activeSelfPurposes: ["age_transformation", "sharing"],
            activeGuardianPurposes: [],
            verifiedGuardianActorId: null,
          },
        ],
      }),
    (err) => err?.code === "CONSENT_REQUIRED",
  );
});

test("B11 engine 3: B11-R04, Constraint 2 & Negative Case 3 — tenant-peppered non-correlatable dedup, no-silent-delete quota enforcement & paid print order retention on quota expiry", () => {
  const sameImageSha = "c".repeat(64);
  const dkTenantA = computeB11TenantScopedDedupKey({
    tenantDedupSecretHex: "1".repeat(64),
    tenantId: "tenant-a",
    libraryScopeId: "hh-1",
    layer: "raw_media",
    contentSha256: sameImageSha,
  });
  const dkTenantB = computeB11TenantScopedDedupKey({
    tenantDedupSecretHex: "2".repeat(64),
    tenantId: "tenant-b",
    libraryScopeId: "hh-1",
    layer: "raw_media",
    contentSha256: sameImageSha,
  });
  const dkDifferentHouseholdSameTenant = computeB11TenantScopedDedupKey({
    tenantDedupSecretHex: "1".repeat(64),
    tenantId: "tenant-a",
    libraryScopeId: "hh-2",
    layer: "raw_media",
    contentSha256: sameImageSha,
  });
  assert.notEqual(dkTenantA, dkTenantB);
  assert.notEqual(dkTenantA, dkDifferentHouseholdSameTenant);

  // Paid plan expired -> downgrades active quota to free (50 MiB), overActiveQuotaFreeze = true, existing content NOT deleted!
  const expiredPaidSummary = computeB11LibraryQuotaSummary({
    configuredPlanTier: "pro",
    planExpiresAtIso: "2026-12-01T00:00:00.000Z", // expired before NOW_ISO
    nowIso: NOW_ISO,
    assets: [
      {
        assetId: "print-master-1",
        dedupKey: dkTenantA,
        byteLength: 80 * 1024 * 1024, // 80 MiB > 50 MiB free quota
        lifecycleState: "active",
        boundOrders: [{ orderId: "ord-paid-print-9", orderKind: "print", status: "in_production" }],
      },
    ],
  });
  assert.equal(expiredPaidSummary.planExpiredDowngradedToFree, true);
  assert.equal(expiredPaidSummary.overActiveQuotaFreeze, true);
  assert.equal(expiredPaidSummary.silentDeletionAllowed, false);
  assert.deepEqual(expiredPaidSummary.paidPrintHoldAssetIds, ["print-master-1"]);

  // New upload fails closed with 429 QUOTA_EXCEEDED without deleting existing assets
  assert.throws(
    () =>
      evaluateB11QuotaMutationAdmission({
        quotaSummary: expiredPaidSummary,
        operation: "register_active",
        incomingPhysicalBytesDelta: 5 * 1024 * 1024,
        isDeduplicatedHit: false,
        targetAssetHasActivePaidPrintOrder: false,
      }),
    (err) => err?.httpStatus === 429 && err?.details?.silentDeletionPerformed === false,
  );

  // Negative Case 3: Quota expiry sweep retains active paid print master intact; archival/deletion of paid-print asset is blocked!
  const sweepDecision = evaluateB11QuotaMutationAdmission({
    quotaSummary: expiredPaidSummary,
    operation: "quota_expiry_sweep",
    incomingPhysicalBytesDelta: 0,
    isDeduplicatedHit: false,
    targetAssetHasActivePaidPrintOrder: true,
  });
  assert.equal(sweepDecision.existingContentPreserved, true);
  assert.equal(sweepDecision.paidPrintOrderProtected, true);
  assert.equal(sweepDecision.actionOutcome, "retained_active_for_paid_print_fulfillment");

  assert.throws(
    () =>
      evaluateB11QuotaMutationAdmission({
        quotaSummary: expiredPaidSummary,
        operation: "archive_asset",
        incomingPhysicalBytesDelta: 0,
        isDeduplicatedHit: false,
        targetAssetHasActivePaidPrintOrder: true,
      }),
    (err) => err?.code === "VERSION_CONFLICT",
  );
});

test("B11 engine 4: B11-R05, Constraint 3 & Negative Case 2 — shared deletion conflict freeze/appeal, member exit, admin account deletion succession & guardianship transfer", () => {
  const sharedAsset = {
    assetId: "shared-family-video-1",
    libraryScopeId: "hh-family-1",
    scopeKind: "household",
    layer: "derived_work",
    derivedKind: "video_story",
    title: "三代同堂纪念短片",
    ownerActorId: "user-admin-dad",
    uploaderActorId: "user-admin-dad",
    participantIds: ["part-dad", "part-mom", "part-kid"],
    projectId: "proj-family-1",
    sourceRawAssetId: "raw-family-1",
    versionNumber: 1,
    byteLength: 20 * 1024 * 1024,
    lifecycleState: "active",
    purposes: ["age_transformation", "family_library"],
    albumIds: ["alb-family-main"],
    favoritedByActorIds: ["user-mom"],
    boundOrders: [],
    activeShareIds: ["shr-1"],
    activeRetentionUntil: "2027-12-26T00:00:00.000Z",
    archiveRetentionUntil: "2028-12-26T00:00:00.000Z",
    createdAt: NOW_ISO,
  };

  // Constraint 3: Deletion in shared household with co-stakeholders triggers deletion_conflict_frozen + immediate share suspension + appeal
  const conflict = evaluateB11SharedDeletionConflict({
    requestingActorId: "user-admin-dad",
    asset: sharedAsset,
    activeHouseholdMemberActorIds: ["user-admin-dad", "user-mom"],
    coParticipantOwnerActorIds: ["user-admin-dad", "user-mom"],
  });
  assert.equal(conflict.conflictDetected, true);
  assert.equal(conflict.nextLifecycleState, "deletion_conflict_frozen");
  assert.equal(conflict.suspendExternalSharesImmediately, true);
  assert.equal(conflict.appealAllowed, true);
  assert.deepEqual(conflict.conflictingStakeholderActorIds, ["user-mom"]);

  // Negative Case 2: Household admin account deleted -> deterministically promotes adult editor 'user-mom' to household_admin without losing family assets!
  const adminDeletedDecision = evaluateB11LifecycleTransitionRules({
    eventKind: "account_closure",
    targetActorId: "user-admin-dad",
    members: [
      { actorId: "user-admin-dad", role: "household_admin", isAdult: true, joinedAtIso: "2026-01-01T00:00:00.000Z", status: "active" },
      { actorId: "user-mom", role: "editor", isAdult: true, joinedAtIso: "2026-01-02T00:00:00.000Z", status: "active" },
    ],
    householdAssets: [
      sharedAsset,
      {
        ...sharedAsset,
        assetId: "dad-sole-raw-1",
        participantIds: ["part-dad"],
        albumIds: ["alb-family-main"], // Even if placed in a household album, closed user's solo portrait is erased!
        favoritedByActorIds: [],
      },
    ],
  });
  assert.equal(adminDeletedDecision.ruleId, "B11-RULE-ADMIN-ACCOUNT-CLOSURE-SUCCESSION-V1");
  assert.equal(adminDeletedDecision.householdStatusAfter, "active");
  assert.equal(adminDeletedDecision.electedSuccessorAdminActorId, "user-mom");
  assert.deepEqual(adminDeletedDecision.restrictedMultiPersonAssetIds, ["shared-family-video-1"]);
  assert.deepEqual(adminDeletedDecision.scheduledPersonalErasureAssetIds, ["dad-sole-raw-1"]);

  // Guardianship transfer revokes prior guardian access and transfers minor's assets to verified new guardian
  const guardianshipDecision = evaluateB11LifecycleTransitionRules({
    eventKind: "guardianship_change",
    targetActorId: "user-admin-dad",
    minorParticipantId: "part-kid",
    newGuardianActorId: "user-mom",
    newGuardianVerified: true,
    members: [
      { actorId: "user-admin-dad", role: "guardian", isAdult: true, joinedAtIso: "2026-01-01T00:00:00.000Z", status: "active" },
      { actorId: "user-mom", role: "guardian", isAdult: true, joinedAtIso: "2026-01-02T00:00:00.000Z", status: "active" },
    ],
    householdAssets: [sharedAsset],
  });
  assert.equal(guardianshipDecision.ruleId, "B11-RULE-GUARDIANSHIP-TRANSFER-V1");
  assert.equal(guardianshipDecision.newStewardActorId, "user-mom");
  assert.deepEqual(guardianshipDecision.revokedAccessActorIds, ["user-admin-dad"]);
  assert.deepEqual(guardianshipDecision.guardianshipTransferredAssetIds, ["shared-family-video-1"]);
});
