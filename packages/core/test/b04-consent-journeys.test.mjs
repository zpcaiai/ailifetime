import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  CONSENT_JOURNEY_KINDS,
  ConsentJourneyAuthority,
  DomainError,
  LifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "../dist/index.js";

const BASE_MS = Date.parse("2026-08-25T10:00:00.000Z");

function createTestHarness() {
  let currentMs = BASE_MS;
  const directory = mkdtempSync(join(tmpdir(), "ltm-b04-journeys-"));
  const databasePath = join(directory, "runtime.sqlite");
  const keys = generateKeyPairSync("ed25519");
  const privateKeyPem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const trustedKey = {
    issuer: "b04-identity-authority",
    provider: "b04-registry",
    keyId: "b04-key-1",
    algorithm: "Ed25519",
    publicKeyPem: keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
    allowedScopes: ["identity.*", "B04:rights-task-receipt:v1:*"],
    allowedEnvironments: ["sandbox"],
  };
  const runtime = new LifeTimeMachineRuntime({
    databasePath,
    clock: { now: () => new Date(currentMs) },
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3_600_000,
    trustedEvidenceKeys: [trustedKey],
    allowLegacyConsentPolicy: true,
  });
  const authority = new ConsentJourneyAuthority(runtime);
  const tenantId = "tenant-b04-journeys";
  const service = {
    actorId: "b04-registrar-service",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    purpose: "identity_verification",
    requestId: "b04-service-req",
    stepUp: true,
  };

  function registerEvidence(evidenceId, scope, artifactSha256 = "1".repeat(64)) {
    const issuedAt = new Date(currentMs - 60_000).toISOString();
    const expiresAt = new Date(currentMs + 200 * 24 * 3_600_000).toISOString();
    const signed = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId,
        tenantId,
        issuer: trustedKey.issuer,
        provider: trustedKey.provider,
        environment: "sandbox",
        scope,
        artifactSha256,
        issuedAt,
        expiresAt,
        nonce: `nonce-${evidenceId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedKey.keyId,
      },
      privateKeyPem,
    );
    runtime.registerExternalEvidence(
      { ...service, operationId: `ev:${evidenceId}` },
      { evidence: signed, idempotencyKey: `ev:${evidenceId}` },
    );
  }

  function registerParticipant({ participantId, ownerActorId, minorStatus = "adult", ttlDays = 180 }) {
    const expiresAt = new Date(currentMs + ttlDays * 24 * 3_600_000).toISOString();
    const mutation = {
      operation: "participant.register",
      tenantId,
      participantId,
      ownerActorId,
      minorStatus,
      expiresAt,
      expectedVersion: null,
    };
    const evidenceId = `ev-part-${participantId}`;
    registerEvidence(evidenceId, participantEvidenceScope(mutation));
    runtime.registerParticipant(
      { ...service, operationId: `part:${participantId}` },
      { ...mutation, evidenceId, idempotencyKey: `part:${participantId}` },
    );
  }

  function grantAuthority({ authorizationId, authorizedActorId, participantId, capacity, scope, ttlDays = 90 }) {
    const expiresAt = new Date(currentMs + ttlDays * 24 * 3_600_000).toISOString();
    const canonicalScope = { resource: scope.resource, actions: [...scope.actions].sort() };
    const mutation = {
      operation: "participant-authority.grant",
      tenantId,
      authorizationId,
      authorizedActorId,
      participantId,
      capacity,
      scope: canonicalScope,
      expiresAt,
    };
    const evidenceId = `ev-auth-${authorizationId}`;
    registerEvidence(evidenceId, participantEvidenceScope(mutation));
    return runtime.grantParticipantAuthority(
      { ...service, operationId: `auth:${authorizationId}` },
      { ...mutation, evidenceId, idempotencyKey: `auth:${authorizationId}` },
    ).value;
  }

  return {
    runtime,
    authority,
    tenantId,
    advanceMs(deltaMs) {
      currentMs += deltaMs;
    },
    nowIso() {
      return new Date(currentMs).toISOString();
    },
    registerParticipant,
    grantAuthority,
    cleanup() {
      runtime.close();
      rmSync(directory, { recursive: true, force: true });
    },
  };
}

const VALID_UI = {
  separateFromGeneralTos: true,
  generalTosBundledOnly: false,
  precheckedBoxes: false,
  equalRejectProminence: true,
  bundledUnrelatedPurposes: false,
  confirmShamingUsed: false,
};

test("B04-R01/R02 establishes all 5 distinct consent journeys with full receipt bindings and blocks ToS bundling & dark patterns", async (t) => {
  const h = createTestHarness();
  t.after(() => h.cleanup());
  assert.equal(CONSENT_JOURNEY_KINDS.length, 5);

  h.registerParticipant({ participantId: "part-self-1", ownerActorId: "actor-uploader-1", minorStatus: "adult" });
  h.registerParticipant({ participantId: "part-other-1", ownerActorId: "actor-friend-1", minorStatus: "adult" });
  h.registerParticipant({ participantId: "part-minor-1", ownerActorId: "actor-parent-1", minorStatus: "minor" });
  h.registerParticipant({ participantId: "part-studio-1", ownerActorId: "actor-customer-1", minorStatus: "adult" });
  h.registerParticipant({ participantId: "part-partner-1", ownerActorId: "actor-b2b-user-1", minorStatus: "adult" });

  const uploader = {
    actorId: "actor-uploader-1",
    tenantId: h.tenantId,
    roles: ["consumer"],
    purpose: "age_transformation",
    requestId: "req-self-1",
  };

  // Reject ToS-only bundled consent ("勾选服务条款不能替代特定敏感信息/肖像授权")
  await assert.rejects(
    () =>
      h.authority.recordJourneyConsent(uploader, {
        journeyKind: "uploader_self",
        participantId: "part-self-1",
        assetId: "asset-self-1",
        scope: { resource: "media.asset:asset-self-1", actions: ["ingest", "transform"] },
        processingPurpose: "age_transformation",
        productFeature: "age_timeline",
        channel: "web",
        privacyPolicyVersion: "pp-2026.08",
        generalTermsSha256: "a".repeat(64),
        portraitDisclosureSha256: "a".repeat(64),
        evidenceSha256: "b".repeat(64),
        uiAttestation: { ...VALID_UI, generalTosBundledOnly: true },
        idempotencyKey: "idem-tos-bundled",
      }),
    (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
  );

  // Reject dark-pattern prechecked boxes ("不得用暗黑模式诱导授权")
  await assert.rejects(
    () =>
      h.authority.recordJourneyConsent(uploader, {
        journeyKind: "uploader_self",
        participantId: "part-self-1",
        assetId: "asset-self-1",
        scope: { resource: "media.asset:asset-self-1", actions: ["ingest", "transform"] },
        processingPurpose: "age_transformation",
        productFeature: "age_timeline",
        channel: "web",
        privacyPolicyVersion: "pp-2026.08",
        generalTermsSha256: "1".repeat(64),
        portraitDisclosureSha256: "2".repeat(64),
        evidenceSha256: "3".repeat(64),
        uiAttestation: { ...VALID_UI, precheckedBoxes: true },
        idempotencyKey: "idem-dark-pattern",
      }),
    (err) => err instanceof DomainError && err.code === "VALIDATION_FAILED",
  );

  // 1. uploader_self succeeds
  const selfReceipt = await h.authority.recordJourneyConsent(uploader, {
    journeyKind: "uploader_self",
    participantId: "part-self-1",
    assetId: "asset-self-1",
    scope: { resource: "media.asset:asset-self-1", actions: ["ingest", "transform"] },
    processingPurpose: "age_transformation",
    productFeature: "age_timeline",
    channel: "web",
    privacyPolicyVersion: "pp-2026.08",
    generalTermsSha256: "1".repeat(64),
    portraitDisclosureSha256: "2".repeat(64),
    evidenceSha256: "3".repeat(64),
    expiresAt: "2026-10-25T10:00:00.000Z",
    uiAttestation: VALID_UI,
    idempotencyKey: "idem-self-ok",
  });
  assert.equal(selfReceipt.journeyKind, "uploader_self");
  assert.equal(selfReceipt.productFeature, "age_timeline");
  assert.equal(selfReceipt.channel, "web");
  assert.equal(selfReceipt.privacyPolicyVersion, "pp-2026.08");
  assert.equal(selfReceipt.revocationStatus, "active");
  assert.match(selfReceipt.receiptSha256, /^[a-f0-9]{64}$/);

  // 2. other_adult succeeds via direct invited subject session
  const friendActor = {
    actorId: "actor-friend-1",
    tenantId: h.tenantId,
    roles: ["consumer"],
    purpose: "age_transformation",
    requestId: "req-friend-1",
  };
  const otherAdultReceipt = await h.authority.recordJourneyConsent(friendActor, {
    journeyKind: "other_adult",
    participantId: "part-other-1",
    assetId: "asset-group-1",
    scope: { resource: "media.asset:asset-group-1", actions: ["ingest", "transform"] },
    processingPurpose: "age_transformation",
    productFeature: "family_scene",
    channel: "wechat_mini",
    privacyPolicyVersion: "pp-2026.08",
    portraitDisclosureSha256: "4".repeat(64),
    evidenceSha256: "5".repeat(64),
    uiAttestation: VALID_UI,
    otherAdultVerification: {
      mode: "direct_subject_session",
      invitationOrMandateSha256: "6".repeat(64),
    },
    idempotencyKey: "idem-other-adult-ok",
  });
  assert.equal(otherAdultReceipt.journeyKind, "other_adult");
  assert.equal(otherAdultReceipt.grantorCapacity, "self");

  // 3. minor_with_guardian succeeds only with verified guardian authority & default-off toggles
  h.grantAuthority({
    authorizationId: "guardian-auth-1",
    authorizedActorId: "actor-parent-1",
    participantId: "part-minor-1",
    capacity: "guardian",
    scope: { resource: "media.asset:asset-minor-1", actions: ["ingest", "transform"] },
  });
  const parentActor = {
    actorId: "actor-parent-1",
    tenantId: h.tenantId,
    roles: ["guardian", "consumer"],
    guardianVerified: true,
    purpose: "age_transformation",
    requestId: "req-guardian-1",
  };
  const minorReceipt = await h.authority.recordJourneyConsent(parentActor, {
    journeyKind: "minor_with_guardian",
    participantId: "part-minor-1",
    assetId: "asset-minor-1",
    scope: { resource: "media.asset:asset-minor-1", actions: ["ingest", "transform"] },
    processingPurpose: "age_transformation",
    productFeature: "age_timeline",
    channel: "ios",
    privacyPolicyVersion: "pp-minor-2026.08",
    generalTermsSha256: "1".repeat(64),
    portraitDisclosureSha256: "7".repeat(64),
    evidenceSha256: "8".repeat(64),
    uiAttestation: VALID_UI,
    guardianVerification: {
      verifiedRelationship: true,
      verificationEvidenceId: "ev-guardian-doc-1",
      guardianIndependentDisclosureSha256: "9".repeat(64),
    },
    idempotencyKey: "idem-minor-ok",
  });
  assert.equal(minorReceipt.minorSafeguards.isMinor, true);
  assert.equal(minorReceipt.minorSafeguards.publicSharingEnabled, false);
  assert.equal(minorReceipt.minorSafeguards.futureSelfDialogueEnabled, false);
  assert.equal(minorReceipt.minorSafeguards.marketingEnabled, false);
  assert.equal(minorReceipt.minorSafeguards.guardianIndependentFromTos, true);

  // 4. studio_customer succeeds with studio partner binding + bounded expiry
  h.grantAuthority({
    authorizationId: "studio-auth-1",
    authorizedActorId: "actor-studio-staff-1",
    participantId: "part-studio-1",
    capacity: "authorized_agent",
    scope: { resource: "media.asset:asset-studio-1", actions: ["ingest", "transform"] },
  });
  const studioStaff = {
    actorId: "actor-studio-staff-1",
    tenantId: h.tenantId,
    partnerId: "partner-studio-shanghai",
    identityKind: "partner_employee",
    roles: ["studio_operator"],
    permissions: ["consent:grant", "consent:grant:agent"],
    purpose: "age_transformation",
    requestId: "req-studio-1",
  };
  const studioReceipt = await h.authority.recordJourneyConsent(studioStaff, {
    journeyKind: "studio_customer",
    participantId: "part-studio-1",
    assetId: "asset-studio-1",
    scope: { resource: "media.asset:asset-studio-1", actions: ["ingest", "transform"] },
    processingPurpose: "age_transformation",
    productFeature: "print_fulfillment",
    channel: "studio_workstation",
    privacyPolicyVersion: "pp-studio-2026.08",
    portraitDisclosureSha256: "a".repeat(64),
    evidenceSha256: "b".repeat(64),
    expiresAt: "2026-09-25T10:00:00.000Z",
    uiAttestation: VALID_UI,
    studioIntakeVerification: {
      studioPartnerId: "partner-studio-shanghai",
      method: "in_store_qr_signed",
      intakeReceiptSha256: "c".repeat(64),
    },
    idempotencyKey: "idem-studio-ok",
  });
  assert.equal(studioReceipt.journeyKind, "studio_customer");
  assert.equal(studioReceipt.grantorCapacity, "authorized_agent");

  // 5. partner_agent succeeds with partnerAgreementId + partner_api channel
  h.grantAuthority({
    authorizationId: "partner-auth-1",
    authorizedActorId: "actor-partner-svc-1",
    participantId: "part-partner-1",
    capacity: "authorized_agent",
    scope: { resource: "media.asset:asset-partner-1", actions: ["ingest", "transform"] },
  });
  const partnerActor = {
    actorId: "actor-partner-svc-1",
    tenantId: h.tenantId,
    partnerId: "partner-gift-mall",
    identityKind: "partner_employee",
    roles: ["partner_developer"],
    permissions: ["consent:grant", "consent:grant:agent"],
    purpose: "age_transformation",
    requestId: "req-partner-1",
  };
  const partnerReceipt = await h.authority.recordJourneyConsent(partnerActor, {
    journeyKind: "partner_agent",
    participantId: "part-partner-1",
    assetId: "asset-partner-1",
    scope: { resource: "media.asset:asset-partner-1", actions: ["ingest", "transform"] },
    processingPurpose: "age_transformation",
    productFeature: "age_timeline",
    channel: "partner_api",
    privacyPolicyVersion: "pp-partner-2026.08",
    generalTermsSha256: "1".repeat(64),
    portraitDisclosureSha256: "d".repeat(64),
    evidenceSha256: "e".repeat(64),
    uiAttestation: VALID_UI,
    partnerAgentVerification: {
      partnerId: "partner-gift-mall",
      partnerAgreementId: "PA-2026-009",
      customerConsentArtifactSha256: "f".repeat(64),
    },
    idempotencyKey: "idem-partner-ok",
  });
  assert.equal(partnerReceipt.journeyKind, "partner_agent");
});

test("B04 negative cases: 上传前任或陌生人照片, 监护关系无法验证, minor default-off violations, 用户撤回后重试旧任务, and redacted support view", async (t) => {
  const h = createTestHarness();
  t.after(() => h.cleanup());

  h.registerParticipant({ participantId: "part-ex-stranger", ownerActorId: "actor-ex-owner", minorStatus: "adult" });
  h.registerParticipant({ participantId: "part-unverified-child", ownerActorId: "actor-real-parent", minorStatus: "minor" });
  h.registerParticipant({ participantId: "part-verified-child", ownerActorId: "actor-real-parent", minorStatus: "minor" });
  h.registerParticipant({ participantId: "part-withdrawing-user", ownerActorId: "actor-user-w", minorStatus: "adult" });

  const rogueUploader = {
    actorId: "actor-rogue-uploader",
    tenantId: h.tenantId,
    roles: ["consumer"],
    purpose: "age_transformation",
    requestId: "req-rogue",
  };

  // Negative Case 1: 上传前任或陌生人照片 (unilateral uploader claim OR impersonating self without subject ownership)
  await assert.rejects(
    () =>
      h.authority.recordJourneyConsent(rogueUploader, {
        journeyKind: "other_adult",
        participantId: "part-ex-stranger",
        assetId: "asset-ex-photo",
        scope: { resource: "media.asset:asset-ex-photo", actions: ["ingest", "transform"] },
        processingPurpose: "age_transformation",
        productFeature: "age_timeline",
        channel: "web",
        privacyPolicyVersion: "pp-2026.08",
        portraitDisclosureSha256: "2".repeat(64),
        evidenceSha256: "3".repeat(64),
        uiAttestation: VALID_UI,
        otherAdultVerification: {
          mode: "direct_subject_session",
          invitationOrMandateSha256: "4".repeat(64),
        },
        idempotencyKey: "idem-rogue-other",
      }),
    (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
  );

  await assert.rejects(
    () =>
      h.authority.recordJourneyConsent(rogueUploader, {
        journeyKind: "uploader_self",
        participantId: "part-ex-stranger",
        assetId: "asset-ex-photo",
        scope: { resource: "media.asset:asset-ex-photo", actions: ["ingest", "transform"] },
        processingPurpose: "age_transformation",
        productFeature: "age_timeline",
        channel: "web",
        privacyPolicyVersion: "pp-2026.08",
        portraitDisclosureSha256: "2".repeat(64),
        evidenceSha256: "3".repeat(64),
        uiAttestation: VALID_UI,
        idempotencyKey: "idem-rogue-self",
      }),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  // Negative Case 2: 监护关系无法验证 (missing guardian authority in registry or unverified flag)
  const unverifiedAdult = {
    actorId: "actor-unverified-guardian",
    tenantId: h.tenantId,
    roles: ["guardian", "consumer"],
    purpose: "age_transformation",
    requestId: "req-unverified-guardian",
  };
  await assert.rejects(
    () =>
      h.authority.recordJourneyConsent(unverifiedAdult, {
        journeyKind: "minor_with_guardian",
        participantId: "part-unverified-child",
        assetId: "asset-child-1",
        scope: { resource: "media.asset:asset-child-1", actions: ["ingest", "transform"] },
        processingPurpose: "age_transformation",
        productFeature: "age_timeline",
        channel: "web",
        privacyPolicyVersion: "pp-minor-2026.08",
        portraitDisclosureSha256: "5".repeat(64),
        evidenceSha256: "6".repeat(64),
        uiAttestation: VALID_UI,
        guardianVerification: {
          verifiedRelationship: true,
          verificationEvidenceId: "ev-fake-claim",
          guardianIndependentDisclosureSha256: "7".repeat(64),
        },
        idempotencyKey: "idem-unverified-guardian",
      }),
    (err) => err instanceof DomainError && err.code === "GUARDIAN_VERIFICATION_REQUIRED",
  );

  // Minor default-off violations (B04-R04): marketing or public_sharing on minor fails closed even for verified guardian
  h.grantAuthority({
    authorizationId: "guardian-verified-2",
    authorizedActorId: "actor-real-parent",
    participantId: "part-verified-child",
    capacity: "guardian",
    scope: { resource: "media.asset:asset-child-2", actions: ["ingest", "transform", "share"] },
  });
  const realParent = {
    actorId: "actor-real-parent",
    tenantId: h.tenantId,
    roles: ["guardian", "consumer"],
    guardianVerified: true,
    purpose: "age_transformation",
    requestId: "req-real-parent",
  };
  await assert.rejects(
    () =>
      h.authority.recordJourneyConsent(realParent, {
        journeyKind: "minor_with_guardian",
        participantId: "part-verified-child",
        assetId: "asset-child-2",
        scope: { resource: "media.asset:asset-child-2", actions: ["share"] },
        processingPurpose: "age_transformation",
        productFeature: "public_sharing",
        channel: "web",
        privacyPolicyVersion: "pp-minor-2026.08",
        portraitDisclosureSha256: "5".repeat(64),
        evidenceSha256: "6".repeat(64),
        uiAttestation: VALID_UI,
        guardianVerification: {
          verifiedRelationship: true,
          verificationEvidenceId: "ev-real-guardian",
          guardianIndependentDisclosureSha256: "7".repeat(64),
          minorToggles: { publicSharingEnabled: true },
        },
        idempotencyKey: "idem-minor-sharing-denied",
      }),
    (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
  );

  // Negative Case 3: 用户撤回后重试旧任务 (including when statutory retention is marked!)
  const userW = {
    actorId: "actor-user-w",
    tenantId: h.tenantId,
    roles: ["consumer"],
    purpose: "age_transformation",
    requestId: "req-user-w",
  };
  const activeReceipt = await h.authority.recordJourneyConsent(userW, {
    journeyKind: "uploader_self",
    participantId: "part-withdrawing-user",
    assetId: "asset-old-job",
    scope: { resource: "media.asset:asset-old-job", actions: ["ingest", "transform"] },
    processingPurpose: "age_transformation",
    productFeature: "age_timeline",
    channel: "web",
    privacyPolicyVersion: "pp-2026.08",
    portraitDisclosureSha256: "8".repeat(64),
    evidenceSha256: "9".repeat(64),
    uiAttestation: VALID_UI,
    idempotencyKey: "idem-before-withdraw",
  });

  // Task execution succeeds while active
  const checked = await h.authority.assertTaskConsentActive(userW, {
    participantIds: ["part-withdrawing-user"],
    assetId: "asset-old-job",
    purpose: "age_transformation",
    productFeature: "age_timeline",
    scope: { resource: "media.asset:asset-old-job", action: "transform" },
  });
  assert.equal(checked.length, 1);

  // Withdraw with statutory billing archive basis ("法定义务留存需单独标记，撤回后不得继续新生成或营销使用")
  const withdrawn = await h.authority.withdrawJourneyConsent(userW, {
    receiptId: activeReceipt.receiptId,
    reason: "user withdrew portrait authorization",
    statutoryRetentionBasisCode: "TAX_INVOICE_ARCHIVE_LAW",
    idempotencyKey: "idem-withdraw-with-statutory",
  });
  assert.equal(withdrawn.revocationStatus, "statutory_retention_only");
  assert.equal(withdrawn.statutoryRetention.retained, true);
  assert.equal(withdrawn.statutoryRetention.legalBasisCode, "TAX_INVOICE_ARCHIVE_LAW");

  // Retrying the old generation task immediately fails closed with CONSENT_WITHDRAWN
  await assert.rejects(
    () =>
      h.authority.assertTaskConsentActive(userW, {
        participantIds: ["part-withdrawing-user"],
        assetId: "asset-old-job",
        purpose: "age_transformation",
        productFeature: "age_timeline",
        scope: { resource: "media.asset:asset-old-job", action: "transform" },
      }),
    (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
  );

  // B04-R05: Support explanation page is minimized and redacts participantId, assetId, and digests
  const supportAgent = {
    actorId: "support-agent-42",
    tenantId: h.tenantId,
    identityKind: "support_agent",
    roles: ["support_agent"],
    purpose: "customer_support",
    requestId: "req-support-explain",
  };
  const explanation = await h.authority.explainConsentForSupport(supportAgent, {
    participantId: "part-withdrawing-user",
    assetId: "asset-old-job",
    purpose: "age_transformation",
    requiredAction: "transform",
    productFeature: "age_timeline",
  });
  assert.equal(explanation.decision, "DENY");
  assert.equal(explanation.reasonCode, "STATUTORY_RETENTION_ONLY_NO_PROCESSING");
  assert.equal(explanation.statutoryRetentionMarked, true);
  assert.match(explanation.subjectReference, /^subject_[a-f0-9]{16}$/);
  assert.match(explanation.assetReference, /^asset_[a-f0-9]{16}$/);
  const serialized = JSON.stringify(explanation);
  assert.doesNotMatch(serialized, /part-withdrawing-user|asset-old-job|[89]{64}/);
});
