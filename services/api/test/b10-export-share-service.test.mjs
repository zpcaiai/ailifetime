import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import test from "node:test";
import {
  DomainError,
  LifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  TIMELINE_NODE_OUTPUTS_COLLECTION,
  TIMELINE_PROJECTS_COLLECTION,
} from "../dist/age-timeline-orchestrator.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";
import { b17Sha256 } from "../dist/b17-safety-provenance-engine.js";
import { B17SafetyProvenanceService } from "../dist/b17-safety-provenance-service.js";
import { B10ExportShareService } from "../dist/b10-export-share-service.js";

function expectDomainCode(promise, expectedCode) {
  return assert.rejects(promise, (err) => err instanceof DomainError && err.code === expectedCode);
}

function cleanScores() {
  return {
    non_consensual_intimate: 0.01,
    child_sexualization: 0.0,
    violence: 0.01,
    hate: 0.01,
    fraud_scam: 0.01,
    public_figure_impersonation: 0.01,
    rights_dispute: 0.01,
  };
}

test("B10ExportShareService: 5 export formats & plan entitlements, non-removable AI labels, transcode-resilient implicit watermark verifier, default-private revocable shares, token anti-guessing 429, zero-PII public view, report/B17-takedown/B04/B05 instant cutoff & minor/sensitive noindex", async (t) => {
  let currentNow = new Date("2026-12-26T00:00:00.000Z");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b10-unit-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: ":memory:",
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    clock: { now: () => currentNow },
  });
  const b17Service = new B17SafetyProvenanceService(runtime, () => currentNow);
  const b10Service = new B10ExportShareService(runtime, { now: () => currentNow });

  t.after(() => {
    runtime.close();
  });

  const tenantId = "tenant-b10-unit";
  const alice = {
    actorId: "user-alice",
    tenantId,
    identityKind: "consumer",
    roles: ["consumer"],
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "sharing",
    requestId: "req-b10-alice",
    stepUp: true,
  };
  const bob = {
    ...alice,
    actorId: "user-bob",
    requestId: "req-b10-bob",
  };
  const guardianParent = {
    actorId: "guardian-parent-1",
    tenantId,
    identityKind: "consumer",
    roles: ["guardian"],
    guardianVerified: true,
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "sharing",
    requestId: "req-b10-guardian",
    stepUp: true,
  };
  const financeOp = {
    actorId: "finance-op-1",
    tenantId,
    identityKind: "platform_operations",
    roles: ["finance_operator"],
    permissions: ["record:read", "record:write"],
    purpose: "finance_operations",
    requestId: "req-b10-fin",
    stepUp: true,
    stepUpExpiresAt: "2026-12-26T00:10:00.000Z",
  };
  const moderator1 = {
    actorId: "mod-1",
    tenantId,
    identityKind: "moderator",
    roles: ["moderator"],
    permissions: ["record:read", "record:read:any", "record:update", "audit:append"],
    purpose: "safety_moderation",
    requestId: "req-b10-mod1",
    stepUp: true,
    stepUpExpiresAt: "2026-12-26T00:10:00.000Z",
  };
  const sys = {
    actorId: "b10-test-seeder",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b10-seed",
    stepUp: true,
  };

  async function seedCertifiedWorkAndReadyB09Job({
    owner,
    participantId,
    minorStatus = "adult",
    sourceAssetId,
    projectId,
    nodeOutputId,
    generationJobId,
    workId,
    jobState = "ready",
    grantSharingConsent = true,
  }) {
    const evExpiresAt = "2027-01-25T00:00:00.000Z";
    const mutation = {
      operation: "participant.register",
      tenantId: owner.tenantId,
      participantId,
      ownerActorId: owner.actorId,
      minorStatus,
      expiresAt: evExpiresAt,
      expectedVersion: null,
    };
    const evidenceId = `ev-${participantId}-${sourceAssetId}`;
    const ev = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId,
        tenantId: owner.tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(mutation),
        artifactSha256: b17Sha256(mutation),
        issuedAt: currentNow.toISOString(),
        expiresAt: evExpiresAt,
        nonce: `nonce-${evidenceId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedEvidenceKey.keyId,
      },
      privatePem,
    );
    await runtime.registerExternalEvidence(
      { ...sys, operationId: `op-ev-${evidenceId}` },
      { evidence: ev, idempotencyKey: `idem-ev-${evidenceId}` },
    );
    await runtime.registerParticipant(
      { ...sys, operationId: `op-part-${evidenceId}` },
      {
        participantId,
        ownerActorId: owner.actorId,
        minorStatus,
        expiresAt: evExpiresAt,
        expectedVersion: null,
        evidenceId,
        idempotencyKey: `idem-part-${evidenceId}`,
      },
    );

    const grantorCapacity = minorStatus === "minor" ? "guardian" : "self";
    if (minorStatus === "minor") {
      const authorizationId = `auth-${participantId}-${sourceAssetId}`;
      const scope = {
        resource: `media.asset:${sourceAssetId}`,
        actions: ["ingest", "process", "share", "transform"],
      };
      const authMutation = {
        operation: "participant-authority.grant",
        tenantId: owner.tenantId,
        authorizationId,
        authorizedActorId: owner.actorId,
        participantId,
        capacity: "guardian",
        scope,
        expiresAt: evExpiresAt,
      };
      const authEvId = `ev-${authorizationId}`;
      const authEv = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: authEvId,
          tenantId: owner.tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(authMutation),
          artifactSha256: b17Sha256(authMutation),
          issuedAt: currentNow.toISOString(),
          expiresAt: evExpiresAt,
          nonce: `nonce-${authEvId}`,
          replayPolicy: "single_use",
          algorithm: "Ed25519",
          keyId: trustedEvidenceKey.keyId,
        },
        privatePem,
      );
      await runtime.registerExternalEvidence(
        { ...sys, operationId: `op-ev-${authEvId}` },
        { evidence: authEv, idempotencyKey: `idem-ev-${authEvId}` },
      );
      await runtime.grantParticipantAuthority(
        { ...sys, operationId: `op-auth-${authEvId}` },
        {
          authorizationId,
          authorizedActorId: owner.actorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: evExpiresAt,
          evidenceId: authEvId,
          idempotencyKey: `idem-auth-${authorizationId}`,
        },
      );
    }
    const transformConsent = await runtime.grantConsent(
      { ...owner, purpose: "age_transformation" },
      {
        participantId,
        grantorCapacity,
        purpose: "age_transformation",
        scope: { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "process", "transform"] },
        policyVersion: "consent-v1",
        evidenceHash: "e".repeat(64),
        expiresAt: "2027-01-20T00:00:00.000Z",
        idempotencyKey: `idem-tc-${sourceAssetId}`,
      },
    );

    let sharingConsent = null;
    if (grantSharingConsent) {
      const shareScopeResource =
        minorStatus === "minor" ? `media.asset:${sourceAssetId}` : `work:${workId}`;
      sharingConsent = await runtime.grantConsent(owner, {
        participantId,
        grantorCapacity,
        purpose: "sharing",
        scope: { resource: shareScopeResource, actions: ["share"] },
        policyVersion: "consent-v1",
        evidenceHash: "f".repeat(64),
        expiresAt: "2027-01-15T00:00:00.000Z",
        idempotencyKey: `idem-sc-${workId}`,
      });
    }

    const sourceSha256 = b17Sha256(`source:${sourceAssetId}`);
    await runtime.createRecord(sys, {
      collection: "media.intake-results",
      id: sourceAssetId,
      processingPurpose: "age_transformation",
      ownerActorId: owner.actorId,
      participantIds: [],
      containsMinor: minorStatus === "minor",
      data: {
        assetId: sourceAssetId,
        participantIds: [participantId],
        containsMinor: minorStatus === "minor",
        executionState: "persisted",
        malwareState: "clean",
        magicVerified: true,
        canonicalSha256: sourceSha256,
        publicFigureSimilarity: 0.03,
        isMemorialDeceased: false,
      },
      idempotencyKey: `idem-intake-${sourceAssetId}`,
    });

    await runtime.createRecord(sys, {
      collection: TIMELINE_PROJECTS_COLLECTION,
      id: projectId,
      processingPurpose: "age_transformation",
      ownerActorId: owner.actorId,
      participantIds: [],
      containsMinor: minorStatus === "minor",
      data: {
        projectId,
        sourceAssetId,
        participantIds: [participantId],
        containsMinor: minorStatus === "minor",
        modelVersion: "seedream-v2.1",
        templateId: "tpl-classic-age",
        provider: "seedream",
      },
      idempotencyKey: `idem-proj-${projectId}`,
    });

    const outputSha256 = b17Sha256(`output:${nodeOutputId}`);
    await runtime.createRecord(sys, {
      collection: TIMELINE_NODE_OUTPUTS_COLLECTION,
      id: nodeOutputId,
      processingPurpose: "age_transformation",
      ownerActorId: owner.actorId,
      participantIds: [],
      containsMinor: minorStatus === "minor",
      data: {
        nodeId: nodeOutputId,
        projectId,
        targetAge: 60,
        publishable: true,
        outputAssetId: `out-${nodeOutputId}`,
        outputSha256,
      },
      idempotencyKey: `idem-node-${nodeOutputId}`,
    });

    await runtime.createRecord(sys, {
      collection: GENERATION_JOBS_COLLECTION,
      id: generationJobId,
      processingPurpose: "age_transformation",
      ownerActorId: owner.actorId,
      participantIds: [],
      containsMinor: minorStatus === "minor",
      data: {
        job: {
          id: generationJobId,
          ownerActorId: owner.actorId,
          sourceAssetId,
          state: jobState,
          nodes: [
            { nodeId: "n-10", targetAge: 10, status: "completed", attempts: 1, delivered: true },
            { nodeId: "n-40", targetAge: 40, status: "completed", attempts: 1, delivered: true },
            { nodeId: "n-80", targetAge: 80, status: "completed", attempts: 1, delivered: true },
          ],
        },
        settlementSyncedVersion: 1,
      },
      idempotencyKey: `idem-job-${generationJobId}`,
    });

    const cert = await b17Service.certifyWorkSafetyAndProvenance(
      { ...owner, purpose: "age_transformation" },
      {
        workId,
        workKind: "timeline_image",
        upstreamProjectOrRenderId: projectId,
        upstreamRefId: nodeOutputId,
        outputSha256,
        channel: "consumer_web",
        policyVersion: "ltm.b17-safety-policy.v2",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      `idem-b17-cert-${workId}`,
    );

    return { cert, transformConsent, sharingConsent, sourceSha256, outputSha256 };
  }

  const aliceSeed = await seedCertifiedWorkAndReadyB09Job({
    owner: alice,
    participantId: "part-alice-1",
    sourceAssetId: "src-alice-1",
    projectId: "proj-alice-1",
    nodeOutputId: "node-alice-60",
    generationJobId: "job-alice-ready-1",
    workId: "work-alice-1",
  });

  await t.test("1. B10-R01, B10-R03, Constraint 1 & Negative Case 3: free vs pro entitlement enforcement, B09 ready gate, non-removable AI labels & post-transcode implicit watermark recovery", async () => {
    // Non-ready B09 job fails closed
    await seedCertifiedWorkAndReadyB09Job({
      owner: alice,
      participantId: "part-alice-running",
      sourceAssetId: "src-alice-running",
      projectId: "proj-alice-running",
      nodeOutputId: "node-alice-running",
      generationJobId: "job-alice-running",
      workId: "work-alice-running",
      jobState: "running",
    });
    await expectDomainCode(
      b10Service.createExportPackage(
        alice,
        {
          workId: "work-alice-running",
          generationJobId: "job-alice-running",
          format: "single_image",
        },
        "idem-exp-running-01",
      ),
      "VERSION_CONFLICT",
    );

    // Free plan export works for grid at sd_720p, blocks print
    const freeGrid = await b10Service.createExportPackage(
      alice,
      {
        exportId: "exp-alice-free-grid",
        workId: "work-alice-1",
        generationJobId: "job-alice-ready-1",
        format: "grid",
        gridCellCount: 4,
      },
      "idem-exp-free-grid-01",
    );
    assert.equal(freeGrid.replayed, false);
    assert.equal(freeGrid.value.bundle.entitlement.planTier, "free");
    assert.equal(freeGrid.value.bundle.entitlement.resolution, "sd_720p");
    assert.equal(freeGrid.value.bundle.entitlement.decorativeBrandWatermarkApplied, true);
    assert.equal(freeGrid.value.bundle.entitlement.mandatoryVisibleAiLabelApplied, true);

    await expectDomainCode(
      b10Service.createExportPackage(
        alice,
        {
          workId: "work-alice-1",
          generationJobId: "job-alice-ready-1",
          format: "print",
        },
        "idem-exp-free-print-blocked",
      ),
      "AUTH_FORBIDDEN",
    );

    // Consumer cannot self-provision plan entitlement; step-up finance_operator requires caseTicketId + reason
    await expectDomainCode(
      b10Service.upsertPlanEntitlement(
        alice,
        { subjectOwnerActorId: alice.actorId, planTier: "pro" },
        "idem-ent-self-fail",
      ),
      "AUTH_FORBIDDEN",
    );
    await expectDomainCode(
      b10Service.upsertPlanEntitlement(
        financeOp,
        { subjectOwnerActorId: alice.actorId, planTier: "pro" },
        "idem-ent-missing-ticket",
      ),
      "VALIDATION_FAILED",
    );
    await b10Service.upsertPlanEntitlement(
      financeOp,
      {
        subjectOwnerActorId: alice.actorId,
        planTier: "pro",
        caseTicketId: "FIN-TKT-2026-001",
        reason: "Verified paid Pro annual subscription invoice",
      },
      "idem-ent-alice-pro-01",
    );

    // P1-02 regression: consumer cannot spoof statutory serviceProviderId or serviceProviderName
    await expectDomainCode(
      b10Service.createExportPackage(
        alice,
        {
          workId: "work-alice-1",
          generationJobId: "job-alice-ready-1",
          format: "single_image",
          serviceProviderId: "spoofed-official-authority",
        },
        "idem-exp-spoof-provider",
      ),
      "AUTH_FORBIDDEN",
    );

    // Even on 'pro', requesting removeMandatoryAiLabel fails closed
    await expectDomainCode(
      b10Service.createExportPackage(
        alice,
        {
          workId: "work-alice-1",
          generationJobId: "job-alice-ready-1",
          format: "print",
          removeMandatoryAiLabel: true,
        },
        "idem-exp-pro-illegal-nolabel",
      ),
      "VALIDATION_FAILED",
    );

    const proPrint = await b10Service.createExportPackage(
      alice,
      {
        exportId: "exp-alice-pro-print",
        workId: "work-alice-1",
        generationJobId: "job-alice-ready-1",
        format: "print",
        containerFormat: "tiff",
        brandWatermarkMode: "minimal_corner_brand",
      },
      "idem-exp-pro-print-01",
    );
    assert.equal(proPrint.value.bundle.entitlement.resolution, "print_300dpi");
    assert.equal(proPrint.value.bundle.entitlement.decorativeBrandWatermarkApplied, false);
    assert.equal(proPrint.value.bundle.entitlement.mandatoryVisibleAiLabelApplied, true);

    // Cross-user anti-oracle: Bob cannot verify Alice's export metadata (403)
    await expectDomainCode(
      b10Service.verifyExportedArtifactMetadata(bob, {
        exportId: "exp-alice-pro-print",
        observedContainerMetadata: null,
        observedImplicitBands: null,
      }),
      "AUTH_FORBIDDEN",
    );

    // Negative Case 3: Transcoding strips container metadata completely + corrupts 2 bands -> still verified via 6/8 implicit watermark bands!
    const bands = proPrint.value.bundle.implicitWatermark.bands;
    const transcoded = await b10Service.verifyExportedArtifactMetadata(alice, {
      exportId: "exp-alice-pro-print",
      observedContainerMetadata: null,
      observedImplicitBands: bands.map((b, i) => (i < 2 ? null : b)),
    });
    assert.equal(transcoded.verified, true);
    assert.equal(transcoded.verificationMode, "verified_implicit_watermark_after_transcode");
    assert.equal(transcoded.recoveredTraceId, aliceSeed.cert.traceId);
  });

  await t.test("2. B10-R02, B10-R04, B10-R05, Constraint 2 & Negative Cases 1 & 2: default-private share, public view zero-PII, events, brute-force token guessing 429, report suspension & <60s SLO revocation", async () => {
    // 1. Default share is private (owner_only)
    const privShare = await b10Service.createShareLink(
      alice,
      {
        shareId: "shr-alice-priv-1",
        exportId: "exp-alice-pro-print",
        displayTitle: "私密时光相册",
      },
      "idem-shr-priv-01",
    );
    assert.equal(privShare.value.share.policy.visibility, "private");
    await expectDomainCode(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: privShare.value.shareToken,
        viewerKey: "anon-viewer-1",
      }),
      "AUTH_FORBIDDEN",
    );
    const ownerPrivAccess = await b10Service.accessPublicShareView({
      rawTokenOrShortCode: privShare.value.shareToken,
      viewerKey: "owner-viewer",
      viewerActor: alice,
    });
    assert.equal(ownerPrivAccess.view.displayTitle, "私密时光相册");

    // 2. Public share with social card + open/save/conversion events + signed media download
    const pubShare = await b10Service.createShareLink(
      alice,
      {
        shareId: "shr-alice-pub-1",
        exportId: "exp-alice-free-grid",
        displayTitle: "0到80岁艺术模拟宫格",
        visibility: "public",
        explicitVisibilityConfirmed: true,
        allowCrawlerIndexing: true,
      },
      "idem-shr-pub-01",
    );
    assert.equal(pubShare.value.share.policy.indexable, true);

    const opened = await b10Service.accessPublicShareView({
      rawTokenOrShortCode: pubShare.value.shareToken,
      viewerKey: "viewer-session-a",
      dedupeToken: "open-1",
    });
    assert.equal("ownerActorId" in opened.view, false);
    assert.equal("sourceAssetId" in opened.view, false);
    assert.equal("generationJobId" in opened.view, false);
    assert.deepEqual(opened.view.illustrativeAgeLabels, [
      "10 岁 AI 艺术示意",
      "40 岁 AI 艺术示意",
      "80 岁 AI 艺术示意",
    ]);

    const card = await b10Service.getPublicShareCrawlerCard({
      rawTokenOrShortCode: pubShare.value.shareToken,
      viewerKey: "crawler-bot-1",
    });
    assert.equal(card.card.indexable, true);

    // Download signed media via short-lived token
    const mediaUrl = new URL(opened.view.signedMediaAccessPath, "http://local.invalid");
    const mediaDl = await b10Service.downloadSignedShareMedia({
      rawTokenOrShortCode: pubShare.value.shareToken,
      versionParam: mediaUrl.searchParams.get("v"),
      expMsParam: mediaUrl.searchParams.get("exp"),
      sigParam: mediaUrl.searchParams.get("sig"),
      viewerKey: "viewer-session-a",
    });
    assert.equal(mediaDl.containerMetadataPublic.aiGenerated, true);

    await b10Service.recordPublicShareEvent({
      rawTokenOrShortCode: pubShare.value.shareToken,
      viewerKey: "viewer-session-a",
      rawBody: { eventType: "save", dedupeToken: "save-1" },
    });
    await b10Service.recordPublicShareEvent({
      rawTokenOrShortCode: pubShare.value.shareToken,
      viewerKey: "viewer-session-a",
      rawBody: { eventType: "conversion", dedupeToken: "conv-1" },
    });
    const ownerViewBeforeReport = await b10Service.getShareForOwner(alice, "shr-alice-pub-1");
    assert.equal(ownerViewBeforeReport.openCount, 1);
    assert.equal(ownerViewBeforeReport.saveCount, 1);
    assert.equal(ownerViewBeforeReport.conversionCount, 1);

    // 3. Negative Case 1: Brute-force share token guessing -> 5 misses then 429 throttle!
    const tenantB64 = Buffer.from(tenantId, "utf8").toString("base64url");
    for (let i = 0; i < 5; i += 1) {
      await expectDomainCode(
        b10Service.accessPublicShareView({
          rawTokenOrShortCode: `b10sh.${tenantB64}.guessed_secret_token_attempt_number_${i}_xxxx`,
          viewerKey: "attacker-ip-hash-99",
        }),
        "RESOURCE_NOT_FOUND",
      );
    }
    await assert.rejects(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: pubShare.value.shareToken,
        viewerKey: "attacker-ip-hash-99",
      }),
      (err) => err instanceof DomainError && err.httpStatus === 429,
    );

    // 4. Negative Case 2: Reporting share immediately suspends it across view, short-link, card, and pre-existing signed media URL!
    const reportRes = await b10Service.reportPublicShare({
      rawTokenOrShortCode: pubShare.value.shareToken,
      viewerKey: "honest-reporter-1",
      rawBody: {
        reason: "public_figure_impersonation",
        details: "Suspected unauthorized likeness in shared grid",
        dedupeToken: "rpt-1",
      },
    });
    assert.equal(reportRes.shareStatus, "suspended_reported");
    assert.equal(reportRes.invalidationReceipt.invalidatedWithinSlo, true);

    for (const surfaceCall of [
      () =>
        b10Service.accessPublicShareView({
          rawTokenOrShortCode: pubShare.value.shareToken,
          viewerKey: "viewer-session-b",
        }),
      () =>
        b10Service.accessPublicShareView({
          rawTokenOrShortCode: pubShare.value.share.shortCode,
          tokenKind: "b10s",
          viewerKey: "viewer-session-b",
        }),
      () =>
        b10Service.getPublicShareCrawlerCard({
          rawTokenOrShortCode: pubShare.value.shareToken,
          viewerKey: "crawler-bot-2",
        }),
      () =>
        b10Service.downloadSignedShareMedia({
          rawTokenOrShortCode: pubShare.value.shareToken,
          versionParam: mediaUrl.searchParams.get("v"),
          expMsParam: mediaUrl.searchParams.get("exp"),
          sigParam: mediaUrl.searchParams.get("sig"),
          viewerKey: "viewer-session-a",
        }),
    ]) {
      await assert.rejects(surfaceCall(), (err) => err instanceof DomainError && err.httpStatus === 410);
    }

    // 5. Constraint 2: Passcode-protected link share + owner revocation emits <60s SLO CDN/short-link/embed invalidation receipt
    const passShare = await b10Service.createShareLink(
      alice,
      {
        shareId: "shr-alice-pass-1",
        exportId: "exp-alice-pro-print",
        displayTitle: "亲友口令分享",
        visibility: "link",
        explicitVisibilityConfirmed: true,
        accessMode: "passcode_protected",
        passcode: "WarmMemory2026",
      },
      "idem-shr-pass-01",
    );
    await expectDomainCode(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: passShare.value.shareToken,
        viewerKey: "friend-1",
        passcode: "WrongCode00",
      }),
      "AUTH_FORBIDDEN",
    );
    const passOk = await b10Service.accessPublicShareView({
      rawTokenOrShortCode: passShare.value.shareToken,
      viewerKey: "friend-1",
      passcode: "WarmMemory2026",
    });
    assert.equal(passOk.view.displayTitle, "亲友口令分享");

    const revoked = await b10Service.revokeShare(
      alice,
      "shr-alice-pass-1",
      { reason: "sharing_window_closed" },
      "idem-rev-pass-01",
    );
    assert.equal(revoked.value.share.status, "revoked");
    assert.equal(revoked.value.invalidationReceipt.embedFrameDisabled, true);
    assert.equal(revoked.value.invalidationReceipt.invalidatedWithinSlo, true);
    await assert.rejects(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: passShare.value.shareToken,
        viewerKey: "friend-1",
        passcode: "WarmMemory2026",
      }),
      (err) => err instanceof DomainError && err.httpStatus === 410,
    );

    const events = await b10Service.listShareEventsForOwner(alice, "shr-alice-pub-1");
    const eventTypes = new Set(events.map((e) => e.eventType));
    assert.equal(eventTypes.has("open"), true);
    assert.equal(eventTypes.has("save"), true);
    assert.equal(eventTypes.has("conversion"), true);
    assert.equal(eventTypes.has("report"), true);
    assert.equal(eventTypes.has("revoke"), true);
  });

  await t.test("3. Minor guardian safeguards, noindex enforcement & live B17-takedown / B04-consent-withdrawal cutoffs", async () => {
    const childSeed = await seedCertifiedWorkAndReadyB09Job({
      owner: guardianParent,
      participantId: "part-child-1",
      minorStatus: "minor",
      sourceAssetId: "src-child-1",
      projectId: "proj-child-1",
      nodeOutputId: "node-child-60",
      generationJobId: "job-child-ready-1",
      workId: "work-child-1",
    });

    const childExp = await b10Service.createExportPackage(
      guardianParent,
      {
        exportId: "exp-child-1",
        workId: "work-child-1",
        generationJobId: "job-child-ready-1",
        format: "single_image",
      },
      "idem-exp-child-01",
    );

    // Minor public share forbidden
    await expectDomainCode(
      b10Service.createShareLink(
        guardianParent,
        {
          exportId: childExp.value.exportId,
          displayTitle: "孩子成长艺术纪念",
          visibility: "public",
          explicitVisibilityConfirmed: true,
        },
        "idem-shr-child-pub-blocked",
      ),
      "GUARDIAN_VERIFICATION_REQUIRED",
    );

    // Minor link share succeeds for verified guardian, forces noindex & blocks crawler card
    const childLink = await b10Service.createShareLink(
      guardianParent,
      {
        shareId: "shr-child-link-1",
        exportId: childExp.value.exportId,
        displayTitle: "孩子成长艺术纪念",
        visibility: "link",
        explicitVisibilityConfirmed: true,
        allowCrawlerIndexing: true,
      },
      "idem-shr-child-link-01",
    );
    assert.equal(childLink.value.share.policy.indexable, false);
    assert.equal(childLink.value.share.policy.crawlerCardEnabled, false);
    await expectDomainCode(
      b10Service.getPublicShareCrawlerCard({
        rawTokenOrShortCode: childLink.value.shareToken,
        viewerKey: "crawler-minor-check",
      }),
      "AUTH_FORBIDDEN",
    );

    // Live B17 takedown immediately blocks active B10 share even before explicit B10 revocation!
    const b17Rpt = await b17Service.submitSafetyReport(
      { ...bob, purpose: "age_transformation" },
      {
        reportId: "b17-rpt-child-1",
        workId: "work-child-1",
        reasonCategory: "minor_safety",
        description: "Escalated minor safety check",
        emergencySevereHarm: true,
        policyVersion: "ltm.b17-safety-policy.v1",
      },
      "idem-b17-rpt-child-01",
    );
    assert.equal(b17Rpt.status, "temporarily_taken_down");
    await assert.rejects(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: childLink.value.shareToken,
        viewerKey: "relative-viewer-1",
      }),
      (err) => err instanceof DomainError && err.httpStatus === 410,
    );

    // Withdraw B04 sharing consent on Alice's work -> new active share immediately loses public access with zero PII/ID leakage!
    const aliceLink2 = await b10Service.createShareLink(
      alice,
      {
        shareId: "shr-alice-consent-test",
        exportId: "exp-alice-free-grid",
        displayTitle: "授权撤回测试",
        visibility: "link",
        explicitVisibilityConfirmed: true,
      },
      "idem-shr-consent-01",
    );
    await runtime.withdrawConsent(alice, {
      consentId: aliceSeed.sharingConsent.value.id,
      expectedVersion: aliceSeed.sharingConsent.value.version,
      reason: "withdraw_sharing_rights",
      idempotencyKey: "idem-withdraw-alice-sharing",
    });
    await assert.rejects(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: aliceLink2.value.shareToken,
        viewerKey: "viewer-after-withdraw",
      }),
      (err) => {
        assert.ok(err instanceof DomainError);
        assert.equal(err.code, "CONSENT_WITHDRAWN");
        assert.equal(err.httpStatus, 410);
        const serializedErr = JSON.stringify({ message: err.message, details: err.details });
        assert.equal(serializedErr.includes("part-alice-1"), false);
        assert.equal(serializedErr.includes("src-alice-1"), false);
        return true;
      },
    );

    // P0-01 regression: unpaid Bob supplying planTier: "pro" on B17 certificate STILL gets strictly 'free' in B10
    const bobSeed = await seedCertifiedWorkAndReadyB09Job({
      owner: bob,
      participantId: "part-bob-unpaid",
      sourceAssetId: "src-bob-unpaid",
      projectId: "proj-bob-unpaid",
      nodeOutputId: "node-bob-60",
      generationJobId: "job-bob-ready-1",
      workId: "work-bob-unpaid",
    });
    const bobCertWithSelfClaimedPro = await b17Service.certifyWorkSafetyAndProvenance(
      { ...bob, purpose: "age_transformation" },
      {
        workId: "work-bob-selfclaimed-pro",
        workKind: "timeline_image",
        upstreamProjectOrRenderId: "proj-bob-unpaid",
        upstreamRefId: "node-bob-60",
        outputSha256: bobSeed.outputSha256,
        channel: "consumer_web",
        planTier: "white_label_partner",
        policyVersion: "ltm.b17-safety-policy.v2",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      "idem-b17-bob-selfclaimed-pro",
    );
    assert.equal(bobCertWithSelfClaimedPro.planTier, "white_label_partner");
    await expectDomainCode(
      b10Service.createExportPackage(
        bob,
        {
          workId: "work-bob-selfclaimed-pro",
          generationJobId: "job-bob-ready-1",
          format: "print",
        },
        "idem-bob-unpaid-print-blocked",
      ),
      "AUTH_FORBIDDEN",
    );

    // P1-01 regression: anonymous_guest blocked across B10 service methods & moderator cross-subject revoke requires caseTicketId + reason & records audit
    const anonGuest = {
      ...bob,
      actorId: "guest-anon-1",
      identityKind: "anonymous_guest",
    };
    await expectDomainCode(b10Service.listSharesForOwner(anonGuest), "AUTH_FORBIDDEN");
    await expectDomainCode(
      b10Service.getExportPackage(anonGuest, "exp-alice-pro-print"),
      "AUTH_FORBIDDEN",
    );

    const bobFreeExp = await b10Service.createExportPackage(
      bob,
      {
        exportId: "exp-bob-free-1",
        workId: "work-bob-selfclaimed-pro",
        generationJobId: "job-bob-ready-1",
        format: "single_image",
      },
      "idem-bob-free-exp-1",
    );
    const bobPrivateShare = await b10Service.createShareLink(
      bob,
      {
        shareId: "shr-bob-mod-revoke",
        exportId: bobFreeExp.value.exportId,
        displayTitle: "待管理员撤回测试",
      },
      "idem-bob-shr-mod-1",
    );
    await expectDomainCode(
      b10Service.revokeShare(
        { ...moderator1, purpose: "safety_moderation" },
        bobPrivateShare.value.share.shareId,
        { reason: "missing_ticket_should_fail" },
        "idem-mod-rev-noticket",
      ),
      "VALIDATION_FAILED",
    );
    const modRevoked = await b10Service.revokeShare(
      { ...moderator1, purpose: "safety_moderation" },
      bobPrivateShare.value.share.shareId,
      { caseTicketId: "MOD-CASE-901", reason: "Policy takedown ticket verified" },
      "idem-mod-rev-ok",
    );
    assert.equal(modRevoked.value.share.status, "revoked");
    const audits = await runtime.listAudit(sys, 100);
    assert.ok(audits.some((a) => a.action === "sharing.b10.share_revoked" && a.details.actorId === moderator1.actorId));
    void childSeed;
  });
});
