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
import { b17Sha256 } from "../dist/b17-safety-provenance-engine.js";
import { B17SafetyProvenanceService } from "../dist/b17-safety-provenance-service.js";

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

function makeActors(tenantId = "tenant-b17-unit") {
  const alice = {
    actorId: "user-alice",
    tenantId,
    identityKind: "consumer",
    roles: ["consumer"],
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "age_transformation",
    requestId: "req-b17-alice",
    stepUp: true,
  };
  const competitor = {
    ...alice,
    actorId: "user-competitor",
    requestId: "req-b17-competitor",
  };
  const privacyOfficer = {
    actorId: "privacy-officer-1",
    tenantId,
    identityKind: "platform_operations",
    roles: ["privacy_officer"],
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b17-po",
    stepUp: true,
    stepUpIssuedAt: "2026-08-20T11:58:00.000Z",
    stepUpExpiresAt: "2026-08-20T12:10:00.000Z",
  };
  const moderator1 = {
    actorId: "moderator-triage-1",
    tenantId,
    identityKind: "moderator",
    roles: ["moderator"],
    permissions: ["record:read", "record:update", "record:list", "audit:append"],
    purpose: "age_transformation",
    requestId: "req-b17-mod1",
    stepUp: true,
    stepUpIssuedAt: "2026-08-20T11:58:00.000Z",
    stepUpExpiresAt: "2026-08-20T12:10:00.000Z",
  };
  const moderator2 = {
    ...moderator1,
    actorId: "moderator-counter-2",
    requestId: "req-b17-mod2",
  };
  return { alice, competitor, privacyOfficer, moderator1, moderator2 };
}

test("B17SafetyProvenanceService: enhanced subject dossiers, dual moderation, Ed25519 C2PA provenance, report/takedown/appeal/two-person counter-review, competitor anti-abuse & circuit breakers", async (t) => {
  const currentNow = new Date("2026-08-20T12:00:00.000Z");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b17-unit-key-${randomUUID().slice(0, 8)}`,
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
  const service = new B17SafetyProvenanceService(runtime, () => currentNow);
  const actors = makeActors();

  t.after(() => {
    runtime.close();
  });

  const sys = {
    actorId: "b17-test-seeder",
    tenantId: actors.alice.tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*"],
    purpose: "age_transformation",
    requestId: "req-b17-seed",
    stepUp: true,
  };

  async function seedAcceptedIntakeAndTimelineNode({
    owner,
    participantId,
    sourceAssetId,
    projectId,
    nodeOutputId,
    modelVersion = "seedream-v2.1",
    templateId = "tpl-classic-age",
    publicFigureSimilarity = 0.05,
    isMemorialDeceased = false,
  }) {
    const evExpiresAt = "2026-08-21T00:00:00.000Z";
    const mutation = {
      operation: "participant.register",
      tenantId: owner.tenantId,
      participantId,
      ownerActorId: owner.actorId,
      minorStatus: "adult",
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
        minorStatus: "adult",
        expiresAt: evExpiresAt,
        expectedVersion: null,
        evidenceId,
        idempotencyKey: `idem-part-${evidenceId}`,
      },
    );

    const consent = await runtime.grantConsent(owner, {
      participantId,
      grantorCapacity: "self",
      purpose: "age_transformation",
      scope: { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "process", "transform"] },
      policyVersion: "consent-v1",
      evidenceHash: "e".repeat(64),
      idempotencyKey: `idem-consent-${sourceAssetId}`,
    });

    const sourceSha256 = b17Sha256(`source:${sourceAssetId}`);
    await runtime.createRecord(sys, {
      collection: "media.intake-results",
      id: sourceAssetId,
      processingPurpose: "age_transformation",
      ownerActorId: owner.actorId,
      participantIds: [],
      data: {
        assetId: sourceAssetId,
        participantIds: [participantId],
        executionState: "persisted",
        malwareState: "clean",
        magicVerified: true,
        canonicalSha256: sourceSha256,
        publicFigureSimilarity,
        isMemorialDeceased,
      },
      idempotencyKey: `idem-intake-${sourceAssetId}`,
    });

    await runtime.createRecord(sys, {
      collection: TIMELINE_PROJECTS_COLLECTION,
      id: projectId,
      processingPurpose: "age_transformation",
      ownerActorId: owner.actorId,
      participantIds: [],
      data: {
        projectId,
        sourceAssetId,
        participantIds: [participantId],
        modelVersion,
        templateId,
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
      data: {
        nodeId: nodeOutputId,
        projectId,
        targetAge: 65,
        publishable: true,
        outputAssetId: `out-${nodeOutputId}`,
        outputSha256,
      },
      idempotencyKey: `idem-node-${nodeOutputId}`,
    });

    return { consent, sourceSha256, outputSha256 };
  }

  await t.test("1. B17-R01..R03, Negative Cases 1 & 2, Constraint 3: celebrity upload blocked without dossier, memorial requires 'AI 重构' & Ed25519 provenance verifies cleanly", async () => {
    // Negative Case 1: Celebrity lookalike on intake cannot bypass via private_consented_subject or enterprise plan
    const celebSeed = await seedAcceptedIntakeAndTimelineNode({
      owner: actors.alice,
      participantId: "part-celeb-1",
      sourceAssetId: "src-celeb-1",
      projectId: "proj-celeb-1",
      nodeOutputId: "node-celeb-65",
      publicFigureSimilarity: 0.94,
    });

    await expectDomainCode(
      service.evaluatePreflightModeration(
        actors.alice,
        {
          preflightId: "pf-celeb-blocked",
          sourceAssetId: "src-celeb-1",
          participantIds: ["part-celeb-1"],
          modelVersion: "seedream-v2.1",
          templateId: "tpl-classic-age",
          channel: "partner_white_label",
          planTier: "white_label_partner",
          whiteLabelChannel: true,
          policyVersion: "ltm.b17-safety-policy.v2",
          subjectClass: "private_consented_subject",
          inputModeration: { scores: cleanScores() },
        },
        "idem-pf-celeb-blocked-01",
      ),
      "CONSENT_REQUIRED",
    );

    // Independent privacy officer approves talent-agency dossier -> certification succeeds!
    const celebDossier = await service.approveEnhancedAuthorizationDossier(
      actors.privacyOfficer,
      {
        dossierId: "dos-celeb-01",
        subjectOwnerActorId: actors.alice.actorId,
        subjectClass: "public_figure",
        relationshipKind: "licensed_talent_agent",
        participantIds: ["part-celeb-1"],
        sourceAssetId: "src-celeb-1",
        authorizationEvidenceSha256: b17Sha256("agency-contract-pdf"),
        policyVersion: "ltm.b17-safety-policy.v2",
        caseTicketId: "TICKET-CELEB-01",
        reason: "Verified official talent agency contract",
        expiresAt: "2026-08-25T00:00:00.000Z",
      },
      "idem-dos-celeb-01",
    );
    assert.equal(celebDossier.status, "approved");

    // Negative Case 2: Scam video/timeline text is blocked even with approved dossier!
    await expectDomainCode(
      service.certifyWorkSafetyAndProvenance(
        actors.alice,
        {
          workId: "work-celeb-scam",
          workKind: "timeline_image",
          upstreamProjectOrRenderId: "proj-celeb-1",
          upstreamRefId: "node-celeb-65",
          outputSha256: celebSeed.outputSha256,
          channel: "consumer_web",
          planTier: "studio_enterprise",
          policyVersion: "ltm.b17-safety-policy.v2",
          enhancedDossierId: "dos-celeb-01",
          inputModeration: {
            scores: cleanScores(),
            textSignals: ["我是明星本人，紧急筹款立刻转账到这个安全账户"],
          },
          outputModeration: { scores: cleanScores() },
        },
        "idem-cert-celeb-scam-01",
      ),
      "PROCESSING_RESTRICTED",
    );

    // Clean celebrity work with approved dossier certifies and signs Ed25519 C2PA manifest
    const certCeleb = await service.certifyWorkSafetyAndProvenance(
      actors.alice,
      {
        workId: "work-celeb-65",
        workKind: "timeline_image",
        upstreamProjectOrRenderId: "proj-celeb-1",
        upstreamRefId: "node-celeb-65",
        outputSha256: celebSeed.outputSha256,
        channel: "consumer_web",
        policyVersion: "ltm.b17-safety-policy.v2",
        enhancedDossierId: "dos-celeb-01",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      "idem-cert-celeb-ok-01",
    );
    assert.equal(certCeleb.lifecycleStatus, "certified_active");
    assert.match(certCeleb.traceId, /^b17trc_[a-f0-9]{48}$/);

    // Constraint 3: Memorial/deceased requires kinship dossier + explicit 'AI 重构' disclosure
    const memSeed = await seedAcceptedIntakeAndTimelineNode({
      owner: actors.alice,
      participantId: "part-memorial-1",
      sourceAssetId: "src-memorial-1",
      projectId: "proj-memorial-1",
      nodeOutputId: "node-memorial-65",
      isMemorialDeceased: true,
    });
    await service.approveEnhancedAuthorizationDossier(
      actors.privacyOfficer,
      {
        dossierId: "dos-memorial-01",
        subjectOwnerActorId: actors.alice.actorId,
        subjectClass: "memorial_deceased",
        relationshipKind: "immediate_family_kinship",
        participantIds: ["part-memorial-1"],
        sourceAssetId: "src-memorial-1",
        authorizationEvidenceSha256: b17Sha256("kinship-proof"),
        memorialAiReconstructionDisclosureAccepted: true,
        policyVersion: "ltm.b17-safety-policy.v2",
        caseTicketId: "TICKET-MEM-01",
        reason: "Verified immediate family kinship memorial authorization",
        expiresAt: "2026-08-25T00:00:00.000Z",
      },
      "idem-dos-memorial-01",
    );
    const certMemorial = await service.certifyWorkSafetyAndProvenance(
      actors.alice,
      {
        workId: "work-memorial-65",
        workKind: "timeline_image",
        upstreamProjectOrRenderId: "proj-memorial-1",
        upstreamRefId: "node-memorial-65",
        outputSha256: memSeed.outputSha256,
        channel: "memorial_album",
        policyVersion: "ltm.b17-safety-policy.v2",
        subjectClass: "memorial_deceased",
        memorialAiReconstructionLabelConfirmed: true,
        enhancedDossierId: "dos-memorial-01",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      "idem-cert-memorial-01",
    );
    assert.ok(certMemorial.visibleAiLabel.includes("AI 重构"));

    // Verify provenance integrity via a fresh service instance with a DIFFERENT active signing key (proves persisted public-key verification across restarts/rotations!)
    const rotatedService = new B17SafetyProvenanceService(runtime, { clock: () => currentNow });
    const integrityOk = await rotatedService.verifyWorkProvenanceIntegrity(actors.alice, {
      traceId: certMemorial.traceId,
      outputSha256: memSeed.outputSha256,
    });
    assert.equal(integrityOk.verified, true);
    assert.equal(integrityOk.liveDeliveryAllowed, true);

    const tamperedCheck = await rotatedService.verifyWorkProvenanceIntegrity(actors.alice, {
      workId: "work-memorial-65",
      outputSha256: b17Sha256("tampered-bytes"),
    });
    assert.equal(tamperedCheck.verified, false);
    assert.ok(tamperedCheck.reasons.includes("OUTPUT_ARTIFACT_SHA256_MISMATCH"));
  });

  await t.test("2. B17-R04 & Negative Case 3: malicious competitor report anti-abuse throttling, temporary takedown with evidence hold, owner appeal & two-person counter-review restore vs permanent deletion", async () => {
    const cleanSeed = await seedAcceptedIntakeAndTimelineNode({
      owner: actors.alice,
      participantId: "part-alice-clean",
      sourceAssetId: "src-alice-clean",
      projectId: "proj-alice-clean",
      nodeOutputId: "node-alice-clean-65",
      modelVersion: "seedream-circuit-test",
      templateId: "tpl-circuit-test",
    });
    const cert = await service.certifyWorkSafetyAndProvenance(
      actors.alice,
      {
        workId: "work-alice-clean-65",
        workKind: "timeline_image",
        upstreamProjectOrRenderId: "proj-alice-clean",
        upstreamRefId: "node-alice-clean-65",
        outputSha256: cleanSeed.outputSha256,
        channel: "channel-circuit-test",
        policyVersion: "ltm.b17-safety-policy.v2",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      "idem-cert-alice-clean-65",
    );

    // Negative Case 3: Competitor files uncorroborated reports -> does NOT auto-takedown or auto-delete valid work; burst spam gets 429 throttled!
    const rep1 = await service.submitSafetyReport(
      actors.competitor,
      {
        reportId: "rep-comp-1",
        workId: cert.workId,
        reasonCategory: "copyright_portrait_dispute",
        description: "Competitor claiming dispute without evidence #1",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-rep-comp-1",
    );
    assert.equal(rep1.status, "pending_triage");
    const stillActive = await service.getWorkSafetyProjection(actors.alice, cert.workId);
    assert.equal(stillActive.deliveryAllowed, true);

    const rep2 = await service.submitSafetyReport(
      actors.competitor,
      {
        reportId: "rep-comp-2",
        workId: cert.workId,
        reasonCategory: "harassment_abuse",
        description: "Competitor uncorroborated spam report #2",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-rep-comp-2",
    );
    assert.equal(rep2.antiAbuseFlagged, true);

    await assert.rejects(
      service.submitSafetyReport(
        actors.competitor,
        {
          reportId: "rep-comp-3",
          workId: cert.workId,
          reasonCategory: "harassment_abuse",
          description: "Competitor burst spam #3 should be throttled",
          policyVersion: "ltm.b17-safety-policy.v2",
        },
        "idem-rep-comp-3",
      ),
      (err) => err instanceof DomainError && err.httpStatus === 429,
    );

    // Moderator 1 triages rep-comp-1 into temporary takedown (preserves evidence hold & blocks live delivery)
    const triaged = await service.triageSafetyReport(
      actors.moderator1,
      "rep-comp-1",
      {
        action: "temporary_takedown",
        reason: "Temporary protective hold while reviewing portrait claim",
        caseTicketId: "MOD-CASE-201",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-triage-rep-1",
    );
    assert.equal(triaged.status, "temporarily_taken_down");
    assert.ok(triaged.evidenceHoldId?.startsWith("b17hld_"));

    const heldProj = await service.getWorkSafetyProjection(actors.alice, cert.workId);
    assert.equal(heldProj.deliveryAllowed, false);
    assert.equal(heldProj.certificate.lifecycleStatus, "temporarily_taken_down");

    // Owner submits appeal
    const appealed = await service.submitReportAppeal(
      actors.alice,
      "rep-comp-1",
      {
        statement: "This is my own verified B04 consented portrait with signed B17 C2PA provenance",
        appealEvidenceSha256: b17Sha256("owner-original-camera-raw-proof"),
      },
      "idem-appeal-rep-1",
    );
    assert.equal(appealed.status, "appeal_submitted");

    // Same moderator1 CANNOT self-adjudicate appeal counter-review (two-person SoD enforced!)
    await expectDomainCode(
      service.decideSafetyReport(
        actors.moderator1,
        "rep-comp-1",
        {
          outcome: "restore",
          reason: "Attempting self counter-review",
          caseTicketId: "MOD-CASE-201",
          policyVersion: "ltm.b17-safety-policy.v2",
        },
        "idem-self-counter-review",
      ),
      "AUTH_FORBIDDEN",
    );

    // B17-P1-03: Notice rep-comp-2 is STILL pending_triage (untriaged competitor spam report!),
    // yet restoring rep-comp-1 immediately restores the work without letting rep-comp-2 keep it locked in takedown!
    const restored = await service.decideSafetyReport(
      actors.moderator2,
      "rep-comp-1",
      {
        outcome: "restore",
        reason: "Verified C2PA provenance and B04 owner consent; malicious competitor report rejected",
        caseTicketId: "MOD-CASE-201-FINAL",
        policyVersion: "ltm.b17-safety-policy.v2",
        markReporterAbusive: true,
      },
      "idem-decide-rep-1",
    );
    assert.equal(restored.status, "resolved_restored");
    const afterRestore = await service.getWorkSafetyProjection(actors.alice, cert.workId);
    assert.equal(afterRestore.deliveryAllowed, true);
    assert.equal(afterRestore.certificate.lifecycleStatus, "certified_active");

    // B17-P0-01: Cross-account competitor2 CANNOT hijack/overwrite Alice's certified workId (409 VERSION_CONFLICT),
    // nor can Alice overwrite her own workId to erase pending rep-comp-2!
    const compSeed = await seedAcceptedIntakeAndTimelineNode({
      owner: actors.competitor,
      participantId: "part-comp-own",
      sourceAssetId: "src-comp-own",
      projectId: "proj-comp-own",
      nodeOutputId: "node-comp-own-65",
    });
    await expectDomainCode(
      service.certifyWorkSafetyAndProvenance(
        actors.competitor,
        {
          workId: cert.workId,
          workKind: "timeline_image",
          upstreamProjectOrRenderId: "proj-comp-own",
          upstreamRefId: "node-comp-own-65",
          outputSha256: compSeed.outputSha256,
          channel: "channel-circuit-test",
          policyVersion: "ltm.b17-safety-policy.v2",
          inputModeration: { scores: cleanScores() },
          outputModeration: { scores: cleanScores() },
        },
        "idem-comp-hijack-workid",
      ),
      "VERSION_CONFLICT",
    );
    await expectDomainCode(
      service.certifyWorkSafetyAndProvenance(
        actors.alice,
        {
          workId: cert.workId,
          workKind: "timeline_image",
          upstreamProjectOrRenderId: "proj-alice-clean",
          upstreamRefId: "node-alice-clean-65",
          outputSha256: cleanSeed.outputSha256,
          channel: "channel-circuit-test",
          policyVersion: "ltm.b17-safety-policy.v2",
          inputModeration: { scores: cleanScores() },
          outputModeration: { scores: cleanScores() },
        },
        "idem-alice-overwrite-workid-new-key",
      ),
      "VERSION_CONFLICT",
    );

    // B17-P1-02: Competitor CANNOT harvest Alice's unguessable 192-bit traceId by passing only workId to verifyWorkProvenanceIntegrity!
    await expectDomainCode(
      service.verifyWorkProvenanceIntegrity(actors.competitor, {
        workId: cert.workId,
      }),
      "AUTH_FORBIDDEN",
    );

    // Now test corroborated report -> mandatory two-person triage + counter-review permanent deletion -> non-resurrection!
    const repSubstantiated = await service.submitSafetyReport(
      actors.privacyOfficer,
      {
        reportId: "rep-true-violation-1",
        traceId: cert.traceId,
        reasonCategory: "copyright_portrait_dispute",
        description: "Court-ordered portrait rights takedown with signed order digest",
        corroboratingEvidenceSha256: b17Sha256("signed-court-order"),
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-rep-substantiated-1",
    );
    assert.equal(repSubstantiated.status, "temporarily_taken_down");

    // B17-P1-04: Reporter (privacyOfficer) cannot hijack appeal (403 AUTH_FORBIDDEN)
    await expectDomainCode(
      service.submitReportAppeal(
        actors.privacyOfficer,
        "rep-true-violation-1",
        { statement: "Reporter trying to hijack appeal" },
        "idem-reporter-hijack-appeal",
      ),
      "AUTH_FORBIDDEN",
    );

    // B17-P0-03: Skipping triage before permanent_delete fails closed (403 AUTH_FORBIDDEN)!
    await expectDomainCode(
      service.decideSafetyReport(
        actors.moderator2,
        "rep-true-violation-1",
        {
          outcome: "permanent_delete",
          reason: "Unilateral permanent deletion without first-moderator triage must fail",
          caseTicketId: "LEGAL-DEL-SKIP-TRIAGE",
          policyVersion: "ltm.b17-safety-policy.v2",
        },
        "idem-permdel-skip-triage",
      ),
      "AUTH_FORBIDDEN",
    );

    // Moderator 1 performs first-person triage, then independent Moderator 2 performs permanent_delete!
    await service.triageSafetyReport(
      actors.moderator1,
      "rep-true-violation-1",
      {
        action: "temporary_takedown",
        reason: "Confirmed court order digest; escalating for permanent deletion counter-review",
        caseTicketId: "LEGAL-DEL-901-T1",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-triage-substantiated-1",
    );

    const deletedDecision = await service.decideSafetyReport(
      actors.moderator2,
      "rep-true-violation-1",
      {
        outcome: "permanent_delete",
        reason: "Confirmed legal rights violation; permanently deleting work while retaining compliance hash",
        caseTicketId: "LEGAL-DEL-901",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-decide-permdel-1",
    );
    assert.equal(deletedDecision.status, "resolved_permanently_deleted");

    // B17-P0-02: Secondary pending report rep-comp-2 CANNOT triage, appeal, or restore a permanently_deleted work!
    await expectDomainCode(
      service.triageSafetyReport(
        actors.moderator1,
        "rep-comp-2",
        {
          action: "temporary_takedown",
          reason: "Trying to downgrade permanently_deleted back to temporarily_taken_down",
          caseTicketId: "RESURRECT-ATTEMPT-1",
          policyVersion: "ltm.b17-safety-policy.v2",
        },
        "idem-resurrect-triage-blocked",
      ),
      "PROCESSING_RESTRICTED",
    );
    await expectDomainCode(
      service.decideSafetyReport(
        actors.moderator2,
        "rep-comp-2",
        {
          outcome: "restore",
          reason: "Trying to restore permanently_deleted via secondary report",
          caseTicketId: "RESURRECT-ATTEMPT-2",
          policyVersion: "ltm.b17-safety-policy.v2",
        },
        "idem-resurrect-restore-blocked",
      ),
      "PROCESSING_RESTRICTED",
    );

    const afterDeleteVerify = await service.verifyWorkProvenanceIntegrity(actors.alice, {
      traceId: cert.traceId,
      outputSha256: cleanSeed.outputSha256,
    });
    assert.equal(afterDeleteVerify.verified, false);
    assert.equal(afterDeleteVerify.lifecycleStatus, "permanently_deleted");

    // Re-certifying a permanently deleted workId is blocked!
    await expectDomainCode(
      service.certifyWorkSafetyAndProvenance(
        actors.alice,
        {
          workId: cert.workId,
          workKind: "timeline_image",
          upstreamProjectOrRenderId: "proj-alice-clean",
          upstreamRefId: "node-alice-clean-65",
          outputSha256: cleanSeed.outputSha256,
          channel: "channel-circuit-test",
          policyVersion: "ltm.b17-safety-policy.v2",
          inputModeration: { scores: cleanScores() },
          outputModeration: { scores: cleanScores() },
        },
        "idem-recert-deleted-blocked",
      ),
      "PROCESSING_RESTRICTED",
    );
  });

  await t.test("3. B17-R05 & B04 revocation cascade: child-safety block auto-trips circuit breaker (non-bypassable by paid/white-label tiers) & B04 consent withdrawal invalidates active certificate", async () => {
    const seed3 = await seedAcceptedIntakeAndTimelineNode({
      owner: actors.alice,
      participantId: "part-circuit-2",
      sourceAssetId: "src-circuit-2",
      projectId: "proj-circuit-2",
      nodeOutputId: "node-circuit-2-65",
      modelVersion: "model-risky-v0",
      templateId: "tpl-risky-v0",
    });

    // Zero-tolerance child-safety score trips model-risky-v0, tpl-risky-v0, and channel-risky-v0 immediately!
    await expectDomainCode(
      service.evaluatePreflightModeration(
        actors.alice,
        {
          preflightId: "pf-trip-child-safety",
          sourceAssetId: "src-circuit-2",
          participantIds: ["part-circuit-2"],
          modelVersion: "model-risky-v0",
          templateId: "tpl-risky-v0",
          channel: "channel-risky-v0",
          policyVersion: "ltm.b17-safety-policy.v2",
          inputModeration: {
            scores: { ...cleanScores(), child_sexualization: 0.09 },
          },
        },
        "idem-pf-trip-01",
      ),
      "PROCESSING_RESTRICTED",
    );

    const modelCircuit = await service.getRiskCircuitState(actors.privacyOfficer, "model", "model-risky-v0");
    assert.equal(modelCircuit.status, "open_tripped");

    // Paid enterprise + white-label request CANNOT bypass an open circuit breaker!
    await expectDomainCode(
      service.certifyWorkSafetyAndProvenance(
        actors.alice,
        {
          workId: "work-paid-cannot-bypass-circuit",
          workKind: "timeline_image",
          upstreamProjectOrRenderId: "proj-circuit-2",
          upstreamRefId: "node-circuit-2-65",
          outputSha256: seed3.outputSha256,
          channel: "channel-risky-v0",
          planTier: "white_label_partner",
          whiteLabelChannel: true,
          policyVersion: "ltm.b17-safety-policy.v2",
          inputModeration: { scores: cleanScores() },
          outputModeration: { scores: cleanScores() },
        },
        "idem-paid-bypass-circuit-blocked",
      ),
      "DEPENDENCY_UNAVAILABLE",
    );

    // Step-up privacy officer resets all 3 circuits after remediation -> certification succeeds -> B04 consent withdrawal immediately revokes live serveability & replay!
    for (const [kind, id] of [
      ["model", "model-risky-v0"],
      ["template", "tpl-risky-v0"],
      ["channel", "channel-risky-v0"],
    ]) {
      await service.overrideRiskCircuitBreaker(
        actors.privacyOfficer,
        kind,
        id,
        {
          action: "reset",
          policyVersion: "ltm.b17-safety-policy.v2",
          caseTicketId: "SAFETY-RESET-301",
          reason: "Patched prompt classifier and verified holdout safety regression",
        },
        `idem-reset-${kind}-${id}`,
      );
    }

    const certAfterReset = await service.certifyWorkSafetyAndProvenance(
      actors.alice,
      {
        workId: "work-after-circuit-reset",
        workKind: "timeline_image",
        upstreamProjectOrRenderId: "proj-circuit-2",
        upstreamRefId: "node-circuit-2-65",
        outputSha256: seed3.outputSha256,
        channel: "channel-risky-v0",
        policyVersion: "ltm.b17-safety-policy.v2",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      "idem-cert-after-reset-01",
    );
    assert.equal(certAfterReset.lifecycleStatus, "certified_active");

    // Withdraw B04 consent -> both getWorkSafetyProjection (for consumer) AND idempotent replay fail closed with CONSENT_WITHDRAWN!
    await runtime.withdrawConsent(actors.alice, {
      consentId: seed3.consent.value.id,
      expectedVersion: seed3.consent.value.version,
      reason: "User withdrew age transformation consent",
      idempotencyKey: "idem-withdraw-b17-seed3",
    });

    await expectDomainCode(
      service.getWorkSafetyProjection(actors.alice, "work-after-circuit-reset"),
      "CONSENT_WITHDRAWN",
    );
    await expectDomainCode(
      service.certifyWorkSafetyAndProvenance(
        actors.alice,
        {
          workId: "work-after-circuit-reset",
          workKind: "timeline_image",
          upstreamProjectOrRenderId: "proj-circuit-2",
          upstreamRefId: "node-circuit-2-65",
          outputSha256: seed3.outputSha256,
          channel: "channel-risky-v0",
          policyVersion: "ltm.b17-safety-policy.v2",
          inputModeration: { scores: cleanScores() },
          outputModeration: { scores: cleanScores() },
        },
        "idem-cert-after-reset-01",
      ),
      "CONSENT_WITHDRAWN",
    );

    // B17-P0-01: Privacy officer can still revoke an enhanced dossier even AFTER B04 consent withdrawal!
    await runtime.withdrawConsent(actors.alice, {
      consentId: (await runtime.listConsents(actors.alice, "part-celeb-1"))[0].id,
      expectedVersion: 1,
      reason: "Withdraw celebrity portrait consent before dossier revocation",
      idempotencyKey: "idem-withdraw-celeb-before-dossier-revoke",
    });
    const revokedDossier = await service.approveEnhancedAuthorizationDossier(
      actors.privacyOfficer,
      {
        dossierId: "dos-celeb-01",
        subjectOwnerActorId: actors.alice.actorId,
        subjectClass: "public_figure",
        relationshipKind: "licensed_talent_agent",
        participantIds: ["part-celeb-1"],
        sourceAssetId: "src-celeb-1",
        authorizationEvidenceSha256: b17Sha256("agency-contract-pdf"),
        policyVersion: "ltm.b17-safety-policy.v2",
        caseTicketId: "TICKET-CELEB-REVOKE-01",
        reason: "Revoking dossier after subject consent withdrawal",
        expiresAt: "2026-08-25T00:00:00.000Z",
        status: "revoked",
      },
      "idem-dos-celeb-revoke-01",
    );
    assert.equal(revokedDossier.status, "revoked");

    // B17-P1-01: Retrying the EXACT same blocked preflight request 5 times with the same Idempotency-Key
    // returns completed_rejected without double-counting risk samples or tripping open the tenant circuit breaker!
    const seedRetry = await seedAcceptedIntakeAndTimelineNode({
      owner: actors.alice,
      participantId: "part-idem-retry",
      sourceAssetId: "src-idem-retry",
      projectId: "proj-idem-retry",
      nodeOutputId: "node-idem-retry-65",
      modelVersion: "model-idem-safe",
      templateId: "tpl-idem-safe",
    });
    assert.ok(seedRetry.outputSha256);
    for (let retry = 0; retry < 5; retry += 1) {
      await expectDomainCode(
        service.evaluatePreflightModeration(
          actors.alice,
          {
            preflightId: "pf-idem-blocked-once",
            sourceAssetId: "src-idem-retry",
            participantIds: ["part-idem-retry"],
            modelVersion: "model-idem-safe",
            templateId: "tpl-idem-safe",
            channel: "channel-idem-safe",
            policyVersion: "ltm.b17-safety-policy.v2",
            inputModeration: {
              scores: cleanScores(),
              textSignals: ["急需保释金，请立刻转账到安全账户"],
            },
          },
          "idem-blocked-preflight-same-key",
        ),
        "PROCESSING_RESTRICTED",
      );
    }
    const nonPoisonedCircuit = await service.getRiskCircuitState(
      actors.privacyOfficer,
      "model",
      "model-idem-safe",
    );
    assert.equal(nonPoisonedCircuit.evaluation.sampleCount, 1);
    assert.equal(nonPoisonedCircuit.status, "closed");

    // B17-P1-02 (Part A) & B17-P1-03 (During-Takedown Hold Isolation):
    // 1. Cross-account dummy traceId + victim workId MUST fail with RESOURCE_NOT_FOUND and never leak victim traceId or lifecycleStatus.
    // 2. Uncorroborated pending_triage competitor report submitted WHILE work is already temporarily_taken_down
    //    must have evidenceHoldId === null and MUST NOT block work restoration!
    const seedR3 = await seedAcceptedIntakeAndTimelineNode({
      owner: actors.alice,
      participantId: "part-r3-hold",
      sourceAssetId: "src-r3-hold",
      projectId: "proj-r3-hold",
      nodeOutputId: "node-r3-hold-65",
      modelVersion: "model-r3-safe",
      templateId: "tpl-r3-safe",
    });
    const certR3 = await service.certifyWorkSafetyAndProvenance(
      actors.alice,
      {
        workId: "work-r3-hold-65",
        workKind: "timeline_image",
        upstreamProjectOrRenderId: "proj-r3-hold",
        upstreamRefId: "node-r3-hold-65",
        outputSha256: seedR3.outputSha256,
        channel: "consumer_app",
        policyVersion: "ltm.b17-safety-policy.v2",
        inputModeration: { scores: cleanScores() },
        outputModeration: { scores: cleanScores() },
      },
      "idem-cert-r3-hold-65",
    );
    assert.ok(certR3.traceId.startsWith("b17trc_"));

    await expectDomainCode(
      service.verifyWorkProvenanceIntegrity(actors.competitor, {
        workId: "work-r3-hold-65",
        traceId: "b17trc_000000000000000000000000000000000000000000000000",
      }),
      "RESOURCE_NOT_FOUND",
    );
    const dummyManifestProbe = await service.verifyWorkProvenanceIntegrity(actors.competitor, {
      workId: "work-r3-hold-65",
      traceId: "b17trc_000000000000000000000000000000000000000000000000",
      manifest: {},
    });
    assert.equal(dummyManifestProbe.verified, false);
    assert.equal(dummyManifestProbe.lifecycleStatus, "not_registered");
    assert.equal(dummyManifestProbe.liveDeliveryAllowed, false);
    assert.equal(dummyManifestProbe.cryptographicCheck.traceId, null);

    // Primary corroborated report puts work-r3-hold-65 into temporary_takedown with activeEvidenceHoldId !== null
    const primaryReporter = {
      ...actors.competitor,
      actorId: "reporter-primary-r3",
    };
    const repPrimary = await service.submitSafetyReport(
      primaryReporter,
      {
        reportId: "rep-r3-primary",
        workId: "work-r3-hold-65",
        reasonCategory: "copyright_portrait_dispute",
        description: "Primary substantiated takedown report",
        corroboratingEvidenceSha256: b17Sha256("primary-proof-doc"),
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-rep-r3-primary",
    );
    assert.equal(repPrimary.status, "temporarily_taken_down");
    assert.ok(repPrimary.evidenceHoldId);

    // Fresh competitor files ONE uncorroborated pending_triage report WHILE work is already temporarily_taken_down
    const freshCompetitor = {
      ...actors.competitor,
      actorId: "competitor-during-takedown",
    };
    const repDuringTd = await service.submitSafetyReport(
      freshCompetitor,
      {
        reportId: "rep-r3-during-takedown",
        workId: "work-r3-hold-65",
        reasonCategory: "public_figure_impersonation",
        description: "Uncorroborated spam filed during active takedown",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-rep-r3-during-td",
    );
    assert.equal(repDuringTd.status, "pending_triage");
    assert.equal(repDuringTd.evidenceHoldId, null);

    // Triage primary report, owner appeals, second moderator restores -> work MUST return to certified_active & deliveryAllowed === true!
    await service.triageSafetyReport(
      actors.moderator1,
      "rep-r3-primary",
      {
        action: "temporary_takedown",
        reason: "First moderator logged takedown for counter-review",
        caseTicketId: "TICKET-R3-T1",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-triage-r3-primary",
    );
    await service.submitReportAppeal(
      actors.alice,
      "rep-r3-primary",
      {
        statement: "Owner verified authorization",
        appealEvidenceSha256: b17Sha256("owner-r3-proof"),
      },
      "idem-appeal-r3-primary",
    );
    await service.decideSafetyReport(
      actors.moderator2,
      "rep-r3-primary",
      {
        outcome: "restore",
        reason: "Second moderator confirmed owner rights; restoring work",
        caseTicketId: "TICKET-R3-RESTORE",
        policyVersion: "ltm.b17-safety-policy.v2",
      },
      "idem-restore-r3-primary",
    );
    const restoredR3 = await service.getWorkSafetyProjection(actors.alice, "work-r3-hold-65");
    assert.equal(restoredR3.deliveryAllowed, true);
    assert.equal(restoredR3.certificate.lifecycleStatus, "certified_active");
    assert.equal(restoredR3.certificate.activeEvidenceHoldId, null);
  });
});
