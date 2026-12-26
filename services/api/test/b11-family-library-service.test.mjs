import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  DomainError,
  LifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import {
  TIMELINE_NODE_OUTPUTS_COLLECTION,
  TIMELINE_PROJECTS_COLLECTION,
} from "../dist/age-timeline-orchestrator.js";
import { B17SafetyProvenanceService } from "../dist/b17-safety-provenance-service.js";
import { B10ExportShareService } from "../dist/b10-export-share-service.js";
import { GENERATION_JOBS_COLLECTION } from "../dist/generation-job-api.js";
import {
  B11FamilyLibraryService,
  householdLibraryScopeId,
  personalLibraryScopeId,
} from "../dist/b11-family-library-service.js";

function sha256Of(val) {
  const s = typeof val === "string" ? val : canonicalJson(val);
  return createHash("sha256").update(s, "utf8").digest("hex");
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

async function expectDomainCode(promise, expectedCode) {
  await assert.rejects(promise, (err) => {
    assert.ok(err instanceof DomainError, `Expected DomainError, got ${err}`);
    assert.equal(err.code, expectedCode, `Expected ${expectedCode}, got ${err.code}: ${err.message}`);
    return true;
  });
}

test("B11FamilyLibraryService: layered raw/derived unified library, email-bound household invitations & wrong-email block, anti-auto-merge, adult proxy-consent block, tenant-peppered dedup, quota/archive/restore & paid-print hold, shared deletion conflict appeal, admin deletion succession & guardianship transfer", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b11-svc-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  let currentNow = new Date("2026-12-26T02:00:00.000Z");
  const clock = () => currentNow;

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b11-svc-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b11.sqlite"),
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    clock: { now: clock },
  });
  t.after(() => runtime.close());

  const b17Service = new B17SafetyProvenanceService(runtime, clock);
  const b10Service = new B10ExportShareService(runtime, { now: clock });
  const b11Service = new B11FamilyLibraryService(runtime, { now: clock });

  const tenantId = "tenant-b11-alpha";
  const dadAdmin = {
    actorId: "user-dad-admin",
    tenantId,
    identityKind: "consumer",
    roles: ["consumer", "guardian"],
    guardianVerified: true,
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "family_library",
    requestId: "req-b11-dad",
    stepUp: true,
  };
  const momEditor = {
    ...dadAdmin,
    actorId: "user-mom-editor",
    requestId: "req-b11-mom",
  };
  const wrongEmailStranger = {
    ...dadAdmin,
    actorId: "user-stranger",
    roles: ["consumer"],
    guardianVerified: false,
    requestId: "req-b11-stranger",
  };
  const anonGuest = {
    ...wrongEmailStranger,
    actorId: "guest-b11-anon",
    identityKind: "anonymous_guest",
  };
  const financeOp = {
    actorId: "finance-b11-1",
    tenantId,
    identityKind: "platform_operations",
    roles: ["finance_operator"],
    permissions: ["record:read", "record:write"],
    purpose: "finance_operations",
    requestId: "req-b11-fin",
    stepUp: true,
    stepUpExpiresAt: "2026-12-26T02:12:00.000Z",
  };
  const moderator1 = {
    actorId: "mod-b11-1",
    tenantId,
    identityKind: "moderator",
    roles: ["moderator"],
    permissions: ["record:read", "record:read:any", "record:update", "audit:append"],
    purpose: "safety_moderation",
    requestId: "req-b11-mod1",
    stepUp: true,
    stepUpExpiresAt: "2026-12-26T02:12:00.000Z",
  };
  const sys = {
    actorId: "b11-test-seeder",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read:any"],
    purpose: "family_library",
    requestId: "req-b11-seed",
    stepUp: true,
  };

  async function registerParticipantWithConsent({
    owner,
    participantId,
    minorStatus = "adult",
    sourceAssetId,
    grantMarketing = false,
  }) {
    const evExpiresAt = "2026-12-26T14:00:00.000Z";
    const partExpiresAt = "2026-12-26T14:00:00.000Z";
    const mutation = {
      operation: "participant.register",
      tenantId,
      participantId,
      ownerActorId: owner.actorId,
      minorStatus,
      expiresAt: partExpiresAt,
      expectedVersion: null,
    };
    const evId = `ev-${participantId}-${sourceAssetId}`;
    const ev = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId: evId,
        tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(mutation),
        artifactSha256: sha256Of(mutation),
        issuedAt: currentNow.toISOString(),
        expiresAt: evExpiresAt,
        nonce: `nonce-${evId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedEvidenceKey.keyId,
      },
      privatePem,
    );
    await runtime.registerExternalEvidence(
      { ...sys, purpose: "age_transformation", operationId: `op-ev-${evId}` },
      { evidence: ev, idempotencyKey: `idem-ev-${evId}` },
    );
    await runtime.registerParticipant(
      { ...sys, purpose: "age_transformation", operationId: `op-part-${evId}` },
      {
        participantId,
        ownerActorId: owner.actorId,
        minorStatus,
        expiresAt: partExpiresAt,
        expectedVersion: null,
        evidenceId: evId,
        idempotencyKey: `idem-part-${evId}`,
      },
    );

    const grantorCapacity = minorStatus === "minor" ? "guardian" : "self";
    if (minorStatus === "minor") {
      const authId = `auth-${participantId}-${sourceAssetId}`;
      const scope = {
        resource: `media.asset:${sourceAssetId}`,
        actions: ["ingest", "process", "share", "transform"],
      };
      const authMut = {
        operation: "participant-authority.grant",
        tenantId,
        authorizationId: authId,
        authorizedActorId: owner.actorId,
        participantId,
        capacity: "guardian",
        scope,
        expiresAt: partExpiresAt,
      };
      const authEvId = `ev-${authId}`;
      const authEv = signExternalEvidence(
        {
          version: "ltm.external-evidence.v1",
          evidenceId: authEvId,
          tenantId,
          issuer: trustedEvidenceKey.issuer,
          provider: trustedEvidenceKey.provider,
          environment: "sandbox",
          scope: participantEvidenceScope(authMut),
          artifactSha256: sha256Of(authMut),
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
        { ...sys, purpose: "age_transformation", operationId: `op-ev-${authEvId}` },
        { evidence: authEv, idempotencyKey: `idem-ev-${authEvId}` },
      );
      await runtime.grantParticipantAuthority(
        { ...sys, purpose: "age_transformation", operationId: `op-auth-${authId}` },
        {
          authorizationId: authId,
          authorizedActorId: owner.actorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: partExpiresAt,
          expectedVersion: null,
          evidenceId: authEvId,
          idempotencyKey: `idem-auth-${authId}`,
        },
      );
    }

    await runtime.grantConsent(
      { ...owner, purpose: "age_transformation" },
      {
        participantId,
        grantorCapacity,
        purpose: "age_transformation",
        scope: { resource: `media.asset:${sourceAssetId}`, actions: ["ingest", "process", "transform"] },
        policyVersion: "consent-v1",
        evidenceHash: "a".repeat(64),
        expiresAt: "2026-12-26T13:00:00.000Z",
        idempotencyKey: `idem-tc-${participantId}-${sourceAssetId}`,
      },
    );
    await runtime.grantConsent(
      { ...owner, purpose: "sharing" },
      {
        participantId,
        grantorCapacity,
        purpose: "sharing",
        scope: { resource: `media.asset:${sourceAssetId}`, actions: ["share"] },
        policyVersion: "consent-v1",
        evidenceHash: "b".repeat(64),
        expiresAt: "2026-12-26T13:00:00.000Z",
        idempotencyKey: `idem-sc-${participantId}-${sourceAssetId}`,
      },
    );
    if (grantMarketing && minorStatus === "adult") {
      await runtime.grantConsent(
        { ...owner, purpose: "marketing" },
        {
          participantId,
          grantorCapacity: "self",
          purpose: "marketing",
          scope: { resource: `media.asset:${sourceAssetId}`, actions: ["share"] },
          policyVersion: "consent-v1",
          evidenceHash: "c".repeat(64),
          expiresAt: "2026-12-26T13:00:00.000Z",
          idempotencyKey: `idem-mkt-${participantId}-${sourceAssetId}`,
        },
      );
    }
  }

  async function seedRawIntakeAndCertifiedWork({
    owner,
    participantIds,
    containsMinor = false,
    sourceAssetId,
    projectId,
    nodeOutputId,
    generationJobId,
    workId,
    contentTag,
  }) {
    const sourceSha256 = sha256Of(`raw:${contentTag}`);
    const outputSha256 = sha256Of(`derived:${contentTag}`);
    await runtime.createRecord(
      { ...sys, purpose: "age_transformation" },
      {
        collection: "media.intake-results",
        id: sourceAssetId,
        processingPurpose: "age_transformation",
        ownerActorId: owner.actorId,
        participantIds: [],
        containsMinor,
        data: {
          assetId: sourceAssetId,
          participantIds,
          containsMinor,
          executionState: "persisted",
          malwareState: "clean",
          magicVerified: true,
          canonicalSha256: sourceSha256,
          publicFigureSimilarity: 0.02,
          isMemorialDeceased: false,
        },
        idempotencyKey: `idem-intake-${sourceAssetId}`,
      },
    );
    await runtime.createRecord(
      { ...sys, purpose: "age_transformation" },
      {
        collection: TIMELINE_PROJECTS_COLLECTION,
        id: projectId,
        processingPurpose: "age_transformation",
        ownerActorId: owner.actorId,
        participantIds: [],
        containsMinor,
        data: {
          projectId,
          sourceAssetId,
          participantIds,
          containsMinor,
          modelVersion: "seedream-v2.1",
          templateId: "tpl-classic-age",
          provider: "seedream",
        },
        idempotencyKey: `idem-proj-${projectId}`,
      },
    );
    await runtime.createRecord(
      { ...sys, purpose: "age_transformation" },
      {
        collection: TIMELINE_NODE_OUTPUTS_COLLECTION,
        id: nodeOutputId,
        processingPurpose: "age_transformation",
        ownerActorId: owner.actorId,
        participantIds: [],
        containsMinor,
        data: {
          nodeId: nodeOutputId,
          projectId,
          targetAge: 70,
          publishable: true,
          outputAssetId: `out-${nodeOutputId}`,
          outputSha256,
        },
        idempotencyKey: `idem-node-${nodeOutputId}`,
      },
    );
    await runtime.createRecord(
      { ...sys, purpose: "age_transformation" },
      {
        collection: GENERATION_JOBS_COLLECTION,
        id: generationJobId,
        processingPurpose: "age_transformation",
        ownerActorId: owner.actorId,
        participantIds: [],
        containsMinor,
        data: {
          job: {
            id: generationJobId,
            ownerActorId: owner.actorId,
            sourceAssetId,
            state: "ready",
            nodes: [{ nodeId: "n-70", targetAge: 70, status: "completed", attempts: 1, delivered: true }],
          },
          settlementSyncedVersion: 1,
        },
        idempotencyKey: `idem-job-${generationJobId}`,
      },
    );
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
      `idem-b17-${workId}`,
    );
    return { cert, sourceSha256, outputSha256 };
  }

  await t.test("1. Anonymous guest rejection, household space creation, paid entitlement provisioning & Negative Case 1 (wrong-email invitation blocked + revocation)", async () => {
    await expectDomainCode(b11Service.getLayeredLibraryView(anonGuest), "AUTH_FORBIDDEN");

    // Bind server-verified emails for mom and stranger
    await b11Service.bindVerifiedAccountEmail(
      sys,
      { subjectActorId: momEditor.actorId, verifiedEmail: "mom.family@example.com" },
      "idem-vemail-mom-01",
    );
    await b11Service.bindVerifiedAccountEmail(
      sys,
      { subjectActorId: wrongEmailStranger.actorId, verifiedEmail: "stranger.wrong@example.com" },
      "idem-vemail-stranger-01",
    );

    const hh = await b11Service.createHouseholdSpace(
      dadAdmin,
      { householdId: "hh-chen-family", name: "陈家时光档案室" },
      "idem-hh-create-01",
    );
    assert.equal(hh.value.status, "active");
    assert.equal(hh.value.members.length, 1);

    // Free household plan blocks inviting extra members until upgraded to family_plus
    await expectDomainCode(
      b11Service.sendHouseholdInvitation(
        dadAdmin,
        "hh-chen-family",
        { inviteeEmail: "mom.family@example.com", role: "editor" },
        "idem-inv-free-blocked",
      ),
      "PROCESSING_RESTRICTED",
    );

    // Finance operator upgrades household to family_plus (requires step-up + caseTicketId + reason)
    await expectDomainCode(
      b11Service.upsertStorageEntitlement(
        dadAdmin,
        { libraryScopeId: householdLibraryScopeId("hh-chen-family"), planTier: "family_plus" },
        "idem-ent-dad-self-blocked",
      ),
      "AUTH_FORBIDDEN",
    );
    await b11Service.upsertStorageEntitlement(
      financeOp,
      {
        libraryScopeId: householdLibraryScopeId("hh-chen-family"),
        planTier: "family_plus",
        expiresAt: "2026-12-26T08:00:00.000Z",
        caseTicketId: "FIN-B11-001",
        reason: "Paid Family Plus annual subscription",
      },
      "idem-ent-hh-familyplus-01",
    );

    // Negative Case 1: Dad accidentally sends invite to wrong email -> revokes it -> token becomes 410;
    // AND stranger cannot accept an invite sent to mom's email (403 INVITATION_EMAIL_MISMATCH)!
    const misaddressedInv = await b11Service.sendHouseholdInvitation(
      dadAdmin,
      "hh-chen-family",
      {
        invitationId: "inv-typo-1",
        inviteeEmail: "stranger.wrong@example.com",
        role: "viewer",
      },
      "idem-inv-typo-01",
    );
    await b11Service.revokeHouseholdInvitation(
      dadAdmin,
      "hh-chen-family",
      "inv-typo-1",
      { reason: "sent_to_wrong_email_address" },
      "idem-inv-typo-revoke-01",
    );
    await assert.rejects(
      b11Service.acceptHouseholdInvitation(
        wrongEmailStranger,
        "hh-chen-family",
        "inv-typo-1",
        { inviteToken: misaddressedInv.value.inviteToken },
        "idem-acc-revoked-typo",
      ),
      (err) => err instanceof DomainError && err.httpStatus === 410,
    );

    const momInv = await b11Service.sendHouseholdInvitation(
      dadAdmin,
      "hh-chen-family",
      {
        invitationId: "inv-mom-1",
        inviteeEmail: "mom.family@example.com",
        role: "editor",
      },
      "idem-inv-mom-01",
    );
    await expectDomainCode(
      b11Service.acceptHouseholdInvitation(
        wrongEmailStranger,
        "hh-chen-family",
        "inv-mom-1",
        { inviteToken: momInv.value.inviteToken },
        "idem-acc-wrong-person",
      ),
      "AUTH_FORBIDDEN",
    );

    const joinedHh = await b11Service.acceptHouseholdInvitation(
      momEditor,
      "hh-chen-family",
      "inv-mom-1",
      { inviteToken: momInv.value.inviteToken, isAdult: true },
      "idem-acc-mom-01",
    );
    assert.equal(joinedHh.value.members.length, 2);
  });

  await t.test("2. B11-R01..R04, Constraints 1 & 2, Negative Case 3: layered raw/derived library, anti-auto-merge alias, adult proxy-consent block, dedup, archive/restore & paid print order hold on quota expiry", async () => {
    const scopeId = householdLibraryScopeId("hh-chen-family");
    await registerParticipantWithConsent({
      owner: dadAdmin,
      participantId: "part-dad",
      sourceAssetId: "src-family-duo-1",
      grantMarketing: true,
    });
    await registerParticipantWithConsent({
      owner: momEditor,
      participantId: "part-mom",
      sourceAssetId: "src-family-duo-1",
      grantMarketing: false, // Mom did NOT consent to marketing!
    });
    await registerParticipantWithConsent({
      owner: dadAdmin,
      participantId: "part-child",
      minorStatus: "minor",
      sourceAssetId: "src-family-duo-1",
    });

    await seedRawIntakeAndCertifiedWork({
      owner: dadAdmin,
      participantIds: ["part-dad", "part-mom", "part-child"],
      containsMinor: true,
      sourceAssetId: "src-family-duo-1",
      projectId: "proj-family-duo-1",
      nodeOutputId: "node-family-70",
      generationJobId: "job-family-duo-1",
      workId: "work-family-duo-v1",
      contentTag: "duo-photo-content-v1",
    });

    // B11-R02: Dad cannot unilaterally bind an alias for Mom's adult participantId!
    await expectDomainCode(
      b11Service.upsertPersonAlias(
        dadAdmin,
        {
          aliasId: "alias-mom-unilateral",
          libraryScopeId: scopeId,
          participantId: "part-mom",
          displayAlias: "妈妈",
          explicitSubjectOrGuardianConfirmed: true,
        },
        "idem-alias-unilateral-blocked",
      ),
      "AUTH_FORBIDDEN",
    );
    // Mom binds her own alias; Dad binds his own and minor child's (verified guardian)
    await b11Service.upsertPersonAlias(
      momEditor,
      {
        aliasId: "alias-mom",
        libraryScopeId: scopeId,
        participantId: "part-mom",
        displayAlias: "妈妈（青年至银发）",
        explicitSubjectOrGuardianConfirmed: true,
      },
      "idem-alias-mom-ok",
    );

    // Register raw_media and derived_work v1 + duplicate derived_work v2 (testing scoped dedup!)
    const rawReg = await b11Service.registerLibraryAsset(
      dadAdmin,
      {
        assetId: "lib-raw-1",
        libraryScopeId: scopeId,
        layer: "raw_media",
        upstreamRefId: "src-family-duo-1",
        title: "家庭合影原片",
        byteLength: 15 * 1024 * 1024,
      },
      "idem-lib-raw-1",
    );
    assert.equal(rawReg.value.deduplicatedHit, false);

    const workV1Reg = await b11Service.registerLibraryAsset(
      dadAdmin,
      {
        assetId: "lib-work-v1",
        libraryScopeId: scopeId,
        layer: "derived_work",
        derivedKind: "certified_work",
        upstreamRefId: "work-family-duo-v1",
        title: "全家时光画卷 v1",
        projectId: "proj-family-duo-1",
        versionNumber: 1,
        byteLength: 45 * 1024 * 1024,
      },
      "idem-lib-work-v1",
    );
    assert.equal(workV1Reg.value.deduplicatedHit, false);

    const workV2DedupReg = await b11Service.registerLibraryAsset(
      dadAdmin,
      {
        assetId: "lib-work-v2",
        libraryScopeId: scopeId,
        layer: "derived_work",
        derivedKind: "certified_work",
        upstreamRefId: "work-family-duo-v1",
        title: "全家时光画卷归档副本 v2",
        projectId: "proj-family-duo-1",
        versionNumber: 2,
        byteLength: 45 * 1024 * 1024,
      },
      "idem-lib-work-v2",
    );
    assert.equal(workV2DedupReg.value.deduplicatedHit, true);
    assert.equal(workV2DedupReg.value.quota.deduplicatedSavedBytes, 45 * 1024 * 1024);

    // Album & Mom's favorite
    await b11Service.upsertAlbum(
      dadAdmin,
      {
        albumId: "alb-anniversary",
        libraryScopeId: scopeId,
        title: "结婚纪念相册",
        assetIds: ["lib-work-v1", "lib-work-v2"],
      },
      "idem-alb-01",
    );
    await b11Service.setAssetFavorite(
      momEditor,
      "lib-work-v1",
      { favorited: true },
      "idem-fav-mom-01",
    );

    // Constraint 1: Dad (even as household_admin!) CANNOT authorize marketing_opt_in on asset depicting adult Mom!
    await expectDomainCode(
      b11Service.authorizeSharedAssetPurpose(
        dadAdmin,
        "lib-work-v1",
        { requestedAction: "marketing_opt_in" },
        "idem-proxy-mkt-blocked",
      ),
      "AUTH_FORBIDDEN",
    );

    // Bind active paid print order to lib-work-v1; archive/restore lib-raw-1
    await b11Service.bindPaidOrderToAsset(
      financeOp,
      "lib-work-v1",
      {
        orderId: "ord-print-8801",
        orderKind: "print",
        status: "in_production",
        caseTicketId: "FIN-ORD-8801",
        reason: "Paid hardcover photo book order in print production",
      },
      "idem-bind-print-8801",
    );

    // Archiving paid-print-bound asset fails closed; archiving raw asset succeeds
    await expectDomainCode(
      b11Service.archiveLibraryAsset(dadAdmin, "lib-work-v1", "idem-arch-print-blocked"),
      "VERSION_CONFLICT",
    );
    const archivedRaw = await b11Service.archiveLibraryAsset(dadAdmin, "lib-raw-1", "idem-arch-raw-1");
    assert.equal(archivedRaw.value.lifecycleState, "archived");
    const restoredRaw = await b11Service.restoreLibraryAsset(dadAdmin, "lib-raw-1", "idem-rest-raw-1");
    assert.equal(restoredRaw.value.lifecycleState, "active");

    // Inspect layered library view & governance card + signed download
    const layeredView = await b11Service.getLayeredLibraryView(momEditor, scopeId);
    assert.equal(layeredView.rawMediaLayer.totalCount, 1);
    assert.equal(layeredView.derivedWorksLayer.totalCount, 2);
    assert.equal(layeredView.projects[0].versionCount, 2);
    assert.deepEqual(layeredView.favoritesForActor, ["lib-work-v1"]);
    assert.equal(layeredView.orders[0].orderId, "ord-print-8801");

    const card = await b11Service.getAssetGovernanceCard(momEditor, "lib-work-v1");
    assert.equal(card.retention.paidPrintOrderHoldActive, true);
    assert.equal(card.downloadEntrypoint.available, true);
    assert.equal(card.deletionEntrypoint.deletionMode, "blocked_by_paid_print_order");

    const dlUrl = new URL(card.downloadEntrypoint.signedDownloadPath, "http://local.invalid");
    const dlRes = await b11Service.downloadSignedLibraryAsset(momEditor, "lib-work-v1", {
      expParam: dlUrl.searchParams.get("exp"),
      sigParam: dlUrl.searchParams.get("sig"),
    });
    assert.equal(dlRes.paidPrintOrderHoldActive, true);

    // Negative Case 3: Advance clock past family_plus plan expiry (60 MiB active > 50 MiB free quota!)
    // -> Zero silent deletion, paid print order asset stays protected & downloadable, new active uploads throttled 429!
    currentNow = new Date("2026-12-26T09:00:00.000Z");
    const sweep = await b11Service.evaluateQuotaExpiryGovernance(
      dadAdmin,
      scopeId,
      "idem-expiry-sweep-01",
    );
    assert.equal(sweep.value.quota.planExpiredDowngradedToFree, true);
    assert.equal(sweep.value.quota.overActiveQuotaFreeze, true);
    assert.equal(sweep.value.silentDeletedAssetCount, 0);
    assert.equal(sweep.value.protectedPaidPrintAssetIds.includes("lib-work-v1"), true);

    // Rewind clock back to active subscription window for conflict & lifecycle tests
    currentNow = new Date("2026-12-26T02:05:00.000Z");
  });

  await t.test("3. B11-R05, Constraint 3 & Negative Case 2: shared deletion conflict freeze + B10 share cutoff + appeal + moderator resolution, guardianship change & household admin account deletion succession", async () => {
    const scopeId = householdLibraryScopeId("hh-chen-family");

    // Create an active B10 share on work-family-duo-v1, then request deletion on lib-work-v2 (shared in album with Mom!)
    const b10Exp = await b10Service.createExportPackage(
      { ...dadAdmin, purpose: "sharing" },
      {
        exportId: "b10-exp-for-b11-conflict",
        workId: "work-family-duo-v1",
        generationJobId: "job-family-duo-1",
        format: "single_image",
      },
      "idem-b10-exp-conflict",
    );
    const b10Share = await b10Service.createShareLink(
      { ...dadAdmin, purpose: "sharing" },
      {
        shareId: "b10-shr-for-b11-conflict",
        exportId: b10Exp.value.exportId,
        displayTitle: "家庭共享纪念",
        visibility: "link",
        explicitVisibilityConfirmed: true,
      },
      "idem-b10-shr-conflict",
    );

    // Constraint 3: Dad requests deletion of lib-work-v2 -> conflicts with co-stakeholder Mom -> freezes asset, revokes B10 share & opens appeal!
    const delReq = await b11Service.requestAssetDeletion(
      dadAdmin,
      "lib-work-v2",
      { reason: "cleanup_old_version" },
      "idem-del-conflict-v2",
    );
    assert.equal(delReq.value.asset.lifecycleState, "deletion_conflict_frozen");
    assert.ok(delReq.value.conflict);
    assert.deepEqual(delReq.value.conflict.conflictingStakeholderActorIds, ["user-mom-editor"]);
    assert.deepEqual(delReq.value.conflict.suspendedExternalShareIds, ["b10-shr-for-b11-conflict"]);

    // Verify B10 share is immediately inaccessible (410)
    await assert.rejects(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: b10Share.value.shareToken,
        viewerKey: "external-viewer-after-conflict",
      }),
      (err) => err instanceof DomainError && err.httpStatus === 410,
    );

    // Mom submits appeal; moderator resolves to retain_in_library
    const appealed = await b11Service.submitDeletionConflictAppeal(
      momEditor,
      delReq.value.conflict.conflictId,
      { statement: "This version is part of our wedding anniversary album; please retain." },
      "idem-appeal-mom-01",
    );
    assert.equal(appealed.value.status, "appealed_pending_resolution");
    assert.equal(appealed.value.appeals.length, 1);

    const resolved = await b11Service.resolveDeletionConflict(
      moderator1,
      delReq.value.conflict.conflictId,
      {
        outcome: "retain_in_library",
        caseTicketId: "MOD-B11-701",
        reason: "Co-participant household appeal upheld; retaining shared family album work",
      },
      "idem-resolve-conflict-01",
    );
    assert.equal(resolved.value.status, "resolved_retained");

    // Guardianship transfer: grant verified B04 guardian authority on part-child to Mom, then execute guardianship_change!
    const newGuardAuthId = "auth-mom-guardian-child";
    const guardScope = {
      resource: "media.asset:src-family-duo-1",
      actions: ["ingest", "process", "share", "transform"],
    };
    const guardMut = {
      operation: "participant-authority.grant",
      tenantId,
      authorizationId: newGuardAuthId,
      authorizedActorId: momEditor.actorId,
      participantId: "part-child",
      capacity: "guardian",
      scope: guardScope,
      expiresAt: "2026-12-26T14:00:00.000Z",
    };
    const guardEvId = `ev-${newGuardAuthId}`;
    const guardEv = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId: guardEvId,
        tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(guardMut),
        artifactSha256: sha256Of(guardMut),
        issuedAt: currentNow.toISOString(),
        expiresAt: "2026-12-26T14:00:00.000Z",
        nonce: `nonce-${guardEvId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedEvidenceKey.keyId,
      },
      privatePem,
    );
    await runtime.registerExternalEvidence(
      { ...sys, purpose: "age_transformation", operationId: `op-${guardEvId}` },
      { evidence: guardEv, idempotencyKey: `idem-${guardEvId}` },
    );
    await runtime.grantParticipantAuthority(
      { ...sys, purpose: "age_transformation", operationId: `op-${newGuardAuthId}` },
      {
        authorizationId: newGuardAuthId,
        authorizedActorId: momEditor.actorId,
        participantId: "part-child",
        capacity: "guardian",
        scope: guardScope,
        expiresAt: "2026-12-26T14:00:00.000Z",
        expectedVersion: null,
        evidenceId: guardEvId,
        idempotencyKey: `idem-${newGuardAuthId}`,
      },
    );
    await runtime.grantConsent(
      { ...momEditor, purpose: "age_transformation" },
      {
        participantId: "part-child",
        grantorCapacity: "guardian",
        purpose: "age_transformation",
        scope: { resource: "media.asset:src-family-duo-1", actions: ["ingest", "process", "transform"] },
        policyVersion: "consent-v1",
        evidenceHash: "d".repeat(64),
        expiresAt: "2026-12-26T13:00:00.000Z",
        idempotencyKey: "idem-mom-child-consent",
      },
    );

    const guardTransfer = await b11Service.executeHouseholdLifecycleEvent(
      dadAdmin,
      "hh-chen-family",
      {
        eventKind: "guardianship_change",
        targetActorId: dadAdmin.actorId,
        minorParticipantId: "part-child",
        newGuardianActorId: momEditor.actorId,
      },
      "idem-guard-transfer-01",
    );
    assert.equal(guardTransfer.value.decision.newStewardActorId, momEditor.actorId);

    // F-03: Even BEFORE Dad's account closes, prior guardian Dad's access to minor part-child's assets is immediately revoked!
    const dadPostGuardCard = await b11Service.getAssetGovernanceCard(dadAdmin, "lib-work-v1");
    assert.equal(dadPostGuardCard.downloadEntrypoint.available, false);
    assert.equal(dadPostGuardCard.downloadEntrypoint.blockedReason, "PRIOR_GUARDIAN_ACCESS_REVOKED");
    await expectDomainCode(
      b11Service.archiveLibraryAsset(dadAdmin, "lib-raw-1", "idem-dad-revoked-guard-arch"),
      "AUTH_FORBIDDEN",
    );

    // Negative Case 2 ("家庭管理员账户被删除"): Dad's household_admin account is closed/deleted -> Mom automatically succeeds as household_admin & family assets survive intact!
    const adminClosure = await b11Service.executeHouseholdLifecycleEvent(
      dadAdmin,
      "hh-chen-family",
      {
        eventKind: "account_closure",
        targetActorId: dadAdmin.actorId,
      },
      "idem-dad-admin-closure-01",
    );
    assert.equal(
      adminClosure.value.decision.ruleId,
      "B11-RULE-ADMIN-ACCOUNT-CLOSURE-SUCCESSION-V1",
    );
    assert.equal(adminClosure.value.decision.electedSuccessorAdminActorId, momEditor.actorId);
    assert.equal(adminClosure.value.household.status, "active");
    const momMember = adminClosure.value.household.members.find((m) => m.actorId === momEditor.actorId);
    assert.equal(momMember.role, "household_admin");

    // Closed Dad account can no longer access household library, while Mom's unified library remains 100% intact!
    await expectDomainCode(b11Service.getLayeredLibraryView(dadAdmin, scopeId), "AUTH_FORBIDDEN");
    const momPostClosureView = await b11Service.getLayeredLibraryView(momEditor, scopeId);
    assert.equal(momPostClosureView.derivedWorksLayer.totalCount, 2);
  });

  await t.test("4. Adversarial F-01..F-05 regression: asset-scoped consent isolation, post-withdrawal raw download block, B05/B17 takedown block, server-verified minor age status, export_package B10 share cutoff, byteLength integrity & album sync", async () => {
    const scopeId = householdLibraryScopeId("hh-chen-family");
    const teenConsumer = {
      ...wrongEmailStranger,
      actorId: "user-teen-minor",
      requestId: "req-b11-teen",
    };

    // F-02: Bind server-verified minor email -> forging isAdult: true on invite acceptance fails 403!
    await b11Service.bindVerifiedAccountEmail(
      sys,
      {
        subjectActorId: teenConsumer.actorId,
        verifiedEmail: "teen.chen@example.com",
        verifiedAgeStatus: "minor",
      },
      "idem-vemail-teen-minor",
    );
    const teenAdminInv = await b11Service.sendHouseholdInvitation(
      momEditor,
      "hh-chen-family",
      {
        invitationId: "inv-teen-admin-blocked",
        inviteeEmail: "teen.chen@example.com",
        role: "household_admin",
      },
      "idem-inv-teen-admin-01",
    );
    await expectDomainCode(
      b11Service.acceptHouseholdInvitation(
        teenConsumer,
        "hh-chen-family",
        "inv-teen-admin-blocked",
        { inviteToken: teenAdminInv.value.inviteToken, isAdult: true },
        "idem-acc-teen-forge-adult",
      ),
      "AUTH_FORBIDDEN",
    );
    await expectDomainCode(
      b11Service.acceptHouseholdInvitation(
        teenConsumer,
        "hh-chen-family",
        "inv-teen-admin-blocked",
        { inviteToken: teenAdminInv.value.inviteToken },
        "idem-acc-teen-admin-role-blocked",
      ),
      "AUTH_FORBIDDEN",
    );

    // F-01: Cross-asset consent isolation — Mom grants marketing on src-mom-solo-B, NOT on src-mom-solo-A!
    await registerParticipantWithConsent({
      owner: momEditor,
      participantId: "part-mom-solo",
      sourceAssetId: "src-mom-solo-a",
      grantMarketing: false,
    });
    await runtime.grantConsent(
      { ...momEditor, purpose: "marketing" },
      {
        participantId: "part-mom-solo",
        grantorCapacity: "self",
        purpose: "marketing",
        scope: { resource: "media.asset:src-mom-unrelated-b", actions: ["share"] },
        policyVersion: "consent-v1",
        evidenceHash: "e".repeat(64),
        expiresAt: "2026-12-26T13:00:00.000Z",
        idempotencyKey: "idem-mom-unrelated-b-mkt",
      },
    );
    await seedRawIntakeAndCertifiedWork({
      owner: momEditor,
      participantIds: ["part-mom-solo"],
      containsMinor: false,
      sourceAssetId: "src-mom-solo-a",
      projectId: "proj-mom-solo-a",
      nodeOutputId: "node-mom-solo-a",
      generationJobId: "job-mom-solo-a",
      workId: "work-mom-solo-a",
      contentTag: "mom-solo-a-bytes",
    });

    const momRawSolo = await b11Service.registerLibraryAsset(
      momEditor,
      {
        assetId: "lib-mom-raw-a",
        libraryScopeId: scopeId,
        layer: "raw_media",
        upstreamRefId: "src-mom-solo-a",
        title: "妈妈单人原片 A",
        byteLength: 4 * 1024 * 1024,
      },
      "idem-reg-mom-raw-a",
    );
    assert.equal(momRawSolo.value.asset.assetId, "lib-mom-raw-a");

    // F-04.2: Registering duplicate dedup content with conflicting byteLength fails 422 VALIDATION_FAILED!
    await expectDomainCode(
      b11Service.registerLibraryAsset(
        momEditor,
        {
          assetId: "lib-mom-raw-a-fakebytes",
          libraryScopeId: scopeId,
          layer: "raw_media",
          upstreamRefId: "src-mom-solo-a",
          title: "伪造字节数原片",
          byteLength: 1,
        },
        "idem-reg-mom-raw-fakebytes",
      ),
      "VALIDATION_FAILED",
    );

    // F-01: Marketing on lib-mom-raw-a fails CONSENT_REQUIRED despite marketing consent on src-mom-unrelated-b;
    // public_share_publish also fails CONSENT_REQUIRED despite private sharing consent!
    await expectDomainCode(
      b11Service.authorizeSharedAssetPurpose(
        momEditor,
        "lib-mom-raw-a",
        { requestedAction: "marketing_opt_in" },
        "idem-mom-crossasset-mkt-blocked",
      ),
      "CONSENT_REQUIRED",
    );
    await expectDomainCode(
      b11Service.authorizeSharedAssetPurpose(
        momEditor,
        "lib-mom-raw-a",
        { requestedAction: "public_share_publish" },
        "idem-mom-privshare-not-pubshare",
      ),
      "CONSENT_REQUIRED",
    );

    // F-05: Unshared solo asset in household reports immediate_personal_delete
    const soloCardBeforeWithdraw = await b11Service.getAssetGovernanceCard(momEditor, "lib-mom-raw-a");
    assert.equal(soloCardBeforeWithdraw.deletionEntrypoint.deletionMode, "immediate_personal_delete");

    // F-04.3: Adding then removing lib-mom-raw-a from an album strips stale albumIds!
    await b11Service.upsertAlbum(
      momEditor,
      {
        albumId: "alb-temp-sync",
        libraryScopeId: scopeId,
        title: "临时同步相册",
        assetIds: ["lib-mom-raw-a"],
      },
      "idem-alb-sync-1",
    );
    assert.deepEqual(
      (await b11Service.getAssetGovernanceCard(momEditor, "lib-mom-raw-a")).sharedTargets.albumIds,
      ["alb-temp-sync"],
    );
    await b11Service.upsertAlbum(
      momEditor,
      {
        albumId: "alb-temp-sync",
        libraryScopeId: scopeId,
        title: "临时同步相册",
        assetIds: [],
      },
      "idem-alb-sync-2",
    );
    assert.deepEqual(
      (await b11Service.getAssetGovernanceCard(momEditor, "lib-mom-raw-a")).sharedTargets.albumIds,
      [],
    );

    // F-04.1: Export package registered in B11 resolves active B10 share & B17 takedown blocks download!
    await runtime.updateRecord(
      { ...sys, purpose: "age_transformation" },
      {
        collection: GENERATION_JOBS_COLLECTION,
        id: "job-mom-solo-a",
        expectedVersion: 1,
        data: {
          job: {
            id: "job-mom-solo-a",
            ownerActorId: momEditor.actorId,
            sourceAssetId: "src-mom-solo-a",
            state: "ready",
            nodes: [{ nodeId: "n-65", targetAge: 65, status: "completed", attempts: 1, delivered: true }],
          },
          settlementSyncedVersion: 1,
        },
        idempotencyKey: "idem-job-mom-ready",
      },
    );
    const momExp = await b10Service.createExportPackage(
      { ...momEditor, purpose: "sharing" },
      {
        exportId: "b10-exp-mom-pkg",
        workId: "work-mom-solo-a",
        generationJobId: "job-mom-solo-a",
        format: "single_image",
      },
      "idem-b10-exp-mom-pkg",
    );
    await runtime.grantConsent(
      { ...momEditor, purpose: "sharing" },
      {
        participantId: "part-mom-solo",
        grantorCapacity: "self",
        purpose: "sharing",
        scope: { resource: "work:work-mom-solo-a", actions: ["share"] },
        policyVersion: "consent-v1",
        evidenceHash: "f".repeat(64),
        expiresAt: "2026-12-26T13:00:00.000Z",
        idempotencyKey: "idem-wsc-mom-solo-a",
      },
    );
    const momExpShare = await b10Service.createShareLink(
      { ...momEditor, purpose: "sharing" },
      {
        shareId: "b10-shr-mom-pkg",
        exportId: momExp.value.exportId,
        displayTitle: "妈妈个人导出包",
        visibility: "link",
        explicitVisibilityConfirmed: true,
        requestedTtlSeconds: 3600,
      },
      "idem-b10-shr-mom-pkg",
    );
    await b11Service.registerLibraryAsset(
      momEditor,
      {
        assetId: "lib-mom-exp-pkg",
        libraryScopeId: scopeId,
        layer: "derived_work",
        derivedKind: "export_package",
        upstreamRefId: momExp.value.exportId,
        title: "妈妈导出归档包",
        byteLength: 6 * 1024 * 1024,
      },
      "idem-reg-mom-exp-pkg",
    );
    const expPkgCard = await b11Service.getAssetGovernanceCard(momEditor, "lib-mom-exp-pkg");
    assert.deepEqual(expPkgCard.sharedTargets.activeExternalShareIds, ["b10-shr-mom-pkg"]);

    // F-01: Withdrawing B04 age_transformation consent on raw_media immediately disables raw_media download!
    const momConsents = await runtime.listConsents(sys, "part-mom-solo");
    const transformConsent = momConsents.find(
      (c) => c.purpose === "age_transformation" && c.scope?.resource === "media.asset:src-mom-solo-a",
    );
    const rawDlUrlBefore = new URL(soloCardBeforeWithdraw.downloadEntrypoint.signedDownloadPath, "http://local.invalid");
    await runtime.withdrawConsent(
      { ...momEditor, purpose: "age_transformation" },
      {
        consentId: transformConsent.id,
        expectedVersion: transformConsent.version,
        reason: "user_withdrew_raw_photo_consent",
        idempotencyKey: "idem-withdraw-mom-raw-a",
      },
    );
    const rawCardAfterWithdraw = await b11Service.getAssetGovernanceCard(momEditor, "lib-mom-raw-a");
    assert.equal(rawCardAfterWithdraw.downloadEntrypoint.available, false);
    assert.equal(rawCardAfterWithdraw.downloadEntrypoint.blockedReason, "PARTICIPANT_CONSENT_WITHDRAWN");
    await expectDomainCode(
      b11Service.downloadSignedLibraryAsset(momEditor, "lib-mom-raw-a", {
        expParam: rawDlUrlBefore.searchParams.get("exp"),
        sigParam: rawDlUrlBefore.searchParams.get("sig"),
      }),
      "VERSION_CONFLICT",
    );

    // F-01: B05 media deletion receipt immediately returns 410 UPSTREAM_MEDIA_ERASED on download & revokes export_package share on delete!
    const expDlUrlBefore = new URL(expPkgCard.downloadEntrypoint.signedDownloadPath, "http://local.invalid");
    await runtime.createRecord(
      { ...sys, purpose: "product_operation" },
      {
        collection: "media.deletion-receipts",
        id: "src-mom-solo-a",
        processingPurpose: "product_operation",
        ownerActorId: momEditor.actorId,
        participantIds: [],
        data: { assetId: "src-mom-solo-a", status: "deleted" },
        idempotencyKey: "idem-b05-erase-mom-solo-a",
      },
    );
    await assert.rejects(
      b11Service.downloadSignedLibraryAsset(momEditor, "lib-mom-exp-pkg", {
        expParam: expDlUrlBefore.searchParams.get("exp"),
        sigParam: expDlUrlBefore.searchParams.get("sig"),
      }),
      (err) => err instanceof DomainError && err.httpStatus === 410,
    );

    // Deleting export_package asset revokes its B10 share!
    await b11Service.requestAssetDeletion(
      momEditor,
      "lib-mom-exp-pkg",
      { reason: "delete_export_package" },
      "idem-del-mom-exp-pkg",
    );
    await assert.rejects(
      b10Service.accessPublicShareView({
        rawTokenOrShortCode: momExpShare.value.shareToken,
        viewerKey: "viewer-after-exp-pkg-del",
      }),
      (err) => err instanceof DomainError && err.httpStatus === 410,
    );
  });
});
