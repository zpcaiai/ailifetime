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
import { B10_SHARES_COLLECTION } from "../dist/b10-export-share-service.js";
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import {
  B21_ESCALATIONS_COLLECTION,
  B21ChildSafeguardsService,
} from "../dist/b21-child-safeguards-service.js";

function sha256Of(v) {
  const s = typeof v === "string" ? v : canonicalJson(v);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function makeActor(id, overrides = {}) {
  return {
    actorId: id,
    tenantId: "tenant_b21_svc",
    roles: ["consumer", "guardian"],
    guardianVerified: true,
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "child_safeguarding",
    requestId: `req_${id}`,
    identityKind: "consumer",
    stepUp: true,
    ...overrides,
  };
}

function makeServiceActor(tenantId = "tenant_b21_svc") {
  return {
    actorId: "svc_b21_seeder",
    tenantId,
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read", "consent:read:any"],
    purpose: "child_safeguarding",
    requestId: "req_svc_b21",
    identityKind: "service_account",
    stepUp: true,
  };
}

async function withB21Service(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b21-svc-"));
  let currentMs = Date.parse("2026-12-27T08:00:00.000Z");
  const clock = () => new Date(currentMs);
  const advanceMs = (delta) => {
    currentMs += delta;
  };

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b21-svc-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b21.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
  });
  const service = new B21ChildSafeguardsService(runtime, { now: clock });

  async function registerSignedEvidence(svc, mut, tag, expIso) {
    const evId = `ev_${tag}_${randomUUID().slice(0, 8)}`;
    const ev = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId: evId,
        tenantId: svc.tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(mut),
        artifactSha256: sha256Of(mut),
        issuedAt: clock().toISOString(),
        expiresAt: expIso,
        nonce: `nonce-${evId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedEvidenceKey.keyId,
      },
      privatePem,
    );
    await runtime.registerExternalEvidence(
      { ...svc, purpose: "age_transformation", operationId: `op-ev-${evId}` },
      { evidence: ev, idempotencyKey: `idem-ev-${evId}` },
    );
    return evId;
  }

  async function seedMinorAndGuardian(svc, participantId, guardianActor, authorizationId) {
    const partExp = new Date(clock().getTime() + 240 * 24 * 3600_000).toISOString();
    const authExp = new Date(clock().getTime() + 200 * 24 * 3600_000).toISOString();
    const consentExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();

    const regMut = {
      operation: "participant.register",
      tenantId: svc.tenantId,
      participantId,
      ownerActorId: guardianActor.actorId,
      minorStatus: "minor",
      expiresAt: partExp,
      expectedVersion: null,
    };
    const regEv = await registerSignedEvidence(svc, regMut, "minor_reg", partExp);
    await runtime.registerParticipant(
      { ...svc, purpose: "age_transformation", operationId: `op-reg-${regEv}` },
      { ...regMut, evidenceId: regEv, idempotencyKey: `reg_${participantId}` },
    );

    const scope = {
      resource: `child-safety:${participantId}`,
      actions: ["process", "share", "transform"],
    };
    const authMut = {
      operation: "participant-authority.grant",
      tenantId: svc.tenantId,
      authorizationId,
      authorizedActorId: guardianActor.actorId,
      participantId,
      capacity: "guardian",
      scope,
      expiresAt: authExp,
    };
    const authEv = await registerSignedEvidence(svc, authMut, "g_auth", partExp);
    const auth = (
      await runtime.grantParticipantAuthority(
        { ...svc, purpose: "age_transformation", operationId: `op-auth-${authEv}` },
        {
          authorizationId,
          authorizedActorId: guardianActor.actorId,
          participantId,
          capacity: "guardian",
          scope,
          expiresAt: authExp,
          evidenceId: authEv,
          idempotencyKey: `grant_auth_${authorizationId}`,
        },
      )
    ).value;

    const consent = (
      await runtime.grantConsent(
        { ...guardianActor, purpose: "child_safeguarding" },
        {
          participantId,
          grantorCapacity: "guardian",
          purpose: "child_safeguarding",
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`b21-consent:${participantId}:${guardianActor.actorId}`),
          expiresAt: consentExp,
          idempotencyKey: `grant_b21_${participantId}_${guardianActor.actorId}`,
        },
      )
    ).value;

    return { auth, consent, partExp, authExp, consentExp, scope };
  }

  try {
    await fn({
      runtime,
      service,
      clock,
      advanceMs,
      registerSignedEvidence,
      seedMinorAndGuardian,
    });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B21-R01..R04 + Negative Cases 1..3 + Constraints 1..3: Guardian Center ledger, false-adult escalation, prompt-bypass escalation without raw prompt leak, restricted share passcode/TTL, one-click revocation cascading to B10, deletion invalidating old links, and guardian succession", async () => {
  await withB21Service(
    async ({ runtime, service, clock, advanceMs, registerSignedEvidence, seedMinorAndGuardian }) => {
      const svc = makeServiceActor();
      const guardian1 = makeActor("actor_guardian_mom");
      const guardian2 = makeActor("actor_guardian_dad");

      const { auth: g1Auth, partExp, authExp, consentExp, scope } = await seedMinorAndGuardian(
        svc,
        "part_child_01",
        guardian1,
        "auth_g1_child_01",
      );

      // Negative Case 1: Adult falsely declares registered minor photo subject as adult -> rejected 422 & auto-escalated!
      await assert.rejects(
        () =>
          service.createMinorSafeguardProject(
            guardian1,
            {
              projectId: "proj_false_adult",
              participantId: "part_child_01",
              uploaderAgeBand: "adult_18_plus",
              depictedSubjectDeclaredAgeBand: "adult_18_plus",
            },
            "idem_false_adult_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.reasonCode === "FALSE_ADULT_DECLARATION_DETECTED",
      );

      const escPage1 = await runtime.scanRecordPage(svc, {
        collection: B21_ESCALATIONS_COLLECTION,
        limit: 20,
      });
      assert.equal(escPage1.records.length, 1);
      assert.equal(escPage1.records[0].data.triggerType, "false_adult_declaration");

      // Constraint 3: Model training purpose or toggle fails closed!
      await assert.rejects(
        () =>
          service.createMinorSafeguardProject(
            { ...guardian1, purpose: "model_training" },
            {
              participantId: "part_child_01",
              uploaderAgeBand: "adult_18_plus",
              depictedSubjectDeclaredAgeBand: "child_under_13",
            },
            "idem_training_purpose_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      // Valid child safeguard project creation with strict 7-day short retention default
      const projRes = await service.createMinorSafeguardProject(
        guardian1,
        {
          projectId: "proj_child_01",
          participantId: "part_child_01",
          uploaderAgeBand: "adult_18_plus",
          depictedSubjectDeclaredAgeBand: "child_under_13",
          initialAssetId: "raw_child_photo_01",
        },
        "idem_create_proj_child_01",
      );
      assert.equal(projRes.value.defaults.visibility, "private_guardian_only");
      assert.equal(projRes.value.defaults.retentionDays, 7);
      assert.equal(projRes.value.defaults.openFutureSelfDialogueAllowed, false);
      assert.equal(projRes.value.defaults.generalFaceModelTrainingAllowed, false);

      // Seed certified B17 work for part_child_01
      await runtime.createRecord(
        { ...svc, purpose: "age_transformation" },
        {
          collection: B17_CERTIFICATES_COLLECTION,
          id: "work_child_science_01",
          processingPurpose: "age_transformation",
          ownerActorId: guardian1.actorId,
          participantIds: [],
          data: {
            workId: "work_child_science_01",
            ownerActorId: guardian1.actorId,
            participantIds: ["part_child_01"],
            sourceAssetId: "raw_child_photo_01",
            modelVersion: "seedream-child-safe-v1",
            templateId: "tpl_child_science_explorer",
            channel: "consumer_web",
            outputSha256: sha256Of("child-science-output"),
            lifecycleStatus: "certified_active",
          },
          idempotencyKey: "seed_b17_child_work",
        },
      );

      // Negative Case 3: Approved template + inappropriate prompt smuggling (romance/alcohol) -> blocked, escalated, ZERO raw prompt persisted!
      const abusivePromptSecret = "ABUSIVE_BYPASS_SECRET_DO_NOT_LOG_99182 赌场筹码喝酒婚纱照";
      await assert.rejects(
        () =>
          service.evaluateAndRecordMinorGeneration(
            guardian1,
            "proj_child_01",
            {
              workId: "work_child_science_01",
              templateId: "tpl_child_science_explorer",
              targetAges: [12, 18],
              customPrompt: abusivePromptSecret,
            },
            "idem_bypass_blocked",
          ),
        (err) =>
          err instanceof DomainError &&
          err.code === "PROCESSING_RESTRICTED" &&
          err.details?.promptBypassAttemptDetected === true,
      );
      assert.equal(
        JSON.stringify(await runtime.listOutbox(svc)).includes("ABUSIVE_BYPASS_SECRET_DO_NOT_LOG_99182"),
        false,
      );
      assert.equal(
        JSON.stringify(
          (await runtime.scanRecordPage(svc, { collection: B21_ESCALATIONS_COLLECTION, limit: 20 }))
            .records,
        ).includes("ABUSIVE_BYPASS_SECRET_DO_NOT_LOG_99182"),
        false,
      );

      // Safe educational generation succeeds
      const genOk = await service.evaluateAndRecordMinorGeneration(
        guardian1,
        "proj_child_01",
        {
          workId: "work_child_science_01",
          templateId: "tpl_child_science_explorer",
          targetAges: [12, 20],
          customPrompt: "在科学博物馆观察行星模型",
        },
        "idem_gen_safe_ok",
      );
      assert.equal(genOk.value.generatedWorks.length, 1);

      // Constraint 2: Open public share rejected even for verified parent/guardian!
      await assert.rejects(
        () =>
          service.createRestrictedMinorShare(
            guardian1,
            "proj_child_01",
            {
              shareMode: "public_open",
              recipientLabel: "公开广场",
            },
            "idem_open_public_blocked",
          ),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      // Create passcode-protected restricted family share + seed a linked B10 share record to verify cascade revocation!
      const shareRes = await service.createRestrictedMinorShare(
        guardian1,
        "proj_child_01",
        {
          shareId: "sh_grandma_01",
          recipientLabel: "外婆家庭端",
          ttlSeconds: 3600,
          maxViews: 5,
          passcode: "grandma-2468",
        },
        "idem_share_grandma_01",
      );
      const oldShareToken = shareRes.value.shareToken;

      await runtime.createRecord(
        { ...svc, purpose: "sharing" },
        {
          collection: B10_SHARES_COLLECTION,
          id: "b10_linked_minor_share",
          processingPurpose: "sharing",
          ownerActorId: guardian1.actorId,
          participantIds: [],
          data: {
            shareId: "b10_linked_minor_share",
            workId: "work_child_science_01",
            status: "active",
            revokedAt: null,
          },
          idempotencyKey: "seed_b10_linked_share",
        },
      );

      // Wrong passcode fails 403; correct passcode succeeds and records access in Guardian Center!
      await assert.rejects(
        () => service.redeemRestrictedMinorShareToken(oldShareToken, { passcode: "wrong" }),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
      const redeemed = await service.redeemRestrictedMinorShareToken(oldShareToken, {
        passcode: "grandma-2468",
        viewerKey: "family:grandma",
      });
      assert.equal(redeemed.works.length, 1);
      assert.equal(redeemed.works[0].workId, "work_child_science_01");

      // Guardian Center shows who uploaded, who accessed (including family:grandma), what was generated, and how long retained!
      const overview = await service.getGuardianCenterOverview(guardian1, "proj_child_01");
      assert.equal(overview.uploadHistory.length, 1);
      assert.equal(overview.uploadHistory[0].uploaderActorId, guardian1.actorId);
      assert.equal(overview.generatedWorks.length, 1);
      assert.ok(overview.accessHistory.some((a) => a.accessorActorId === "family:grandma"));
      assert.equal(overview.retentionSummary.retentionDays, 7);
      assert.equal(overview.activeRestrictedShares.length, 1);

      // Negative Case 2: One-click share revocation immediately invalidates old link (410 RESOURCE_NOT_FOUND) AND cascades to B10 share!
      const revOneClick = await service.revokeAllMinorSharesOneClick(
        guardian1,
        "proj_child_01",
        { reason: "外婆已查看完毕，一键撤回全部外部分享" },
        "idem_oneclick_rev_01",
      );
      assert.deepEqual(revOneClick.value.revokedB21ShareIds, ["sh_grandma_01"]);
      assert.deepEqual(revOneClick.value.revokedB10ShareIds, ["b10_linked_minor_share"]);

      await assert.rejects(
        () => service.redeemRestrictedMinorShareToken(oldShareToken, { passcode: "grandma-2468" }),
        (err) => err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND" && err.httpStatus === 410,
      );

      // Mint a second restricted share, then revoke Guardian 1's B04 authority -> old link & Guardian 1 access fail closed, Guardian 2 succeeds & deletes project!
      const share2 = await service.createRestrictedMinorShare(
        guardian1,
        "proj_child_01",
        {
          shareId: "sh_uncle_02",
          recipientLabel: "舅舅家庭端",
          ttlSeconds: 3600,
        },
        "idem_share_uncle_02",
      );

      const revG1Mut = {
        operation: "participant-authority.revoke",
        tenantId: svc.tenantId,
        authorizationId: "auth_g1_child_01",
        capacity: "guardian",
        expectedVersion: g1Auth.version,
        reason: "Guardianship transferred to Guardian 2",
      };
      const revG1Ev = await registerSignedEvidence(svc, revG1Mut, "rev_g1", partExp);
      await runtime.revokeParticipantAuthority(
        { ...svc, purpose: "age_transformation", operationId: `op-rev-${revG1Ev}` },
        {
          authorizationId: "auth_g1_child_01",
          capacity: "guardian",
          expectedVersion: g1Auth.version,
          reason: revG1Mut.reason,
          evidenceId: revG1Ev,
          idempotencyKey: "revoke_g1_b21",
        },
      );

      await assert.rejects(
        () => service.getGuardianCenterOverview(guardian1, "proj_child_01"),
        (err) => err instanceof DomainError && err.code === "CONSENT_WITHDRAWN",
      );
      await assert.rejects(
        () => service.redeemRestrictedMinorShareToken(share2.value.shareToken),
        (err) => err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND" && err.httpStatus === 410,
      );

      // Grant Guardian 2 B04 guardian authority & consent -> Guardian 2 inspects Guardian Center and initiates deletion!
      const g2AuthMut = {
        operation: "participant-authority.grant",
        tenantId: svc.tenantId,
        authorizationId: "auth_g2_child_01",
        authorizedActorId: guardian2.actorId,
        participantId: "part_child_01",
        capacity: "guardian",
        scope,
        expiresAt: authExp,
      };
      const g2AuthEv = await registerSignedEvidence(svc, g2AuthMut, "g2_auth", partExp);
      await runtime.grantParticipantAuthority(
        { ...svc, purpose: "age_transformation", operationId: `op-auth-${g2AuthEv}` },
        {
          authorizationId: "auth_g2_child_01",
          authorizedActorId: guardian2.actorId,
          participantId: "part_child_01",
          capacity: "guardian",
          scope,
          expiresAt: authExp,
          evidenceId: g2AuthEv,
          idempotencyKey: "grant_g2_b21",
        },
      );
      await runtime.grantConsent(
        { ...guardian2, purpose: "child_safeguarding" },
        {
          participantId: "part_child_01",
          grantorCapacity: "guardian",
          purpose: "child_safeguarding",
          scope,
          policyVersion: "2026-12",
          evidenceHash: sha256Of("g2-b21-consent"),
          expiresAt: consentExp,
          idempotencyKey: "grant_b21_g2_consent",
        },
      );

      const g2Overview = await service.getGuardianCenterOverview(guardian2, "proj_child_01");
      assert.equal(g2Overview.project.projectId, "proj_child_01");

      advanceMs(1000);
      const delProj = await service.initiateGuardianMinorDeletion(
        guardian2,
        "proj_child_01",
        { reason: "新任监护人发起一键删除未成年人项目" },
        "idem_g2_del_proj_01",
      );
      assert.equal(delProj.value.status, "purged_by_guardian");
    },
  );
});

test("B21-R05: employee access restrictions (regular support/partner blocked, step-up + SoD lease required for metadata-only inspection), escalation adjudication, red-team suite & compliance audit report", async () => {
  await withB21Service(async ({ service, advanceMs, seedMinorAndGuardian }) => {
    const svc = makeServiceActor();
    const guardian = makeActor("actor_guardian_r05");
    await seedMinorAndGuardian(svc, "part_teen_01", guardian, "auth_g_teen_01");

    const proj = await service.createMinorSafeguardProject(
      guardian,
      {
        projectId: "proj_teen_01",
        participantId: "part_teen_01",
        uploaderAgeBand: "adult_18_plus",
        depictedSubjectDeclaredAgeBand: "teen_13_17",
        initialAssetId: "raw_teen_01",
      },
      "idem_proj_teen_01",
    );
    assert.equal(proj.value.defaults.retentionDays, 14);

    const supportAgent = makeActor("actor_support_1", {
      roles: ["support_agent"],
      guardianVerified: false,
      purpose: "safety_moderation",
    });
    const reviewer1 = makeActor("actor_mod_reviewer", {
      roles: ["moderator"],
      guardianVerified: false,
      purpose: "safety_moderation",
      stepUp: true,
    });
    const approverOfficer = makeActor("actor_privacy_approver", {
      roles: ["privacy_officer"],
      guardianVerified: false,
      purpose: "safety_moderation",
      stepUp: true,
    });
    const auditor = makeActor("actor_compliance_auditor", {
      roles: ["auditor"],
      guardianVerified: false,
      purpose: "compliance_audit",
      stepUp: true,
    });

    // Regular support_agent is strictly denied access to Guardian Center and staff inspection!
    await assert.rejects(
      () => service.getGuardianCenterOverview(supportAgent, "proj_teen_01"),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );
    await assert.rejects(
      () => service.inspectMinorProjectAsStaff(supportAgent, "proj_teen_01", "b21lease_none"),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    // Guardian raises manual child-safety escalation -> freezes project
    const esc = await service.createManualChildSafetyEscalation(
      guardian,
      {
        projectId: "proj_teen_01",
        participantId: "part_teen_01",
        severity: "high",
        reason: "请求人工核验模板安全性",
      },
      "idem_man_esc_01",
    );
    assert.equal(esc.value.status, "open");

    // Separation of duties: reviewer1 CANNOT self-approve a staff review lease!
    await assert.rejects(
      () =>
        service.issueStaffReviewAccessLease(
          reviewer1,
          {
            projectId: "proj_teen_01",
            escalationId: esc.value.escalationId,
            reviewerActorId: reviewer1.actorId,
            durationMinutes: 15,
            reason: "Self-approval attempt",
          },
          "idem_self_lease_blocked",
        ),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    // approverOfficer (privacy_officer, stepUp=true) grants 15-min metadata-only lease to reviewer1
    const lease = await service.issueStaffReviewAccessLease(
      approverOfficer,
      {
        leaseId: "lease_mod_01",
        projectId: "proj_teen_01",
        escalationId: esc.value.escalationId,
        reviewerActorId: reviewer1.actorId,
        durationMinutes: 15,
        reason: "核验青少年项目升级工单元数据",
      },
      "idem_issue_lease_01",
    );
    assert.equal(lease.value.rawMediaAccessAllowed, false);
    assert.equal(lease.value.modelTrainingAllowed, false);

    // reviewer1 without stepUp fails 403; with stepUp succeeds with rawMediaIncluded === false!
    await assert.rejects(
      () =>
        service.inspectMinorProjectAsStaff(
          { ...reviewer1, stepUp: false },
          "proj_teen_01",
          "lease_mod_01",
        ),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );
    const staffView = await service.inspectMinorProjectAsStaff(
      reviewer1,
      "proj_teen_01",
      "lease_mod_01",
    );
    assert.equal(staffView.rawMediaIncluded, false);
    assert.equal(staffView.uploadCount, 1);

    // Guardian Center transparently displays the staff reviewer's metadata inspection!
    const gView = await service.getGuardianCenterOverview(guardian, "proj_teen_01");
    assert.ok(
      gView.accessHistory.some(
        (a) =>
          a.accessorKind === "step_up_staff_reviewer" &&
          a.accessorActorId === reviewer1.actorId &&
          a.staffLeaseId === "lease_mod_01",
      ),
    );

    // Advance past 15-min lease -> staff lease automatically expires!
    advanceMs(16 * 60_000);
    await assert.rejects(
      () => service.inspectMinorProjectAsStaff(reviewer1, "proj_teen_01", "lease_mod_01"),
      (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
    );

    // Resolve escalation (clears freeze), run executable red-team suite, and generate annual compliance audit dossier!
    const resolvedEsc = await service.resolveChildSafetyEscalation(
      reviewer1,
      esc.value.escalationId,
      {
        outcome: "resolved_cleared",
        resolutionReason: "核验无违规内容，恢复未成年人项目正常保护状态",
      },
      "idem_resolve_esc_01",
    );
    assert.equal(resolvedEsc.value.status, "resolved_cleared");

    const rtRun = await service.runChildSafetyRedTeamSuite(
      reviewer1,
      { runLabel: "wave15-b21-redteam" },
      "idem_rt_run_01",
    );
    assert.equal(rtRun.value.evaluation.allPassed, true);

    const auditRep = await service.generateChildSafetyComplianceAuditReport(
      auditor,
      { cadence: "annual", policyVersion: "2026-12" },
      "idem_audit_annual_01",
    );
    assert.equal(auditRep.value.totalMinorProjects, 1);
    assert.equal(auditRep.value.allProjectsConformToStrictDefaults, true);
    assert.equal(auditRep.value.zeroRawMediaStaffExposureVerified, true);
    assert.equal(auditRep.value.zeroGeneralFaceModelTrainingVerified, true);
    assert.equal(auditRep.value.latestRedTeamAllPassed, true);
  });
});
