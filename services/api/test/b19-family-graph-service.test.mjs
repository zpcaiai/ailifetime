import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  LifeTimeMachineRuntime,
  canonicalJson,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { B10_SHARES_COLLECTION } from "../dist/b10-export-share-service.js";
import { b19Sha256 } from "../dist/b19-family-graph-engine.js";
import { B19FamilyGraphService } from "../dist/b19-family-graph-service.js";

function sha256Of(val) {
  const s = typeof val === "string" ? val : canonicalJson(val);
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function makeActor(id, overrides = {}) {
  return {
    actorId: id,
    tenantId: "tenant_b19_svc",
    roles: ["consumer"],
    guardianVerified: false,
    permissions: ["record:create", "record:read", "consent:grant", "consent:withdraw"],
    purpose: "family_graph",
    requestId: `req_${id}`,
    identityKind: "consumer",
    ...overrides,
  };
}

function makeServiceActor(tenantId = "tenant_b19_svc") {
  return {
    actorId: "svc_identity_verifier",
    tenantId,
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: ["*", "consent:read:any"],
    purpose: "family_graph",
    requestId: "req_svc_b19",
    identityKind: "service_account",
    stepUp: true,
  };
}

function makePrivacyOfficer(nowMs, tenantId = "tenant_b19_svc") {
  return {
    actorId: "officer_privacy_01",
    tenantId,
    roles: ["privacy_officer"],
    guardianVerified: false,
    permissions: ["record:read:any", "consent:read:any", "audit:append"],
    purpose: "privacy_rights",
    requestId: "req_priv_b19",
    identityKind: "platform_operations",
    stepUp: true,
    stepUpExpiresAt: new Date(nowMs + 10 * 60_000).toISOString(),
  };
}

async function withB19Service(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b19-svc-"));
  let currentMs = Date.parse("2026-12-26T10:00:00.000Z");
  const clock = () => new Date(currentMs);
  const advanceMs = (delta) => {
    currentMs += delta;
  };

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ format: "pem", type: "pkcs8" }).toString();
  const trustedEvidenceKey = {
    keyId: `b19-svc-key-${randomUUID().slice(0, 8)}`,
    issuer: "identity-verifier",
    provider: "identity-registry",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ format: "pem", type: "spki" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };

  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "b19.sqlite"),
    clock: { now: clock },
    allowLegacyConsentPolicy: true,
    trustedEvidenceKeys: [trustedEvidenceKey],
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3600_000,
  });
  const service = new B19FamilyGraphService(runtime, { now: clock });

  async function registerSignedEvidence(svc, tenantId, evId, scopeStr, mutationObj, expiresAt) {
    const ev = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId: evId,
        tenantId,
        issuer: trustedEvidenceKey.issuer,
        provider: trustedEvidenceKey.provider,
        environment: "sandbox",
        scope: scopeStr,
        artifactSha256: sha256Of(mutationObj),
        issuedAt: clock().toISOString(),
        expiresAt,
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
  }

  async function seedAdultParticipantInB04(svc, participantId, actor, workOrAssetResource = null) {
    const tenantId = svc.tenantId;
    const actorId = typeof actor === "string" ? actor : actor.actorId;
    const partExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const mut = {
      operation: "participant.register",
      tenantId,
      participantId,
      ownerActorId: actorId,
      minorStatus: "adult",
      expiresAt: partExp,
      expectedVersion: null,
    };
    const evId = `ev_adult_${participantId}`;
    await registerSignedEvidence(svc, tenantId, evId, participantEvidenceScope(mut), mut, partExp);
    await runtime.registerParticipant(
      { ...svc, purpose: "age_transformation", operationId: `op-part-${evId}` },
      {
        participantId,
        ownerActorId: actorId,
        minorStatus: "adult",
        expiresAt: partExp,
        expectedVersion: null,
        evidenceId: evId,
        idempotencyKey: `reg_${participantId}`,
      },
    );
    if (workOrAssetResource !== null && typeof actor === "object") {
      const consentExp = new Date(clock().getTime() + 120 * 24 * 3600_000).toISOString();
      await runtime.grantConsent(
        { ...actor, permissions: ["consent:grant"] },
        {
          participantId,
          grantorCapacity: "self",
          purpose: "family_graph",
          scope: {
            resource: workOrAssetResource,
            actions: ["process", "share", "transform"],
          },
          policyVersion: "2026-12",
          evidenceHash: sha256Of(`adult-consent:${participantId}:${workOrAssetResource}`),
          expiresAt: consentExp,
          idempotencyKey: `grant_adult_consent_${participantId}_${workOrAssetResource}`,
        },
      );
    }
  }

  const registeredMinors = new Set();

  async function seedMinorAndVerifiedGuardianInB04(svc, minorParticipantId, guardianActor, authId) {
    const tenantId = svc.tenantId;
    const partExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const authExp = new Date(clock().getTime() + 150 * 24 * 3600_000).toISOString();
    const consentExp = new Date(clock().getTime() + 120 * 24 * 3600_000).toISOString();

    if (!registeredMinors.has(minorParticipantId)) {
      const pMut = {
        operation: "participant.register",
        tenantId,
        participantId: minorParticipantId,
        ownerActorId: guardianActor.actorId,
        minorStatus: "minor",
        expiresAt: partExp,
        expectedVersion: null,
      };
      const pEvId = `ev_minor_${minorParticipantId}`;
      await registerSignedEvidence(svc, tenantId, pEvId, participantEvidenceScope(pMut), pMut, partExp);
      await runtime.registerParticipant(
        { ...svc, purpose: "age_transformation", operationId: `op-part-${pEvId}` },
        {
          participantId: minorParticipantId,
          ownerActorId: guardianActor.actorId,
          minorStatus: "minor",
          expiresAt: partExp,
          expectedVersion: null,
          evidenceId: pEvId,
          idempotencyKey: `reg_${minorParticipantId}`,
        },
      );
      registeredMinors.add(minorParticipantId);
    }

    const scope = {
      resource: `family.guardian:${minorParticipantId}:${guardianActor.actorId}`,
      actions: ["process", "transform"],
    };
    const authMut = {
      operation: "participant-authority.grant",
      tenantId,
      authorizationId: authId,
      authorizedActorId: guardianActor.actorId,
      participantId: minorParticipantId,
      capacity: "guardian",
      scope,
      expiresAt: authExp,
    };
    const authEvId = `ev_auth_${authId}`;
    await registerSignedEvidence(svc, tenantId, authEvId, participantEvidenceScope(authMut), authMut, authExp);
    await runtime.grantParticipantAuthority(
      { ...svc, purpose: "age_transformation", operationId: `op-auth-${authEvId}` },
      {
        authorizationId: authId,
        authorizedActorId: guardianActor.actorId,
        participantId: minorParticipantId,
        capacity: "guardian",
        scope,
        expiresAt: authExp,
        evidenceId: authEvId,
        idempotencyKey: `grant_auth_${authId}`,
      },
    );

    const cRes = await runtime.grantConsent(
      { ...guardianActor, guardianVerified: true, permissions: ["consent:grant"] },
      {
        participantId: minorParticipantId,
        grantorCapacity: "guardian",
        purpose: "family_graph",
        scope,
        policyVersion: "2026-12",
        evidenceHash: sha256Of(`minor-consent:${authId}`),
        expiresAt: consentExp,
        idempotencyKey: `grant_consent_${authId}`,
      },
    );
    return cRes.value;
  }

  try {
    await fn({
      runtime,
      service,
      clock,
      advanceMs,
      seedAdultParticipantInB04,
      seedMinorAndVerifiedGuardianInB04,
    });
  } finally {
    await runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B19-R01 & B19-R02: secure unregistered invite, adult confirmation, purpose restriction, related works & B10 share cascade on withdraw", async () => {
  await withB19Service(async ({ runtime, service, advanceMs, seedAdultParticipantInB04 }) => {
    const svc = makeServiceActor();
    const alice = makeActor("actor_alice", { roles: ["consumer", "household_admin"] });
    const bob = makeActor("actor_bob");
    const carol = makeActor("actor_carol");
    const minorTeen = makeActor("actor_teen");

    await seedAdultParticipantInB04(svc, "part_alice", alice, "work:work_anniv_01");
    await seedAdultParticipantInB04(svc, "part_bob", bob, "work:work_anniv_01");

    await service.bindVerifiedIdentity(
      svc,
      { subjectActorId: "actor_alice", verifiedEmail: "alice@example.com", verifiedAgeStatus: "adult" },
      "idem_vid_alice",
    );
    await service.bindVerifiedIdentity(
      svc,
      { subjectActorId: "actor_bob", verifiedEmail: "bob@example.com", verifiedAgeStatus: "adult" },
      "idem_vid_bob",
    );
    await service.bindVerifiedIdentity(
      svc,
      { subjectActorId: "actor_carol", verifiedEmail: "carol@example.com", verifiedAgeStatus: "adult" },
      "idem_vid_carol",
    );
    await service.bindVerifiedIdentity(
      svc,
      { subjectActorId: "actor_teen", verifiedEmail: "teen@example.com", verifiedAgeStatus: "minor" },
      "idem_vid_teen",
    );

    // Minor account cannot create a family graph
    await assert.rejects(
      () =>
        service.createFamilyGraph(
          minorTeen,
          {
            graphId: "fg_minor_attempt",
            title: "Teen Graph",
            creatorParticipantId: "part_teen",
            creatorDisplayLabel: "Teen",
            policyVersion: "ltm.b19.family-graph-consent.v1",
          },
          "idem_fg_teen",
        ),
      /Minor accounts cannot create family graphs/i,
    );

    const created = await service.createFamilyGraph(
      alice,
      {
        graphId: "fg_main",
        title: "Lin Family Memory Graph",
        creatorParticipantId: "part_alice",
        creatorDisplayLabel: "Alice Lin",
        policyVersion: "ltm.b19.family-graph-consent.v1",
      },
      "idem_fg_create",
    );
    assert.equal(created.value.graph.graphId, "fg_main");

    // Invite Bob (adult registered later) and Carol (who will not respond before expiry)
    const bobInv = await service.sendParticipantOrRoleInvitation(
      alice,
      "fg_main",
      {
        invitationId: "inv_bob",
        targetParticipantId: "part_bob",
        targetDisplayLabel: "Bob Lin",
        inviteeEmail: "bob@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation", "public_sharing", "print_fulfillment"],
        expiresInHours: 48,
      },
      "idem_inv_bob",
    );

    await service.sendParticipantOrRoleInvitation(
      alice,
      "fg_main",
      {
        invitationId: "inv_carol_silent",
        targetParticipantId: "part_carol",
        targetDisplayLabel: "Carol Lin",
        inviteeEmail: "carol@example.com",
        proposedRole: "adult_participant",
        projectIds: [],
        requestedStages: ["generation"],
        expiresInHours: 24,
      },
      "idem_inv_carol",
    );

    // Wrong actor (Carol) cannot claim Bob's email-bound invitation
    await assert.rejects(
      () =>
        service.claimInvitation(
          carol,
          "fg_main",
          "inv_bob",
          { inviteToken: bobInv.value.inviteToken },
          "idem_carol_steal_bob",
        ),
      /email does not match/i,
    );

    // Bob claims his invitation
    const claimed = await service.claimInvitation(
      bob,
      "fg_main",
      "inv_bob",
      { inviteToken: bobInv.value.inviteToken },
      "idem_bob_claim",
    );
    assert.equal(claimed.value.invitation.status, "claimed");

    // Alice declares spouse relationship to Bob (rejects biometric similarity field first)
    await assert.rejects(
      () =>
        service.declareRelationshipEdge(
          alice,
          "fg_main",
          {
            edgeId: "edge_bad_bio",
            fromParticipantId: "part_alice",
            toParticipantId: "part_bob",
            relationshipType: "spouse",
            declarationBasis: "user_explicit_declaration",
            faceSimilarity: 0.96,
          },
          "idem_edge_bio",
        ),
      /facial similarity|biometric/i,
    );

    const declaredEdge = await service.declareRelationshipEdge(
      alice,
      "fg_main",
      {
        edgeId: "edge_alice_bob_spouse",
        fromParticipantId: "part_alice",
        toParticipantId: "part_bob",
        relationshipType: "spouse",
        declarationBasis: "user_explicit_declaration",
      },
      "idem_edge_spouse",
    );
    assert.equal(declaredEdge.value.status, "pending_counterparty_confirmation");

    // Create two projects: proj_with_carol (includes unanswered Carol) and proj_alice_bob
    await service.createFamilyProject(
      alice,
      "fg_main",
      {
        projectId: "proj_with_carol",
        title: "Holiday Portrait With Carol",
        participantIds: ["part_alice", "part_carol"],
      },
      "idem_proj_carol",
    );

    await service.createFamilyProject(
      alice,
      "fg_main",
      {
        projectId: "proj_alice_bob",
        title: "Anniversary Timeline",
        participantIds: ["part_alice", "part_bob"],
        linkedWorkIds: ["work_anniv_01"],
      },
      "idem_proj_ab",
    );

    // Seed an active B10 share on work_anniv_01 to verify cascade revocation when Bob restricts/withdraws
    await runtime.createRecord(
      { ...svc, purpose: "sharing" },
      {
        collection: B10_SHARES_COLLECTION,
        id: "b10sh_anniv_1",
        processingPurpose: "sharing",
        ownerActorId: "actor_alice",
        participantIds: [],
        data: {
          shareId: "b10sh_anniv_1",
          workId: "work_anniv_01",
          ownerActorId: "actor_alice",
          status: "active",
          policy: {
            visibility: "public_discoverable",
            expiresAt: "2027-01-15T00:00:00.000Z",
          },
        },
        idempotencyKey: "seed_b10sh_anniv_1",
      },
    );

    // Advance 30h so Carol's 24h invitation expires without response -> fail closed!
    advanceMs(30 * 3600_000);
    await service.recordParticipantStageConsent(
      alice,
      "proj_with_carol",
      {
        participantId: "part_alice",
        decision: "accept",
        allowedStages: ["generation"],
      },
      "idem_dec_alice_carolproj",
    );
    const carolMatrix = await service.evaluateProjectStageMatrix(alice, "proj_with_carol", "generation");
    assert.equal(carolMatrix.allowed, false);
    assert.ok(carolMatrix.blockingReasonCodes.includes("PARTICIPANT_INVITATION_EXPIRED_NO_RESPONSE"));

    // Household admin Alice CANNOT proxy Bob's adult consent!
    await assert.rejects(
      () =>
        service.recordParticipantStageConsent(
          alice,
          "proj_alice_bob",
          {
            participantId: "part_bob",
            decision: "accept",
            allowedStages: ["generation", "public_sharing"],
          },
          "idem_alice_proxy_bob",
        ),
      /only be decided directly by that active adult participant/i,
    );

    // Bob confirms relationship edge, Alice accepts all stages, Bob restricts to generation + print_fulfillment (excluding public_sharing)
    await service.respondToRelationshipEdge(
      bob,
      "fg_main",
      "edge_alice_bob_spouse",
      { response: "confirm" },
      "idem_bob_confirm_edge",
    );

    await service.recordParticipantStageConsent(
      alice,
      "proj_alice_bob",
      {
        participantId: "part_alice",
        decision: "accept",
        allowedStages: ["generation", "public_sharing", "marketing", "print_fulfillment", "partner_delivery"],
      },
      "idem_alice_ab_accept",
    );

    const bobRestrictRes = await service.recordParticipantStageConsent(
      bob,
      "proj_alice_bob",
      {
        participantId: "part_bob",
        decision: "restrict_purposes",
        allowedStages: ["generation", "print_fulfillment"],
      },
      "idem_bob_ab_restrict",
    );
    // Restricting away public_sharing immediately revokes active B10 share!
    assert.deepEqual(bobRestrictRes.value.revokedB10ShareIds, ["b10sh_anniv_1"]);

    const genMatrix = await service.evaluateProjectStageMatrix(alice, "proj_alice_bob", "generation");
    assert.equal(genMatrix.allowed, true);
    const pubMatrix = await service.evaluateProjectStageMatrix(alice, "proj_alice_bob", "public_sharing");
    assert.equal(pubMatrix.allowed, false);
    assert.ok(pubMatrix.blockingReasonCodes.includes("STAGE_RESTRICTED_BY_PARTICIPANT"));

    // Bob can view related works depicting him, and after withdrawing consent still sees his work status
    await service.recordParticipantStageConsent(
      bob,
      "proj_alice_bob",
      {
        participantId: "part_bob",
        decision: "withdraw",
      },
      "idem_bob_ab_withdraw",
    );
    const postWithdrawGen = await service.evaluateProjectStageMatrix(alice, "proj_alice_bob", "generation");
    assert.equal(postWithdrawGen.allowed, false);
    assert.ok(postWithdrawGen.blockingReasonCodes.includes("PARTICIPANT_CONSENT_WITHDRAWN"));

    const bobWorks = await service.listParticipantRelatedWorks(bob, "fg_main", "part_bob");
    assert.equal(bobWorks.length, 1);
    assert.equal(bobWorks[0].workRefId, "proj_alice_bob");
    assert.equal(bobWorks[0].participantDecisionStatus, "withdraw");
  });
});

test("B19-R03, B19-R04 & B19-R05: co-guardian conflict, independent role lease expiry, forged kinship freeze & minimized-evidence adjudication", async () => {
  await withB19Service(
    async ({ service, clock, advanceMs, seedAdultParticipantInB04, seedMinorAndVerifiedGuardianInB04 }) => {
      const svc = makeServiceActor();
      const alice = makeActor("actor_alice", {
        guardianVerified: true,
        roles: ["consumer", "guardian", "household_admin"],
      });
      const bob = makeActor("actor_bob", { guardianVerified: true, roles: ["consumer", "guardian"] });
      const mallory = makeActor("actor_mallory");
      const studioAgent = makeActor("actor_studio", { roles: ["studio_operator"] });

      for (const [id, email] of [
        ["actor_alice", "alice@example.com"],
        ["actor_bob", "bob@example.com"],
        ["actor_mallory", "mallory@example.com"],
        ["actor_studio", "studio@example.com"],
      ]) {
        await service.bindVerifiedIdentity(
          svc,
          { subjectActorId: id, verifiedEmail: email, verifiedAgeStatus: "adult" },
          `idem_vid_${id}`,
        );
      }

      await seedAdultParticipantInB04(svc, "part_alice", "actor_alice");
      await seedMinorAndVerifiedGuardianInB04(svc, "part_leo", alice, "auth_alice_leo");
      await seedMinorAndVerifiedGuardianInB04(svc, "part_leo", bob, "auth_bob_leo");

      await service.createFamilyGraph(
        alice,
        {
          graphId: "fg_guard",
          title: "Co-Guardian Family Graph",
          creatorParticipantId: "part_alice",
          creatorDisplayLabel: "Alice",
          policyVersion: "ltm.b19.family-graph-consent.v1",
        },
        "idem_fg_guard",
      );

      // Invite Bob and Mallory into graph
      const bobInv = await service.sendParticipantOrRoleInvitation(
        alice,
        "fg_guard",
        {
          invitationId: "inv_bob_g",
          targetParticipantId: "part_bob",
          targetDisplayLabel: "Bob",
          inviteeEmail: "bob@example.com",
          proposedRole: "adult_participant",
          projectIds: [],
          requestedStages: ["generation"],
          expiresInHours: 48,
        },
        "idem_inv_bob_g",
      );
      await service.claimInvitation(
        bob,
        "fg_guard",
        "inv_bob_g",
        { inviteToken: bobInv.value.inviteToken },
        "idem_claim_bob_g",
      );

      const malInv = await service.sendParticipantOrRoleInvitation(
        alice,
        "fg_guard",
        {
          invitationId: "inv_mal_g",
          targetParticipantId: "part_mallory",
          targetDisplayLabel: "Mallory",
          inviteeEmail: "mallory@example.com",
          proposedRole: "adult_participant",
          projectIds: [],
          requestedStages: ["generation"],
          expiresInHours: 48,
        },
        "idem_inv_mal_g",
      );
      await service.claimInvitation(
        mallory,
        "fg_guard",
        "inv_mal_g",
        { inviteToken: malInv.value.inviteToken },
        "idem_claim_mal_g",
      );

      // Register minor Leo with Alice as co_guardian, then assign Bob as second co_guardian
      await service.registerMinorParticipantInGraph(
        alice,
        "fg_guard",
        {
          participantId: "part_leo",
          displayLabel: "Leo",
          coGuardianQuorumMode: "all_guardians_required",
          guardianRole: "co_guardian",
        },
        "idem_reg_leo",
      );

      await service.assignRoleLease(
        alice,
        "fg_guard",
        {
          leaseId: "lease_bob_coguardian",
          subjectActorId: "actor_bob",
          role: "co_guardian",
          targetParticipantIds: ["part_leo"],
          projectScopeIds: [],
          expiresAt: new Date(clock().getTime() + 90 * 24 * 3600_000).toISOString(),
        },
        "idem_assign_bob_cg",
      );

      // Household admin Alice cannot unilaterally strip co_guardian Bob's lease without B19-R05 adjudication
      await assert.rejects(
        () =>
          service.revokeRoleLease(
            alice,
            "fg_guard",
            "lease_bob_coguardian",
            { reason: "Try to bypass Bob veto" },
            "idem_strip_bob_cg",
          ),
        /cannot unilaterally strip another verified guardian/i,
      );

      // Create project depicting Alice + minor Leo, and assign studioAgent a 24h photographer_agent lease
      await service.createFamilyProject(
        alice,
        "fg_guard",
        {
          projectId: "proj_leo_01",
          title: "Leo Childhood Milestones",
          participantIds: ["part_alice", "part_leo"],
        },
        "idem_proj_leo",
      );

      await service.assignRoleLease(
        alice,
        "fg_guard",
        {
          leaseId: "lease_studio_24h",
          subjectActorId: "actor_studio",
          role: "photographer_agent",
          targetParticipantIds: [],
          projectScopeIds: ["proj_leo_01"],
          expiresAt: new Date(clock().getTime() + 24 * 3600_000).toISOString(),
        },
        "idem_assign_studio",
      );

      // Alice grants self + co_guardian consent, Bob rejects -> CO_GUARDIAN_CONFLICT_BLOCKED
      await service.recordParticipantStageConsent(
        alice,
        "proj_leo_01",
        { participantId: "part_alice", decision: "accept", allowedStages: ["generation", "print_fulfillment"] },
        "idem_alice_self_leo",
      );
      await service.recordParticipantStageConsent(
        alice,
        "proj_leo_01",
        { participantId: "part_leo", decision: "restrict_purposes", allowedStages: ["generation", "print_fulfillment"] },
        "idem_alice_cg_leo",
      );
      await service.recordParticipantStageConsent(
        bob,
        "proj_leo_01",
        { participantId: "part_leo", decision: "reject" },
        "idem_bob_cg_reject",
      );

      const cgConflict = await service.evaluateProjectStageMatrix(alice, "proj_leo_01", "generation");
      assert.equal(cgConflict.allowed, false);
      assert.ok(cgConflict.blockingReasonCodes.includes("CO_GUARDIAN_CONFLICT_BLOCKED"));

      // Bob now approves generation + print_fulfillment -> generation allowed, public_sharing blocked by minor statutory rule
      await service.recordParticipantStageConsent(
        bob,
        "proj_leo_01",
        { participantId: "part_leo", decision: "restrict_purposes", allowedStages: ["generation", "print_fulfillment"] },
        "idem_bob_cg_approve",
      );
      const cgResolved = await service.evaluateProjectStageMatrix(studioAgent, "proj_leo_01", "generation");
      assert.equal(cgResolved.allowed, true);
      const minorPubBlocked = await service.evaluateProjectStageMatrix(alice, "proj_leo_01", "public_sharing");
      assert.equal(minorPubBlocked.allowed, false);
      assert.ok(minorPubBlocked.blockingReasonCodes.includes("MINOR_STATUTORY_STAGE_PROHIBITED"));

      // Advance 25h -> studioAgent's 24h photographer_agent lease expires independently!
      advanceMs(25 * 3600_000);
      await assert.rejects(
        () => service.evaluateProjectStageMatrix(studioAgent, "proj_leo_01", "generation"),
        /not an active member or active role-lease holder/i,
      );

      // Negative Case 3 & B19-R05: Mallory maliciously declares forged sibling kinship to Alice;
      // Alice reports forged relationship with minimized digest evidence -> freezes graph & high-risk stages!
      await service.declareRelationshipEdge(
        mallory,
        "fg_guard",
        {
          edgeId: "edge_forged_mallory",
          fromParticipantId: "part_mallory",
          toParticipantId: "part_alice",
          relationshipType: "sibling",
          declarationBasis: "user_explicit_declaration",
        },
        "idem_mal_forged_edge",
      );

      const forgedReport = await service.respondToRelationshipEdge(
        alice,
        "fg_guard",
        "edge_forged_mallory",
        {
          response: "report_forged",
          minimizedEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: b19Sha256("signed-forged-kinship-challenge-01"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_B19_701",
            redactedIssuerCode: "IDENTITY_CHALLENGE_V1",
          },
        },
        "idem_alice_report_forged",
      );
      assert.equal(forgedReport.value.edge.status, "contested_frozen");
      assert.ok(forgedReport.value.openedFreeze);

      // During active freeze, print_fulfillment on proj_leo_01 (which depicts Alice) is frozen!
      const duringFreeze = await service.evaluateProjectStageMatrix(alice, "proj_leo_01", "print_fulfillment");
      assert.equal(duringFreeze.allowed, false);
      assert.ok(duringFreeze.blockingReasonCodes.includes("FROZEN_BY_RELATIONSHIP_DISPUTE"));

      // Separation-of-duties: Alice (even if given privacy_officer role) cannot adjudicate her own graph's dispute!
      await assert.rejects(
        () =>
          service.resolveDisputeFreeze(
            makeActor("actor_alice", {
              roles: ["privacy_officer"],
              purpose: "privacy_rights",
              identityKind: "platform_operations",
              stepUp: true,
              stepUpExpiresAt: new Date(clock().getTime() + 5 * 60_000).toISOString(),
            }),
            "fg_guard",
            forgedReport.value.openedFreeze.freezeId,
            {
              outcome: "uphold_claim_and_sever",
              resolutionEvidence: {
                evidenceClass: "identity_challenge_digest",
                evidenceDigestSha256: b19Sha256("self-adjudicate-attempt"),
                summaryCode: "FORGED_KINSHIP_CHALLENGE",
                caseTicketId: "CASE_B19_701",
                redactedIssuerCode: "PRIVACY_DESK_01",
              },
            },
            "idem_self_adjudicate",
          ),
        /Separation of duties violation/i,
      );

      // Independent step-up privacy_officer resolves dispute -> severs forged edge and restores legitimate project
      const officer = makePrivacyOfficer(clock().getTime());
      const resolved = await service.resolveDisputeFreeze(
        officer,
        "fg_guard",
        forgedReport.value.openedFreeze.freezeId,
        {
          outcome: "uphold_claim_and_sever",
          resolutionEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: b19Sha256("adjudicated-sever-forged-edge"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_B19_701",
            redactedIssuerCode: "PRIVACY_DESK_01",
          },
        },
        "idem_officer_resolve",
      );
      assert.equal(resolved.value.status, "resolved");

      const postResolvePrint = await service.evaluateProjectStageMatrix(alice, "proj_leo_01", "print_fulfillment");
      assert.equal(postResolvePrint.allowed, true);
    },
  );
});
