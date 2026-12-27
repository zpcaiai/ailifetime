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
import { B11_ASSETS_COLLECTION } from "../dist/b11-family-library-service.js";
import { B17_CERTIFICATES_COLLECTION } from "../dist/b17-safety-provenance-service.js";
import { b19Sha256 } from "../dist/b19-family-graph-engine.js";
import {
  B19_ACTIONS_COLLECTION,
  B19FamilyGraphService,
} from "../dist/b19-family-graph-service.js";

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
    permissions: ["*", "consent:read", "consent:read:any"],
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
    const actorObj = typeof actor === "string" ? makeActor(actor) : actor;
    const actorId = actorObj.actorId;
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
    const consentResource = workOrAssetResource ?? `family.standing:${participantId}`;
    const consentExp = new Date(clock().getTime() + 120 * 24 * 3600_000).toISOString();
    await runtime.grantConsent(
      { ...actorObj, permissions: ["consent:grant"], purpose: "family_graph" },
      {
        participantId,
        grantorCapacity: "self",
        purpose: "family_graph",
        scope: {
          resource: consentResource,
          actions: ["process", "share", "transform"],
        },
        policyVersion: "2026-12",
        evidenceHash: sha256Of(`adult-consent:${participantId}:${consentResource}`),
        expiresAt: consentExp,
        idempotencyKey: `grant_adult_consent_${participantId}_${consentResource}`,
      },
    );
  }

  const registeredMinors = new Set();

  async function seedMinorAndVerifiedGuardianInB04(svc, minorParticipantId, guardianActor, authId, customDurationMs = null) {
    const tenantId = svc.tenantId;
    const partExp = new Date(clock().getTime() + 180 * 24 * 3600_000).toISOString();
    const authExp = new Date(clock().getTime() + (customDurationMs ?? 150 * 24 * 3600_000)).toISOString();
    const consentExp = new Date(clock().getTime() + 140 * 24 * 3600_000).toISOString();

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
      { ...guardianActor, guardianVerified: true, permissions: ["consent:grant"], purpose: "family_graph" },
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
      /Minor account/i,
    );

    // F-05: Unverified actor (no B19_VERIFIED_IDENTITIES_COLLECTION record) cannot create a family graph!
    await assert.rejects(
      () =>
        service.createFamilyGraph(
          makeActor("actor_unverified"),
          {
            graphId: "fg_unver_attempt",
            title: "Unverified Graph",
            creatorParticipantId: "part_unver",
            creatorDisplayLabel: "Unver",
            policyVersion: "ltm.b19.family-graph-consent.v1",
          },
          "idem_fg_unver",
        ),
      /lacks a server-verified B19 identity/i,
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

    // F-06: Verify plaintext inviteToken is NEVER stored in B19_ACTIONS_COLLECTION, while idempotent replay returns exact token!
    const bobInvReplay = await service.sendParticipantOrRoleInvitation(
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
    assert.equal(bobInvReplay.replayed, true);
    assert.equal(bobInvReplay.value.inviteToken, bobInv.value.inviteToken);

    const actionsPage = await runtime.scanRecordPage(svc, { collection: B19_ACTIONS_COLLECTION, limit: 50 });
    assert.equal(JSON.stringify(actionsPage.records).includes(bobInv.value.inviteToken), false);

    // F-06: Reusing Idempotency-Key with a DIFFERENT email throws IDEMPOTENCY_CONFLICT!
    await assert.rejects(
      () =>
        service.sendParticipantOrRoleInvitation(
          alice,
          "fg_main",
          {
            invitationId: "inv_bob",
            targetParticipantId: "part_bob",
            targetDisplayLabel: "Bob Lin",
            inviteeEmail: "different@example.com",
            proposedRole: "adult_participant",
            projectIds: [],
            requestedStages: ["generation", "public_sharing", "print_fulfillment"],
            expiresInHours: 48,
          },
          "idem_inv_bob",
        ),
      /already used with a different B19 payload/i,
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

    // F-01: Once Bob is active, household_admin Alice CANNOT send a new adult_participant invitation to rebind/hijack part_bob!
    await assert.rejects(
      () =>
        service.sendParticipantOrRoleInvitation(
          alice,
          "fg_main",
          {
            invitationId: "inv_hijack_bob",
            targetParticipantId: "part_bob",
            targetDisplayLabel: "Fake Bob",
            inviteeEmail: "carol@example.com",
            proposedRole: "adult_participant",
            projectIds: [],
            requestedStages: ["generation"],
            expiresInHours: 24,
          },
          "idem_hijack_bob",
        ),
      /adult identity rebinding forbidden|already bound|already claimed/i,
    );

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

    // Seed verified B17 certificate owned by Alice for work_anniv_01 (F-02 requires verified ownership of linkedWorkIds!)
    await runtime.createRecord(
      { ...svc, purpose: "age_transformation" },
      {
        collection: B17_CERTIFICATES_COLLECTION,
        id: "work_anniv_01",
        processingPurpose: "age_transformation",
        ownerActorId: "actor_alice",
        participantIds: [],
        data: {
          workId: "work_anniv_01",
          ownerActorId: "actor_alice",
          participantIds: ["part_alice", "part_bob"],
          lifecycleStatus: "certified_active",
        },
        idempotencyKey: "seed_cert_anniv_01",
      },
    );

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

    // Seed an active AND a suspended_reported B10 share on work_anniv_01 (F-02: both must be revoked on withdraw/restrict!)
    for (const [shId, st] of [
      ["b10sh_anniv_1", "active"],
      ["b10sh_anniv_2_rep", "suspended_reported"],
    ]) {
      await runtime.createRecord(
        { ...svc, purpose: "sharing" },
        {
          collection: B10_SHARES_COLLECTION,
          id: shId,
          processingPurpose: "sharing",
          ownerActorId: "actor_alice",
          participantIds: [],
          data: {
            shareId: shId,
            workId: "work_anniv_01",
            ownerActorId: "actor_alice",
            status: st,
            policy: {
              visibility: "public_discoverable",
              expiresAt: "2027-01-15T00:00:00.000Z",
            },
          },
          idempotencyKey: `seed_${shId}`,
        },
      );
    }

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
    assert.deepEqual(
      [...bobRestrictRes.value.revokedB10ShareIds].sort(),
      ["b10sh_anniv_1", "b10sh_anniv_2_rep"],
    );

    const genMatrix = await service.evaluateProjectStageMatrix(alice, "proj_alice_bob", "generation");
    assert.equal(genMatrix.allowed, true);

    await service.recordParticipantStageConsent(
      bob,
      "proj_alice_bob",
      {
        participantId: "part_bob",
        decision: "withdraw",
      },
      "idem_bob_ab_withdraw",
    );

    // P2-N01: Public request body rejects client-supplied isRollbackOrCancelOperation key!
    await assert.rejects(
      () =>
        service.recordParticipantStageConsent(
          bob,
          "proj_alice_bob",
          {
            participantId: "part_bob",
            decision: "accept",
            allowedStages: ["generation"],
            isRollbackOrCancelOperation: true,
          },
          "idem_bob_client_rollback_key_blocked",
        ),
      /unsupported field: isRollbackOrCancelOperation/i,
    );

    // F-07: Internal rollback/cancel operation attempting to resurrect withdrawn consent is blocked!
    await assert.rejects(
      () =>
        service.recordParticipantStageConsent(
          bob,
          "proj_alice_bob",
          {
            participantId: "part_bob",
            decision: "accept",
            allowedStages: ["generation"],
          },
          "idem_bob_rollback_resurrect",
          { isRollbackOrCancelOperation: true },
        ),
      /never resurrect withdrawn participant consent/i,
    );

    const bobWorks = await service.listParticipantRelatedWorks(bob, "fg_main", "part_bob");
    assert.equal(bobWorks.length, 2); // proj_alice_bob + certified work_anniv_01
    assert.equal(
      bobWorks.find((w) => w.sourceKind === "b19_project").participantDecisionStatus,
      "withdraw",
    );
  });
});

test("B19-R03..R05 & F-01..F-07 adversarial regressions: B04 authority expiry, cross-account spoofing block, pre-adjudication co-guardian protection, unconfirmed edge preservation on dismiss & project-scoped collaborator graph block", async () => {
  await withB19Service(
    async ({ runtime, service, clock, advanceMs, seedAdultParticipantInB04, seedMinorAndVerifiedGuardianInB04 }) => {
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

      await seedAdultParticipantInB04(svc, "part_alice", alice);
      await seedAdultParticipantInB04(svc, "part_bob", bob);
      await seedAdultParticipantInB04(svc, "part_mallory", mallory);
      await seedMinorAndVerifiedGuardianInB04(svc, "part_leo", alice, "auth_alice_leo");
      // Give Bob a 36h B04 guardian authority so we can test live B04 authority expiry via requireConsent (F-03)!
      await seedMinorAndVerifiedGuardianInB04(svc, "part_leo", bob, "auth_bob_leo", 36 * 3600_000);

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

      // F-02: Mallory CANNOT create a separate graph spoofing Alice's participantId `part_alice`!
      await assert.rejects(
        () =>
          service.createFamilyGraph(
            mallory,
            {
              graphId: "fg_spoof_alice",
              title: "Spoof Graph",
              creatorParticipantId: "part_alice",
              creatorDisplayLabel: "Spoofed Alice",
              policyVersion: "ltm.b19.family-graph-consent.v1",
            },
            "idem_fg_spoof",
          ),
        /already bound|different B04 adult subject owner/i,
      );

      // Seed a private B11 asset owned by Alice depicting `part_unclaimed_victim`; Mallory creates her own graph with `part_unclaimed_victim`
      // and must NOT be able to exfiltrate Alice's private B11 asset (F-02)!
      await runtime.createRecord(
        { ...svc, purpose: "family_library" },
        {
          collection: B11_ASSETS_COLLECTION,
          id: "b11_private_victim_asset",
          processingPurpose: "family_library",
          ownerActorId: "actor_alice",
          participantIds: [],
          data: {
            assetId: "b11_private_victim_asset",
            ownerActorId: "actor_alice",
            libraryScopeId: "personal:actor_alice",
            title: "Secret Private Portrait",
            participantIds: ["part_unclaimed_victim"],
            lifecycleState: "active",
          },
          idempotencyKey: "seed_private_victim_asset",
        },
      );
      await service.createFamilyGraph(
        mallory,
        {
          graphId: "fg_mallory_own",
          title: "Mallory Own Graph",
          creatorParticipantId: "part_unclaimed_victim",
          creatorDisplayLabel: "Mallory Alias",
          policyVersion: "ltm.b19.family-graph-consent.v1",
        },
        "idem_fg_mal_own",
      );
      const leakedWorks = await service.listParticipantRelatedWorks(
        mallory,
        "fg_mallory_own",
        "part_unclaimed_victim",
      );
      assert.equal(leakedWorks.length, 0);

      // F-02: Mallory CANNOT attach Alice's B17 work `work_alice_secret` to Mallory's project to sabotage shares!
      await runtime.createRecord(
        { ...svc, purpose: "age_transformation" },
        {
          collection: B17_CERTIFICATES_COLLECTION,
          id: "work_alice_secret",
          processingPurpose: "age_transformation",
          ownerActorId: "actor_alice",
          participantIds: [],
          data: {
            workId: "work_alice_secret",
            ownerActorId: "actor_alice",
            participantIds: ["part_alice"],
            lifecycleStatus: "certified_active",
          },
          idempotencyKey: "seed_alice_secret_work",
        },
      );
      await assert.rejects(
        () =>
          service.createFamilyProject(
            mallory,
            "fg_mallory_own",
            {
              projectId: "proj_mal_sabotage",
              title: "Sabotage",
              participantIds: ["part_unclaimed_victim"],
              linkedWorkIds: ["work_alice_secret"],
            },
            "idem_proj_mal_sabotage",
          ),
        /do not own linkedWorkId/i,
      );

      // Invite Bob and Mallory into fg_guard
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
          expiresAt: new Date(clock().getTime() + 30 * 3600_000).toISOString(),
        },
        "idem_assign_bob_cg",
      );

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

      // F-01 & F-05: Role invitation for `photographer_agent` creates a bounded role lease (NOT a permanent graph participant!)
      // and project-scoped photographer CANNOT call full-graph `getFamilyGraph`!
      const studioRoleInv = await service.sendParticipantOrRoleInvitation(
        alice,
        "fg_guard",
        {
          invitationId: "inv_studio_role",
          targetParticipantId: "role_slot_studio",
          targetDisplayLabel: "Studio Role",
          inviteeEmail: "studio@example.com",
          proposedRole: "photographer_agent",
          projectIds: ["proj_leo_01"],
          requestedStages: ["generation"],
          expiresInHours: 24,
        },
        "idem_inv_studio_role",
      );
      const studioClaim = await service.claimInvitation(
        studioAgent,
        "fg_guard",
        "inv_studio_role",
        { inviteToken: studioRoleInv.value.inviteToken },
        "idem_claim_studio_role",
      );
      assert.ok(studioClaim.value.grantedRoleLease);
      assert.equal(studioClaim.value.grantedRoleLease.role, "photographer_agent");
      assert.equal(
        studioClaim.value.graph.participants.some((p) => p.actorId === "actor_studio"),
        false,
      );

      await assert.rejects(
        () => service.getFamilyGraph(studioAgent, "fg_guard"),
        /Project-scoped photographer_agent or temporary_collaborator leases cannot read the full family graph/i,
      );

      // F-04: Unrelated guest Mallory CANNOT trigger divorce_separation on Alice & Bob, NOR guardianship_change on Leo!
      await assert.rejects(
        () =>
          service.triggerDisputeOrLifecycleFreeze(
            mallory,
            "fg_guard",
            {
              trigger: "guardianship_change",
              affectedParticipantIds: ["part_leo"],
              revokedGuardianActorId: "actor_bob",
              minimizedEvidence: {
                evidenceClass: "notarized_guardianship_digest",
                evidenceDigestSha256: b19Sha256("bogus-mallory-guardianship"),
                summaryCode: "GUARDIANSHIP_REASSIGNMENT",
                caseTicketId: "CASE_BOGUS_1",
                redactedIssuerCode: "COURT_SH_01",
              },
            },
            "idem_mal_bogus_guard",
          ),
        /requires an active guardian\/co_guardian or household_admin lease/i,
      );

      // F-04: Even if Alice triggers guardianship_change proposing `revokedGuardianActorId: "actor_bob"`,
      // Bob's co_guardian lease is NOT revoked prior to adjudication, and `dismiss_with_audit` keeps Bob's lease active!
      const guardFreeze = await service.triggerDisputeOrLifecycleFreeze(
        alice,
        "fg_guard",
        {
          trigger: "guardianship_change",
          affectedParticipantIds: ["part_leo"],
          revokedGuardianActorId: "actor_bob",
          minimizedEvidence: {
            evidenceClass: "notarized_guardianship_digest",
            evidenceDigestSha256: b19Sha256("alice-unverified-claim"),
            summaryCode: "CO_GUARDIAN_DISAGREEMENT",
            caseTicketId: "CASE_GUARD_101",
            redactedIssuerCode: "NOTARY_SH_02",
          },
        },
        "idem_alice_guard_freeze",
      );
      assert.deepEqual(guardFreeze.value.revokedGuardianLeaseIds, []);
      const graphDuringGuardFreeze = await service.getFamilyGraph(bob, "fg_guard");
      const bobLeaseDuring = graphDuringGuardFreeze.roleLeases.find(
        (l) => l.leaseId === "lease_bob_coguardian",
      );
      assert.equal(bobLeaseDuring.status, "active");

      const officer = makePrivacyOfficer(clock().getTime());
      await service.resolveDisputeFreeze(
        officer,
        "fg_guard",
        guardFreeze.value.freezeId,
        {
          outcome: "dismiss_with_audit",
          resolutionEvidence: {
            evidenceClass: "notarized_guardianship_digest",
            evidenceDigestSha256: b19Sha256("dismiss-unilateral-guard-strip"),
            summaryCode: "CO_GUARDIAN_DISAGREEMENT",
            caseTicketId: "CASE_GUARD_101",
            redactedIssuerCode: "PRIVACY_DESK_01",
          },
        },
        "idem_dismiss_guard_freeze",
      );

      // F-04: Unconfirmed adult edge frozen by dispute and then dismissed restores to `pending_counterparty_confirmation` (NEVER auto-confirmed!)
      const unconfEdge = await service.declareRelationshipEdge(
        alice,
        "fg_guard",
        {
          edgeId: "edge_unconfirmed_alice_bob",
          fromParticipantId: "part_alice",
          toParticipantId: "part_bob",
          relationshipType: "spouse",
          declarationBasis: "user_explicit_declaration",
        },
        "idem_unconf_ab",
      );
      assert.equal(unconfEdge.value.status, "pending_counterparty_confirmation");

      const dispFreeze = await service.triggerDisputeOrLifecycleFreeze(
        alice,
        "fg_guard",
        {
          trigger: "relationship_dispute",
          affectedParticipantIds: ["part_alice"],
          minimizedEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: b19Sha256("temp-dispute"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_DISP_102",
            redactedIssuerCode: "PRIVACY_DESK_01",
          },
        },
        "idem_disp_single_party",
      );
      await service.resolveDisputeFreeze(
        officer,
        "fg_guard",
        dispFreeze.value.freezeId,
        {
          outcome: "dismiss_with_audit",
          resolutionEvidence: {
            evidenceClass: "identity_challenge_digest",
            evidenceDigestSha256: b19Sha256("dismiss-temp-dispute"),
            summaryCode: "FORGED_KINSHIP_CHALLENGE",
            caseTicketId: "CASE_DISP_102",
            redactedIssuerCode: "PRIVACY_DESK_01",
          },
        },
        "idem_dismiss_disp_102",
      );
      const afterDismissGraph = await service.getFamilyGraph(alice, "fg_guard");
      const restoredEdge = afterDismissGraph.graph.edges.find(
        (e) => e.edgeId === "edge_unconfirmed_alice_bob",
      );
      assert.equal(restoredEdge.status, "pending_counterparty_confirmation");

      // Both co-guardians approve generation + print_fulfillment -> generation passes now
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
        { participantId: "part_leo", decision: "restrict_purposes", allowedStages: ["generation", "print_fulfillment"] },
        "idem_bob_cg_approve",
      );
      const cgResolved = await service.evaluateProjectStageMatrix(studioAgent, "proj_leo_01", "generation");
      assert.equal(cgResolved.allowed, true);

      // Advance 25h -> studioAgent's 24h photographer_agent lease expires independently!
      advanceMs(25 * 3600_000);
      await assert.rejects(
        () => service.evaluateProjectStageMatrix(studioAgent, "proj_leo_01", "generation"),
        /not an active member or authorized role-lease holder/i,
      );

      // F-07: Mallory exits via member_exit after recording a consent on her own project -> consent auto-transitions to withdraw!
      await service.createFamilyProject(
        mallory,
        "fg_guard",
        {
          projectId: "proj_mallory_solo",
          title: "Mallory Solo",
          participantIds: ["part_mallory"],
        },
        "idem_proj_mal_solo",
      );
      await service.recordParticipantStageConsent(
        mallory,
        "proj_mallory_solo",
        { participantId: "part_mallory", decision: "accept", allowedStages: ["generation"] },
        "idem_mal_solo_accept",
      );
      const malExit = await service.triggerDisputeOrLifecycleFreeze(
        mallory,
        "fg_guard",
        {
          trigger: "member_exit",
          affectedParticipantIds: ["part_mallory"],
          minimizedEvidence: {
            evidenceClass: "member_exit_signed_notice_digest",
            evidenceDigestSha256: b19Sha256("mal-exit"),
            summaryCode: "VOLUNTARY_MEMBER_EXIT",
            caseTicketId: "CASE_EXIT_201",
            redactedIssuerCode: "SELF_EXIT_PORTAL",
          },
        },
        "idem_mal_exit",
      );
      const malWorksAfterExit = await service.listParticipantRelatedWorks(
        mallory,
        "fg_guard",
        "part_mallory",
      );
      assert.equal(malWorksAfterExit[0].participantDecisionStatus, "withdraw");
      assert.deepEqual(malWorksAfterExit[0].allowedStages, []);

      const officerFresh = makePrivacyOfficer(clock().getTime());
      await service.resolveDisputeFreeze(
        officerFresh,
        "fg_guard",
        malExit.value.freezeId,
        {
          outcome: "confirm_member_exit_detach",
          resolutionEvidence: {
            evidenceClass: "member_exit_signed_notice_digest",
            evidenceDigestSha256: b19Sha256("mal-exit-confirmed"),
            summaryCode: "VOLUNTARY_MEMBER_EXIT",
            caseTicketId: "CASE_EXIT_201",
            redactedIssuerCode: "PRIVACY_DESK_01",
          },
        },
        "idem_resolve_mal_exit",
      );

      // F-04: Unaffected project `proj_leo_01` remains active after Mallory's exit resolution!
      const leoWorksForAlice = await service.listParticipantRelatedWorks(
        alice,
        "fg_guard",
        "part_leo",
      );
      assert.equal(leoWorksForAlice[0].frozen, false);

      // =====================================================================
      // Pass-2 Adversarial Regressions (P2-F01, P2-F02, P2-F03, P2-F04)
      // =====================================================================
      // P2-F02: Unclaimed `invited_unregistered` participantId cannot be squatted across tenant graphs!
      const auntReservedInv = await service.sendParticipantOrRoleInvitation(
        alice,
        "fg_guard",
        {
          invitationId: "inv_reserved_aunt",
          targetParticipantId: "part_reserved_aunt",
          targetDisplayLabel: "Reserved Aunt",
          inviteeEmail: "reserved.aunt@example.com",
          proposedRole: "adult_participant",
          projectIds: [],
          requestedStages: ["generation"],
          expiresInHours: 48,
        },
        "idem_inv_reserved_aunt",
      );
      await assert.rejects(
        () =>
          service.createFamilyGraph(
            mallory,
            {
              graphId: "fg_squat_reserved_aunt",
              title: "Squat Attempt",
              creatorParticipantId: "part_reserved_aunt",
              creatorDisplayLabel: "Fake Aunt",
              policyVersion: "ltm.b19.family-graph-consent.v1",
            },
            "idem_squat_reserved_aunt",
          ),
        /reserved by an active pending invitation/i,
      );
      // Real Aunt registers later and claims cleanly!
      const realAunt = makeActor("actor_real_aunt");
      await service.bindVerifiedIdentity(
        svc,
        { subjectActorId: "actor_real_aunt", verifiedEmail: "reserved.aunt@example.com", verifiedAgeStatus: "adult" },
        "idem_vid_real_aunt",
      );
      const realAuntClaim = await service.claimInvitation(
        realAunt,
        "fg_guard",
        "inv_reserved_aunt",
        { inviteToken: auntReservedInv.value.inviteToken },
        "idem_claim_reserved_aunt",
      );
      assert.equal(realAuntClaim.value.invitation.status, "claimed");

      // P2-F03: Delegated household_admin sends a role invitation, then gets revoked -> pending role invitation is unclaimable!
      const subAdmin = makeActor("actor_sub_admin");
      await service.bindVerifiedIdentity(
        svc,
        { subjectActorId: "actor_sub_admin", verifiedEmail: "subadmin@example.com", verifiedAgeStatus: "adult" },
        "idem_vid_sub_admin",
      );
      await service.assignRoleLease(
        alice,
        "fg_guard",
        {
          leaseId: "lease_subadmin_12h",
          subjectActorId: "actor_sub_admin",
          role: "household_admin",
          targetParticipantIds: [],
          projectScopeIds: [],
          expiresAt: new Date(clock().getTime() + 12 * 3600_000).toISOString(),
        },
        "idem_assign_subadmin",
      );
      const subAdminRoleInv = await service.sendParticipantOrRoleInvitation(
        subAdmin,
        "fg_guard",
        {
          invitationId: "inv_from_subadmin_photo",
          targetParticipantId: "role_slot_subadmin_photo",
          targetDisplayLabel: "Subadmin Photo Invite",
          inviteeEmail: "studio@example.com",
          proposedRole: "photographer_agent",
          projectIds: ["proj_leo_01"],
          requestedStages: ["generation"],
          expiresInHours: 6,
        },
        "idem_inv_subadmin_photo",
      );
      await service.revokeRoleLease(
        alice,
        "fg_guard",
        "lease_subadmin_12h",
        { reason: "Subadmin stepped down" },
        "idem_rev_subadmin_lease",
      );
      await assert.rejects(
        () =>
          service.claimInvitation(
            studioAgent,
            "fg_guard",
            "inv_from_subadmin_photo",
            { inviteToken: subAdminRoleInv.value.inviteToken },
            "idem_claim_after_subadmin_revoked",
          ),
        /revoked|no longer holds an active household_admin lease/i,
      );

      // P2-F01: External co-guardian whose B04 guardian authority expires loses minor related-works, full-graph read, and freeze trigger standing!
      const extGuard = makeActor("actor_ext_guard", {
        guardianVerified: true,
        roles: ["consumer", "guardian"],
      });
      await service.bindVerifiedIdentity(
        svc,
        { subjectActorId: "actor_ext_guard", verifiedEmail: "extguard@example.com", verifiedAgeStatus: "adult" },
        "idem_vid_ext_guard",
      );
      // Grant 4h B04 guardian authority, while B19 lease requests 48h (bounded to 4h, or revoke B04 consent directly!)
      const extB04Consent = await seedMinorAndVerifiedGuardianInB04(
        svc,
        "part_leo",
        extGuard,
        "auth_ext_leo",
        48 * 3600_000,
      );
      await service.assignRoleLease(
        alice,
        "fg_guard",
        {
          leaseId: "lease_ext_coguardian",
          subjectActorId: "actor_ext_guard",
          role: "co_guardian",
          targetParticipantIds: ["part_leo"],
          projectScopeIds: [],
          expiresAt: new Date(clock().getTime() + 24 * 3600_000).toISOString(),
        },
        "idem_assign_ext_cg",
      );
      // Before B04 withdrawal, extGuard can view Leo's related works
      const extWorksBefore = await service.listParticipantRelatedWorks(extGuard, "fg_guard", "part_leo");
      assert.equal(extWorksBefore.length, 1);

      // Withdraw extGuard's B04 guardian consent directly in B04 while lease_ext_coguardian is still marked "active" in B19!
      await runtime.withdrawConsent(
        { ...extGuard, permissions: ["consent:withdraw"], purpose: "family_graph" },
        {
          consentId: extB04Consent.id,
          expectedVersion: extB04Consent.version,
          reason: "Guardianship withdrawn upstream in B04",
          idempotencyKey: "idem_withdraw_ext_b04",
        },
      );

      await assert.rejects(
        () => service.listParticipantRelatedWorks(extGuard, "fg_guard", "part_leo"),
        /active verified guardian/i,
      );
      await assert.rejects(
        () => service.getFamilyGraph(extGuard, "fg_guard"),
        /not an active member or authorized role-lease holder/i,
      );
      await assert.rejects(
        () =>
          service.triggerDisputeOrLifecycleFreeze(
            extGuard,
            "fg_guard",
            {
              trigger: "guardianship_change",
              affectedParticipantIds: ["part_leo"],
              minimizedEvidence: {
                evidenceClass: "notarized_guardianship_digest",
                evidenceDigestSha256: b19Sha256("stale-ext-guard-freeze"),
                summaryCode: "GUARDIANSHIP_REASSIGNMENT",
                caseTicketId: "CASE_STALE_EXT",
                redactedIssuerCode: "COURT_SH_09",
              },
            },
            "idem_stale_ext_freeze",
          ),
        /active graph participant, guardian\/admin lease holder/i,
      );

      // P2-F04: reassign_guardianship requires minorParticipantId in freeze.affectedParticipantIds AND non-null displaced guardian revocation!
      const newGuard = makeActor("actor_new_guard", {
        guardianVerified: true,
        roles: ["consumer", "guardian"],
      });
      await service.bindVerifiedIdentity(
        svc,
        { subjectActorId: "actor_new_guard", verifiedEmail: "newguard@example.com", verifiedAgeStatus: "adult" },
        "idem_vid_new_guard",
      );
      await seedMinorAndVerifiedGuardianInB04(svc, "part_leo", newGuard, "auth_new_leo");
      await seedMinorAndVerifiedGuardianInB04(svc, "part_other_kid", alice, "auth_alice_other_kid");
      await service.registerMinorParticipantInGraph(
        alice,
        "fg_guard",
        {
          participantId: "part_other_kid",
          displayLabel: "Other Kid",
          coGuardianQuorumMode: "all_guardians_required",
          guardianRole: "co_guardian",
        },
        "idem_reg_other_kid",
      );

      const reassignFrz = await service.triggerDisputeOrLifecycleFreeze(
        alice,
        "fg_guard",
        {
          trigger: "guardianship_change",
          affectedParticipantIds: ["part_leo"],
          minimizedEvidence: {
            evidenceClass: "court_order_digest",
            evidenceDigestSha256: b19Sha256("reassign-leo-guardian"),
            summaryCode: "GUARDIANSHIP_REASSIGNMENT",
            caseTicketId: "CASE_REASSIGN_301",
            redactedIssuerCode: "FAMILY_COURT_01",
          },
        },
        "idem_reassign_frz_301",
      );
      const officerP2 = makePrivacyOfficer(clock().getTime());

      // Out-of-scope minor ("part_other_kid" not in freeze.affectedParticipantIds) is rejected!
      await assert.rejects(
        () =>
          service.resolveDisputeFreeze(
            officerP2,
            "fg_guard",
            reassignFrz.value.freezeId,
            {
              outcome: "reassign_guardianship",
              minorParticipantId: "part_other_kid",
              newGuardianActorId: "actor_new_guard",
              revokedGuardianActorId: "actor_ext_guard",
              resolutionEvidence: {
                evidenceClass: "court_order_digest",
                evidenceDigestSha256: b19Sha256("wrong-minor"),
                summaryCode: "GUARDIANSHIP_REASSIGNMENT",
                caseTicketId: "CASE_REASSIGN_301",
                redactedIssuerCode: "PRIVACY_DESK_01",
              },
            },
            "idem_reassign_wrong_minor",
          ),
        /must be included in freeze\.affectedParticipantIds/i,
      );

      // Missing revokedGuardianActorId (when omitted on both freeze and resolution) is rejected!
      await assert.rejects(
        () =>
          service.resolveDisputeFreeze(
            officerP2,
            "fg_guard",
            reassignFrz.value.freezeId,
            {
              outcome: "reassign_guardianship",
              minorParticipantId: "part_leo",
              newGuardianActorId: "actor_new_guard",
              resolutionEvidence: {
                evidenceClass: "court_order_digest",
                evidenceDigestSha256: b19Sha256("missing-revoked-guard"),
                summaryCode: "GUARDIANSHIP_REASSIGNMENT",
                caseTicketId: "CASE_REASSIGN_301",
                redactedIssuerCode: "PRIVACY_DESK_01",
              },
            },
            "idem_reassign_no_revoked",
          ),
        /requires revokedGuardianActorId/i,
      );

      // Valid reassignment revokes displaced lease_ext_coguardian and mints new guardian lease for actor_new_guard!
      const reassignOk = await service.resolveDisputeFreeze(
        officerP2,
        "fg_guard",
        reassignFrz.value.freezeId,
        {
          outcome: "reassign_guardianship",
          minorParticipantId: "part_leo",
          newGuardianActorId: "actor_new_guard",
          revokedGuardianActorId: "actor_ext_guard",
          resolutionEvidence: {
            evidenceClass: "court_order_digest",
            evidenceDigestSha256: b19Sha256("valid-reassign-order"),
            summaryCode: "GUARDIANSHIP_REASSIGNMENT",
            caseTicketId: "CASE_REASSIGN_301",
            redactedIssuerCode: "PRIVACY_DESK_01",
          },
        },
        "idem_reassign_valid_301",
      );
      assert.deepEqual(reassignOk.value.revokedGuardianLeaseIds, ["lease_ext_coguardian"]);
    },
  );
});
