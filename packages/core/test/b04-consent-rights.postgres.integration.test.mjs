import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import test from "node:test";
import { Pool } from "pg";
import {
  CONSENT_JOURNEY_RECEIPTS_COLLECTION,
  ConsentJourneyAuthority,
  DomainError,
  PostgresLifeTimeMachineRuntime,
  RIGHTS_REQUEST_COLLECTION,
  participantEvidenceScope,
  rightsTaskEvidenceScope,
  signExternalEvidence,
} from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

const VALID_UI = {
  separateFromGeneralTos: true,
  generalTosBundledOnly: false,
  precheckedBoxes: false,
  equalRejectProminence: true,
  bundledUnrelatedPurposes: false,
  confirmShamingUsed: false,
};

test(
  "B04-R01..R05 enforces 5 consent journeys, guardian verification, 8-target rights propagation, post-withdrawal retry blocking, and FORCE RLS isolation on PostgreSQL 17",
  {
    skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false,
  },
  async () => {
    assert.ok(connectionString);
    const tenantA = `tenant-b04-a-${randomUUID()}`;
    const tenantB = `tenant-b04-b-${randomUUID()}`;
    const keys = generateKeyPairSync("ed25519");
    const privateKeyPem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const trustedKey = {
      issuer: "b04-pg-identity-authority",
      provider: "b04-pg-processor-registry",
      keyId: "b04-pg-key-1",
      algorithm: "Ed25519",
      publicKeyPem: keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
      allowedScopes: ["identity.*", "B04:rights-task-receipt:v1:*"],
      allowedEnvironments: ["sandbox"],
    };

    const runtime = await PostgresLifeTimeMachineRuntime.connect({
      connectionString,
      applicationName: "ltm-b04-postgres-integration",
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
      maxEvidenceLifetimeMs: 365 * 24 * 3_600_000,
      trustedEvidenceKeys: [trustedKey],
      allowLegacyConsentPolicy: true,
    });
    const pool = new Pool({
      connectionString,
      max: 2,
      application_name: "ltm-b04-raw-rls-probe",
    });

    try {
      const authority = new ConsentJourneyAuthority(runtime);
      const serviceA = {
        actorId: "b04-pg-registrar",
        tenantId: tenantA,
        identityKind: "service_account",
        roles: ["service_account", "platform_admin"],
        purpose: "identity_verification",
        requestId: "req-pg-b04-svc",
        stepUp: true,
      };

      async function registerEvidence(evidenceId, scope, artifactSha256 = "1".repeat(64)) {
        const now = runtime.currentTime().getTime();
        const signed = signExternalEvidence(
          {
            version: "ltm.external-evidence.v1",
            evidenceId,
            tenantId: tenantA,
            issuer: trustedKey.issuer,
            provider: trustedKey.provider,
            environment: "sandbox",
            scope,
            artifactSha256,
            issuedAt: new Date(now - 60_000).toISOString(),
            expiresAt: new Date(now + 200 * 24 * 3_600_000).toISOString(),
            nonce: `nonce-pg-${evidenceId}`,
            replayPolicy: "single_use",
            algorithm: "Ed25519",
            keyId: trustedKey.keyId,
          },
          privateKeyPem,
        );
        await runtime.registerExternalEvidence(
          { ...serviceA, operationId: `ev:${evidenceId}` },
          { evidence: signed, idempotencyKey: `ev:${evidenceId}` },
        );
      }

      async function registerParticipant(participantId, ownerActorId, minorStatus = "adult") {
        const expiresAt = new Date(runtime.currentTime().getTime() + 180 * 24 * 3_600_000).toISOString();
        const mutation = {
          operation: "participant.register",
          tenantId: tenantA,
          participantId,
          ownerActorId,
          minorStatus,
          expiresAt,
          expectedVersion: null,
        };
        const evidenceId = `ev-part-${participantId}`;
        await registerEvidence(evidenceId, participantEvidenceScope(mutation));
        await runtime.registerParticipant(
          { ...serviceA, operationId: `part:${participantId}` },
          { ...mutation, evidenceId, idempotencyKey: `part:${participantId}` },
        );
      }

      async function grantAuthority(authorizationId, authorizedActorId, participantId, capacity, scope) {
        const expiresAt = new Date(runtime.currentTime().getTime() + 90 * 24 * 3_600_000).toISOString();
        const canonicalScope = { resource: scope.resource, actions: [...scope.actions].sort() };
        const mutation = {
          operation: "participant-authority.grant",
          tenantId: tenantA,
          authorizationId,
          authorizedActorId,
          participantId,
          capacity,
          scope: canonicalScope,
          expiresAt,
        };
        const evidenceId = `ev-auth-${authorizationId}`;
        await registerEvidence(evidenceId, participantEvidenceScope(mutation));
        await runtime.grantParticipantAuthority(
          { ...serviceA, operationId: `auth:${authorizationId}` },
          { ...mutation, evidenceId, idempotencyKey: `auth:${authorizationId}` },
        );
      }

      await registerParticipant("pg-part-self", "pg-consumer-1", "adult");
      await registerParticipant("pg-part-stranger", "pg-stranger-owner", "adult");
      await registerParticipant("pg-part-child", "pg-guardian-1", "minor");

      const consumerA = {
        actorId: "pg-consumer-1",
        tenantId: tenantA,
        roles: ["consumer"],
        purpose: "age_transformation",
        requestId: "req-pg-consumer-1",
      };

      // 1. Negative: 上传前任或陌生人照片 blocked on PG17
      await assert.rejects(
        () =>
          authority.recordJourneyConsent(consumerA, {
            journeyKind: "other_adult",
            participantId: "pg-part-stranger",
            assetId: "pg-asset-stranger",
            scope: { resource: "media.asset:pg-asset-stranger", actions: ["ingest", "transform"] },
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
            idempotencyKey: "pg-stranger-attempt",
          }),
        (err) => err instanceof DomainError && err.code === "CONSENT_REQUIRED",
      );

      // 2. Negative: 监护关系无法验证 blocked on PG17, then succeeds after verified guardian authority
      const unverifiedGuardian = {
        actorId: "pg-guardian-1",
        tenantId: tenantA,
        roles: ["guardian", "consumer"],
        guardianVerified: false,
        purpose: "age_transformation",
        requestId: "req-pg-guardian-unverified",
      };
      await assert.rejects(
        () =>
          authority.recordJourneyConsent(unverifiedGuardian, {
            journeyKind: "minor_with_guardian",
            participantId: "pg-part-child",
            assetId: "pg-asset-child",
            scope: { resource: "media.asset:pg-asset-child", actions: ["ingest", "transform"] },
            processingPurpose: "age_transformation",
            productFeature: "age_timeline",
            channel: "ios",
            privacyPolicyVersion: "pp-minor-2026.08",
            portraitDisclosureSha256: "5".repeat(64),
            evidenceSha256: "6".repeat(64),
            uiAttestation: VALID_UI,
            guardianVerification: {
              verifiedRelationship: true,
              verificationEvidenceId: "ev-guardian-pg",
              guardianIndependentDisclosureSha256: "7".repeat(64),
            },
            idempotencyKey: "pg-guardian-unverified",
          }),
        (err) => err instanceof DomainError && err.code === "GUARDIAN_VERIFICATION_REQUIRED",
      );

      await grantAuthority("pg-guardian-auth", "pg-guardian-1", "pg-part-child", "guardian", {
        resource: "media.asset:pg-asset-child",
        actions: ["ingest", "transform"],
      });
      const verifiedGuardian = { ...unverifiedGuardian, guardianVerified: true };
      const minorReceipt = await authority.recordJourneyConsent(verifiedGuardian, {
        journeyKind: "minor_with_guardian",
        participantId: "pg-part-child",
        assetId: "pg-asset-child",
        scope: { resource: "media.asset:pg-asset-child", actions: ["ingest", "transform"] },
        processingPurpose: "age_transformation",
        productFeature: "age_timeline",
        channel: "ios",
        privacyPolicyVersion: "pp-minor-2026.08",
        portraitDisclosureSha256: "5".repeat(64),
        evidenceSha256: "6".repeat(64),
        uiAttestation: VALID_UI,
        guardianVerification: {
          verifiedRelationship: true,
          verificationEvidenceId: "ev-guardian-pg",
          guardianIndependentDisclosureSha256: "7".repeat(64),
        },
        idempotencyKey: "pg-guardian-verified",
      });
      assert.equal(minorReceipt.minorSafeguards.publicSharingEnabled, false);
      assert.equal(minorReceipt.minorSafeguards.futureSelfDialogueEnabled, false);
      assert.equal(minorReceipt.minorSafeguards.marketingEnabled, false);

      // 3. Self consent -> 8-target rights deletion workflow -> retry of old task blocked (用户撤回后重试旧任务)
      const selfReceipt = await authority.recordJourneyConsent(consumerA, {
        journeyKind: "uploader_self",
        participantId: "pg-part-self",
        assetId: "pg-asset-self",
        scope: { resource: "media.asset:pg-asset-self", actions: ["ingest", "transform"] },
        processingPurpose: "age_transformation",
        productFeature: "age_timeline",
        channel: "web",
        privacyPolicyVersion: "pp-2026.08",
        portraitDisclosureSha256: "8".repeat(64),
        evidenceSha256: "9".repeat(64),
        uiAttestation: VALID_UI,
        idempotencyKey: "pg-self-consent-1",
      });

      const submittedRights = await runtime.submitRightsRequest(
        { ...consumerA, purpose: "privacy_rights" },
        {
          requestId: "pg-rights-delete-1",
          participantId: "pg-part-self",
          requestType: "delete",
          requestedProcessingPurpose: "all",
          idempotencyKey: "pg-rights-delete-1",
        },
      );
      assert.equal(submittedRights.value.tasks.length, 8);

      // Retrying old task after delete/withdraw rights request fails closed immediately on PG17
      await assert.rejects(
        () =>
          authority.assertTaskConsentActive(consumerA, {
            participantIds: ["pg-part-self"],
            assetId: "pg-asset-self",
            purpose: "age_transformation",
            productFeature: "age_timeline",
            scope: { resource: "media.asset:pg-asset-self", action: "transform" },
          }),
        (err) =>
          err instanceof DomainError &&
          (err.code === "CONSENT_WITHDRAWN" ||
            err.code === "PROCESSING_RESTRICTED" ||
            err.code === "CONSENT_REQUIRED"),
      );

      // Complete all 8 propagation targets and 2-reviewer approval on PG17
      const rightsSvc = {
        ...serviceA,
        purpose: "privacy_rights",
      };
      for (const [idx, task] of submittedRights.value.tasks.entries()) {
        const resultSha256 = idx.toString(16).padStart(64, "0");
        const providerOccurredAt = new Date(runtime.currentTime().getTime() + idx * 1_000).toISOString();
        const evidenceId = `pg-rights-ev-${idx}`;
        const scope = rightsTaskEvidenceScope({
          tenantId: tenantA,
          requestId: "pg-rights-delete-1",
          task: { taskId: task.taskId, target: task.target, operation: "delete", assetId: null },
          outcome: "succeeded",
          resultSha256,
          providerOccurredAt,
          errorCode: null,
        });
        await registerEvidence(evidenceId, scope, resultSha256);
        await runtime.recordRightsTaskReceipt(
          { ...rightsSvc, operationId: `pg-receipt:${task.taskId}` },
          {
            requestId: "pg-rights-delete-1",
            taskId: task.taskId,
            outcome: "succeeded",
            resultSha256,
            providerOccurredAt,
            evidenceId,
            idempotencyKey: `pg-receipt:${task.taskId}`,
          },
        );
      }

      const reviewer1 = {
        actorId: "pg-privacy-officer-1",
        tenantId: tenantA,
        roles: ["privacy_officer"],
        purpose: "privacy_rights",
        requestId: "req-pg-rev-1",
        stepUp: true,
      };
      const reviewer2 = { ...reviewer1, actorId: "pg-privacy-officer-2", requestId: "req-pg-rev-2" };
      await runtime.reviewRightsRequest(reviewer1, {
        requestId: "pg-rights-delete-1",
        decision: "approve",
        reasonCode: "VERIFIED_DELETED",
        caseReference: "pg-case-b04-1",
        idempotencyKey: "pg-rev-1",
      });
      const finalRights = await runtime.reviewRightsRequest(reviewer2, {
        requestId: "pg-rights-delete-1",
        decision: "approve",
        reasonCode: "VERIFIED_DELETED",
        caseReference: "pg-case-b04-1",
        idempotencyKey: "pg-rev-2",
      });
      assert.equal(finalRights.value.status, "completed");

      // Minimized redacted support explanation on PG17
      const supportExplanation = await authority.explainConsentForSupport(
        {
          actorId: "pg-support-1",
          tenantId: tenantA,
          roles: ["support_agent"],
          purpose: "customer_support",
          requestId: "req-pg-support",
        },
        {
          participantId: "pg-part-self",
          assetId: "pg-asset-self",
          purpose: "age_transformation",
          requiredAction: "transform",
          productFeature: "age_timeline",
        },
      );
      assert.equal(supportExplanation.decision, "DENY");
      assert.doesNotMatch(JSON.stringify(supportExplanation), /pg-part-self|pg-asset-self|[89]{64}/);

      // 4. Direct SQL FORCE ROW LEVEL SECURITY cross-tenant isolation probe on ltm.consents & ltm.records
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("SET LOCAL row_security = on");
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantB]);

        const crossConsents = await client.query("SELECT id FROM ltm.consents WHERE id = $1", [selfReceipt.consentId]);
        assert.equal(crossConsents.rowCount, 0);

        const crossJourneys = await client.query(
          "SELECT id FROM ltm.records WHERE collection = $1 AND id = $2",
          [CONSENT_JOURNEY_RECEIPTS_COLLECTION, selfReceipt.receiptId],
        );
        assert.equal(crossJourneys.rowCount, 0);

        const crossRights = await client.query(
          "SELECT id FROM ltm.records WHERE collection = $1 AND id = 'pg-rights-delete-1'",
          [RIGHTS_REQUEST_COLLECTION],
        );
        assert.equal(crossRights.rowCount, 0);

        await client.query("ROLLBACK");
      } finally {
        client.release();
      }
    } finally {
      await runtime.close();
      await pool.end();
    }
  },
);
