import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import {
  CONSENT_JOURNEY_RECEIPTS_COLLECTION,
  LifeTimeMachineRuntime,
  participantEvidenceScope,
  signExternalEvidence,
} from "@ltm/core";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const TOKENS = {
  uploader: "b04-http-uploader-self-token-0001",
  stranger: "b04-http-stranger-owner-tok-0002",
  unverifiedGuardian: "b04-http-unverified-guard-tok-03",
  verifiedGuardian: "b04-http-verified-guard-tok-0004",
  supportAgent: "b04-http-support-agent-token-005",
};

async function withB04ApiFixture(run) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-api-b04-"));
  const keys = generateKeyPairSync("ed25519");
  const privateKeyPem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const trustedKey = {
    issuer: "b04-http-identity-authority",
    provider: "b04-http-registry",
    keyId: "b04-http-key-1",
    algorithm: "Ed25519",
    publicKeyPem: keys.publicKey.export({ type: "spki", format: "pem" }).toString(),
    allowedScopes: ["identity.*", "B04:rights-task-receipt:v1:*"],
    allowedEnvironments: ["sandbox"],
  };
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "api-b04.sqlite"),
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    maxEvidenceLifetimeMs: 365 * 24 * 3_600_000,
    trustedEvidenceKeys: [trustedKey],
    allowLegacyConsentPolicy: true,
  });

  const tenantId = "tenant-b04-http";
  const registrar = {
    actorId: "b04-http-registrar",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    purpose: "identity_verification",
    requestId: "b04-registrar-req",
    stepUp: true,
  };

  function registerParticipant(participantId, ownerActorId, minorStatus = "adult") {
    const now = Date.now();
    const expiresAt = new Date(now + 180 * 24 * 3_600_000).toISOString();
    const mutation = {
      operation: "participant.register",
      tenantId,
      participantId,
      ownerActorId,
      minorStatus,
      expiresAt,
      expectedVersion: null,
    };
    const evidenceId = `ev-http-${participantId}`;
    const signed = signExternalEvidence(
      {
        version: "ltm.external-evidence.v1",
        evidenceId,
        tenantId,
        issuer: trustedKey.issuer,
        provider: trustedKey.provider,
        environment: "sandbox",
        scope: participantEvidenceScope(mutation),
        artifactSha256: "1".repeat(64),
        issuedAt: new Date(now - 60_000).toISOString(),
        expiresAt: new Date(now + 200 * 24 * 3_600_000).toISOString(),
        nonce: `nonce-${evidenceId}`,
        replayPolicy: "single_use",
        algorithm: "Ed25519",
        keyId: trustedKey.keyId,
      },
      privateKeyPem,
    );
    runtime.registerExternalEvidence(
      { ...registrar, operationId: `ev:${evidenceId}` },
      { evidence: signed, idempotencyKey: `ev:${evidenceId}` },
    );
    runtime.registerParticipant(
      { ...registrar, operationId: `part:${participantId}` },
      { ...mutation, evidenceId, idempotencyKey: `part:${participantId}` },
    );
  }

  registerParticipant("part-uploader-1", "actor-uploader-1", "adult");
  registerParticipant("part-stranger-2", "actor-stranger-2", "adult");
  registerParticipant("part-child-3", "actor-parent-3", "minor");

  const authenticator = new StaticTokenAuthenticator([
    {
      token: TOKENS.uploader,
      actorId: "actor-uploader-1",
      tenantId,
      roles: ["consumer"],
      allowedPurposes: ["age_transformation", "privacy_rights", "product_operation"],
    },
    {
      token: TOKENS.stranger,
      actorId: "actor-stranger-2",
      tenantId,
      roles: ["consumer"],
      allowedPurposes: ["age_transformation", "privacy_rights"],
    },
    {
      token: TOKENS.unverifiedGuardian,
      actorId: "actor-parent-3",
      tenantId,
      roles: ["guardian", "consumer"],
      guardianVerified: false,
      allowedPurposes: ["age_transformation", "privacy_rights"],
    },
    {
      token: TOKENS.verifiedGuardian,
      actorId: "actor-parent-3",
      tenantId,
      roles: ["guardian", "consumer"],
      guardianVerified: true,
      allowedPurposes: ["age_transformation", "privacy_rights"],
    },
    {
      token: TOKENS.supportAgent,
      actorId: "actor-support-1",
      tenantId,
      identityKind: "support_agent",
      roles: ["support_agent"],
      allowedPurposes: ["customer_support", "privacy_rights"],
    },
  ]);

  const server = createApiServer({
    runtime,
    authenticator,
    capabilityRegistry: createCapabilityRegistry(),
    appEnvironment: "test",
    staticDirectory: null,
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  try {
    await run({ baseUrl, runtime, tenantId, registrar });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B04 HTTP gateway enforces participant portrait consent, blocks stranger uploads & unverified guardians, blocks timeline retry after withdrawal, and serves redacted support explanations", async () => {
  await withB04ApiFixture(async ({ baseUrl, runtime, registrar }) => {
    // 1. Negative Case: 上传前任或陌生人照片 via HTTP /v1/commands consent.grant -> 403 AUTH_FORBIDDEN
    const strangerAttempt = await fetch(`${baseUrl}/v1/commands`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.uploader}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "http-stranger-consent-1",
      },
      body: JSON.stringify({
        command: "consent.grant",
        input: {
          participantId: "part-stranger-2",
          grantorCapacity: "self",
          purpose: "age_transformation",
          scope: { resource: "media.asset:asset-stranger-photo", actions: ["ingest", "transform"] },
          policyVersion: "pp-2026.08",
          evidenceHash: "a".repeat(64),
        },
      }),
    });
    assert.equal(strangerAttempt.status, 403);
    assert.equal((await strangerAttempt.json()).error.code, "AUTH_FORBIDDEN");

    // 2. Negative Case: 监护关系无法验证 via HTTP /v1/commands consent.grant -> 409 GUARDIAN_VERIFICATION_REQUIRED
    const unverifiedGuardianAttempt = await fetch(`${baseUrl}/v1/commands`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.unverifiedGuardian}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "http-unverified-guardian-1",
      },
      body: JSON.stringify({
        command: "consent.grant",
        input: {
          participantId: "part-child-3",
          grantorCapacity: "guardian",
          purpose: "age_transformation",
          scope: { resource: "media.asset:asset-child-photo", actions: ["ingest", "transform"] },
          policyVersion: "pp-minor-2026.08",
          evidenceHash: "b".repeat(64),
        },
      }),
    });
    assert.equal(unverifiedGuardianAttempt.status, 409);
    assert.equal((await unverifiedGuardianAttempt.json()).error.code, "GUARDIAN_VERIFICATION_REQUIRED");

    // Minor marketing purpose rejected even when guardianVerified=true (B04-R04)
    const minorMarketingAttempt = await fetch(`${baseUrl}/v1/commands`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.verifiedGuardian}`,
        "content-type": "application/json",
        "x-purpose": "privacy_rights",
        "idempotency-key": "http-minor-marketing-1",
      },
      body: JSON.stringify({
        command: "consent.grant",
        input: {
          participantId: "part-child-3",
          grantorCapacity: "guardian",
          purpose: "marketing",
          scope: { resource: "media.asset:asset-child-photo", actions: ["share"] },
          policyVersion: "pp-minor-2026.08",
          evidenceHash: "b".repeat(64),
        },
      }),
    });
    assert.equal(minorMarketingAttempt.status, 403);
    assert.equal((await minorMarketingAttempt.json()).error.code, "AUTH_FORBIDDEN");

    // 3. Happy path: uploader grants own portrait consent -> creates failed timeline -> withdraws consent -> retry blocked (用户撤回后重试旧任务)
    const grantSelfRes = await fetch(`${baseUrl}/v1/commands`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.uploader}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "http-self-grant-1",
      },
      body: JSON.stringify({
        command: "consent.grant",
        input: {
          id: "consent-http-self-1",
          participantId: "part-uploader-1",
          grantorCapacity: "self",
          purpose: "age_transformation",
          scope: { resource: "media.asset:asset-http-1", actions: ["ingest", "transform"] },
          policyVersion: "pp-2026.08",
          evidenceHash: "c".repeat(64),
        },
      }),
    });
    assert.equal(grantSelfRes.status, 200);

    // Support explanation shows ALLOW while consent is active, with full PII/digest redaction
    const allowExplainRes = await fetch(
      `${baseUrl}/v1/consents/support-explanation?participantId=part-uploader-1&assetId=asset-http-1&purpose=age_transformation&action=transform&feature=age_timeline`,
      {
        headers: {
          authorization: `Bearer ${TOKENS.supportAgent}`,
          "x-purpose": "customer_support",
        },
      },
    );
    assert.equal(allowExplainRes.status, 200);
    const allowExplainBody = await allowExplainRes.json();
    assert.equal(allowExplainBody.data.decision, "ALLOW");
    assert.equal(allowExplainBody.data.reasonCode, "ACTIVE_CONSENT_VERIFIED");
    assert.doesNotMatch(JSON.stringify(allowExplainBody), /part-uploader-1|asset-http-1|cccccccc/);

    // Non-support consumer cannot access support explanation endpoint -> 403 AUTH_FORBIDDEN
    const consumerExplainAttempt = await fetch(
      `${baseUrl}/v1/consents/support-explanation?participantId=part-uploader-1&assetId=asset-http-1&purpose=age_transformation&action=transform`,
      {
        headers: {
          authorization: `Bearer ${TOKENS.uploader}`,
          "x-purpose": "age_transformation",
        },
      },
    );
    assert.equal(consumerExplainAttempt.status, 403);

    // Direct client write/read of server-managed consent.journey-receipts rejected -> 403 AUTH_FORBIDDEN
    const forgeJourneyAttempt = await fetch(`${baseUrl}/v1/commands`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.uploader}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "http-forge-journey-1",
      },
      body: JSON.stringify({
        command: "record.create",
        input: {
          collection: CONSENT_JOURNEY_RECEIPTS_COLLECTION,
          processingPurpose: "age_transformation",
          data: { forged: true },
        },
      }),
    });
    assert.equal(forgeJourneyAttempt.status, 403);

    // Seed an existing timeline command record owned by actor-uploader-1 before withdrawal
    const timelineId = "B14-timeline-old-job-1";
    runtime.createExternalCommand(
      {
        actorId: "actor-uploader-1",
        tenantId: registrar.tenantId,
        roles: ["consumer"],
        permissions: ["record:create"],
        purpose: "age_transformation",
        requestId: "seed-timeline-req",
        operationId: "seed-timeline-op",
      },
      {
        record: {
          id: timelineId,
          collection: "generation.timeline-commands",
          processingPurpose: "age_transformation",
          ownerActorId: "actor-uploader-1",
          participantIds: ["part-uploader-1"],
          containsMinor: false,
          data: {
            batchId: "B14",
            skill: "building-age-media-pipeline",
            operation: "createTimeline",
            operationMode: "external-command",
            jobId: timelineId,
            sourceAssetId: "asset-http-1",
            participantIds: ["part-uploader-1"],
            targetAges: [30],
            seed: "d".repeat(64),
            promptPolicyVersion: "v1",
            illustrativeLabel: true,
            commandState: "failed",
            generationPlan: {
              schemaVersion: "ltm.timeline-plan.v1",
              participantIds: ["part-uploader-1"],
              nodes: [{ targetAge: 30, seed: "d".repeat(64) }],
            },
          },
        },
        commandId: timelineId,
        batchId: "B14",
        operation: "createTimeline",
        idempotencyKey: "seed-timeline-idem",
      },
    );

    // Submit B04-R03 withdraw rights request over HTTP
    const withdrawRightsRes = await fetch(`${baseUrl}/v1/commands`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.uploader}`,
        "content-type": "application/json",
        "x-purpose": "privacy_rights",
        "idempotency-key": "http-rights-withdraw-1",
      },
      body: JSON.stringify({
        command: "rights-request.submit",
        input: {
          requestId: "http-rights-req-1",
          participantId: "part-uploader-1",
          requestType: "withdraw",
          requestedProcessingPurpose: "age_transformation",
        },
      }),
    });
    assert.equal(withdrawRightsRes.status, 200);
    const withdrawRightsBody = await withdrawRightsRes.json();
    assert.equal(withdrawRightsBody.data.value.progress.total, 8);

    // Negative Case: 用户撤回后重试旧任务 via POST /v1/timelines/:id/retry -> fails closed (409 CONSENT_WITHDRAWN)
    const retryAfterWithdrawRes = await fetch(`${baseUrl}/v1/timelines/${timelineId}/retry`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.uploader}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "http-retry-old-job-1",
      },
      body: JSON.stringify({ targetAge: 30, attempt: 1 }),
    });
    assert.equal(retryAfterWithdrawRes.status, 409);
    const retryErr = await retryAfterWithdrawRes.json();
    assert.ok(["CONSENT_WITHDRAWN", "CONSENT_REQUIRED"].includes(retryErr.error.code));

    // Support explanation immediately reflects DENY / CONSENT_WITHDRAWN without leaking raw IDs or hashes
    const denyExplainRes = await fetch(
      `${baseUrl}/v1/consents/support-explanation?participantId=part-uploader-1&assetId=asset-http-1&purpose=age_transformation&action=transform&feature=age_timeline`,
      {
        headers: {
          authorization: `Bearer ${TOKENS.supportAgent}`,
          "x-purpose": "customer_support",
        },
      },
    );
    assert.equal(denyExplainRes.status, 200);
    const denyExplainBody = await denyExplainRes.json();
    assert.equal(denyExplainBody.data.decision, "DENY");
    assert.equal(denyExplainBody.data.reasonCode, "CONSENT_WITHDRAWN");
    assert.doesNotMatch(JSON.stringify(denyExplainBody), /part-uploader-1|asset-http-1|cccccccc/);
  });
});
