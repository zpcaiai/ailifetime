import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  DomainError,
  LifeTimeMachineRuntime,
  SPRING_FILM_POLICY_VERSION,
  SPRING_FILM_PURPOSE,
  deriveRecordConsentRequirementScope,
  participantEvidenceScope,
  signExternalEvidence,
} from "../dist/index.js";

const NOW = new Date("2026-12-28T05:00:00.000Z");

test("spring_film consent scope derivation binds strictly to source media asset and spring_film action", () => {
  assert.equal(SPRING_FILM_PURPOSE, "spring_film");
  assert.equal(SPRING_FILM_POLICY_VERSION, "spring-film-consent-v1");
  assert.deepEqual(
    deriveRecordConsentRequirementScope("media.spring-film-intakes", "asset-sf-1", { assetId: "asset-sf-1" }, "create"),
    { resource: "media.asset:asset-sf-1", action: "ingest" },
  );
  assert.deepEqual(
    deriveRecordConsentRequirementScope("media.spring-film-intakes", "asset-sf-1", { assetId: "asset-sf-1" }, "read"),
    { resource: "media.asset:asset-sf-1", action: "spring_film" },
  );
  assert.deepEqual(
    deriveRecordConsentRequirementScope("generation.spring-films", "job-sf-1", { sourceAssetId: "asset-sf-1" }, "create"),
    { resource: "media.asset:asset-sf-1", action: "spring_film" },
  );
  assert.deepEqual(
    deriveRecordConsentRequirementScope("generation.spring-films", "job-sf-1", { sourceAssetId: "asset-sf-1" }, "delete"),
    { resource: "media.asset:asset-sf-1", action: "delete" },
  );
});

test("age_transformation consent never authorizes spring_film operations (S02)", (t) => {
  const directory = mkdtempSync(join(tmpdir(), "ltm-spring-film-consent-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(directory, "runtime.sqlite"),
    allowLegacyConsentPolicy: true,
    clock: { now: () => NOW },
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    trustedEvidenceKeys: [{
      issuer: "participant-registry-test",
      provider: "identity-review-test",
      keyId: "sf-key-1",
      algorithm: "Ed25519",
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
      allowedScopes: ["identity.participant.register:*"],
      allowedEnvironments: ["sandbox"],
    }],
  });
  const service = {
    actorId: "identity-service-1",
    tenantId: "tenant-sf-1",
    roles: ["platform_admin", "service_account"],
    purpose: "identity_verification",
    requestId: "sf-register-req",
    operationId: "sf-register-op",
    stepUp: true,
  };
  const participantId = "adult-user-1";
  const expiresAt = "2026-12-29T05:00:00.000Z";
  const mutation = {
    operation: "participant.register",
    tenantId: service.tenantId,
    participantId,
    ownerActorId: participantId,
    minorStatus: "adult",
    expiresAt,
    expectedVersion: null,
  };
  runtime.registerExternalEvidence(service, {
    evidence: signExternalEvidence({
      version: "ltm.external-evidence.v1",
      evidenceId: "ev-adult-1",
      tenantId: service.tenantId,
      issuer: "participant-registry-test",
      provider: "identity-review-test",
      environment: "sandbox",
      scope: participantEvidenceScope(mutation),
      artifactSha256: "b".repeat(64),
      issuedAt: "2026-12-28T04:59:00.000Z",
      expiresAt: "2026-12-29T06:00:00.000Z",
      nonce: "spring-film-adult-nonce-0123456789",
      replayPolicy: "single_use",
      algorithm: "Ed25519",
      keyId: "sf-key-1",
    }, privateKey.export({ type: "pkcs8", format: "pem" }).toString()),
    idempotencyKey: "ev-adult-1-key",
  });
  runtime.registerParticipant(service, {
    participantId,
    ownerActorId: participantId,
    minorStatus: "adult",
    expiresAt,
    expectedVersion: null,
    evidenceId: "ev-adult-1",
    idempotencyKey: "reg-adult-1",
  });

  const ageActor = {
    actorId: participantId,
    tenantId: service.tenantId,
    roles: ["consumer"],
    purpose: "age_transformation",
    requestId: "req-age-1",
  };
  runtime.grantConsent(ageActor, {
    id: "consent-age-only",
    participantId,
    grantorCapacity: "self",
    purpose: "age_transformation",
    scope: { resource: "media.asset:photo-1", actions: ["ingest", "transform", "spring_film", "delete"] },
    policyVersion: "age-transformation-consent-v1",
    evidenceHash: "c".repeat(64),
    idempotencyKey: "grant-age-only",
  });

  const filmActor = {
    actorId: participantId,
    tenantId: service.tenantId,
    roles: ["consumer"],
    purpose: SPRING_FILM_PURPOSE,
    requestId: "req-sf-1",
  };

  assert.throws(
    () => runtime.assertConsent(filmActor, {
      participantIds: [participantId],
      purpose: SPRING_FILM_PURPOSE,
      scope: { resource: "media.asset:photo-1", action: "spring_film" },
    }),
    (err) => err instanceof DomainError && (err.code.startsWith("CONSENT_") || err.code === "PURPOSE_REQUIRED"),
  );

  runtime.grantConsent(filmActor, {
    id: "consent-sf-1",
    participantId,
    grantorCapacity: "self",
    purpose: SPRING_FILM_PURPOSE,
    scope: { resource: "media.asset:photo-1", actions: ["ingest", "spring_film", "delete"] },
    policyVersion: SPRING_FILM_POLICY_VERSION,
    evidenceHash: "d".repeat(64),
    idempotencyKey: "grant-sf-1",
  });

  assert.doesNotThrow(() =>
    runtime.assertConsent(filmActor, {
      participantIds: [participantId],
      purpose: SPRING_FILM_PURPOSE,
      scope: { resource: "media.asset:photo-1", action: "spring_film" },
    }),
  );

  // Withdrawing spring_film consent revokes spring_film immediately while leaving age_transformation independent
  runtime.withdrawConsent(filmActor, {
    consentId: "consent-sf-1",
    expectedVersion: 1,
    reason: "用户撤回春节短片授权",
    idempotencyKey: "withdraw-sf-1",
  });
  assert.throws(
    () => runtime.assertConsent(filmActor, {
      participantIds: [participantId],
      purpose: SPRING_FILM_PURPOSE,
      scope: { resource: "media.asset:photo-1", action: "spring_film" },
    }),
    (err) => err instanceof DomainError && err.code.startsWith("CONSENT_"),
  );
  assert.doesNotThrow(() =>
    runtime.assertConsent(ageActor, {
      participantIds: [participantId],
      purpose: "age_transformation",
      scope: { resource: "media.asset:photo-1", action: "transform" },
    }),
  );
});
