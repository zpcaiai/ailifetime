import assert from "node:assert/strict";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  IdentitySessionAuthority, LifeTimeMachineRuntime, PostgresLifeTimeMachineRuntime,
  participantEvidenceScope, signExternalEvidence,
} from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;
const collection = "timeline.drafts";

async function createConsentFilteredDrafts(context, kind, count) {
  const tenantId = `guest-page-${randomUUID()}`;
  const claimant = "participant-owner";
  const participantId = "participant-consent-page";
  const purpose = "age_transformation";
  const start = Date.now();
  const clockRef = { now: new Date(start) };
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const trustedKey = {
    issuer: "test-participant-authority",
    provider: "test-participant-registry",
    keyId: "test-consent-paging-key",
    algorithm: "Ed25519",
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    allowedScopes: ["identity.*"],
    allowedEnvironments: ["sandbox"],
  };
  const options = {
    evidencePolicy: "development",
    evidenceEnvironment: "sandbox",
    trustedEvidenceKeys: [trustedKey],
    allowLegacyConsentPolicy: true,
    clock: { now: () => clockRef.now },
  };
  let runtime;
  if (kind === "postgres") {
    assert.ok(connectionString);
    runtime = await PostgresLifeTimeMachineRuntime.connect({ ...options, connectionString, applicationName: "ltm-guest-consent-scan" });
    context.after(() => runtime.close());
  } else {
    const directory = mkdtempSync(join(tmpdir(), "ltm-guest-consent-scan-"));
    runtime = new LifeTimeMachineRuntime({ ...options, databasePath: join(directory, "drafts.sqlite") });
    context.after(async () => {
      await runtime.close();
      rmSync(directory, { recursive: true, force: true });
    });
  }

  const authority = new IdentitySessionAuthority(runtime);
  const guest = await authority.createAnonymousGuestSession({
    tenantId, deviceId: "guest-consent-device", idempotencyKey: "guest-consent-start",
  });
  const guestActor = await authority.verifyAccessToken({
    tenantId, accessToken: guest.accessToken, purpose, surface: "consumer_ui", requestId: "guest-consent-drafts",
  });
  const owner = { tenantId, actorId: claimant, roles: ["consumer"], purpose, requestId: "owner-consent" };
  const stranger = { ...owner, actorId: "another-owner" };
  const service = {
    tenantId, actorId: "consent-fixture-service", roles: ["service_account", "platform_admin"],
    purpose: "identity_security", requestId: "register-consent-fixture", stepUp: true,
  };
  const mutation = {
    operation: "participant.register", tenantId, participantId, ownerActorId: claimant, minorStatus: "adult",
    expiresAt: new Date(start + 3_600_000).toISOString(), expectedVersion: null,
  };
  const evidenceId = "consent-page-participant-evidence";
  const evidence = signExternalEvidence({
    version: "ltm.external-evidence.v1",
    evidenceId, tenantId, issuer: trustedKey.issuer, provider: trustedKey.provider, environment: "sandbox",
    scope: participantEvidenceScope(mutation), artifactSha256: "c".repeat(64),
    issuedAt: new Date(start - 60_000).toISOString(), expiresAt: new Date(start + 7_200_000).toISOString(),
    nonce: `page-participant-${randomUUID()}`, replayPolicy: "single_use", algorithm: "Ed25519", keyId: trustedKey.keyId,
  }, privateKey.export({ type: "pkcs8", format: "pem" }).toString());
  await runtime.registerExternalEvidence({ ...service, operationId: "fixture-external-evidence" }, {
    evidence, idempotencyKey: "fixture-evidence",
  });
  await runtime.registerParticipant({ ...service, operationId: "fixture-register-participant" }, {
    ...mutation, evidenceId, idempotencyKey: "fixture-participant",
  });

  for (let index = 0; index < count; index += 1) {
    const id = `a-expiring-${String(index).padStart(3, "0")}`;
    await runtime.grantConsent(owner, {
      participantId, grantorCapacity: "self", purpose, scope: { resource: `${collection}:${id}`, actions: ["process"] },
      policyVersion: "test-consent-page-v1", evidenceHash: "d".repeat(64),
      expiresAt: new Date(start + 60_000).toISOString(), idempotencyKey: `consent:${id}`,
    });
    await runtime.createRecord(guestActor, {
      collection, id, data: { title: id }, processingPurpose: purpose, participantIds: [participantId],
      idempotencyKey: `create:${id}`,
    });
  }
  for (const [actor, id] of [[guestActor, "z-live-draft"], [stranger, "b-stranger-draft"]]) {
    await runtime.createRecord(actor, { collection, id, data: { title: id }, processingPurpose: purpose, idempotencyKey: `create:${id}` });
  }
  clockRef.now = new Date(start + 120_000);
  return { runtime, guest, guestActor, authority, stranger, tenantId };
}

for (const kind of ["sqlite", "postgres"]) {
  test(`B06 ${kind} internal scan continues after an empty consent-filtered page`, {
    skip: kind === "postgres" && connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false,
  }, async (context) => {
    const { runtime, guestActor } = await createConsentFilteredDrafts(context, kind, 2);
    const request = { collection, limit: 2 };
    assert.deepEqual(await runtime.listRecords(guestActor, request), []);
    const first = await runtime.scanRecordPage(guestActor, request);
    assert.deepEqual(first.records, []);
    assert.equal(first.nextCursor, "a-expiring-001");
    const second = await runtime.scanRecordPage(guestActor, { ...request, cursor: first.nextCursor });
    assert.deepEqual(second.records.map(({ id }) => id), ["z-live-draft"]);
    assert.equal(second.nextCursor, undefined);
  });

  test(`B06 ${kind} guest upgrade reaches a visible draft beyond a fully filtered page`, {
    skip: kind === "postgres" && connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false,
  }, async (context) => {
    const { runtime, guest, guestActor, authority, stranger, tenantId } = await createConsentFilteredDrafts(context, kind, 100);
    assert.deepEqual(await runtime.listRecords(guestActor, { collection, limit: 100 }), []);
    const upgraded = await authority.upgradeAnonymousGuestToConsumer({
      tenantId,
      guestAccessToken: guest.accessToken,
      targetConsumerActorId: "guest-consent-customer",
      password: "AProperFixturePassword!2026",
      draftCollections: [collection],
      idempotencyKey: "guest-consent-upgrade",
    });
    assert.deepEqual(upgraded.migratedRecordIds, ["z-live-draft"]);
    const consumer = await authority.verifyAccessToken({
      tenantId,
      accessToken: upgraded.accessToken,
      purpose: "age_transformation",
      surface: "consumer_ui",
      requestId: "migrated-consent-draft",
    });
    const record = await runtime.getRecord(consumer, collection, "z-live-draft");
    assert.equal(record.ownerActorId, consumer.actorId);
    assert.deepEqual((await runtime.listRecords(consumer, { collection, limit: 100 })).map(({ id }) => id), ["z-live-draft"]);
    const strangerDraft = await runtime.getRecord(stranger, collection, "b-stranger-draft");
    assert.equal(strangerDraft.ownerActorId, stranger.actorId);
  });
}
