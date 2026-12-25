import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { DomainError, IdentitySessionAuthority, LifeTimeMachineRuntime, PostgresLifeTimeMachineRuntime } from "../dist/index.js";

const postgresUrl = process.env.LTM_TEST_POSTGRES_URL;
const password = "FixtureConsumerPassword!2026";
const collection = "timeline.drafts";

async function identityFixture(context, backend) {
  const tenantId = `identity-retry-${randomUUID()}`;
  let runtime;
  if (backend === "postgres") {
    assert.ok(postgresUrl);
    runtime = await PostgresLifeTimeMachineRuntime.connect({
      connectionString: postgresUrl,
      applicationName: "ltm-identity-retry",
    });
    context.after(() => runtime.close());
  } else {
    const directory = mkdtempSync(join(tmpdir(), "ltm-identity-retry-"));
    runtime = new LifeTimeMachineRuntime({ databasePath: join(directory, "identity.sqlite") });
    context.after(async () => {
      await runtime.close();
      rmSync(directory, { recursive: true, force: true });
    });
  }
  return { tenantId, runtime, authority: new IdentitySessionAuthority(runtime) };
}

function domainError(code) {
  return (error) => error instanceof DomainError && error.code === code;
}

for (const backend of ["sqlite", "postgres"]) {
  const options = {
    skip: backend === "postgres" && postgresUrl === undefined ? "requires a migrated disposable PostgreSQL runtime" : false,
  };

  test(`B06 ${backend} replays password registration without accepting changed input`, options, async (context) => {
    const { authority, tenantId } = await identityFixture(context, backend);
    const request = {
      tenantId,
      actorId: "consumer-registration-retry",
      identityKind: "consumer",
      roles: ["consumer"],
      allowedPurposes: ["age_transformation"],
      password,
      idempotencyKey: "register-consumer-retry",
    };
    const first = await authority.registerPrincipal(request);
    assert.deepEqual(await authority.registerPrincipal(request), first);
    await assert.rejects(
      authority.registerPrincipal({ ...request, password: "DifferentFixturePassword!2026" }),
      domainError("IDEMPOTENCY_CONFLICT"),
    );
    await assert.rejects(
      authority.registerPrincipal({ ...request, allowedPurposes: ["*"] }),
      domainError("IDEMPOTENCY_CONFLICT"),
    );
    await assert.rejects(
      authority.registerPrincipal({ ...request, idempotencyKey: "different-registration" }),
      domainError("VERSION_CONFLICT"),
    );
    const login = await authority.loginWithPassword({
      tenantId, actorId: request.actorId, password, deviceId: "fixture-device",
      surface: "consumer_ui", idempotencyKey: "login-registered-consumer",
    });
    assert.equal(login.actorId, request.actorId);

    const concurrent = { ...request, actorId: "concurrent-registration", idempotencyKey: "register-concurrently" };
    const results = await Promise.all([authority.registerPrincipal(concurrent), authority.registerPrincipal(concurrent)]);
    assert.deepEqual(results, Array(2).fill({ tenantId, actorId: concurrent.actorId, identityKind: "consumer" }));
  });

  test(`B06 ${backend} can retry guest upgrade after a concurrent draft edit`, options, async (context) => {
    const { runtime, authority, tenantId } = await identityFixture(context, backend);
    const guest = await authority.createAnonymousGuestSession({
      tenantId, deviceId: "fixture-guest-device", idempotencyKey: "open-guest",
    });
    const guestActor = await authority.verifyAccessToken({
      tenantId, accessToken: guest.accessToken, purpose: "age_transformation", requestId: "load-guest-draft",
    });
    const draft = (await runtime.createRecord(guestActor, {
      collection, id: "retry-draft", data: { title: "initial" }, processingPurpose: "age_transformation",
      idempotencyKey: "create-retry-draft",
    })).value;
    const updateRecord = runtime.updateRecord.bind(runtime);
    runtime.updateRecord = async (actor, mutation) => {
      if (mutation.collection === collection && mutation.id === draft.id) {
        runtime.updateRecord = updateRecord;
        await updateRecord(guestActor, {
          collection, id: draft.id, expectedVersion: draft.version, data: { title: "concurrent edit" },
          idempotencyKey: "edit-before-upgrade",
        });
      }
      return updateRecord(actor, mutation);
    };
    const request = {
      tenantId, guestAccessToken: guest.accessToken, targetConsumerActorId: "consumer-upgrade-retry",
      password, draftCollections: [collection], idempotencyKey: "retry-guest-upgrade",
    };
    await assert.rejects(authority.upgradeAnonymousGuestToConsumer(request), domainError("VERSION_CONFLICT"));
    const afterConflict = await runtime.getRecord(guestActor, collection, draft.id);
    assert.equal(afterConflict.ownerActorId, guest.actorId);
    assert.equal(afterConflict.data.title, "concurrent edit");

    const upgraded = await authority.upgradeAnonymousGuestToConsumer(request);
    assert.deepEqual(upgraded.migratedRecordIds, [draft.id]);
    const consumer = await authority.verifyAccessToken({
      tenantId, accessToken: upgraded.accessToken, purpose: "age_transformation", requestId: "read-after-upgrade",
    });
    const migrated = await runtime.getRecord(consumer, collection, draft.id);
    assert.equal(migrated.ownerActorId, request.targetConsumerActorId);
    assert.equal(migrated.data.title, "concurrent edit");
  });

  test(`B06 ${backend} resumes after one draft has already moved`, options, async (context) => {
    const { runtime, authority, tenantId } = await identityFixture(context, backend);
    const guest = await authority.createAnonymousGuestSession({
      tenantId, deviceId: "partial-device", idempotencyKey: "open-partial-guest",
    });
    const guestActor = await authority.verifyAccessToken({
      tenantId, accessToken: guest.accessToken, purpose: "age_transformation", requestId: "load-partial-drafts",
    });
    for (const id of ["a-transferred", "b-concurrent-edit"]) {
      await runtime.createRecord(guestActor, {
        collection, id, data: { title: id }, processingPurpose: "age_transformation",
        idempotencyKey: `create-partial:${id}`,
      });
    }
    const updateRecord = runtime.updateRecord.bind(runtime);
    runtime.updateRecord = async (actor, mutation) => {
      if (mutation.collection === collection && mutation.id === "b-concurrent-edit") {
        runtime.updateRecord = updateRecord;
        await updateRecord(guestActor, {
          collection, id: mutation.id, expectedVersion: mutation.expectedVersion, data: { title: "edited during transfer" },
          idempotencyKey: "edit-second-draft",
        });
      }
      return updateRecord(actor, mutation);
    };
    const request = {
      tenantId, guestAccessToken: guest.accessToken, targetConsumerActorId: "consumer-partial-transfer",
      password, draftCollections: [collection], idempotencyKey: "resume-partial-upgrade",
    };
    await assert.rejects(authority.upgradeAnonymousGuestToConsumer(request), domainError("VERSION_CONFLICT"));
    const login = await authority.loginWithPassword({
      tenantId, actorId: request.targetConsumerActorId, password, deviceId: "partial-device",
      surface: "consumer_ui", idempotencyKey: "inspect-first-transfer",
    });
    const consumer = await authority.verifyAccessToken({
      tenantId, accessToken: login.accessToken, purpose: "age_transformation", requestId: "read-first-transfer",
    });
    const first = await runtime.getRecord(consumer, collection, "a-transferred");
    assert.equal(first.ownerActorId, request.targetConsumerActorId);
    assert.equal((await runtime.getRecord(guestActor, collection, "b-concurrent-edit")).data.title, "edited during transfer");
    for (const change of [
      { targetConsumerActorId: "wrong-partial-target" },
      { idempotencyKey: "wrong-partial-key" },
      { draftCollections: [] },
      { password: "DifferentFixturePassword!2026" },
    ]) {
      await assert.rejects(authority.upgradeAnonymousGuestToConsumer({ ...request, ...change }), domainError("IDEMPOTENCY_CONFLICT"));
    }

    await runtime.createRecord(guestActor, {
      collection, id: "c-new-draft", data: { title: "created during recovery" }, processingPurpose: "age_transformation",
      idempotencyKey: "create-during-partial-recovery",
    });
    const resumed = await new IdentitySessionAuthority(runtime).upgradeAnonymousGuestToConsumer(request);
    assert.deepEqual(resumed.migratedRecordIds, ["a-transferred", "b-concurrent-edit", "c-new-draft"]);
    assert.equal((await runtime.getRecord(consumer, collection, "a-transferred")).version, first.version);
    assert.equal((await runtime.getRecord(consumer, collection, "b-concurrent-edit")).data.title, "edited during transfer");
    assert.equal((await runtime.getRecord(consumer, collection, "c-new-draft")).data.title, "created during recovery");
  });

  test(`B06 ${backend} completes guest session and upgrade with 200-character idempotency keys`, options, async (context) => {
    const { authority, tenantId } = await identityFixture(context, backend);
    const guest = await authority.createAnonymousGuestSession({
      tenantId, deviceId: "fixture-guest-device", idempotencyKey: "g".repeat(200),
    });
    const upgraded = await authority.upgradeAnonymousGuestToConsumer({
      tenantId, guestAccessToken: guest.accessToken, targetConsumerActorId: "consumer-long-key",
      password, idempotencyKey: "u".repeat(200),
    });
    const consumer = await authority.verifyAccessToken({
      tenantId, accessToken: upgraded.accessToken, purpose: "age_transformation", requestId: "long-key-consumer",
    });
    assert.equal(consumer.actorId, "consumer-long-key");
    await assert.rejects(authority.verifyAccessToken({
      tenantId, accessToken: guest.accessToken, purpose: "age_transformation", requestId: "long-key-guest-retired",
    }), domainError("AUTH_UNAUTHENTICATED"));
  });

  test(`B06 ${backend} migrates 128-character draft IDs with a long derived key`, options, async (context) => {
    const { runtime, authority, tenantId } = await identityFixture(context, backend);
    const guest = await authority.createAnonymousGuestSession({
      tenantId, deviceId: "fixture-guest-device", idempotencyKey: "open-guest",
    });
    const guestActor = await authority.verifyAccessToken({
      tenantId, accessToken: guest.accessToken, purpose: "age_transformation", requestId: "long-id-guest",
    });
    const ids = ["a".repeat(128), "b".repeat(128)];
    for (const id of ids) {
      await runtime.createRecord(guestActor, {
        collection, id, data: { title: id[0] }, processingPurpose: "age_transformation", idempotencyKey: `long-draft:${id}`,
      });
    }
    const upgraded = await authority.upgradeAnonymousGuestToConsumer({
      tenantId, guestAccessToken: guest.accessToken, targetConsumerActorId: "consumer-long-draft",
      password, draftCollections: [collection], idempotencyKey: "u".repeat(64),
    });
    assert.deepEqual(upgraded.migratedRecordIds, ids);
    const consumer = await authority.verifyAccessToken({
      tenantId, accessToken: upgraded.accessToken, purpose: "age_transformation", requestId: "long-id-consumer",
    });
    for (const id of ids) {
      const migrated = await runtime.getRecord(consumer, collection, id);
      assert.equal(migrated.ownerActorId, consumer.actorId);
      assert.equal(migrated.data.title, id[0]);
    }
  });

  test(`B06 ${backend} device logout reaches a session beyond the first page`, options, async (context) => {
    const { runtime, authority, tenantId } = await identityFixture(context, backend);
    const sessions = [];
    for (let index = 0; index <= 200; index += 1) {
      sessions.push(await authority.createAnonymousGuestSession({
        tenantId, deviceId: `fixture-device-${index}`, idempotencyKey: `open-guest-${index}`,
      }));
    }
    const firstPage = await runtime.listRecords({
      tenantId, actorId: "system:fixture-inventory", identityKind: "service_account",
      roles: ["service_account"], permissions: ["record:read"], purpose: "identity_security", requestId: "find-last-family",
    }, { collection: "identity.session-families", limit: 200 });
    assert.equal(firstPage.length, 200);
    const firstPageIds = new Set(firstPage.map(({ id }) => id));
    const target = sessions.find(({ familyId }) => !firstPageIds.has(familyId));
    const unrelated = sessions.find(({ familyId }) => firstPageIds.has(familyId));
    assert.ok(target && unrelated);

    const revoked = await authority.revokeDevice({
      tenantId, actorId: target.actorId, deviceId: target.deviceId, reason: "fixture device logout",
      idempotencyKey: "l".repeat(200),
    });
    assert.deepEqual(revoked.revokedFamilyIds, [target.familyId]);
    await assert.rejects(authority.verifyAccessToken({
      tenantId, accessToken: target.accessToken, purpose: "age_transformation", requestId: "logged-out-device",
    }), domainError("AUTH_UNAUTHENTICATED"));
    const active = await authority.verifyAccessToken({
      tenantId, accessToken: unrelated.accessToken, purpose: "age_transformation", requestId: "unrelated-device",
    });
    assert.equal(active.actorId, unrelated.actorId);
  });
}
