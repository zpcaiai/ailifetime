import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { Pool } from "pg";
import {
  DomainError,
  IdentitySessionAuthority,
  PostgresLifeTimeMachineRuntime,
} from "../dist/index.js";

const connectionString = process.env.LTM_TEST_POSTGRES_URL;

test("B06 PostgreSQL guest upgrade transfers all visible draft pages with ownership intact", {
  skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false,
}, async (context) => {
  const tenantId = `tenant-b06-paged-${randomUUID()}`;
  const runtime = await PostgresLifeTimeMachineRuntime.connect({
    connectionString,
    applicationName: "ltm-b06-paged-guest-upgrade",
    allowLegacyConsentPolicy: true,
  });
  context.after(() => runtime.close());
  const authority = new IdentitySessionAuthority(runtime);
  const guest = await authority.createAnonymousGuestSession({
    tenantId, deviceId: "pg-guest-device", idempotencyKey: "pg-b06-init",
  });
  const readActor = (accessToken, requestId) => authority.verifyAccessToken({
    tenantId, accessToken, purpose: "age_transformation", surface: "consumer_ui", requestId,
  });
  const guestActor = await readActor(guest.accessToken, "pg-b06-drafts");
  const other = { tenantId, actorId: "other-guest-owner", roles: ["consumer"], purpose: "age_transformation", requestId: "pg-b06-other" };
  const ids = Array.from({ length: 101 }, (_, index) => `z-guest-${String(index).padStart(3, "0")}`);
  for (const [actor, draftIds] of [[other, ["a-other-draft"]], [guestActor, ids]]) {
    for (const id of draftIds) {
      await runtime.createRecord(actor, {
        collection: "timeline.drafts", id, data: { title: id },
        processingPurpose: "age_transformation", idempotencyKey: `create:${id}`,
      });
    }
  }
  const upgraded = await authority.upgradeAnonymousGuestToConsumer({
    tenantId,
    guestAccessToken: guest.accessToken,
    targetConsumerActorId: "pg-upgraded-owner",
    password: "PgConsumerPassword!2026",
    draftCollections: ["timeline.drafts"],
    idempotencyKey: "pg-b06-upgrade",
  });
  assert.deepEqual(upgraded.migratedRecordIds, ids);
  const consumer = await readActor(upgraded.accessToken, "pg-b06-verify");
  const transferred = await runtime.listRecords(consumer, { collection: "timeline.drafts", limit: 200 });
  assert.deepEqual(transferred.map(({ id }) => id), ids);
  assert.ok(transferred.every((row) => row.ownerActorId === consumer.actorId && row.tenantId === tenantId));
  assert.equal((await runtime.getRecord(other, "timeline.drafts", "a-other-draft")).ownerActorId, other.actorId);
});

test(
  "B03-R03/R04/R05 enforces dual application + PostgreSQL 17 FORCE RLS tenant_id/owner_id isolation and durable session rotation/revocation",
  {
    skip: connectionString === undefined ? "set LTM_TEST_POSTGRES_URL to a migrated disposable database" : false,
  },
  async () => {
    assert.ok(connectionString);
    const tenantA = `tenant-b03-a-${randomUUID()}`;
    const tenantB = `tenant-b03-b-${randomUUID()}`;
    const runtime = await PostgresLifeTimeMachineRuntime.connect({
      connectionString,
      applicationName: "ltm-b03-rls-penetration-test",
      allowLegacyConsentPolicy: true,
    });
    const pool = new Pool({
      connectionString,
      max: 2,
      application_name: "ltm-b03-raw-rls-probe",
    });

    try {
      const consumerA1 = {
        actorId: "consumer-a1",
        tenantId: tenantA,
        roles: ["consumer"],
        purpose: "age_transformation",
        requestId: "req-pg-a1",
      };
      const consumerA2 = {
        actorId: "consumer-a2",
        tenantId: tenantA,
        roles: ["consumer"],
        purpose: "age_transformation",
        requestId: "req-pg-a2",
      };
      const adminB = {
        actorId: "admin-b1",
        tenantId: tenantB,
        roles: ["platform_admin"],
        purpose: "age_transformation",
        requestId: "req-pg-b1",
        stepUp: true,
      };

      const recordId = `work-secret-${randomUUID()}`;
      const created = await runtime.createRecord(consumerA1, {
        collection: "timeline.works",
        id: recordId,
        data: { title: "Private Family Timeline", aiIllustrativeLabel: true },
        processingPurpose: "age_transformation",
        idempotencyKey: `create-${recordId}`,
      });
      assert.equal(created.value.ownerActorId, "consumer-a1");

      // 1. Same-tenant horizontal privilege escalation (owner_id isolation) blocked
      await assert.rejects(
        () => runtime.getRecord(consumerA2, "timeline.works", recordId),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
      await assert.rejects(
        () =>
          runtime.updateRecord(consumerA2, {
            collection: "timeline.works",
            id: recordId,
            expectedVersion: 1,
            data: { title: "Horizontal Tamper" },
            idempotencyKey: `idor-update-${recordId}`,
          }),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );
      await assert.rejects(
        () =>
          runtime.deleteRecord(consumerA2, {
            collection: "timeline.works",
            id: recordId,
            expectedVersion: 1,
            idempotencyKey: `idor-delete-${recordId}`,
          }),
        (err) => err instanceof DomainError && err.code === "AUTH_FORBIDDEN",
      );

      // 2. Cross-tenant application-layer access blocked even for platform_admin of tenantB
      await assert.rejects(
        () => runtime.getRecord(adminB, "timeline.works", recordId),
        (err) => err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND",
      );
      const listB = await runtime.listRecords(adminB, { collection: "timeline.works", limit: 50 });
      assert.equal(listB.length, 0);

      // 3. Direct SQL penetration attempt under PostgreSQL 17 FORCE ROW LEVEL SECURITY
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query("SET LOCAL row_security = on");
        await client.query("SELECT set_config('app.tenant_id', $1, true)", [tenantB]);

        const crossRead = await client.query("SELECT id FROM ltm.records WHERE id = $1", [recordId]);
        assert.equal(crossRead.rowCount, 0);

        const crossUpdate = await client.query(
          "UPDATE ltm.records SET data = '{\"tampered\":true}'::jsonb WHERE id = $1",
          [recordId],
        );
        assert.equal(crossUpdate.rowCount, 0);

        const crossDelete = await client.query("DELETE FROM ltm.records WHERE id = $1", [recordId]);
        assert.equal(crossDelete.rowCount, 0);

        await assert.rejects(
          () =>
            client.query(
              `INSERT INTO ltm.records (
                 tenant_id, collection, id, processing_purpose, owner_actor_id,
                 participant_ids, contains_minor, data, version, created_at, updated_at, deleted_at
               ) VALUES ($1, 'timeline.works', $2, 'age_transformation', 'attacker', ARRAY[]::text[], false, '{}'::jsonb, 1, now(), now(), NULL)`,
              [tenantA, `forged-${randomUUID()}`],
            ),
          (err) => typeof err === "object" && err !== null && err.code === "42501",
        );
        await client.query("ROLLBACK");
      } finally {
        client.release();
      }

      // Verify tenantA record remained untampered
      const intact = await runtime.getRecord(consumerA1, "timeline.works", recordId);
      assert.equal(intact.version, 1);
      assert.equal(intact.data.title, "Private Family Timeline");

      // 4. Durable IdentitySessionAuthority on live PostgreSQL 17 RLS
      const authority = new IdentitySessionAuthority(runtime);
      const guest = await authority.createAnonymousGuestSession({
        tenantId: tenantA,
        deviceId: "pg-device-1",
        idempotencyKey: "pg-guest-1",
      });
      const upgraded = await authority.upgradeAnonymousGuestToConsumer({
        tenantId: tenantA,
        guestAccessToken: guest.accessToken,
        targetConsumerActorId: "pg-consumer-upgraded",
        password: "PgUpgradedPassword!2026",
        idempotencyKey: "pg-upgrade-1",
      });
      assert.equal(upgraded.identityKind, "consumer");

      // Cross-tenant token verification fails closed under RLS
      await assert.rejects(
        () =>
          authority.verifyAccessToken({
            tenantId: tenantB,
            accessToken: upgraded.accessToken,
            purpose: "age_transformation",
            requestId: "req-cross-tenant-token",
          }),
        (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
      );

      // Refresh rotation + revoked token replay rejection on PostgreSQL 17
      const rotated = await authority.refreshSession({
        tenantId: tenantA,
        refreshToken: upgraded.refreshToken,
        idempotencyKey: "pg-refresh-1",
      });
      await authority.revokeSessionToken({
        tenantId: tenantA,
        token: rotated.accessToken,
        reason: "security_signout",
        idempotencyKey: "pg-revoke-1",
      });
      await assert.rejects(
        () =>
          authority.verifyAccessToken({
            tenantId: tenantA,
            accessToken: rotated.accessToken,
            purpose: "age_transformation",
            requestId: "req-revoked-pg-replay",
          }),
        (err) => err instanceof DomainError && err.code === "AUTH_UNAUTHENTICATED",
      );

      const auditCheck = await runtime.verifyAuditChain({
        actorId: "pg-auditor",
        tenantId: tenantA,
        roles: ["auditor"],
        purpose: "security_audit",
        requestId: "req-pg-audit",
      });
      assert.equal(auditCheck.valid, true);
    } finally {
      await runtime.close();
      await pool.end();
    }
  },
);
