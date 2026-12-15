import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { IdentitySessionAuthority, LifeTimeMachineRuntime, PostgresLifeTimeMachineRuntime } from "@ltm/core";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const postgresUrl = process.env.LTM_TEST_POSTGRES_URL;
const password = "GuestUpgradeFixture!2026";
const upgradePath = "/v1/auth/guest/upgrade";
const staticToken = "ordinary-consumer-api-test-token";

async function startServer(context, runtime, tenantId, binding) {
  const server = createApiServer({
    runtime, staticDirectory: null, appEnvironment: "test", capabilityRegistry: createCapabilityRegistry(),
    authenticator: new StaticTokenAuthenticator([{
      token: staticToken, actorId: "standard-consumer", tenantId, roles: ["consumer"], allowedPurposes: ["age_transformation"],
    }]),
    ...binding,
  });
  context.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${server.address().port}`;
}

const upgrade = (base, token, body = { password }, headers = {}) => fetch(base + upgradePath, {
  method: "POST",
  headers: {
    authorization: `Bearer ${token}`, "content-type": "application/json", "idempotency-key": "guest-upgrade-http",
    ...headers,
  },
  body: JSON.stringify(body),
});
const session = (base, token, purpose = "age_transformation") => fetch(base + "/v1/session", {
  headers: { authorization: `Bearer ${token}`, "x-purpose": purpose, "x-ltm-surface": "consumer-ui" },
});

for (const backend of ["sqlite", "postgres"]) {
  test(`B06 ${backend} consumer API upgrades a bound guest and verifies the issued session`, {
    skip: backend === "postgres" && !postgresUrl ? "requires a migrated disposable PostgreSQL runtime" : false,
  }, async context => {
    const tenantId = `guest-http-${randomUUID()}`;
    const folder = backend === "sqlite" ? mkdtempSync(join(tmpdir(), "ltm-guest-http-")) : undefined;
    const runtime = folder
      ? new LifeTimeMachineRuntime({ databasePath: join(folder, "runtime.sqlite") })
      : await PostgresLifeTimeMachineRuntime.connect({ connectionString: postgresUrl, applicationName: "ltm-guest-http" });
    try {
      const authority = new IdentitySessionAuthority(runtime);
      const guest = await authority.createAnonymousGuestSession({ tenantId, deviceId: "browser-device", idempotencyKey: "open-http-guest" });
      const foreign = await authority.createAnonymousGuestSession({
        tenantId: `${tenantId}-foreign`, deviceId: "browser-device", idempotencyKey: "open-http-foreign",
      });
      const guestActor = await authority.verifyAccessToken({
        tenantId, accessToken: guest.accessToken, purpose: "age_transformation", requestId: "guest-http-fixture",
      });
      for (const collection of ["timeline.drafts", "timeline.unrelated"]) {
        await runtime.createRecord(guestActor, {
          collection, id: "owned-draft", processingPurpose: "age_transformation", data: { title: collection },
          idempotencyKey: `create:${collection}`,
        });
      }

      const base = await startServer(context, runtime, tenantId, { consumerGuestTenantId: tenantId });
      const disabled = await startServer(context, runtime, tenantId, {});
      assert.equal((await upgrade(disabled, guest.accessToken)).status, 503);
      assert.equal((await upgrade(base, foreign.accessToken)).status, 401);
      assert.equal((await upgrade(base, staticToken)).status, 401);
      const invalidBody = await upgrade(base, guest.accessToken, { password, ownerActorId: "other" });
      assert.equal(invalidBody.status, 422);
      assert.equal((await invalidBody.json()).error.code, "VALIDATION_FAILED");
      assert.equal((await upgrade(base, guest.accessToken, undefined, { "x-tenant-id": tenantId })).status, 403);

      const response = await upgrade(base, guest.accessToken);
      assert.equal(response.status, 200);
      assert.equal(response.headers.get("cache-control"), "no-store");
      const upgraded = await response.json();
      assert.deepEqual(upgraded.migratedRecordIds, ["owned-draft"]);
      assert.equal(upgraded.session.tenantId, tenantId);
      assert.match(upgraded.session.actorId, /^consumer-[a-f0-9]{24}$/);
      assert.equal(upgraded.session.refreshToken, undefined);

      const verified = await session(base, upgraded.session.accessToken);
      assert.equal(verified.status, 200);
      assert.equal((await verified.json()).session.actorId, upgraded.session.actorId);
      assert.equal((await session(base, upgraded.session.accessToken, "identity_security")).status, 403);
      assert.equal((await session(base, guest.accessToken)).status, 401);
      assert.equal((await session(base, staticToken)).status, 200);

      const consumer = await authority.verifyAccessToken({
        tenantId, accessToken: upgraded.session.accessToken, purpose: "age_transformation", requestId: "verify-guest-http-transfer",
      });
      const draft = await runtime.getRecord(consumer, "timeline.drafts", "owned-draft");
      assert.equal(draft.ownerActorId, upgraded.session.actorId);
      assert.equal((await runtime.getRecord(guestActor, "timeline.unrelated", "owned-draft")).ownerActorId, guest.actorId);
    } finally {
      await runtime.close();
      if (folder) rmSync(folder, { recursive: true, force: true });
    }
  });
}
