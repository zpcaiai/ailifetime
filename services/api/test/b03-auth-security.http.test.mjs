import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { LifeTimeMachineRuntime } from "@ltm/core";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const TOKENS = {
  consumerA: "b03-http-consumer-a-token-0001",
  consumerB: "b03-http-consumer-b-token-0002",
  tenant2Consumer: "b03-http-tenant2-token-000003",
  partnerEast: "b03-http-partner-east-token-04",
  serviceWorker: "b03-http-service-worker-tok-05",
};

async function withApiFixture(run) {
  const dir = mkdtempSync(join(tmpdir(), "ltm-api-b03-"));
  const runtime = new LifeTimeMachineRuntime({
    databasePath: join(dir, "api-b03.sqlite"),
    allowLegacyConsentPolicy: true,
  });
  const authenticator = new StaticTokenAuthenticator([
    {
      token: TOKENS.consumerA,
      actorId: "consumer-a",
      tenantId: "tenant-1",
      roles: ["consumer"],
      allowedPurposes: ["age_transformation", "product_operation"],
    },
    {
      token: TOKENS.consumerB,
      actorId: "consumer-b",
      tenantId: "tenant-1",
      roles: ["consumer"],
      allowedPurposes: ["age_transformation", "product_operation"],
    },
    {
      token: TOKENS.tenant2Consumer,
      actorId: "consumer-a",
      tenantId: "tenant-2",
      roles: ["consumer"],
      allowedPurposes: ["age_transformation", "product_operation"],
    },
    {
      token: TOKENS.partnerEast,
      actorId: "partner-staff-east",
      tenantId: "tenant-1",
      roles: ["partner_employee"],
      partnerId: "partner-east",
      allowedPurposes: ["product_operation"],
    },
    {
      token: TOKENS.serviceWorker,
      actorId: "svc-worker-1",
      tenantId: "tenant-1",
      roles: ["service_account"],
      identityKind: "service_account",
      permissions: ["evidence:register", "external-event:apply"],
      allowedPurposes: ["product_operation"],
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
    await run({ baseUrl, runtime });
  } finally {
    await new Promise((resolve) => server.close(resolve));
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B03 HTTP gateway blocks forged partner/tenant/role headers, horizontal IDOR, cross-tenant reads, service-account consumer UI login, and revoked bearer token replay", async () => {
  await withApiFixture(async ({ baseUrl }) => {
    // 1. Negative Case: Forged partner, tenant, role, and impersonation headers rejected (403 AUTH_FORBIDDEN)
    for (const forgedHeader of [
      "x-partner-id",
      "x-partner-tenant-id",
      "x-partner-role",
      "x-org-id",
      "x-impersonate-actor-id",
      "x-step-up-verified",
      "x-tenant-id",
      "x-role",
    ]) {
      const response = await fetch(`${baseUrl}/v1/session`, {
        headers: {
          authorization: `Bearer ${TOKENS.partnerEast}`,
          "x-purpose": "product_operation",
          [forgedHeader]: "forged-escalation-target",
        },
      });
      assert.equal(response.status, 403, `expected 403 for forged header ${forgedHeader}`);
      const body = await response.json();
      assert.equal(body.error.code, "AUTH_FORBIDDEN");
    }

    // 2. Service account forbidden from consumer UI surface, while allowed on machine preflight
    const svcUiAttempt = await fetch(`${baseUrl}/v1/session`, {
      headers: {
        authorization: `Bearer ${TOKENS.serviceWorker}`,
        "x-purpose": "product_operation",
        "x-ltm-surface": "consumer-ui",
      },
    });
    assert.equal(svcUiAttempt.status, 403);
    assert.equal((await svcUiAttempt.json()).error.code, "AUTH_FORBIDDEN");

    const svcVisibleUiAttempt = await fetch(`${baseUrl}/v1/capabilities/visible`, {
      headers: {
        authorization: `Bearer ${TOKENS.serviceWorker}`,
        "x-purpose": "product_operation",
        "x-ltm-surface": "consumer-ui",
      },
    });
    assert.equal(svcVisibleUiAttempt.status, 403);

    const svcPreflight = await fetch(`${baseUrl}/v1/integrations/evidence-sink/preflight`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.serviceWorker}`,
        "x-purpose": "product_operation",
        "content-type": "application/json",
      },
      body: "{}",
    });
    assert.equal(svcPreflight.status, 200);

    // 3. Negative Case: Horizontal privilege escalation (IDOR) & cross-tenant isolation via /v1/commands & /v1/queries
    const createRes = await fetch(`${baseUrl}/v1/commands`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.consumerA}`,
        "x-purpose": "age_transformation",
        "idempotency-key": "b03-cmd-create-1",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        command: "record.create",
        input: {
          collection: "timeline.private-notes",
          id: "note-owner-a",
          processingPurpose: "age_transformation",
          data: { note: "Illustrative 0-100 family keepsake" },
        },
      }),
    });
    assert.equal(createRes.status, 200);

    const horizontalRead = await fetch(`${baseUrl}/v1/queries`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.consumerB}`,
        "x-purpose": "age_transformation",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        query: "record.get",
        input: {
          collection: "timeline.private-notes",
          id: "note-owner-a",
        },
      }),
    });
    assert.equal(horizontalRead.status, 403);
    assert.equal((await horizontalRead.json()).error.code, "AUTH_FORBIDDEN");

    const crossTenantRead = await fetch(`${baseUrl}/v1/queries`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.tenant2Consumer}`,
        "x-purpose": "age_transformation",
        "content-type": "application/json",
      },
      body: JSON.stringify({
        query: "record.get",
        input: {
          collection: "timeline.private-notes",
          id: "note-owner-a",
        },
      }),
    });
    assert.equal(crossTenantRead.status, 404);
    assert.equal((await crossTenantRead.json()).error.code, "RESOURCE_NOT_FOUND");

    // 4. Negative Case: Revoked bearer token replay immediately rejected (401 AUTH_UNAUTHENTICATED)
    const beforeLogout = await fetch(`${baseUrl}/v1/session`, {
      headers: {
        authorization: `Bearer ${TOKENS.consumerA}`,
        "x-purpose": "product_operation",
        "x-ltm-surface": "consumer-ui",
      },
    });
    assert.equal(beforeLogout.status, 200);

    const logoutRes = await fetch(`${baseUrl}/v1/auth/session/logout`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${TOKENS.consumerA}`,
        "x-purpose": "product_operation",
        "idempotency-key": "b03-logout-consumer-a",
        "content-type": "application/json",
      },
      body: "{}",
    });
    assert.equal(logoutRes.status, 200);
    assert.equal((await logoutRes.json()).revoked, true);

    const replayAfterRevoke = await fetch(`${baseUrl}/v1/session`, {
      headers: {
        authorization: `Bearer ${TOKENS.consumerA}`,
        "x-purpose": "product_operation",
      },
    });
    assert.equal(replayAfterRevoke.status, 401);
    assert.equal((await replayAfterRevoke.json()).error.code, "AUTH_UNAUTHENTICATED");
  });
});
