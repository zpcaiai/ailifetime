import assert from "node:assert/strict";
import test from "node:test";

import {
  B53DomainError,
  assertB53ObjectNamingSafe,
  buildB53RouteManifest,
  filterB53SearchResults,
  resolveB53DeepLink,
} from "../dist/b53-ia-content-model-engine.js";

test("B53 route manifest covers 7 portals and blocks predictive object names", () => {
  const manifest = buildB53RouteManifest();
  assert.equal(manifest.portals.length, 7);
  assert.equal(manifest.coreObjects.length, 10);
  assert.throws(
    () => assertB53ObjectNamingSafe("Life Forecast Result"),
    (err) => err instanceof B53DomainError && err.code === "B53_PREDICTIVE_NAMING_FORBIDDEN",
  );
  assertB53ObjectNamingSafe("Illustrative Age Frame");
});

test("B53 server-side search filters revoked shares, cross-tenant items, and deleted records", () => {
  const results = filterB53SearchResults(
    [
      { id: "1", tenantId: "t1", familyId: "f1", title: "Visible", objectType: "artwork", consentStatus: "active", shareRevoked: false, childSafe: true, state: "draft" },
      { id: "2", tenantId: "t1", familyId: "f1", title: "Revoked", objectType: "artwork", consentStatus: "active", shareRevoked: true, childSafe: true, state: "draft" },
      { id: "3", tenantId: "t2", familyId: "f9", title: "OtherTenant", objectType: "artwork", consentStatus: "active", shareRevoked: false, childSafe: true, state: "draft" },
      { id: "4", tenantId: "t1", familyId: "f1", title: "Deleted", objectType: "artwork", consentStatus: "active", shareRevoked: false, childSafe: true, state: "deleted" },
      { id: "5", tenantId: "t1", familyId: "f1", title: "AdultOnly", objectType: "artwork", consentStatus: "active", shareRevoked: false, childSafe: false, state: "draft" },
    ],
    { actorId: "u1", tenantId: "t1", familyId: "f1", role: "guardian", isMinorView: true },
  );
  assert.deepEqual(results.map((r) => r.id), ["1"]);
});

test("B53 resolves legacy deep links and blocks wrong-family target access", () => {
  const ok = resolveB53DeepLink({
    path: "/families",
    actor: { actorId: "u1", tenantId: "t1", familyId: "f1", role: "guardian", isMinorView: false },
    targetTenantId: "t1",
    targetFamilyId: "f1",
  });
  assert.equal(ok.canonicalPath, "/family/space");
  assert.equal(ok.migratedFromLegacy, true);

  assert.throws(
    () =>
      resolveB53DeepLink({
        path: "/families",
        actor: { actorId: "u1", tenantId: "t1", familyId: "f1", role: "guardian", isMinorView: false },
        targetTenantId: "t1",
        targetFamilyId: "f2",
      }),
    (err) => err instanceof B53DomainError && err.code === "B53_DEEP_LINK_SCOPE_MISMATCH",
  );
});
