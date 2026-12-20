import assert from "node:assert/strict";
import test from "node:test";
import {
  InMemoryPartnerSettlementRepository,
  PartnerTenantService,
  sha256,
} from "./index.js";

const NOW_ISO = "2026-08-30T10:00:00.000Z";
const clock = () => new Date(NOW_ISO);

function basePolicy(tenantId: string, version = 1) {
  return {
    tenantId,
    version,
    regions: ["CN", "SG"],
    products: ["timeline_4k", "memorial_book"],
    retentionDays: 30,
    brands: ["Studio-Alpha"],
    models: ["seedream-illustrative-v2"],
    budgetMinor: 500_000,
    sharingAllowed: true,
    exportAllowed: true,
    humanReviewRequired: true,
    participantConsentRequired: true as const,
    childSafetyRequired: true as const,
    aiLabelRequired: true as const,
  };
}

test("B31-R01 & Negative Case `门店被转移到另一伙伴`: enforces 7-level hierarchy, progressive dataDomain restriction, and blocks cross-partner store transfer", () => {
  const svc = new PartnerTenantService(clock);
  svc.addNode({
    id: "partner-a",
    tenantId: "tenant-partner-a",
    kind: "partner",
    roles: ["partner_admin"],
    dataDomains: ["orders", "captures", "kiosk"],
    active: true,
  });
  svc.addNode({
    id: "brand-a1",
    tenantId: "tenant-partner-a",
    kind: "brand",
    parentId: "partner-a",
    roles: ["brand_manager"],
    dataDomains: ["orders", "captures", "kiosk"],
    active: true,
  });
  svc.addNode({
    id: "brand-a2",
    tenantId: "tenant-partner-a",
    kind: "brand",
    parentId: "partner-a",
    roles: ["brand_manager"],
    dataDomains: ["orders", "captures", "kiosk"],
    active: true,
  });
  svc.addNode({
    id: "store-a1",
    tenantId: "tenant-partner-a",
    kind: "store",
    parentId: "brand-a1",
    roles: ["studio_operator"],
    dataDomains: ["orders", "captures", "kiosk"],
    active: true,
  });
  svc.addNode({
    id: "team-a1",
    tenantId: "tenant-partner-a",
    kind: "team",
    parentId: "store-a1",
    roles: ["photographer_lead"],
    dataDomains: ["captures"],
    active: true,
  });
  svc.addNode({
    id: "emp-a1",
    tenantId: "tenant-partner-a",
    kind: "employee",
    parentId: "team-a1",
    roles: ["partner_employee"],
    dataDomains: ["captures"],
    active: true,
  });
  svc.addNode({
    id: "svc-a1",
    tenantId: "tenant-partner-a",
    kind: "service_account",
    parentId: "store-a1",
    roles: ["service_account"],
    dataDomains: ["orders"],
    active: true,
  });
  svc.addNode({
    id: "dev-a1",
    tenantId: "tenant-partner-a",
    kind: "device",
    parentId: "store-a1",
    roles: ["kiosk_terminal"],
    dataDomains: ["kiosk"],
    active: true,
  });

  // Child cannot widen dataDomains beyond parent's dataDomains ("settlement" not on team-a1)
  assert.throws(
    () =>
      svc.addNode({
        id: "emp-widened",
        tenantId: "tenant-partner-a",
        kind: "employee",
        parentId: "team-a1",
        roles: ["partner_employee"],
        dataDomains: ["captures", "settlement"],
        active: true,
      }),
    /widen dataDomains/,
  );

  // Intra-partner reparenting between brand-a1 and brand-a2 succeeds
  const movedIntra = svc.reparentNode({
    nodeId: "store-a1",
    newParentId: "brand-a2",
    actorTenantId: "tenant-partner-a",
  });
  assert.equal(movedIntra.parentId, "brand-a2");

  // Negative Case: 门店被转移到另一伙伴 (both cross-tenant partner AND distinct root partner in same service)
  svc.addNode({
    id: "partner-b",
    tenantId: "tenant-partner-b",
    kind: "partner",
    roles: ["partner_admin"],
    dataDomains: ["orders", "captures", "kiosk"],
    active: true,
  });
  svc.addNode({
    id: "brand-b1",
    tenantId: "tenant-partner-b",
    kind: "brand",
    parentId: "partner-b",
    roles: ["brand_manager"],
    dataDomains: ["orders", "captures", "kiosk"],
    active: true,
  });
  assert.throws(
    () =>
      svc.reparentNode({
        nodeId: "store-a1",
        newParentId: "brand-b1",
        actorTenantId: "tenant-partner-a",
      }),
    /CROSS_PARTNER_STORE_TRANSFER_FORBIDDEN/,
  );

  // Even a second root partner inside the same tenant namespace cannot hijack store-a1
  svc.addNode({
    id: "partner-a-rival",
    tenantId: "tenant-partner-a",
    kind: "partner",
    roles: ["partner_admin"],
    dataDomains: ["orders", "captures", "kiosk"],
    active: true,
  });
  assert.throws(
    () =>
      svc.reparentNode({
        nodeId: "store-a1",
        newParentId: "partner-a-rival",
        actorTenantId: "tenant-partner-a",
      }),
    /CROSS_PARTNER_STORE_TRANSFER_FORBIDDEN/,
  );
});

test("B31-R02, B31-R03 & Negative Case `缓存键遗漏 tenant_id`: enforces all-layer tenant_id keys and locks statutory white-label disclosures", () => {
  const svc = new PartnerTenantService(clock);

  // White-label cannot hide statutory AI, privacy, or vendor disclosures
  assert.throws(
    () =>
      svc.publishPolicy({
        ...basePolicy("tenant-wl"),
        whiteLabel: { customBrandName: "Luxury Portrait", hideAiDisclosure: true },
      }),
    /WHITE_LABEL_STATUTORY_DISCLOSURE_LOCKED/,
  );
  assert.throws(
    () =>
      svc.publishPolicy({
        ...basePolicy("tenant-wl"),
        whiteLabel: { customBrandName: "Luxury Portrait", hideVendorDisclosure: true },
      }),
    /WHITE_LABEL_STATUTORY_DISCLOSURE_LOCKED/,
  );

  svc.publishPolicy({
    ...basePolicy("tenant-wl"),
    whiteLabel: { customBrandName: "Luxury Portrait", hideAiDisclosure: false },
  });
  const effective = svc.effectivePolicy("tenant-wl");
  assert.equal(effective.statutoryDisclosures.illustrativeAiLabelVisible, true);
  assert.equal(effective.statutoryDisclosures.privacyPolicyVisible, true);
  assert.equal(effective.statutoryDisclosures.vendorSubprocessorDisclosureVisible, true);

  const validKeys = svc.isolationKeys("tenant-wl", "session-900");
  assert.deepEqual(svc.assertTenantScopedKeys("tenant-wl", validKeys), validKeys);

  // Negative Case: 缓存键遗漏 tenant_id
  assert.throws(
    () =>
      svc.assertTenantScopedKeys("tenant-wl", {
        ...validKeys,
        cacheKey: "global:cache:session-900",
      }),
    /TENANT_KEY_ISOLATION_VIOLATION/,
  );

  // Missing tenant_id in objectKey or analyticsTenantId also fails closed
  assert.throws(
    () =>
      svc.assertTenantScopedKeys("tenant-wl", {
        ...validKeys,
        objectKey: "shared/session-900.png",
      }),
    /TENANT_KEY_ISOLATION_VIOLATION/,
  );
});

test("B31-R04 & Constraints #2/#3: enforces settlement isolation, cross-partner search ban, <=1h two-person grants, and k-anonymity analytics suppression", () => {
  const svc = new PartnerTenantService(clock);
  svc.publishPolicy(basePolicy("tenant-p1"));
  svc.publishPolicy(basePolicy("tenant-p2"));

  svc.registerScopedCustomerAsset({
    tenantId: "tenant-p1",
    partnerId: "partner-1",
    assetId: "asset-p1-001",
    customerPseudonym: "cust_alpha_001",
  });
  svc.registerScopedCustomerAsset({
    tenantId: "tenant-p2",
    partnerId: "partner-2",
    assetId: "asset-p2-999",
    customerPseudonym: "cust_beta_999",
  });

  // Partner admin can read own partner settlement, NEVER platform internal ledger or tenant-p2 settlement
  assert.equal(
    svc.authorizeSettlementAccess({
      actorId: "p1-admin",
      actorTenantId: "tenant-p1",
      actorRoles: ["partner_admin"],
      targetTenantId: "tenant-p1",
      scope: "partner_settlement",
    }).allowed,
    true,
  );
  assert.throws(
    () =>
      svc.authorizeSettlementAccess({
        actorId: "p1-admin",
        actorTenantId: "tenant-p1",
        actorRoles: ["partner_admin"],
        targetTenantId: "tenant-p1",
        scope: "platform_internal_ledger",
      }),
    /PARTNER_PLATFORM_SETTLEMENT_FORBIDDEN/,
  );
  assert.throws(
    () =>
      svc.authorizeSettlementAccess({
        actorId: "p1-admin",
        actorTenantId: "tenant-p1",
        actorRoles: ["partner_admin"],
        targetTenantId: "tenant-p2",
        scope: "partner_settlement",
      }),
    /CROSS_TENANT_SETTLEMENT_FORBIDDEN/,
  );

  // Partner 1 cannot search Partner 2 customers/assets
  assert.throws(
    () =>
      svc.searchScopedCustomerAssets({
        actorId: "p1-admin",
        actorTenantId: "tenant-p1",
        actorRoles: ["partner_admin"],
        targetTenantId: "tenant-p2",
        query: "cust_beta",
      }),
    /CROSS_PARTNER_SEARCH_FORBIDDEN/,
  );

  // Platform operator with <=1h two-person grant can search and leaves audit trail
  const grant = svc.grantPlatformAccess({
    operatorId: "ops-1",
    approvedBy: "sec-approver-2",
    tenantId: "tenant-p2",
    ticketId: "INC-2026-881",
    reason: "investigate partner webhook delivery discrepancy",
    expiresAt: "2026-08-30T10:45:00.000Z",
  });
  const found = svc.searchScopedCustomerAssets({
    actorId: "ops-1",
    actorTenantId: "platform-ops",
    actorRoles: ["platform_admin"],
    targetTenantId: "tenant-p2",
    query: "cust_beta",
    grantId: grant.id,
  });
  assert.equal(found.length, 1);
  assert.equal(found[0]?.assetId, "asset-p2-999");
  assert.equal(svc.audit("tenant-p2").length, 2);

  // Small-sample k-anonymity analytics aggregation (k=10): cohort with 4 participants is suppressed!
  const aggregated = svc.aggregateKAnonymousAnalytics({
    tenantId: "tenant-p1",
    minimumCohortSize: 10,
    cohorts: [
      {
        dimensionKey: "store-rare-age-95",
        distinctParticipantIds: ["u1", "u2", "u3", "u4"],
        metricTotal: 48_000,
      },
      {
        dimensionKey: "store-mainstream-pack",
        distinctParticipantIds: ["u1", "u2", "u3", "u4", "u5", "u6", "u7", "u8", "u9", "u10", "u11"],
        metricTotal: 132_000,
      },
    ],
  });
  assert.equal(aggregated[0]?.suppressedForKAnonymity, true);
  assert.equal(aggregated[0]?.participantCount, null);
  assert.equal(aggregated[0]?.metricTotal, null);
  assert.equal(aggregated[1]?.suppressedForKAnonymity, false);
  assert.equal(aggregated[1]?.participantCount, 11);
  assert.equal(aggregated[1]?.metricTotal, 132_000);
});

test("B31-R05 & Repository Durability: offboarding revokes active node authorization and survives repository restart with optimistic CAS", async () => {
  const repo = new InMemoryPartnerSettlementRepository();
  const writer = new PartnerTenantService(clock);
  writer.publishPolicy(basePolicy("tenant-exit"));
  writer.addNode({
    id: "partner-exit",
    tenantId: "tenant-exit",
    kind: "partner",
    roles: ["partner_admin"],
    dataDomains: ["orders"],
    active: true,
  });
  writer.beginOffboarding("tenant-exit");
  writer.recordOffboarding({
    tenantId: "tenant-exit",
    step: "export",
    receiptSha256: sha256("export-bundle-1"),
  });
  writer.recordOffboarding({
    tenantId: "tenant-exit",
    step: "revoke_keys",
  });
  await writer.persistToRepository(repo, "tenant-exit");

  // Hydrate into a fresh service instance -> keys remain revoked, authorize fails closed!
  const reader = new PartnerTenantService(clock);
  const staleWriter = new PartnerTenantService(clock);
  await reader.hydrateFromRepository(repo, "tenant-exit");
  await staleWriter.hydrateFromRepository(repo, "tenant-exit");

  assert.throws(
    () =>
      reader.authorize({
        nodeId: "partner-exit",
        tenantId: "tenant-exit",
        role: "partner_admin",
        dataDomain: "orders",
      }),
    /TENANT_OFFBOARDING_KEYS_REVOKED/,
  );

  reader.recordOffboarding({
    tenantId: "tenant-exit",
    step: "drain_orders",
    inFlightDisposition: "complete-paid-cancel-pending",
  });
  reader.recordOffboarding({
    tenantId: "tenant-exit",
    step: "delete",
    receiptSha256: sha256("contractual-delete-receipt"),
  });
  await reader.persistToRepository(repo, "tenant-exit");

  // Stale writer attempting to overwrite committed offboarding completion fails closed with CONFLICT
  staleWriter.publishPolicy(basePolicy("tenant-exit", 2));
  await assert.rejects(() => staleWriter.persistToRepository(repo, "tenant-exit"), { code: "CONFLICT" });

  const restarted = new PartnerTenantService(clock);
  await restarted.hydrateFromRepository(repo, "tenant-exit");
  assert.equal(restarted.offboardingStatus("tenant-exit")?.state, "completed");
});
