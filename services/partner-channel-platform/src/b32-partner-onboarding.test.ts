import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import {
  InMemoryPartnerSettlementRepository,
  PartnerError,
  PartnerOnboardingService,
  sha256,
  type BrandAsset,
  type PartnerApplication,
} from "./index.js";

const NOW_ISO = "2026-09-01T10:00:00.000Z";
const clock = () => new Date(NOW_ISO);
const PEPPER = "b32-unit-partner-credential-pepper-secret-20261220";

function bufferSha256(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function buildValidDossier(overrides: Partial<PartnerApplication> = {}): PartnerApplication {
  return {
    id: "app-b32-studio-1",
    tenantId: "tenant-b32-a",
    partnerId: "partner-studio-alpha",
    registrationNumber: "REG-CN-91310000",
    legalEntity: "Alpha Portrait Studio Co., Ltd.",
    contacts: ["biz@alphastudio.example", "tech@alphastudio.example", "dpo@alphastudio.example"],
    settlementProfileReference: "settlement_ref_alpha_001",
    dataRole: "processor",
    processingPurposes: ["illustrative_age_timeline", "physical_photobook_fulfillment"],
    regions: ["CN", "SG"],
    subprocessors: ["ltm-cloud-media-cn", "ltm-print-vendor-cn"],
    slaId: "sla-enterprise-gold",
    allowedScenarios: ["studio_portrait", "family_keepsake"],
    dpa: {
      signed: true,
      version: "dpa-v2.1",
      signedAt: "2026-08-30T08:00:00.000Z",
      documentSha256: sha256("signed-dpa-pdf-bytes"),
      signatory: "Legal Counsel Alpha",
    },
    contract: {
      contractId: "ctr-alpha-2026-01",
      version: "v2.0",
      sourceAuthority: "signed_contract",
      signedDocumentSha256: sha256("signed-master-contract-pdf"),
      products: ["timeline_4k", "memorial_book"],
      models: ["seedream-illustrative-v2"],
      retentionDays: 30,
      crossBorderAllowed: false,
      brands: ["Alpha-Studio-Brand"],
      feeScheduleId: "fees-tier-gold",
      refundPolicyId: "refund-standard-v2",
      terminationDays: 30,
      bundleConsentWithInsuranceOrRetirement: false,
    },
    ...overrides,
  };
}

function buildValidPng(width: number, height: number): Buffer {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrLen = Buffer.alloc(4);
  ihdrLen.writeUInt32BE(13, 0);
  const ihdrType = Buffer.from("IHDR", "ascii");
  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(width, 0);
  ihdrData.writeUInt32BE(height, 4);
  ihdrData[8] = 8;
  ihdrData[9] = 6;
  const crc = Buffer.alloc(4, 0x11);
  const iend = Buffer.from([0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
  return Buffer.concat([signature, ihdrLen, ihdrType, ihdrData, crc, iend]);
}

test("B32-R01 & Negative Case `伙伴未完成数据处理协议`: submitDossier rejects missing or unsigned DPA and compiles complete dossier", () => {
  const svc = new PartnerOnboardingService({ now: clock, credentialPepper: PEPPER });

  const { dpa: _omitted, ...withoutDpa } = buildValidDossier();
  assert.throws(
    () => svc.submitDossier(withoutDpa),
    (err: unknown) => err instanceof PartnerError && err.code === "AUTHORIZATION" && /DPA_NOT_COMPLETED/.test(err.message),
  );

  assert.throws(
    () =>
      svc.submitDossier(
        buildValidDossier({
          dpa: {
            signed: false,
            version: "dpa-v2.1",
            signedAt: "2026-08-30T08:00:00.000Z",
            documentSha256: sha256("unsigned-dpa"),
            signatory: "Draft",
          },
        }),
      ),
    (err: unknown) => err instanceof PartnerError && /DPA_NOT_COMPLETED/.test(err.message),
  );

  const submitted = svc.submitDossier(buildValidDossier());
  assert.equal(submitted.machinePolicy.maxRetentionDays, 30);
  assert.equal(submitted.machinePolicy.crossBorderAllowed, false);
  assert.equal(submitted.machinePolicy.aiLabelLocked, true);
  assert.equal(submitted.machinePolicy.regulatedServiceConsentUnbundled, true);
});

test("B32-R02, Constraints #1/#2 & Negative Case `合同与配置冲突`: blocks sales verbal promises, insurance/retirement consent bundling, and contract-config conflicts", () => {
  const svc = new PartnerOnboardingService({ now: clock, credentialPepper: PEPPER });

  assert.throws(
    () =>
      svc.submitDossier(
        buildValidDossier({
          id: "app-verbal",
          contract: {
            ...buildValidDossier().contract,
            sourceAuthority: "sales_verbal_promise",
          },
        }),
      ),
    (err: unknown) => err instanceof PartnerError && /SALES_VERBAL_PROMISE_FORBIDDEN/.test(err.message),
  );

  assert.throws(
    () =>
      svc.submitDossier(
        buildValidDossier({
          id: "app-bundled",
          contract: {
            ...buildValidDossier().contract,
            bundleConsentWithInsuranceOrRetirement: true,
          },
        }),
      ),
    (err: unknown) => err instanceof PartnerError && /REGULATED_CONSENT_BUNDLING_FORBIDDEN/.test(err.message),
  );

  svc.submitDossier(buildValidDossier());

  assert.throws(
    () =>
      svc.validateAndActivateConfiguration("app-b32-studio-1", {
        configVersion: 1,
        sourceAuthority: "sales_verbal_promise",
        products: ["timeline_4k"],
        models: ["seedream-illustrative-v2"],
        regions: ["CN"],
        brands: ["Alpha-Studio-Brand"],
        retentionDays: 14,
        crossBorderTransferEnabled: false,
        feeScheduleId: "fees-tier-gold",
        refundPolicyId: "refund-standard-v2",
        terminationNoticeDays: 30,
      }),
    (err: unknown) => err instanceof PartnerError && /SALES_VERBAL_PROMISE_FORBIDDEN/.test(err.message),
  );

  assert.throws(
    () =>
      svc.validateAndActivateConfiguration("app-b32-studio-1", {
        configVersion: 1,
        sourceAuthority: "signed_contract",
        products: ["timeline_4k", "unauthorized_biometric_scoring"],
        models: ["seedream-illustrative-v2"],
        regions: ["CN"],
        brands: ["Alpha-Studio-Brand"],
        retentionDays: 90,
        crossBorderTransferEnabled: true,
        feeScheduleId: "fees-tier-gold",
        refundPolicyId: "refund-standard-v2",
        terminationNoticeDays: 30,
      }),
    (err: unknown) =>
      err instanceof PartnerError &&
      err.code === "CONFLICT" &&
      /CONTRACT_CONFIG_CONFLICT/.test(err.message) &&
      /products/.test(err.message) &&
      /retentionDays/.test(err.message) &&
      /crossBorderTransferEnabled/.test(err.message),
  );

  const activated = svc.validateAndActivateConfiguration("app-b32-studio-1", {
    configVersion: 1,
    sourceAuthority: "signed_contract",
    products: ["timeline_4k"],
    models: ["seedream-illustrative-v2"],
    regions: ["CN"],
    brands: ["Alpha-Studio-Brand"],
    retentionDays: 14,
    crossBorderTransferEnabled: false,
    feeScheduleId: "fees-tier-gold",
    refundPolicyId: "refund-standard-v2",
    terminationNoticeDays: 30,
  });
  assert.equal(activated.maxRetentionDays, 30);
});

test("B32-R03, D02 Hardening & Negative Case `品牌资产含恶意脚本`: enforces mandatory contentBase64 & contrastRatio, blocks entity-encoded/XXE/SMIL/protocol-relative SVG XSS, verifies pure buffer SHA-256 & PNG IHDR, and locks AI/trust notices", () => {
  const svc = new PartnerOnboardingService({ now: clock, credentialPepper: PEPPER });
  svc.submitDossier(buildValidDossier());

  const cleanSvg = Buffer.from(
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><defs><linearGradient id="g"><stop offset="0%" stop-color="#102a43"/></linearGradient></defs><circle cx="64" cy="64" r="48" fill="url(#g)"/></svg>',
    "utf8",
  );

  // D02: Omitted or empty contentBase64 or contrastRatio < 4.5 MUST fail closed
  assert.throws(
    () =>
      svc.inspectAndRegisterBrandAsset("app-b32-studio-1", {
        id: "missing-bytes",
        mimeType: "image/svg+xml",
        bytesSha256: bufferSha256(cleanSvg),
        malwareScanSha256: sha256("clean-av"),
        copyrightDeclared: true,
        altText: "Studio Logo",
        width: 128,
        height: 128,
        contrastRatio: 7.2,
        contentBase64: "",
        attemptsToOverrideAiLabel: false,
        attemptsToOverrideTrustNotice: false,
      }),
    (err: unknown) => err instanceof PartnerError && /BRAND_ASSET_CONTENT_REQUIRED/.test(err.message),
  );

  assert.throws(
    () =>
      svc.inspectAndRegisterBrandAsset("app-b32-studio-1", {
        id: "low-contrast",
        mimeType: "image/svg+xml",
        bytesSha256: bufferSha256(cleanSvg),
        malwareScanSha256: sha256("clean-av"),
        copyrightDeclared: true,
        altText: "Studio Logo",
        width: 128,
        height: 128,
        contrastRatio: 3.9,
        contentBase64: cleanSvg.toString("base64"),
        attemptsToOverrideAiLabel: false,
        attemptsToOverrideTrustNotice: false,
      }),
    (err: unknown) => err instanceof PartnerError && err.code === "AUTHORIZATION",
  );

  // D02: Missing contrastRatio at runtime (simulated untyped caller) fails closed without 4.5 default
  assert.throws(
    () =>
      svc.inspectAndRegisterBrandAsset("app-b32-studio-1", {
        id: "omitted-contrast",
        mimeType: "image/svg+xml",
        bytesSha256: bufferSha256(cleanSvg),
        malwareScanSha256: sha256("clean-av"),
        copyrightDeclared: true,
        altText: "Studio Logo",
        width: 128,
        height: 128,
        contentBase64: cleanSvg.toString("base64"),
        attemptsToOverrideAiLabel: false,
        attemptsToOverrideTrustNotice: false,
      } as unknown as BrandAsset),
    (err: unknown) => err instanceof PartnerError && err.code === "AUTHORIZATION",
  );

  // D02: Comprehensive SVG active-content, entity-obfuscated, XXE, SMIL, CSS, data:, and protocol-relative payloads
  for (const maliciousSvg of [
    '<svg xmlns="http://www.w3.org/2000/svg"><script>fetch("https://evil.test")</script></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="64" height="64"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><a href="javascript:alert(1)"><text>Logo</text></a></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#x6a;avascript:alert(1)"><text>HexEntity</text></a></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#106;av&#x09;ascript:alert(1)"><text>DecTabEntity</text></a></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#38;#x6a;avascript:alert(1)"><text>DoubleEncoded</text></a></svg>',
    '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><set attributeName="onload" to="alert(1)"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><animate attributeName="href" values="javascript:alert(1)"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><image href="//evil.example/beacon.svg" width="64" height="64"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/svg+xml;base64,PHN2Zz4=" width="64" height="64"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><style>@import url("https://evil.example/x.css");</style></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><rect width="64" height="64" fill="url(https://evil.example/p.svg#g)"/></svg>',
    '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><iframe></iframe></foreignObject></svg>',
  ]) {
    const raw = Buffer.from(maliciousSvg, "utf8");
    assert.throws(
      () =>
        svc.inspectAndRegisterBrandAsset("app-b32-studio-1", {
          id: "bad-svg",
          mimeType: "image/svg+xml",
          bytesSha256: bufferSha256(raw),
          malwareScanSha256: sha256("clean-av"),
          copyrightDeclared: true,
          altText: "Studio Logo",
          width: 128,
          height: 128,
          contrastRatio: 7.2,
          contentBase64: raw.toString("base64"),
          attemptsToOverrideAiLabel: false,
          attemptsToOverrideTrustNotice: false,
        }),
      (err: unknown) => err instanceof PartnerError && /BRAND_ASSET_MALICIOUS_SCRIPT/.test(err.message),
      `Expected SVG payload to be rejected: ${maliciousSvg}`,
    );
  }

  // Clean SVG (with local fragment url(#g)) + clean PNG succeed and lock AI & trust labels
  const svgVerified = svc.inspectAndRegisterBrandAsset("app-b32-studio-1", {
    id: "clean-svg-logo",
    mimeType: "image/svg+xml",
    bytesSha256: bufferSha256(cleanSvg),
    malwareScanSha256: sha256("clean-av-svg"),
    copyrightDeclared: true,
    altText: "Alpha Portrait Studio mark",
    width: 128,
    height: 128,
    contrastRatio: 8.1,
    contentBase64: cleanSvg.toString("base64"),
    attemptsToOverrideAiLabel: false,
    attemptsToOverrideTrustNotice: false,
  });
  assert.match(svgVerified.assetReceiptSha256, /^[a-f0-9]{64}$/);
  assert.equal(svgVerified.aiGeneratedLabelLocked, true);
  assert.equal(svgVerified.platformTrustNoticeLocked, true);

  const cleanPng = buildValidPng(256, 128);
  // Pure buffer SHA-256 mismatch check (cleanPng starts with 0x89 non-ASCII byte!)
  const wrongBinaryStringHash = sha256(cleanPng.toString("binary"));
  assert.notEqual(wrongBinaryStringHash, bufferSha256(cleanPng));
  assert.throws(
    () =>
      svc.inspectAndRegisterBrandAsset("app-b32-studio-1", {
        id: "wrong-binary-hash-png",
        mimeType: "image/png",
        bytesSha256: wrongBinaryStringHash,
        malwareScanSha256: sha256("clean-av-png"),
        copyrightDeclared: true,
        altText: "Alpha Studio header banner",
        width: 256,
        height: 128,
        contrastRatio: 6.4,
        contentBase64: cleanPng.toString("base64"),
        attemptsToOverrideAiLabel: false,
        attemptsToOverrideTrustNotice: false,
      }),
    (err: unknown) => err instanceof PartnerError && /BRAND_ASSET_DIGEST_MISMATCH/.test(err.message),
  );

  const pngReceipt = svc.validateBrand("app-b32-studio-1", {
    id: "clean-png-banner",
    mimeType: "image/png",
    bytesSha256: bufferSha256(cleanPng),
    malwareScanSha256: sha256("clean-av-png"),
    copyrightDeclared: true,
    altText: "Alpha Studio header banner",
    width: 256,
    height: 128,
    contrastRatio: 6.4,
    contentBase64: cleanPng.toString("base64"),
    attemptsToOverrideAiLabel: false,
    attemptsToOverrideTrustNotice: false,
  });
  assert.match(pngReceipt, /^[a-f0-9]{64}$/);
  assert.equal(svc.getApplication("app-b32-studio-1").brandAssets.length, 2);
});

test("B32-R04, B32-R05, D04 & D06-B32 Hardening: prevents duplicate application overwrite, blocks unsigned sandbox drafts from production, enforces 4-domain approvals & show-once rotation, and persists secret-free idempotency ledger", async () => {
  const repo = new InMemoryPartnerSettlementRepository();
  const svc = new PartnerOnboardingService({ now: clock, credentialPepper: PEPPER });
  svc.submitDossier(buildValidDossier());

  const sbxSecret = svc.issueEnvironmentCredential("app-b32-studio-1", "sandbox");
  assert.match(sbxSecret.plaintextSecret, /^ltm_sbx_/);
  assert.equal(sbxSecret.quota, 100);
  assert.equal(sbxSecret.dataNamespace, "partner-studio-alpha:sandbox");

  assert.throws(
    () => svc.issueEnvironmentCredential("app-b32-studio-1", "production"),
    (err: unknown) => err instanceof PartnerError && /PRODUCTION_APPROVALS_INCOMPLETE/.test(err.message),
  );

  svc.approve("app-b32-studio-1", "security", "sec-lead-1");
  assert.throws(
    () => svc.approve("app-b32-studio-1", "privacy", "sec-lead-1"),
    (err: unknown) => err instanceof PartnerError && /SEPARATION_OF_DUTIES_VIOLATION/.test(err.message),
  );
  svc.approve("app-b32-studio-1", "privacy", "dpo-lead-2");
  svc.approve("app-b32-studio-1", "finance", "fin-lead-3");
  svc.approve("app-b32-studio-1", "business", "biz-vp-4");

  const prodV1 = svc.issueEnvironmentCredential("app-b32-studio-1", "production");
  assert.match(prodV1.plaintextSecret, /^ltm_live_/);
  assert.equal(prodV1.keyVersion, 1);

  assert.throws(
    () => svc.issueEnvironmentCredential("app-b32-studio-1", "production"),
    (err: unknown) => err instanceof PartnerError && /SECRET_ALREADY_DISPLAYED_ONCE/.test(err.message),
  );

  const pack1 = svc.launchPack({
    applicationId: "app-b32-studio-1",
    dataInventorySha256: sha256("inventory-v1"),
    supportPath: "https://support.ltm.internal/partners/alpha-v1",
    testAccountReference: "test_account_ref_alpha_sbx_1",
    rollbackPlanSha256: sha256("rollback-v1"),
  });
  assert.equal(pack1.version, 1);

  // D04: Re-submitting or applying the same application.id MUST throw CONFLICT and preserve secretDisplayedOnce & launchPacks
  assert.throws(
    () => svc.submitDossier(buildValidDossier()),
    (err: unknown) => err instanceof PartnerError && err.code === "CONFLICT" && /APPLICATION_ALREADY_EXISTS/.test(err.message),
  );
  assert.throws(
    () => svc.apply(buildValidDossier()),
    (err: unknown) => err instanceof PartnerError && err.code === "CONFLICT" && /APPLICATION_ALREADY_EXISTS/.test(err.message),
  );
  const afterDuplicateAttempt = svc.getApplication("app-b32-studio-1");
  assert.equal(afterDuplicateAttempt.environments.production.secretDisplayedOnce, true);
  assert.equal(afterDuplicateAttempt.environments.production.keyVersion, 1);
  assert.equal(afterDuplicateAttempt.launchPacks.length, 1);

  // D04: Sandbox capability draft (without signed DPA / signed contract) can issue sandbox key, but NEVER production key or launchPack even with 4 approvals
  const draft = svc.registerSandboxCapabilityDraft(buildValidDossier({ id: "app-b32-sandbox-draft" }));
  assert.equal(draft.application.dpa, undefined);
  assert.equal(draft.application.contract.sourceAuthority, undefined);
  assert.match(svc.issueEnvironmentCredential("app-b32-sandbox-draft", "sandbox").plaintextSecret, /^ltm_sbx_/);
  for (const domain of ["security", "privacy", "finance", "business"] as const) {
    svc.approve("app-b32-sandbox-draft", domain, `draft-${domain}-approver`);
  }
  assert.throws(
    () => svc.issueEnvironmentCredential("app-b32-sandbox-draft", "production"),
    (err: unknown) => err instanceof PartnerError && /DPA_NOT_COMPLETED/.test(err.message),
  );
  assert.throws(
    () =>
      svc.launchPack({
        applicationId: "app-b32-sandbox-draft",
        dataInventorySha256: sha256("draft-inv"),
        supportPath: "https://support.ltm.internal/draft",
        testAccountReference: "test_account_ref_draft_1",
        rollbackPlanSha256: sha256("draft-rb"),
      }),
    (err: unknown) => err instanceof PartnerError && /DPA_NOT_COMPLETED/.test(err.message),
  );

  // Rotate production credential -> old secret revoked, v2 works
  const prodV2 = svc.rotateEnvironmentCredential("app-b32-studio-1", "production", "scheduled 90d rotation");
  assert.equal(prodV2.keyVersion, 2);
  assert.throws(
    () => svc.verifyEnvironmentCredential("app-b32-studio-1", "production", prodV1.plaintextSecret),
    (err: unknown) => err instanceof PartnerError && /INVALID_OR_ROTATED_CREDENTIAL/.test(err.message),
  );
  assert.equal(svc.verifyEnvironmentCredential("app-b32-studio-1", "production", prodV2.plaintextSecret).keyVersion, 2);

  // D06-B32: Record durable idempotency entries (one regular response + one oneTimeSecretMeta) and verify zero plaintext leakage
  const launchReqHash = sha256("launch-pack-req-v2");
  const pack2 = svc.launchPack({
    applicationId: "app-b32-studio-1",
    dataInventorySha256: sha256("inventory-v2"),
    supportPath: "https://support.ltm.internal/partners/alpha-v2",
    testAccountReference: "test_account_ref_alpha_sbx_2",
    rollbackPlanSha256: sha256("rollback-v2"),
  });
  svc.recordIdempotency("tenant-b32-a", {
    scopeKey: "launch-pack:app-b32-studio-1:idem-pack-2",
    requestSha256: launchReqHash,
    status: 201,
    response: { launchPack: pack2 },
  });
  const rotateReqHash = sha256("rotate-prod-v2");
  svc.recordIdempotency("tenant-b32-a", {
    scopeKey: "rotate:app-b32-studio-1:idem-rot-2",
    requestSha256: rotateReqHash,
    status: 201,
    oneTimeSecretMeta: {
      operation: "rotate",
      applicationId: "app-b32-studio-1",
      environment: "production",
      keyId: prodV2.keyId,
      keyVersion: prodV2.keyVersion,
    },
    response: { plaintextSecret: prodV2.plaintextSecret },
  });

  const exportedJson = JSON.stringify(svc.exportDurableState("tenant-b32-a"));
  assert.equal(exportedJson.includes(prodV2.plaintextSecret), false);
  assert.equal(exportedJson.includes("ltm_live_"), false);

  await svc.persistToRepository(repo, "tenant-b32-a");

  const restarted = new PartnerOnboardingService({ now: clock, credentialPepper: PEPPER });
  await restarted.hydrateFromRepository(repo, "tenant-b32-a");
  assert.equal(restarted.listLaunchPacks("app-b32-studio-1").length, 2);
  assert.equal(
    restarted.verifyEnvironmentCredential("app-b32-studio-1", "production", prodV2.plaintextSecret).keyVersion,
    2,
  );

  // Replaying non-secret idempotency entry returns stored response; mutated payload throws IDEMPOTENCY_KEY_PAYLOAD_MISMATCH
  const replayedPack = restarted.lookupIdempotency(
    "tenant-b32-a",
    "launch-pack:app-b32-studio-1:idem-pack-2",
    launchReqHash,
  );
  assert.equal(replayedPack?.status, 201);
  assert.throws(
    () =>
      restarted.lookupIdempotency(
        "tenant-b32-a",
        "launch-pack:app-b32-studio-1:idem-pack-2",
        sha256("mutated-payload"),
      ),
    (err: unknown) => err instanceof PartnerError && /IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/.test(err.message),
  );

  // Replaying one-time secret rotation idempotency key does NOT double-rotate and keeps prodV2 active
  assert.throws(
    () => restarted.lookupIdempotency("tenant-b32-a", "rotate:app-b32-studio-1:idem-rot-2", rotateReqHash),
    (err: unknown) => err instanceof PartnerError && /SECRET_ALREADY_DISPLAYED_ONCE/.test(err.message),
  );
  assert.equal(
    restarted.verifyEnvironmentCredential("app-b32-studio-1", "production", prodV2.plaintextSecret).keyVersion,
    2,
  );
});
