import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import pg from "pg";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { PostgresLifeTimeMachineRuntime } from "@ltm/core";
import { sha256 } from "@ltm/partner-channel-platform";
import {
  ProductionDomainRuntime,
  StaticTokenAuthenticator,
  createApiServer,
} from "../dist/index.js";

const { Pool } = pg;
const connectionString = process.env.LTM_TEST_POSTGRES_URL;

function bufferSha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function buildValidPng(width, height) {
  const signature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrLen = Buffer.alloc(4);
  ihdrLen.writeUInt32BE(13, 0);
  const ihdrType = Buffer.from("IHDR", "ascii");
  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(width, 0);
  ihdrData.writeUInt32BE(height, 4);
  ihdrData[8] = 8;
  ihdrData[9] = 6;
  const crc = Buffer.alloc(4, 0x22);
  const iend = Buffer.from([0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
  return Buffer.concat([signature, ihdrLen, ihdrType, ihdrData, crc, iend]);
}

test(
  "B32 production HTTP + PostgreSQL 17 FORCE RLS (hardened D02/D03/D04/D06/D07): DPA gate, signed-contract policy compiler, verbal-promise & consent-bundling bans, mandatory byte/SVG/PNG XSS & WCAG checks, non-partner 4-domain SoD approvals, show-once rotatable secret with secret-free idempotency ledger, non-fabricating B32 capability sync, and versioned launch packs across restarts",
  async () => {
    assert.ok(connectionString, "LTM_TEST_POSTGRES_URL is required for B32 PostgreSQL 17 HTTP verification");

    const pool = new Pool({ connectionString, max: 6, application_name: "ltm-b32-pg17-http-test" });
    const domainRuntime = ProductionDomainRuntime.fromPool(pool, { ownsPool: false });
    const runtime = await PostgresLifeTimeMachineRuntime.connect({
      connectionString,
      allowLegacyConsentPolicy: true,
      applicationName: "ltm-b32-core-pg17",
      evidencePolicy: "development",
      evidenceEnvironment: "sandbox",
    });

    const tenantA = `tenant-b32-partner-a-${randomUUID()}`;
    const tenantB = `tenant-b32-partner-b-${randomUUID()}`;
    const pepper = `b32-live-pg17-credential-pepper-${randomUUID()}`;
    let currentClock = new Date("2026-09-02T09:00:00.000Z");
    const clock = () => currentClock;

    const TOKENS = {
      partnerAdminA: "b32-partner-admin-a-token-0001",
      securityLeadA: "b32-security-lead-a-token-0002",
      privacyOfficerA: "b32-privacy-officer-a-token-0003",
      financeLeadA: "b32-finance-lead-a-token-0004",
      businessVpA: "b32-business-vp-a-token-0005",
      partnerAdminB: "b32-partner-admin-b-token-0006",
      consumerA: "b32-consumer-a-token-0007",
    };

    const authenticator = new StaticTokenAuthenticator([
      {
        token: TOKENS.partnerAdminA,
        actorId: "partner-admin-a",
        tenantId: tenantA,
        roles: ["partner_admin"],
        // Deliberately include partner.onboarding.approve to prove D03 rejects partner self-approval regardless of permission claims!
        permissions: ["partner.tenant.manage", "partner.onboarding.approve"],
        allowedPurposes: ["partner_control", "product_operation"],
      },
      {
        token: TOKENS.securityLeadA,
        actorId: "security-reviewer-1",
        tenantId: tenantA,
        roles: ["moderator"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.privacyOfficerA,
        actorId: "dpo-reviewer-2",
        tenantId: tenantA,
        roles: ["privacy_officer"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.financeLeadA,
        actorId: "finance-reviewer-3",
        tenantId: tenantA,
        roles: ["finance_operator"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.businessVpA,
        actorId: "business-director-4",
        tenantId: tenantA,
        roles: ["platform_admin"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.partnerAdminB,
        actorId: "partner-admin-b",
        tenantId: tenantB,
        roles: ["partner_admin"],
        permissions: ["partner.tenant.manage"],
        allowedPurposes: ["partner_control"],
      },
      {
        token: TOKENS.consumerA,
        actorId: "consumer-actor-a",
        tenantId: tenantA,
        roles: ["consumer"],
        allowedPurposes: ["partner_control", "product_operation"],
      },
    ]);

    const startServer = (withPepper = true) =>
      createApiServer({
        runtime,
        authenticator,
        capabilityRegistry: createCapabilityRegistry(),
        domainRuntime,
        staticDirectory: null,
        appEnvironment: "test",
        clock,
        ...(withPepper ? { partnerCredentialPepper: pepper } : {}),
      });

    let server = startServer(true);
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    let baseUrl = `http://127.0.0.1:${server.address().port}`;

    async function callApi(
      method,
      path,
      { token = TOKENS.partnerAdminA, purpose = "partner_control", idem, body, extraHeaders = {} } = {},
    ) {
      const res = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          authorization: `Bearer ${token}`,
          "x-purpose": purpose,
          ...(idem ? { "idempotency-key": idem } : {}),
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
          ...extraHeaders,
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      });
      const json = await res.json();
      return { status: res.status, json };
    }

    const baseDossier = {
      id: "app-lumina-studio-01",
      partnerId: "partner-lumina-01",
      registrationNumber: "CN-SH-91310115",
      legalEntity: "Lumina Heritage Photography Co., Ltd.",
      contacts: [
        "contracts@lumina.example",
        "engineering@lumina.example",
        "privacy@lumina.example",
      ],
      settlementProfileReference: "settlement_ref_lumina_01",
      dataRole: "processor",
      processingPurposes: ["illustrative_age_timeline", "commemorative_frame_fulfillment"],
      regions: ["CN", "HK"],
      subprocessors: ["ltm-media-cn", "ltm-print-hub-cn"],
      slaId: "sla-partner-tier1",
      allowedScenarios: ["studio_portrait", "gift_keepsake"],
      dpa: {
        signed: true,
        version: "dpa-2026.2",
        signedAt: "2026-09-01T12:00:00.000Z",
        documentSha256: sha256("lumina-signed-dpa-v2"),
        signatory: "Chief Legal Officer Lumina",
      },
      contract: {
        contractId: "ctr-lumina-2026-09",
        version: "2.0.0",
        sourceAuthority: "signed_contract",
        signedDocumentSha256: sha256("lumina-signed-contract-v2"),
        products: ["timeline_4k", "gift_frame"],
        models: ["seedream-illustrative-v2"],
        retentionDays: 30,
        crossBorderAllowed: false,
        brands: ["Lumina-Heritage"],
        feeScheduleId: "fees-lumina-tier1",
        refundPolicyId: "refund-partner-std",
        terminationDays: 30,
        bundleConsentWithInsuranceOrRetirement: false,
      },
    };

    try {
      // 1. Forged tenant header fails closed
      const forgedHeader = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-forged-hdr",
        extraHeaders: { "x-tenant-id": tenantB },
        body: baseDossier,
      });
      assert.equal(forgedHeader.status, 403);

      // 2. Negative Case #3: `伙伴未完成数据处理协议` (unsigned or missing DPA -> 403 AUTH_FORBIDDEN)
      const missingDpa = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-no-dpa",
        body: {
          ...baseDossier,
          dpa: { ...baseDossier.dpa, signed: false },
        },
      });
      assert.equal(missingDpa.status, 403);
      assert.match(missingDpa.json.error.message, /DPA_NOT_COMPLETED/);

      // 3. Constraint #1: `销售口头承诺不能直接成为生产配置`
      const verbalPromiseDossier = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-verbal-dossier",
        body: {
          ...baseDossier,
          contract: { ...baseDossier.contract, sourceAuthority: "sales_verbal_promise" },
        },
      });
      assert.equal(verbalPromiseDossier.status, 403);
      assert.match(verbalPromiseDossier.json.error.message, /SALES_VERBAL_PROMISE_FORBIDDEN/);

      // 4. Constraint #2: `伙伴不得把消费者同意捆绑为保险/养老主服务条件`
      const bundledRegulated = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-bundled-consent",
        body: {
          ...baseDossier,
          contract: { ...baseDossier.contract, bundleConsentWithInsuranceOrRetirement: true },
        },
      });
      assert.equal(bundledRegulated.status, 403);
      assert.match(bundledRegulated.json.error.message, /REGULATED_CONSENT_BUNDLING_FORBIDDEN/);

      // 5. B32-R01 & B32-R02 Happy Path + D06 Idempotency Replay & Payload Mismatch + D04 Duplicate Application Lock
      const createdApp = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-submit-ok",
        body: baseDossier,
      });
      assert.equal(createdApp.status, 201);
      assert.equal(createdApp.json.data.machinePolicy.maxRetentionDays, 30);
      assert.equal(createdApp.json.data.machinePolicy.aiLabelLocked, true);
      assert.equal(createdApp.json.data.environments.sandbox.quota, 100);
      assert.equal(createdApp.json.data.environments.pilot.quota, 1_000);
      assert.equal(createdApp.json.data.environments.production.quota, 10_000);

      // D06: Replaying exact same Idempotency-Key + body returns 201 idempotently
      const replayedCreate = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-submit-ok",
        body: baseDossier,
      });
      assert.equal(replayedCreate.status, 201);
      assert.equal(replayedCreate.json.data.policySha256, createdApp.json.data.policySha256);

      // D06: Reusing same Idempotency-Key with mutated payload returns 409 IDEMPOTENCY_CONFLICT
      const mismatchedCreate = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-submit-ok",
        body: { ...baseDossier, legalEntity: "Mutated Entity Name Ltd." },
      });
      assert.equal(mismatchedCreate.status, 409);
      assert.equal(mismatchedCreate.json.error.code, "IDEMPOTENCY_CONFLICT");

      // D04: Attempting to overwrite existing application with a DIFFERENT Idempotency-Key returns 409 VERSION_CONFLICT
      const duplicateOverwrite = await callApi("POST", "/v1/partners/onboarding/applications", {
        idem: "idem-b32-overwrite-attempt",
        body: { ...baseDossier, legalEntity: "Overwrite Attempt Ltd." },
      });
      assert.equal(duplicateOverwrite.status, 409);
      assert.match(duplicateOverwrite.json.error.message, /APPLICATION_ALREADY_EXISTS/);

      // Tenant B cannot read Tenant A's onboarding application under PostgreSQL 17 FORCE ROW LEVEL SECURITY
      const crossTenantRead = await callApi(
        "GET",
        `/v1/partners/onboarding/applications/${baseDossier.id}`,
        { token: TOKENS.partnerAdminB },
      );
      assert.equal(crossTenantRead.status, 404);

      // Consumer role in same tenant cannot read partner onboarding application (RBAC read guard)
      const consumerRead = await callApi(
        "GET",
        `/v1/partners/onboarding/applications/${baseDossier.id}`,
        { token: TOKENS.consumerA },
      );
      assert.equal(consumerRead.status, 403);

      // 6. Negative Case #1: `合同与配置冲突` -> 409 VERSION_CONFLICT
      const conflictingConfig = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/configurations/validate`,
        {
          idem: "idem-b32-config-conflict",
          body: {
            configVersion: 1,
            sourceAuthority: "signed_contract",
            products: ["timeline_4k", "uncontracted_enterprise_feed"],
            models: ["seedream-illustrative-v2"],
            regions: ["CN"],
            brands: ["Lumina-Heritage"],
            retentionDays: 180,
            crossBorderTransferEnabled: true,
            feeScheduleId: "fees-lumina-tier1",
            refundPolicyId: "refund-partner-std",
            terminationNoticeDays: 30,
          },
        },
      );
      assert.equal(conflictingConfig.status, 409);
      assert.match(conflictingConfig.json.error.message, /CONTRACT_CONFIG_CONFLICT/);

      // Compliant configuration activates cleanly
      const validConfig = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/configurations/validate`,
        {
          idem: "idem-b32-config-valid",
          body: {
            configVersion: 1,
            sourceAuthority: "signed_contract",
            products: ["timeline_4k", "gift_frame"],
            models: ["seedream-illustrative-v2"],
            regions: ["CN", "HK"],
            brands: ["Lumina-Heritage"],
            retentionDays: 15,
            crossBorderTransferEnabled: false,
            feeScheduleId: "fees-lumina-tier1",
            refundPolicyId: "refund-partner-std",
            terminationNoticeDays: 30,
          },
        },
      );
      assert.equal(validConfig.status, 200);

      // 7. B32-R03, D02 Hardening & Negative Case #2 (`品牌资产含恶意脚本`)
      const cleanPng = buildValidPng(256, 128);

      // D02: Omitting contentBase64 or contrastRatio fails closed with 422 VALIDATION_FAILED
      const omittedBytesBrand = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/brand-assets`,
        {
          idem: "idem-b32-brand-no-bytes",
          body: {
            id: "logo-no-bytes",
            mimeType: "image/png",
            bytesSha256: bufferSha256(cleanPng),
            malwareScanSha256: sha256("av-scan-1"),
            copyrightDeclared: true,
            altText: "Lumina Logo",
            width: 256,
            height: 128,
            contrastRatio: 7.0,
            attemptsToOverrideAiLabel: false,
            attemptsToOverrideTrustNotice: false,
          },
        },
      );
      assert.equal(omittedBytesBrand.status, 422);

      const omittedContrastBrand = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/brand-assets`,
        {
          idem: "idem-b32-brand-no-contrast",
          body: {
            id: "logo-no-contrast",
            mimeType: "image/png",
            bytesSha256: bufferSha256(cleanPng),
            malwareScanSha256: sha256("av-scan-1"),
            copyrightDeclared: true,
            altText: "Lumina Logo",
            width: 256,
            height: 128,
            contentBase64: cleanPng.toString("base64"),
            attemptsToOverrideAiLabel: false,
            attemptsToOverrideTrustNotice: false,
          },
        },
      );
      assert.equal(omittedContrastBrand.status, 422);

      // D02: Direct <script>, hex-entity &#x6a;avascript:, XXE <!ENTITY>, SMIL <set>, and protocol-relative //evil.example SVGs all blocked
      for (const [idx, badSvgText] of [
        '<svg xmlns="http://www.w3.org/2000/svg"><script>document.cookie</script><rect width="64" height="64"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><a href="&#x6a;avascript:alert(1)"><text>Hex</text></a></svg>',
        '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg"><text>&xxe;</text></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><set attributeName="onload" to="alert(1)"/></svg>',
        '<svg xmlns="http://www.w3.org/2000/svg"><image href="//evil.example/track.svg" width="64" height="64"/></svg>',
      ].entries()) {
        const badSvgBuf = Buffer.from(badSvgText, "utf8");
        const xssRejected = await callApi(
          "POST",
          `/v1/partners/onboarding/applications/${baseDossier.id}/brand-assets`,
          {
            idem: `idem-b32-brand-xss-${idx}`,
            body: {
              id: `logo-xss-${idx}`,
              mimeType: "image/svg+xml",
              bytesSha256: bufferSha256(badSvgBuf),
              malwareScanSha256: sha256("av-scan-1"),
              copyrightDeclared: true,
              altText: "Lumina Logo",
              width: 128,
              height: 128,
              contrastRatio: 7.0,
              contentBase64: badSvgBuf.toString("base64"),
              attemptsToOverrideAiLabel: false,
              attemptsToOverrideTrustNotice: false,
            },
          },
        );
        assert.equal(xssRejected.status, 403);
        assert.match(xssRejected.json.error.message, /BRAND_ASSET_MALICIOUS_SCRIPT/);
      }

      const overrideAiRejected = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/brand-assets`,
        {
          idem: "idem-b32-brand-override-ai",
          body: {
            id: "logo-override-ai",
            mimeType: "image/png",
            bytesSha256: bufferSha256(cleanPng),
            malwareScanSha256: sha256("av-scan-png"),
            copyrightDeclared: true,
            altText: "Lumina Header",
            width: 256,
            height: 128,
            contrastRatio: 6.5,
            contentBase64: cleanPng.toString("base64"),
            attemptsToOverrideAiLabel: true,
            attemptsToOverrideTrustNotice: false,
          },
        },
      );
      assert.equal(overrideAiRejected.status, 403);

      const acceptedBrand = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/brand-assets`,
        {
          idem: "idem-b32-brand-clean",
          body: {
            id: "logo-clean-png",
            mimeType: "image/png",
            bytesSha256: bufferSha256(cleanPng),
            malwareScanSha256: sha256("av-scan-png"),
            copyrightDeclared: true,
            altText: "Lumina Heritage verified studio mark",
            width: 256,
            height: 128,
            contrastRatio: 6.5,
            contentBase64: cleanPng.toString("base64"),
            attemptsToOverrideAiLabel: false,
            attemptsToOverrideTrustNotice: false,
          },
        },
      );
      assert.equal(acceptedBrand.status, 201);
      assert.equal(acceptedBrand.json.data.brandAsset.aiGeneratedLabelLocked, true);
      assert.equal(acceptedBrand.json.data.brandAsset.platformTrustNoticeLocked, true);

      // 8. Missing pepper fails closed with 503 CONFIGURATION_INVALID
      const unconfiguredServer = startServer(false);
      unconfiguredServer.listen(0, "127.0.0.1");
      await once(unconfiguredServer, "listening");
      try {
        const unconfiguredUrl = `http://127.0.0.1:${unconfiguredServer.address().port}`;
        const missingPepperRes = await fetch(
          `${unconfiguredUrl}/v1/partners/onboarding/applications/${baseDossier.id}/environments/sandbox/credentials/issue`,
          {
            method: "POST",
            headers: {
              authorization: `Bearer ${TOKENS.partnerAdminA}`,
              "x-purpose": "partner_control",
              "idempotency-key": "idem-missing-pepper",
              "content-type": "application/json",
            },
            body: JSON.stringify({}),
          },
        );
        assert.equal(missingPepperRes.status, 503);
        const missingBody = await missingPepperRes.json();
        assert.equal(missingBody.error.code, "CONFIGURATION_INVALID");
      } finally {
        unconfiguredServer.close();
      }

      // 9. B32-R04, D03 Partner Self-Approval Ban & Constraint #3 (`生产密钥只显示一次且可轮换`):
      const sbxCred = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/sandbox/credentials/issue`,
        { idem: "idem-b32-sbx-issue", body: {} },
      );
      assert.equal(sbxCred.status, 201);
      assert.match(sbxCred.json.data.plaintextSecret, /^ltm_sbx_/);

      const prodBlockedBeforeApproval = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/issue`,
        { idem: "idem-b32-prod-early", body: {} },
      );
      assert.equal(prodBlockedBeforeApproval.status, 403);

      // D03: Partner administrator CANNOT self-approve "business" or "security" even with partner.onboarding.approve permission
      for (const selfDomain of ["business", "security"]) {
        const partnerSelfApproval = await callApi(
          "POST",
          `/v1/partners/onboarding/applications/${baseDossier.id}/approvals`,
          {
            token: TOKENS.partnerAdminA,
            idem: `idem-b32-partner-self-${selfDomain}`,
            body: { domain: selfDomain },
          },
        );
        assert.equal(partnerSelfApproval.status, 403);
        assert.match(partnerSelfApproval.json.error.message, /PARTNER_SELF_APPROVAL_FORBIDDEN/);
      }

      // Client-supplied approverId is rejected
      const spoofedApprover = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/approvals`,
        {
          token: TOKENS.securityLeadA,
          idem: "idem-b32-spoof-approver",
          body: { domain: "security", approverId: "spoofed-id" },
        },
      );
      assert.equal(spoofedApprover.status, 422);

      // 4 distinct internal platform governance leads approve security, privacy, finance, and business
      for (const [domain, token] of [
        ["security", TOKENS.securityLeadA],
        ["privacy", TOKENS.privacyOfficerA],
        ["finance", TOKENS.financeLeadA],
        ["business", TOKENS.businessVpA],
      ]) {
        const appRes = await callApi(
          "POST",
          `/v1/partners/onboarding/applications/${baseDossier.id}/approvals`,
          { token, idem: `idem-b32-approve-${domain}`, body: { domain } },
        );
        assert.equal(appRes.status, 200);
      }

      // Issue production secret ONCE
      const prodIssuedV1 = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/issue`,
        { idem: "idem-b32-prod-issue-v1", body: {} },
      );
      assert.equal(prodIssuedV1.status, 201);
      const prodSecretV1 = prodIssuedV1.json.data.plaintextSecret;
      assert.match(prodSecretV1, /^ltm_live_/);

      // Second issue attempt fails closed (shown once!)
      const prodIssueAgain = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/issue`,
        { idem: "idem-b32-prod-issue-duplicate", body: {} },
      );
      assert.equal(prodIssueAgain.status, 409);
      assert.match(prodIssueAgain.json.error.message, /SECRET_ALREADY_DISPLAYED_ONCE/);

      // Subsequent GET never exposes plaintextSecret or secretSha256
      const readApp = await callApi("GET", `/v1/partners/onboarding/applications/${baseDossier.id}`);
      assert.equal(readApp.status, 200);
      assert.equal("plaintextSecret" in readApp.json.data.environments.production, false);
      assert.equal("secretSha256" in readApp.json.data.environments.production, false);
      assert.equal(readApp.json.data.environments.production.secretDisplayedOnce, true);

      // 10. B32-R05: Generate versioned launch pack v1 (and test idempotency replay), restart server against PG17, rotate production key, and generate launch pack v2
      const packV1Body = {
        dataInventorySha256: sha256("lumina-data-inventory-v1"),
        supportPath: "https://support.ltm.internal/partners/lumina",
        testAccountReference: "test_account_ref_lumina_sbx_01",
        rollbackPlanSha256: sha256("lumina-rollback-plan-v1"),
      };
      const packV1 = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/launch-packs`,
        { idem: "idem-b32-pack-v1", body: packV1Body },
      );
      assert.equal(packV1.status, 201);
      assert.equal(packV1.json.data.version, 1);

      const packV1Replay = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/launch-packs`,
        { idem: "idem-b32-pack-v1", body: packV1Body },
      );
      assert.equal(packV1Replay.status, 201);
      assert.equal(packV1Replay.json.data.version, 1);

      // Restart API server to verify full PostgreSQL 17 persistence
      server.close();
      currentClock = new Date("2026-09-03T10:00:00.000Z");
      server = startServer(true);
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      baseUrl = `http://127.0.0.1:${server.address().port}`;

      const verifyV1AfterRestart = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/verify`,
        { idem: "idem-b32-verify-v1", body: { secret: prodSecretV1 } },
      );
      assert.equal(verifyV1AfterRestart.status, 200);
      assert.equal(verifyV1AfterRestart.json.data.keyVersion, 1);

      // Rotate production secret -> v1 immediately revoked, v2 active
      const rotatedV2 = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/rotate`,
        { idem: "idem-b32-rotate-v2", body: { reason: "scheduled quarterly key rotation" } },
      );
      assert.equal(rotatedV2.status, 200);
      const prodSecretV2 = rotatedV2.json.data.plaintextSecret;
      assert.equal(rotatedV2.json.data.keyVersion, 2);
      assert.notEqual(prodSecretV2, prodSecretV1);

      // D06: Retrying rotate with SAME Idempotency-Key + DIFFERENT payload returns 409 IDEMPOTENCY_CONFLICT
      const rotateMutatedPayload = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/rotate`,
        { idem: "idem-b32-rotate-v2", body: { reason: "mutated rotation reason" } },
      );
      assert.equal(rotateMutatedPayload.status, 409);
      assert.equal(rotateMutatedPayload.json.error.code, "IDEMPOTENCY_CONFLICT");

      // D06: Retrying rotate with SAME Idempotency-Key + SAME payload returns 409 SECRET_ALREADY_DISPLAYED_ONCE WITHOUT double-rotating or revoking prodSecretV2!
      const rotateDuplicateRetry = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/rotate`,
        { idem: "idem-b32-rotate-v2", body: { reason: "scheduled quarterly key rotation" } },
      );
      assert.equal(rotateDuplicateRetry.status, 409);
      assert.match(rotateDuplicateRetry.json.error.message, /SECRET_ALREADY_DISPLAYED_ONCE/);

      const oldKeyRejected = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/verify`,
        { idem: "idem-b32-verify-revoked-v1", body: { secret: prodSecretV1 } },
      );
      assert.equal(oldKeyRejected.status, 403);

      const newKeyAccepted = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/environments/production/credentials/verify`,
        { idem: "idem-b32-verify-active-v2", body: { secret: prodSecretV2 } },
      );
      assert.equal(newKeyAccepted.status, 200);
      assert.equal(newKeyAccepted.json.data.keyVersion, 2);

      // Verify raw PostgreSQL 17 JSONB row stores ZERO plaintext secrets (neither prodSecretV1 nor prodSecretV2 nor ltm_live_)
      const pgClient = await pool.connect();
      try {
        await pgClient.query("BEGIN READ ONLY");
        await pgClient.query("SELECT set_config('app.partner_id', $1, true)", [tenantA]);
        const rowRes = await pgClient.query(
          "SELECT state::text AS state_text FROM ltm.partner_settlement_state WHERE partner_id = $1",
          [tenantA],
        );
        await pgClient.query("COMMIT");
        assert.equal(rowRes.rows.length, 1);
        const stateText = rowRes.rows[0].state_text;
        assert.equal(stateText.includes(prodSecretV1), false);
        assert.equal(stateText.includes(prodSecretV2), false);
        assert.equal(stateText.includes("ltm_live_"), false);
      } finally {
        pgClient.release();
      }

      // 11. D04: Legacy POST /v1/capabilities/B32 registers a sandbox-only draft without fabricating signed DPA/contract
      const capB32Res = await callApi("POST", "/v1/capabilities/B32", {
        purpose: "partner_control",
        idem: "idem-b32-legacy-cap-draft",
        body: {
          environment: "sandbox",
          partnerId: "legacy-sandbox-partner",
          legalEntityId: "Legacy Sandbox Partner Ltd.",
          contractVersion: "1.0.0",
          approvals: ["sandbox_intake"],
          dataPurposes: ["illustrative_age_timeline"],
          brandPolicy: { theme: "standard" },
          aiLabelLocked: true,
        },
      });
      assert.equal(capB32Res.status, 200);

      const readDraft = await callApi("GET", "/v1/partners/onboarding/applications/b32-legacy-sandbox-partner");
      assert.equal(readDraft.status, 200);
      assert.equal(readDraft.json.data.application.dpa, undefined);
      assert.equal(readDraft.json.data.application.contract.sourceAuthority, undefined);

      // Even if all 4 internal platform governance domains approve the legacy capability draft, production credentials stay BLOCKED for lack of signed DPA
      for (const [domain, token] of [
        ["security", TOKENS.securityLeadA],
        ["privacy", TOKENS.privacyOfficerA],
        ["finance", TOKENS.financeLeadA],
        ["business", TOKENS.businessVpA],
      ]) {
        const draftAppRes = await callApi(
          "POST",
          "/v1/partners/onboarding/applications/b32-legacy-sandbox-partner/approvals",
          { token, idem: `idem-b32-draft-approve-${domain}`, body: { domain } },
        );
        assert.equal(draftAppRes.status, 200);
      }
      const draftProdBlocked = await callApi(
        "POST",
        "/v1/partners/onboarding/applications/b32-legacy-sandbox-partner/environments/production/credentials/issue",
        { idem: "idem-b32-draft-prod-blocked", body: {} },
      );
      assert.equal(draftProdBlocked.status, 403);
      assert.match(draftProdBlocked.json.error.message, /DPA_NOT_COMPLETED/);

      // Generate launch pack v2 on the signed application and verify full version history [v1, v2]
      const packV2 = await callApi(
        "POST",
        `/v1/partners/onboarding/applications/${baseDossier.id}/launch-packs`,
        {
          idem: "idem-b32-pack-v2",
          body: {
            dataInventorySha256: sha256("lumina-data-inventory-v2"),
            supportPath: "https://support.ltm.internal/partners/lumina-v2",
            testAccountReference: "test_account_ref_lumina_sbx_02",
            rollbackPlanSha256: sha256("lumina-rollback-plan-v2"),
          },
        },
      );
      assert.equal(packV2.status, 201);
      assert.equal(packV2.json.data.version, 2);

      const packHistory = await callApi(
        "GET",
        `/v1/partners/onboarding/applications/${baseDossier.id}/launch-packs`,
      );
      assert.equal(packHistory.status, 200);
      assert.equal(packHistory.json.data.launchPacks.length, 2);
      assert.deepEqual(
        packHistory.json.data.launchPacks.map((p) => p.version),
        [1, 2],
      );
    } finally {
      server.close();
      await runtime.close();
      await pool.end();
    }
  },
);
