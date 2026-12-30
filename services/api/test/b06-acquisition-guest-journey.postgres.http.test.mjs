import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import { createCapabilityRegistry } from "@ltm/capabilities";
import { IdentitySessionAuthority, PostgresLifeTimeMachineRuntime } from "@ltm/core";
import { StaticTokenAuthenticator, createApiServer } from "../dist/index.js";

const postgresUrl = process.env.LTM_TEST_POSTGRES_URL;
const ISSUER_TOKEN = "b06-pg17-guest-issuer-workload-token-001";
const SHARE_SECRET = "ltm-b06-pg17-hmac-share-link-secret-20261220";

test(
  "B06 PostgreSQL 17 FORCE RLS + HTTP E2E: accessible experimentable landings, pre-consent attribution & expired share rejection, 6-part pre-upload disclosures, guest isolation, existing-email conflict recovery, atomic account upgrade + draft merge, and ad-blocker/low-bandwidth resilience",
  async (t) => {
    assert.ok(postgresUrl, "LTM_TEST_POSTGRES_URL is required for PostgreSQL 17 B06 verification");
    const tenantA = `tenant-b06-a-${randomUUID().slice(0, 8)}`;
    const runtime = await PostgresLifeTimeMachineRuntime.connect({
      connectionString: postgresUrl,
      applicationName: "ltm-b06-pg17-http-test",
    });

    const server = createApiServer({
      runtime,
      staticDirectory: null,
      appEnvironment: "test",
      capabilityRegistry: createCapabilityRegistry(),
      consumerGuestTenantId: tenantA,
      acquisitionShareLinkSecret: SHARE_SECRET,
      authenticator: new StaticTokenAuthenticator([
        {
          token: ISSUER_TOKEN,
          actorId: "guest-issuer-workload",
          tenantId: tenantA,
          roles: ["service_account"],
          permissions: ["identity:guest:issue"],
          allowedPurposes: ["consumer_guest_issuance"],
        },
      ]),
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const base = `http://127.0.0.1:${server.address().port}`;

    t.after(async () => {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(() => resolve()));
      await runtime.close();
    });

    // 1. B06-R01 + Deterministic Constraints #1 & #3:
    // Verify all 3 landing experiences & accessibility/low-bandwidth profiles; reject scientific lifespan prediction & privacy weakening
    for (const [experience, expectedTitle, mode] of [
      ["future_at_80", "看见 80 岁的自己", "standard"],
      ["family_ages_together", "一家人一起变老", "screen_reader"],
      ["letter_to_future_self", "给未来自己的信", "low_bandwidth"],
    ]) {
      const res = await fetch(
        `${base}/v1/consumer/acquisition/landing?experience=${experience}&accessibilityMode=${mode}&experiment=exp_hero_v2`,
      );
      assert.equal(res.status, 200);
      const { data } = await res.json();
      assert.equal(data.headline, expectedTitle);
      assert.equal(data.mandatoryDisclosures.aiGeneratedBadgeRequired, true);
      assert.equal(data.mandatoryDisclosures.participantConsentRequired, true);
      if (mode === "low_bandwidth") {
        assert.equal(data.deliveryProfile.preloadHeavyMedia, false);
        assert.equal(data.deliveryProfile.maxInitialPayloadKb, 48);
      }
      if (mode === "screen_reader") {
        assert.equal(data.deliveryProfile.ariaLandmarksEnhanced, true);
      }
    }

    // Constraint #1: Reject predictive longevity/health/real-appearance headline
    const predictiveRes = await fetch(`${base}/v1/consumer/acquisition/landing`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        experience: "future_at_80",
        customHeadline: "AI 科学预测寿命与真实容貌 100% 精准",
      }),
    });
    assert.equal(predictiveRes.status, 422);

    // Constraint #3: Reject experiment attempting to weaken mandatory privacy disclosures
    const weakenedPrivacyRes = await fetch(`${base}/v1/consumer/acquisition/landing`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        experience: "future_at_80",
        experiment: "exp_dark_pattern",
        weakenPrivacyDisclosure: true,
      }),
    });
    assert.equal(weakenedPrivacyRes.status, 422);

    // 2. Negative Case 1 (分享链接过期) & Valid Signed Share Link Attribution (B06-R03)
    const expiredShareRes = await fetch(`${base}/v1/consumer/acquisition/share-links`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${ISSUER_TOKEN}`,
        "content-type": "application/json",
        "idempotency-key": "b06-issue-expired-share",
      },
      body: JSON.stringify({
        experience: "family_ages_together",
        source: "wechat_moments",
        creative: "festival_card_v1",
        experiment: "exp_family_b",
        partner: "partner_studio_hz",
        referralCode: "REF2026HZ",
        ttlSeconds: -60,
      }),
    });
    assert.equal(expiredShareRes.status, 201);
    const { shareToken: expiredShareToken } = (await expiredShareRes.json()).data;

    const expiredLandingRes = await fetch(
      `${base}/v1/consumer/acquisition/landing?shareToken=${encodeURIComponent(expiredShareToken)}`,
    );
    assert.equal(expiredLandingRes.status, 403);
    assert.match((await expiredLandingRes.json()).error.message, /SHARE_LINK_EXPIRED/);

    const validShareRes = await fetch(`${base}/v1/consumer/acquisition/share-links`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${ISSUER_TOKEN}`,
        "content-type": "application/json",
        "idempotency-key": "b06-issue-valid-share",
      },
      body: JSON.stringify({
        experience: "family_ages_together",
        source: "wechat_share",
        creative: "family_reunion_v3",
        experiment: "exp_family_v3",
        partner: "studio_shanghai_01",
        referralCode: "FAM888",
        ttlSeconds: 3600,
      }),
    });
    assert.equal(validShareRes.status, 201);
    const { shareToken: validShareToken } = (await validShareRes.json()).data;

    // Issue two distinct anonymous guest sessions to verify guest-token session isolation (Constraint #2)
    async function issueGuest(deviceId, idem) {
      const res = await fetch(`${base}/v1/auth/guest/session`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${ISSUER_TOKEN}`,
          "content-type": "application/json",
          "idempotency-key": idem,
        },
        body: JSON.stringify({ deviceId }),
      });
      assert.equal(res.status, 201);
      return (await res.json()).session;
    }

    const guest1 = await issueGuest("mobile-safari-device-1", "b06-guest-1");
    const guest2 = await issueGuest("mobile-safari-device-2", "b06-guest-2");

    // 3. B06-R03: Reject pre-consent sensitive profiling in attribution
    const sensitiveAttrRes = await fetch(`${base}/v1/consumer/acquisition/journeys`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-sensitive-attr",
      },
      body: JSON.stringify({
        experience: "future_at_80",
        attribution: {
          source: "ad_feed",
          creative: "hero_80",
          experiment: "exp_a",
          biometricFaceScore: 0.94,
        },
      }),
    });
    assert.equal(sensitiveAttrRes.status, 422);

    // Start valid guest journey via verified share link in low_bandwidth mode
    const startJourneyRes = await fetch(`${base}/v1/consumer/acquisition/journeys`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-start-guest-1",
      },
      body: JSON.stringify({
        shareToken: validShareToken,
        accessibilityMode: "low_bandwidth",
        retentionHours: 12,
      }),
    });
    assert.equal(startJourneyRes.status, 201);
    const { journey: startedJourney } = (await startJourneyRes.json()).data;
    assert.equal(startedJourney.experience, "family_ages_together");
    assert.equal(startedJourney.attribution.partner, "studio_shanghai_01");
    assert.equal(startedJourney.attribution.referralCode, "FAM888");
    assert.equal(startedJourney.retentionHours, 12);

    // Constraint #2: Guest 2 token MUST NOT read Guest 1's journey
    const crossGuestRead = await fetch(
      `${base}/v1/consumer/acquisition/journeys/${encodeURIComponent(guest1.actorId)}`,
      {
        headers: {
          authorization: `Bearer ${guest2.accessToken}`,
          "x-purpose": "age_transformation",
        },
      },
    );
    assert.equal(crossGuestRead.status, 403);

    // 4. B06-R04: Upload preflight MUST fail closed before accepting all 6 pre-upload disclosures
    const blockedPreflightRes = await fetch(`${base}/v1/consumer/acquisition/upload-preflight`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-preflight-before-disclosure",
      },
      body: JSON.stringify({
        draftId: "draft-family-001",
        templateId: "tpl-family-timeline",
        targetAges: [10, 35, 65, 80],
      }),
    });
    assert.equal(blockedPreflightRes.status, 409);
    assert.equal((await blockedPreflightRes.json()).error.code, "CONSENT_REQUIRED");

    // Partial disclosure (refundBoundary: false) must also fail closed
    const partialDisclosureRes = await fetch(`${base}/v1/consumer/acquisition/disclosures`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-partial-disclosure",
      },
      body: JSON.stringify({
        illustrativeAging: true,
        aiGeneratedLabel: true,
        participantAuthorization: true,
        retentionDays: 30,
        pricingTerms: true,
        refundBoundary: false,
      }),
    });
    assert.equal(partialDisclosureRes.status, 409);
    assert.equal((await partialDisclosureRes.json()).error.code, "CONSENT_REQUIRED");

    // Accept full 6-part pre-upload disclosures
    const fullDisclosureRes = await fetch(`${base}/v1/consumer/acquisition/disclosures`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-full-disclosure",
      },
      body: JSON.stringify({
        illustrativeAging: true,
        aiGeneratedLabel: true,
        participantAuthorization: true,
        retentionDays: 30,
        pricingTerms: true,
        refundBoundary: true,
      }),
    });
    assert.equal(fullDisclosureRes.status, 200);

    // 5. B06-R05 & Negative Case 3 (广告拦截导致埋点缺失):
    // Simulate ad-blocker blocking client telemetry beacons (0 client funnel events sent yet), save low-bandwidth recovery checkpoint, and verify preflight + draft creation still succeeds cleanly with server-side milestones!
    const checkpointRes = await fetch(`${base}/v1/consumer/acquisition/checkpoints`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-checkpoint-adblock",
      },
      body: JSON.stringify({
        step: "upload_preflight",
        draftId: "draft-family-001",
        networkProfile: "low_bandwidth",
        adBlockerDetected: true,
      }),
    });
    assert.equal(checkpointRes.status, 200);
    const checkpointJourney = (await checkpointRes.json()).data.journey;
    assert.equal(checkpointJourney.lastCheckpoint.adBlockerDetected, true);
    assert.ok(checkpointJourney.serverMilestones.includes("server_side_funnel_fallback_active"));

    const preflightOkRes = await fetch(`${base}/v1/consumer/acquisition/upload-preflight`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-preflight-ok",
      },
      body: JSON.stringify({
        draftId: "draft-family-001",
        templateId: "tpl-family-timeline",
        targetAges: [10, 35, 65, 80],
      }),
    });
    assert.equal(preflightOkRes.status, 201);
    assert.equal((await preflightOkRes.json()).data.draftId, "draft-family-001");

    // Funnel telemetry deduplication & raw-photo rejection (B06-R05)
    const rawPhotoEventRes = await fetch(`${base}/v1/consumer/acquisition/funnel-events`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-funnel-raw-photo",
      },
      body: JSON.stringify({
        eventId: "evt-raw-photo-1",
        name: "preview_uploaded",
        occurredAt: new Date().toISOString(),
        properties: { previewImage: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQ==" },
      }),
    });
    assert.equal(rawPhotoEventRes.status, 422);

    const cleanEventPayload = {
      eventId: "evt-preview-shown-1",
      name: "preview_shown",
      occurredAt: "2026-12-20T05:30:00.000Z",
      properties: { latencyMs: 420, lowBandwidth: true },
    };
    const ev1 = await fetch(`${base}/v1/consumer/acquisition/funnel-events`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-funnel-1a",
      },
      body: JSON.stringify(cleanEventPayload),
    });
    assert.equal(ev1.status, 201);
    assert.equal((await ev1.json()).data.deduplicated, false);

    const ev2 = await fetch(`${base}/v1/consumer/acquisition/funnel-events`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "age_transformation",
        "idempotency-key": "b06-funnel-1b",
      },
      body: JSON.stringify(cleanEventPayload),
    });
    assert.equal(ev2.status, 200);
    assert.equal((await ev2.json()).data.deduplicated, true);

    // 6. B06-R02: Protected actions (cross_device_save, payment, family_collaboration) block guest before upgrade
    for (const action of ["cross_device_save", "payment", "family_collaboration"]) {
      const protectedRes = await fetch(`${base}/v1/consumer/acquisition/protected-action`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${guest1.accessToken}`,
          "content-type": "application/json",
          "x-purpose": "age_transformation",
          "idempotency-key": `b06-protected-${action}`,
        },
        body: JSON.stringify({ action }),
      });
      assert.equal(protectedRes.status, 403);
      const errBody = await protectedRes.json();
      assert.match(errBody.error.message, /ACCOUNT_UPGRADE_REQUIRED/);
    }

    // 7. Negative Case 2 (访客升级时邮箱已存在):
    // Seed an existing registered email -> guest upgrade with that email fails with 409 VERSION_CONFLICT while keeping guest session & draft 100% intact!
    const existingSeedRes = await fetch(`${base}/v1/consumer/acquisition/existing-accounts`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${ISSUER_TOKEN}`,
        "content-type": "application/json",
        "idempotency-key": "b06-seed-existing-email",
      },
      body: JSON.stringify({
        email: "existing.member@example.com",
        password: "ExistingAccount!2026Secure",
      }),
    });
    assert.equal(existingSeedRes.status, 201);

    const duplicateEmailUpgradeRes = await fetch(`${base}/v1/consumer/acquisition/upgrade`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "account_upgrade",
        "idempotency-key": "b06-upgrade-dup-email",
      },
      body: JSON.stringify({
        email: "EXISTING.MEMBER@example.com",
        password: "NewUpgradePassword!2026",
      }),
    });
    assert.equal(duplicateEmailUpgradeRes.status, 409);
    const dupErr = await duplicateEmailUpgradeRes.json();
    assert.match(dupErr.error.message, /EMAIL_ALREADY_REGISTERED/);

    // Verify guest1 session and draft-family-001 are STILL active and uncorrupted after the email conflict!
    const stillActiveJourneyRes = await fetch(`${base}/v1/consumer/acquisition/journeys`, {
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "x-purpose": "age_transformation",
      },
    });
    assert.equal(stillActiveJourneyRes.status, 200);

    // 8. B06-R02 Happy-Path Upgrade & Merge with a unique email
    const successUpgradeRes = await fetch(`${base}/v1/consumer/acquisition/upgrade`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "content-type": "application/json",
        "x-purpose": "account_upgrade",
        "idempotency-key": "b06-upgrade-unique-email",
      },
      body: JSON.stringify({
        email: "upgraded.family@example.com",
        password: "UpgradedConsumer!2026Secure",
      }),
    });
    assert.equal(successUpgradeRes.status, 200);
    const { data: upgradedData } = await successUpgradeRes.json();
    assert.deepEqual(upgradedData.migratedRecordIds, ["draft-family-001"]);
    assert.match(upgradedData.upgradedAccountId, /^consumer-[0-9a-f]{24}$/);

    // Old guest token is now revoked (401), and upgraded consumer token passes protected actions & owns draft-family-001 in PG17!
    const oldGuestCheck = await fetch(`${base}/v1/session`, {
      headers: {
        authorization: `Bearer ${guest1.accessToken}`,
        "x-purpose": "age_transformation",
        "x-ltm-surface": "consumer-ui",
      },
    });
    assert.equal(oldGuestCheck.status, 401);

    for (const action of ["cross_device_save", "payment", "family_collaboration"]) {
      const allowedRes = await fetch(`${base}/v1/consumer/acquisition/protected-action`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${upgradedData.session.accessToken}`,
          "content-type": "application/json",
          "x-purpose": "age_transformation",
          "idempotency-key": `b06-upgraded-allowed-${action}`,
        },
        body: JSON.stringify({ action }),
      });
      assert.equal(allowedRes.status, 200);
      assert.equal((await allowedRes.json()).data.allowed, true);
    }

    const authority = new IdentitySessionAuthority(runtime);
    const consumerActor = await authority.verifyAccessToken({
      tenantId: tenantA,
      accessToken: upgradedData.session.accessToken,
      purpose: "age_transformation",
      requestId: "b06-verify-merged-draft",
    });
    const mergedDraft = await runtime.getRecord(consumerActor, "timeline.drafts", "draft-family-001");
    assert.equal(mergedDraft.ownerActorId, upgradedData.upgradedAccountId);
    assert.equal(mergedDraft.data.upgradedFromGuestActorId, guest1.actorId);

    // 9. D4 Concurrent Duplicate-Email Race Check:
    // Issue guest3 -> guest2 and guest3 concurrently attempt to upgrade to the SAME fresh email;
    // one wins (200), the losing guest receives 409 EMAIL_ALREADY_REGISTERED AND its guest session token stays 200 active!
    const guest3 = await issueGuest("mobile-safari-device-3", "b06-guest-3");

    const [raceRes2, raceRes3] = await Promise.all([
      fetch(`${base}/v1/consumer/acquisition/upgrade`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${guest2.accessToken}`,
          "content-type": "application/json",
          "x-purpose": "account_upgrade",
          "idempotency-key": "b06-race-guest-2",
        },
        body: JSON.stringify({
          email: "concurrent.race@example.com",
          password: "ConcurrentUpgrade!2026Secure",
        }),
      }),
      fetch(`${base}/v1/consumer/acquisition/upgrade`, {
        method: "POST",
        headers: {
          authorization: `Bearer ${guest3.accessToken}`,
          "content-type": "application/json",
          "x-purpose": "account_upgrade",
          "idempotency-key": "b06-race-guest-3",
        },
        body: JSON.stringify({
          email: "concurrent.race@example.com",
          password: "ConcurrentUpgrade!2026Secure",
        }),
      }),
    ]);
    assert.deepEqual([raceRes2.status, raceRes3.status].sort((a, b) => a - b), [200, 409]);
    const losingGuest = raceRes2.status === 409 ? guest2 : guest3;
    const losingSessionCheck = await fetch(`${base}/v1/session`, {
      headers: {
        authorization: `Bearer ${losingGuest.accessToken}`,
        "x-purpose": "age_transformation",
      },
    });
    assert.equal(losingSessionCheck.status, 200, "losing concurrent guest session must remain active and unrevoked");

    // 10. D3 Fail-Closed Missing Share-Link Secret Check:
    const unconfiguredServer = createApiServer({
      runtime,
      staticDirectory: null,
      appEnvironment: "test",
      capabilityRegistry: createCapabilityRegistry(),
      consumerGuestTenantId: tenantA,
      authenticator: new StaticTokenAuthenticator([
        {
          token: ISSUER_TOKEN,
          actorId: "guest-issuer-workload",
          tenantId: tenantA,
          roles: ["service_account"],
          permissions: ["identity:guest:issue"],
          allowedPurposes: ["consumer_guest_issuance"],
        },
      ]),
    });
    unconfiguredServer.listen(0, "127.0.0.1");
    await once(unconfiguredServer, "listening");
    try {
      const unconfiguredBase = `http://127.0.0.1:${unconfiguredServer.address().port}`;
      const missingSecretRes = await fetch(`${unconfiguredBase}/v1/consumer/acquisition/landing?experience=future_at_80`);
      assert.equal(missingSecretRes.status, 503);
      assert.equal((await missingSecretRes.json()).error.code, "CONFIGURATION_INVALID");
    } finally {
      unconfiguredServer.closeAllConnections();
      await new Promise((resolve) => unconfiguredServer.close(() => resolve()));
    }
  },
);
