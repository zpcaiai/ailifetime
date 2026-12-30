import assert from "node:assert/strict";
import test from "node:test";
import {
  B17_DEFAULT_VISIBLE_AI_LABEL,
  B17_MEMORIAL_AI_RECONSTRUCTION_LABEL,
  b17Sha256,
  generateB17SigningKeyPair,
  mintB17UnguessableTraceId,
  signB17ProvenanceManifest,
} from "../dist/b17-safety-provenance-engine.js";
import {
  assertB10PublicSharePayloadMinimized,
  buildB10ExportArtifactBundle,
  buildB10PublicShareCrawlerCard,
  evaluateB10ExportEntitlement,
  evaluateB10ShareVisibilityAndCrawlerPolicy,
  hashB10SharePasscode,
  mintB10ShareToken,
  parseB10PublicTokenEnvelope,
  projectB10SafePublicShareView,
  verifyB10ArtifactProvenanceAndImplicitWatermark,
  verifyB10SharePasscode,
  verifyB10ShareTokenMac,
} from "../dist/b10-export-share-engine.js";

const NOW_ISO = "2026-12-26T00:00:00.000Z";

function makeSignedB17Fixture(memorial = false) {
  const keyMaterial = generateB17SigningKeyPair("b17-key-b10-unit");
  const traceId = mintB17UnguessableTraceId();
  const outputSha256 = b17Sha256("certified-b10-output-bytes");
  const manifest = signB17ProvenanceManifest({
    tenantId: "tenant_alpha",
    workId: "work_b10_unit_1",
    workKind: "timeline_image",
    traceId,
    sourceAssetId: "asset_b10_unit_1",
    sourceSha256: b17Sha256("source-photo-bytes"),
    outputSha256,
    modelVersion: "age-v2.4",
    templateId: "tpl_decade_classic",
    channel: "consumer_web",
    subjectClass: memorial ? "memorial_deceased" : "private_consented_subject",
    memorialAiReconstruction: memorial,
    visibleAiLabel: memorial
      ? B17_MEMORIAL_AI_RECONSTRUCTION_LABEL
      : B17_DEFAULT_VISIBLE_AI_LABEL,
    policyVersion: "ltm.b17-safety-policy.v2",
    issuedAt: NOW_ISO,
    signingKey: keyMaterial,
  });
  return { keyMaterial, traceId, outputSha256, manifest };
}

test("B10 engine 1: B10-R01 & Constraint 1 — 5 export formats, plan-tier entitlements & strict ban on paid AI-label removal", () => {
  // Unknown policyVersion fails closed with 503
  assert.throws(
    () =>
      evaluateB10ExportEntitlement({
        policyVersion: "ltm.b10-export-share-policy.v999",
        verifiedPlanTier: "pro",
        format: "single_image",
        nowIso: NOW_ISO,
      }),
    (err) => err?.code === "CONFIGURATION_INVALID" && err?.httpStatus === 503,
  );

  // Free plan allows single_image, grid, short_video at sd_720p with required decorative brand watermark
  const freeGrid = evaluateB10ExportEntitlement({
    verifiedPlanTier: "free",
    format: "grid",
    gridCellCount: 6,
    nowIso: NOW_ISO,
  });
  assert.equal(freeGrid.resolution, "sd_720p");
  assert.equal(freeGrid.gridCellCount, 6);
  assert.equal(freeGrid.decorativeBrandWatermarkApplied, true);
  assert.equal(freeGrid.mandatoryVisibleAiLabelApplied, true);

  // Free plan blocks print & uhd_4k & captioned_video & self-claimed pro upgrade
  assert.throws(
    () =>
      evaluateB10ExportEntitlement({
        verifiedPlanTier: "free",
        format: "print",
        nowIso: NOW_ISO,
      }),
    (err) => err?.code === "AUTH_FORBIDDEN",
  );
  assert.throws(
    () =>
      evaluateB10ExportEntitlement({
        verifiedPlanTier: "free",
        requestedPlanTier: "pro",
        format: "single_image",
        nowIso: NOW_ISO,
      }),
    (err) => err?.code === "AUTH_FORBIDDEN",
  );

  // Pro plan supports print (tiff / pdf_print / png_300dpi) and captioned_video
  const proPrint = evaluateB10ExportEntitlement({
    verifiedPlanTier: "pro",
    format: "print",
    containerFormat: "pdf_print",
    brandWatermarkMode: "minimal_corner_brand",
    nowIso: NOW_ISO,
  });
  assert.equal(proPrint.resolution, "print_300dpi");
  assert.equal(proPrint.dimensions.dpi, 300);
  assert.equal(proPrint.decorativeBrandWatermarkApplied, false);
  assert.equal(proPrint.mandatoryVisibleAiLabelApplied, true);

  const plusCaptioned = evaluateB10ExportEntitlement({
    verifiedPlanTier: "plus",
    format: "captioned_video",
    containerFormat: "mp4",
    captionLanguage: "zh-CN",
    nowIso: NOW_ISO,
  });
  assert.equal(plusCaptioned.captionLanguage, "zh-CN");
  assert.equal(plusCaptioned.resolution, "hd_1080p");

  // Deterministic Constraint 1: Even white_label_partner or pro CANNOT request AI label removal
  for (const illegalKey of ["removeMandatoryAiLabel", "removeAiLabel", "stripProvenance", "hideAiLabel"]) {
    assert.throws(
      () =>
        evaluateB10ExportEntitlement({
          verifiedPlanTier: "white_label_partner",
          format: "single_image",
          nowIso: NOW_ISO,
          [illegalKey]: true,
        }),
      (err) =>
        err?.code === "VALIDATION_FAILED" &&
        err?.details?.catalogCode === "MANDATORY_AI_LABEL_NON_REMOVABLE",
    );
  }
});

test("B10 engine 2: B10-R03, Constraint 3 & Negative Case 3 — visible AI label + C2PA metadata + transcoding-resilient 8-band implicit watermark", () => {
  const { keyMaterial, traceId, outputSha256, manifest } = makeSignedB17Fixture(false);
  const entitlement = evaluateB10ExportEntitlement({
    verifiedPlanTier: "pro",
    format: "short_video",
    containerFormat: "mp4",
    resolution: "uhd_4k",
    nowIso: NOW_ISO,
  });

  const bundle = buildB10ExportArtifactBundle({
    tenantId: "tenant_alpha",
    tenantWatermarkSecret: "tenant-alpha-wm-secret-v1",
    exportId: "exp_b10_unit_1",
    workId: "work_b10_unit_1",
    entitlement,
    visibleLabelText: B17_DEFAULT_VISIBLE_AI_LABEL,
    memorialAiReconstruction: false,
    serviceProviderId: "ltm-official-cn",
    serviceProviderName: "AI 人生时光机",
    traceId,
    upstreamOutputSha256: outputSha256,
    b17Manifest: manifest,
    b17PublicKeyPem: keyMaterial.publicKeyPem,
    exportedAtIso: NOW_ISO,
  });

  // 1. Intact container metadata + intact implicit watermark -> verified_full_container_and_implicit
  const fullVerify = verifyB10ArtifactProvenanceAndImplicitWatermark({
    expectedBundle: bundle,
    expectedB17Manifest: manifest,
    b17PublicKeyPem: keyMaterial.publicKeyPem,
    expectedTenantId: "tenant_alpha",
    tenantWatermarkSecret: "tenant-alpha-wm-secret-v1",
    observedContainerMetadata: bundle.containerMetadata,
    observedImplicitBands: bundle.implicitWatermark.bands,
  });
  assert.equal(fullVerify.verified, true);
  assert.equal(fullVerify.verificationMode, "verified_full_container_and_implicit");
  assert.equal(fullVerify.matchedBandCount, 8);
  assert.equal(fullVerify.recoveredTraceId, traceId);

  // 2. Negative Case 3: Social transcoding strips container metadata completely AND corrupts 3 of 8 bands -> STILL recovers via quorum (5/8)!
  const transcodedBands = bundle.implicitWatermark.bands.map((b, idx) => (idx < 3 ? "0".repeat(64) : b));
  const transcodeRecovered = verifyB10ArtifactProvenanceAndImplicitWatermark({
    expectedBundle: bundle,
    expectedB17Manifest: manifest,
    b17PublicKeyPem: keyMaterial.publicKeyPem,
    expectedTenantId: "tenant_alpha",
    tenantWatermarkSecret: "tenant-alpha-wm-secret-v1",
    observedContainerMetadata: null,
    observedImplicitBands: transcodedBands,
  });
  assert.equal(transcodeRecovered.verified, true);
  assert.equal(transcodeRecovered.verificationMode, "verified_implicit_watermark_after_transcode");
  assert.equal(transcodeRecovered.containerMetadataPresent, false);
  assert.equal(transcodeRecovered.matchedBandCount, 5);
  assert.equal(transcodeRecovered.recoveredTraceId, traceId);
  assert.equal(transcodeRecovered.recoveredServiceProviderId, "ltm-official-cn");

  // 3. Forged container metadata (including serviceProviderName / exportedAt / extra key with unchanged digest) fails closed even if implicit bands match
  for (const mutatedMeta of [
    { ...bundle.containerMetadata, serviceProviderId: "forged-provider" },
    { ...bundle.containerMetadata, serviceProviderName: "Forged Official Authority" },
    { ...bundle.containerMetadata, exportedAt: "2026-12-31T23:59:59.000Z" },
    { ...bundle.containerMetadata, injectedExtraField: "smuggled" },
  ]) {
    const forgedVerify = verifyB10ArtifactProvenanceAndImplicitWatermark({
      expectedBundle: bundle,
      expectedB17Manifest: manifest,
      b17PublicKeyPem: keyMaterial.publicKeyPem,
      expectedTenantId: "tenant_alpha",
      tenantWatermarkSecret: "tenant-alpha-wm-secret-v1",
      observedContainerMetadata: mutatedMeta,
      observedImplicitBands: bundle.implicitWatermark.bands,
    });
    assert.equal(forgedVerify.verified, false);
    assert.equal(forgedVerify.verificationMode, "tampered_or_unverified");
  }

  // 4. Stripped metadata + fewer than 5 bands surviving (4/8) fails closed
  const heavilyDestroyedBands = bundle.implicitWatermark.bands.map((b, idx) => (idx < 4 ? null : b));
  const unverified = verifyB10ArtifactProvenanceAndImplicitWatermark({
    expectedBundle: bundle,
    expectedB17Manifest: manifest,
    b17PublicKeyPem: keyMaterial.publicKeyPem,
    expectedTenantId: "tenant_alpha",
    tenantWatermarkSecret: "tenant-alpha-wm-secret-v1",
    observedContainerMetadata: null,
    observedImplicitBands: heavilyDestroyedBands,
  });
  assert.equal(unverified.verified, false);
  assert.equal(unverified.verificationMode, "tampered_or_unverified");
});

test("B10 engine 3: B10-R02, B10-R05 & Negative Case 1 — default-private visibility, 256-bit token MAC, passcode scrypt & minor/sensitive noindex", () => {
  // Default visibility is private
  const defPriv = evaluateB10ShareVisibilityAndCrawlerPolicy({
    verifiedPlanTier: "free",
    containsMinor: false,
    nowIso: NOW_ISO,
  });
  assert.equal(defPriv.visibility, "private");
  assert.equal(defPriv.accessMode, "owner_only");
  assert.equal(defPriv.indexable, false);

  // Non-private without explicitVisibilityConfirmed fails closed
  assert.throws(
    () =>
      evaluateB10ShareVisibilityAndCrawlerPolicy({
        verifiedPlanTier: "plus",
        visibility: "link",
        containsMinor: false,
        nowIso: NOW_ISO,
      }),
    (err) => err?.code === "VALIDATION_FAILED",
  );

  // Minor work: public forbidden, link requires guardianVerified & forces noindex + disables social crawler card
  assert.throws(
    () =>
      evaluateB10ShareVisibilityAndCrawlerPolicy({
        verifiedPlanTier: "pro",
        visibility: "public",
        explicitVisibilityConfirmed: true,
        containsMinor: true,
        guardianVerified: true,
        nowIso: NOW_ISO,
      }),
    (err) => err?.code === "GUARDIAN_VERIFICATION_REQUIRED",
  );
  const minorLink = evaluateB10ShareVisibilityAndCrawlerPolicy({
    verifiedPlanTier: "pro",
    visibility: "link",
    explicitVisibilityConfirmed: true,
    containsMinor: true,
    guardianVerified: true,
    allowCrawlerIndexing: true,
    nowIso: NOW_ISO,
  });
  assert.equal(minorLink.indexable, false);
  assert.equal(minorLink.crawlerCardEnabled, false);
  assert.match(minorLink.robotsDirective, /noindex/);

  // Adult public non-sensitive share with explicit allowCrawlerIndexing: true allows indexing & OG card
  const adultPublic = evaluateB10ShareVisibilityAndCrawlerPolicy({
    verifiedPlanTier: "pro",
    visibility: "public",
    explicitVisibilityConfirmed: true,
    containsMinor: false,
    allowCrawlerIndexing: true,
    nowIso: NOW_ISO,
  });
  assert.equal(adultPublic.indexable, true);
  assert.equal(adultPublic.crawlerCardEnabled, true);

  // Private share with allowed_actors is strictly rejected (must use explicit 'link' visibility)
  assert.throws(
    () =>
      evaluateB10ShareVisibilityAndCrawlerPolicy({
        verifiedPlanTier: "pro",
        visibility: "private",
        accessMode: "allowed_actors",
        allowedActorIds: ["user-bob"],
        containsMinor: false,
        nowIso: NOW_ISO,
      }),
    (err) => err?.code === "VALIDATION_FAILED",
  );

  // Memorial/sensitive adult public share forces noindex AND disables social crawler card
  const memorialPublic = evaluateB10ShareVisibilityAndCrawlerPolicy({
    verifiedPlanTier: "pro",
    visibility: "public",
    explicitVisibilityConfirmed: true,
    containsMinor: false,
    memorialAiReconstruction: true,
    allowCrawlerIndexing: true,
    nowIso: NOW_ISO,
  });
  assert.equal(memorialPublic.indexable, false);
  assert.equal(memorialPublic.crawlerCardEnabled, false);
  assert.match(memorialPublic.robotsDirective, /noindex/);

  // 256-bit token & passcode verification
  const minted = mintB10ShareToken("tenant_alpha", "pepper-secret-alpha");
  const parsed = parseB10PublicTokenEnvelope(minted.rawShareToken, "b10sh");
  assert.ok(parsed);
  assert.equal(parsed.tenantId, "tenant_alpha");
  assert.equal(parsed.lookupId, minted.tokenLookupId);
  assert.equal(
    verifyB10ShareTokenMac({
      tenantId: parsed.tenantId,
      secretPart: parsed.secretPart,
      tenantTokenPepper: "pepper-secret-alpha",
      expectedMacHex: minted.tokenMacHex,
    }),
    true,
  );
  assert.equal(
    verifyB10ShareTokenMac({
      tenantId: parsed.tenantId,
      secretPart: `${parsed.secretPart.slice(0, -1)}X`,
      tenantTokenPepper: "pepper-secret-alpha",
      expectedMacHex: minted.tokenMacHex,
    }),
    false,
  );

  const pw = hashB10SharePasscode("FamilyOnly#2026");
  assert.equal(
    verifyB10SharePasscode({
      candidatePasscode: "FamilyOnly#2026",
      passcodeSaltHex: pw.passcodeSaltHex,
      passcodeHashHex: pw.passcodeHashHex,
    }),
    true,
  );
  assert.equal(
    verifyB10SharePasscode({
      candidatePasscode: "WrongGuess#2026",
      passcodeSaltHex: pw.passcodeSaltHex,
      passcodeHashHex: pw.passcodeHashHex,
    }),
    false,
  );
});

test("B10 engine 4: B10-R04 — public share projection firewall blocks raw photo, account, exact birthday, internal job ID & family PII", () => {
  const { keyMaterial, traceId, outputSha256, manifest } = makeSignedB17Fixture(false);
  const entitlement = evaluateB10ExportEntitlement({
    verifiedPlanTier: "plus",
    format: "single_image",
    nowIso: NOW_ISO,
  });
  const bundle = buildB10ExportArtifactBundle({
    tenantId: "tenant_alpha",
    tenantWatermarkSecret: "wm-sec",
    exportId: "exp_1",
    workId: "work_b10_unit_1",
    entitlement,
    visibleLabelText: B17_DEFAULT_VISIBLE_AI_LABEL,
    memorialAiReconstruction: false,
    serviceProviderId: "ltm-official-cn",
    serviceProviderName: "AI 人生时光机",
    traceId,
    upstreamOutputSha256: outputSha256,
    b17Manifest: manifest,
    b17PublicKeyPem: keyMaterial.publicKeyPem,
    exportedAtIso: NOW_ISO,
  });
  const policy = evaluateB10ShareVisibilityAndCrawlerPolicy({
    verifiedPlanTier: "plus",
    visibility: "link",
    explicitVisibilityConfirmed: true,
    containsMinor: false,
    nowIso: NOW_ISO,
  });

  // Title with exact birthdate, email, or predictive claim is rejected
  assert.throws(
    () =>
      projectB10SafePublicShareView({
        publicShareViewId: "shv_1",
        format: "single_image",
        containerFormat: "jpeg",
        resolution: "hd_1080p",
        displayTitle: "生日 1992-08-19 的时光轴",
        targetAges: [10, 40, 80],
        signedMediaAccessPath: "/v1/public/shares/b10/tok/media?sig=abc",
        signedMediaExpiresAt: "2026-12-26T00:05:00.000Z",
        visibleOverlay: bundle.visibleOverlay,
        crawlerDecision: policy,
      }),
    (err) => err?.code === "VALIDATION_FAILED",
  );

  const safeView = projectB10SafePublicShareView({
    publicShareViewId: "shv_1",
    format: "single_image",
    containerFormat: "jpeg",
    resolution: "hd_1080p",
    displayTitle: "我的 0–80 岁艺术时光印象",
    targetAges: [10, 40, 80],
    signedMediaAccessPath: "/v1/public/shares/b10/tok/media?sig=abc",
    signedMediaExpiresAt: "2026-12-26T00:05:00.000Z",
    visibleOverlay: bundle.visibleOverlay,
    crawlerDecision: policy,
  });
  assert.deepEqual(safeView.illustrativeAgeLabels, [
    "10 岁 AI 艺术示意",
    "40 岁 AI 艺术示意",
    "80 岁 AI 艺术示意",
  ]);
  assert.equal("ownerActorId" in safeView, false);
  assert.equal("sourceAssetId" in safeView, false);
  assert.equal("generationJobId" in safeView, false);
  assert.equal("participantIds" in safeView, false);

  const card = buildB10PublicShareCrawlerCard({
    view: safeView,
    previewCardSignedPath: "/v1/public/shares/b10/tok/preview?sig=def",
  });
  assert.match(card.ogTitle, /AI 艺术示意/);

  // Mutation test: injecting any prohibited field or raw internal b17trc_ trace ID triggers firewall error
  for (const badPayload of [
    { ...safeView, generationJobId: "job_secret_1" },
    { ...safeView, shareId: "shr_internal_1" },
    { ...safeView, workId: "work_internal_1" },
    { ...safeView, exportId: "exp_internal_1" },
    { ...safeView, shortCode: "b10s.secret.123" },
    { ...safeView, displayTitle: `leaked ${traceId}` },
  ]) {
    assert.throws(
      () => assertB10PublicSharePayloadMinimized(badPayload),
      (err) => err?.code === "INTERNAL_ERROR",
    );
  }
});
