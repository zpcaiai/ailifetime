import assert from "node:assert/strict";
import test from "node:test";

import {
  B54DomainError,
  assertB54NoPrivateComponentFork,
  auditB54ComponentSpec,
  buildB54DesignSystemManifest,
  evaluateB54ThemeOverride,
} from "../dist/b54-design-system-engine.js";

test("B54 rejects invisible low-contrast tenant themes and white-label hiding of safety/consent components", () => {
  assert.throws(
    () =>
      evaluateB54ThemeOverride({
        tenantId: "t1",
        textForegroundHex: "#EEEEEE",
        surfaceBackgroundHex: "#FFFFFF",
        hideSafetyOrConsentBanner: false,
        hideAiDisclosureBadge: false,
      }),
    (err) => err instanceof B54DomainError && err.code === "B54_CONTRAST_BELOW_WCAG_AA",
  );

  assert.throws(
    () =>
      evaluateB54ThemeOverride({
        tenantId: "t1",
        textForegroundHex: "#111111",
        surfaceBackgroundHex: "#FFFFFF",
        hideSafetyOrConsentBanner: true,
        hideAiDisclosureBadge: false,
      }),
    (err) => err instanceof B54DomainError && err.code === "B54_SAFETY_CONSENT_HIDE_FORBIDDEN",
  );

  const ok = evaluateB54ThemeOverride({
    tenantId: "t1",
    textForegroundHex: "#111111",
    surfaceBackgroundHex: "#FFFFFF",
    hideSafetyOrConsentBanner: false,
    hideAiDisclosureBadge: false,
  });
  assert.ok(ok.contrastRatio >= 15);
});

test("B54 rejects keyboard-inoperable upload, mobile large-font truncation, and private component forks", () => {
  assert.throws(
    () =>
      auditB54ComponentSpec({
        component: "upload",
        keyboardOperable: false,
        screenReaderLabeled: true,
        focusRingVisible: true,
        minTouchTargetPx: 48,
        truncatesAt200PercentFontScale: false,
        supportsMultilingualLongText: true,
      }),
    (err) => err instanceof B54DomainError && err.code === "B54_KEYBOARD_INACCESSIBLE",
  );

  assert.throws(
    () =>
      auditB54ComponentSpec({
        component: "participant_consent",
        keyboardOperable: true,
        screenReaderLabeled: true,
        focusRingVisible: true,
        minTouchTargetPx: 48,
        truncatesAt200PercentFontScale: true,
        supportsMultilingualLongText: true,
      }),
    (err) => err instanceof B54DomainError && err.code === "B54_LARGE_FONT_TRUNCATION_FORBIDDEN",
  );

  assert.throws(
    () => assertB54NoPrivateComponentFork({ importPath: "apps/partner/local-fork-button", isPrivateBusinessFork: true }),
    (err) => err instanceof B54DomainError && err.code === "B54_PRIVATE_COMPONENT_FORK_FORBIDDEN",
  );

  const manifest = buildB54DesignSystemManifest();
  assert.equal(manifest.components.length, 12);
  assert.equal(manifest.tokenCategories.length, 8);
});
