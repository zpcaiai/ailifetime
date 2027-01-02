export class B54DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B54DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export const B54_CORE_COMPONENTS = [
  "form",
  "upload",
  "participant_consent",
  "timeline",
  "progress",
  "media_preview",
  "pricing",
  "order",
  "table",
  "chart",
  "dialog",
  "notification",
] as const;

function relativeLuminance(hex: string): number {
  const clean = hex.replace("#", "");
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) {
    throw new B54DomainError("B54_INVALID_COLOR_TOKEN", `Invalid hex color token '${hex}'.`, 400);
  }
  const rgb = [0, 2, 4].map((idx) => {
    const v = parseInt(clean.slice(idx, idx + 2), 16) / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rgb[0]! + 0.7152 * rgb[1]! + 0.0722 * rgb[2]!;
}

export function computeB54ContrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

export function evaluateB54ThemeOverride(params: {
  tenantId: string;
  textForegroundHex: string;
  surfaceBackgroundHex: string;
  hideSafetyOrConsentBanner: boolean;
  hideAiDisclosureBadge: boolean;
}): {
  approved: true;
  contrastRatio: number;
} {
  if (params.hideSafetyOrConsentBanner || params.hideAiDisclosureBadge) {
    throw new B54DomainError(
      "B54_SAFETY_CONSENT_HIDE_FORBIDDEN",
      "White-label themes must never hide safety, participant consent, or AI disclosure components.",
      403,
    );
  }
  const ratio = computeB54ContrastRatio(params.textForegroundHex, params.surfaceBackgroundHex);
  if (ratio < 4.5) {
    throw new B54DomainError(
      "B54_CONTRAST_BELOW_WCAG_AA",
      `Theme contrast ratio ${ratio.toFixed(2)} is below WCAG 2.1 AA minimum 4.5:1.`,
      422,
    );
  }
  return { approved: true, contrastRatio: Number(ratio.toFixed(2)) };
}

export function auditB54ComponentSpec(params: {
  component: (typeof B54_CORE_COMPONENTS)[number];
  keyboardOperable: boolean;
  screenReaderLabeled: boolean;
  focusRingVisible: boolean;
  minTouchTargetPx: number;
  truncatesAt200PercentFontScale: boolean;
  supportsMultilingualLongText: boolean;
}): { compliant: true; component: string } {
  if (!params.keyboardOperable) {
    throw new B54DomainError("B54_KEYBOARD_INACCESSIBLE", `Component '${params.component}' must be keyboard operable.`, 422);
  }
  if (!params.screenReaderLabeled || !params.focusRingVisible || params.minTouchTargetPx < 44) {
    throw new B54DomainError(
      "B54_A11Y_CONTRACT_VIOLATION",
      `Component '${params.component}' requires screen-reader labels, focus ring, and >=44px touch target.`,
      422,
    );
  }
  if (params.truncatesAt200PercentFontScale || !params.supportsMultilingualLongText) {
    throw new B54DomainError(
      "B54_LARGE_FONT_TRUNCATION_FORBIDDEN",
      `Component '${params.component}' must wrap cleanly without truncation under large font scales and multilingual text.`,
      422,
    );
  }
  return { compliant: true, component: params.component };
}

export function assertB54NoPrivateComponentFork(params: {
  importPath: string;
  isPrivateBusinessFork: boolean;
}): void {
  if (params.isPrivateBusinessFork) {
    throw new B54DomainError(
      "B54_PRIVATE_COMPONENT_FORK_FORBIDDEN",
      `Private duplicated component fork '${params.importPath}' is forbidden; consume shared design system package.`,
      400,
    );
  }
}

export function buildB54DesignSystemManifest() {
  return {
    version: "2.0.0",
    tokenCategories: ["color", "typography", "spacing", "radius", "shadow", "motion", "breakpoint", "density"],
    components: [...B54_CORE_COMPONENTS],
    interactionStates: ["default", "hover", "focus", "active", "disabled", "loading", "error", "empty"],
  };
}
