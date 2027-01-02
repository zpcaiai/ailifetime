export type B53Portal = "consumer" | "family" | "partner" | "studio" | "admin" | "support" | "developer";

export type B53ObjectState = "draft" | "processing" | "failed" | "awaiting_consent" | "awaiting_payment" | "refunded" | "deleted";

export class B53DomainError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(code: string, message: string, statusCode = 400) {
    super(message);
    this.name = "B53DomainError";
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface B53RouteEntry {
  portal: B53Portal;
  path: string;
  version: string;
  legacyPaths: string[];
  requiredRoles: string[];
}

export interface B53SearchItem {
  id: string;
  tenantId: string;
  familyId: string;
  title: string;
  objectType: string;
  consentStatus: "active" | "revoked" | "pending";
  shareRevoked: boolean;
  childSafe: boolean;
  state: B53ObjectState;
}

export interface B53ActorContext {
  actorId: string;
  tenantId: string;
  familyId: string;
  role: string;
  isMinorView: boolean;
}

const FORBIDDEN_OBJECT_NAMES = [/\bforecast\b/i, /\bprediction\b/i, /\bdestiny\b/i, /真实预测/, /命运预测/];

export function buildB53RouteManifest(): {
  version: string;
  portals: B53RouteEntry[];
  coreObjects: string[];
} {
  return {
    version: "2.0.0",
    portals: [
      { portal: "consumer", path: "/app/projects", version: "2.0.0", legacyPaths: ["/projects"], requiredRoles: ["consumer"] },
      { portal: "family", path: "/family/space", version: "2.0.0", legacyPaths: ["/families"], requiredRoles: ["family_member", "guardian"] },
      { portal: "partner", path: "/partner/console", version: "2.0.0", legacyPaths: ["/b2b"], requiredRoles: ["partner_admin"] },
      { portal: "studio", path: "/studio/kiosk", version: "2.0.0", legacyPaths: ["/kiosk"], requiredRoles: ["photographer", "studio_admin"] },
      { portal: "admin", path: "/admin/overview", version: "2.0.0", legacyPaths: [], requiredRoles: ["admin"] },
      { portal: "support", path: "/support/tickets", version: "2.0.0", legacyPaths: [], requiredRoles: ["support"] },
      { portal: "developer", path: "/dev/docs", version: "2.0.0", legacyPaths: [], requiredRoles: ["developer"] },
    ],
    coreObjects: ["project", "person", "age_frame", "artwork", "order", "family", "partner", "studio", "ticket", "settlement"],
  };
}

export function assertB53ObjectNamingSafe(label: string): void {
  for (const re of FORBIDDEN_OBJECT_NAMES) {
    if (re.test(label)) {
      throw new B53DomainError(
        "B53_PREDICTIVE_NAMING_FORBIDDEN",
        `Object name '${label}' implies future outputs are real predictions.`,
        400,
      );
    }
  }
}

export function filterB53SearchResults(items: B53SearchItem[], actor: B53ActorContext): B53SearchItem[] {
  return items.filter((item) => {
    if (item.tenantId !== actor.tenantId) return false;
    if (item.state === "deleted") return false;
    if (item.shareRevoked) return false;
    if (item.consentStatus !== "active") return false;
    if (actor.isMinorView && !item.childSafe) return false;
    return true;
  });
}

export function resolveB53DeepLink(params: {
  path: string;
  actor: B53ActorContext;
  targetTenantId: string;
  targetFamilyId: string;
}): { canonicalPath: string; migratedFromLegacy: boolean } {
  if (params.actor.tenantId !== params.targetTenantId || params.actor.familyId !== params.targetFamilyId) {
    throw new B53DomainError(
      "B53_DEEP_LINK_SCOPE_MISMATCH",
      "Deep link denied: target tenant or family does not match authenticated actor.",
      403,
    );
  }
  const manifest = buildB53RouteManifest();
  for (const entry of manifest.portals) {
    if (entry.path === params.path) {
      return { canonicalPath: entry.path, migratedFromLegacy: false };
    }
    if (entry.legacyPaths.includes(params.path)) {
      return { canonicalPath: entry.path, migratedFromLegacy: true };
    }
  }
  throw new B53DomainError("B53_ROUTE_NOT_FOUND", `Unknown route path '${params.path}'.`, 404);
}
