import { createHash, randomBytes } from "node:crypto";
import { PartnerError, digest, safeEqual, sha256, stableJson, strictUtc } from "./common.js";
import type { PartnerSettlementRepository } from "./repository.js";

export const PARTNER_RLS_SQL = `ALTER TABLE partner.resources ENABLE ROW LEVEL SECURITY; ALTER TABLE partner.resources FORCE ROW LEVEL SECURITY; CREATE POLICY partner_tenant_isolation ON partner.resources USING (tenant_id = current_setting('app.tenant_id', true)) WITH CHECK (tenant_id = current_setting('app.tenant_id', true));`;

export type PartnerNodeKind =
  | "partner"
  | "brand"
  | "store"
  | "team"
  | "employee"
  | "service_account"
  | "device";

export interface PartnerNode {
  readonly id: string;
  readonly tenantId: string;
  readonly kind: PartnerNodeKind;
  readonly parentId?: string;
  readonly roles: readonly string[];
  readonly dataDomains: readonly string[];
  readonly active: boolean;
}

export interface WhiteLabelDisclosurePolicy {
  readonly customBrandName?: string;
  readonly hideAiDisclosure?: boolean;
  readonly hidePrivacyNotice?: boolean;
  readonly hideVendorDisclosure?: boolean;
}

export interface StatutoryDisclosureLock {
  readonly illustrativeAiLabelVisible: true;
  readonly privacyPolicyVisible: true;
  readonly vendorSubprocessorDisclosureVisible: true;
}

export interface TenantPolicy {
  readonly tenantId: string;
  readonly version: number;
  readonly regions: readonly string[];
  readonly products: readonly string[];
  readonly retentionDays: number;
  readonly brands: readonly string[];
  readonly models: readonly string[];
  readonly budgetMinor: number;
  readonly sharingAllowed: boolean;
  readonly exportAllowed: boolean;
  readonly humanReviewRequired: boolean;
  readonly participantConsentRequired: true;
  readonly childSafetyRequired: true;
  readonly aiLabelRequired: true;
  readonly whiteLabel?: WhiteLabelDisclosurePolicy;
}

export interface CrossTenantGrant {
  readonly id: string;
  readonly operatorId: string;
  readonly tenantId: string;
  readonly ticketId: string;
  readonly reason: string;
  readonly expiresAt: string;
  readonly approvedBy: string;
}

export interface PartnerAuditRecord {
  readonly actorId: string;
  readonly tenantId: string;
  readonly action: string;
  readonly ticketId: string;
  readonly reason: string;
  readonly occurredAt: string;
}

export interface TenantOffboardingState {
  readonly tenantId: string;
  readonly exportReceiptSha256?: string;
  readonly keysRevoked: boolean;
  readonly inFlightDisposition?: string;
  readonly deletionReceiptSha256?: string;
  readonly state: "requested" | "exported" | "revoked" | "draining" | "completed";
}

export interface ScopedCustomerAssetRef {
  readonly tenantId: string;
  readonly partnerId: string;
  readonly assetId: string;
  readonly customerPseudonym: string;
}

export interface TenantIsolationKeys {
  readonly databaseTenantId: string;
  readonly objectKey: string;
  readonly cacheKey: string;
  readonly queuePartition: string;
  readonly analyticsTenantId: string;
}

export interface AnalyticsCohortInput {
  readonly dimensionKey: string;
  readonly distinctParticipantIds: readonly string[];
  readonly metricTotal: number;
}

export interface KAnonymousCohortResult {
  readonly dimensionKey: string;
  readonly participantCount: number | null;
  readonly metricTotal: number | null;
  readonly suppressedForKAnonymity: boolean;
  readonly minimumK: number;
}

export interface PartnerTenantDurableState {
  readonly schemaVersion: 1;
  readonly tenantId: string;
  readonly nodes: readonly PartnerNode[];
  readonly policy?: TenantPolicy;
  readonly grants: readonly CrossTenantGrant[];
  readonly offboarding?: TenantOffboardingState;
  readonly customerAssets: readonly ScopedCustomerAssetRef[];
  readonly audit: readonly PartnerAuditRecord[];
}

const STATUTORY_DISCLOSURE_LOCK: StatutoryDisclosureLock = Object.freeze({
  illustrativeAiLabelVisible: true,
  privacyPolicyVisible: true,
  vendorSubprocessorDisclosureVisible: true,
});

export class PartnerTenantService {
  readonly #nodes = new Map<string, PartnerNode>();
  readonly #policies = new Map<string, TenantPolicy>();
  readonly #grants = new Map<string, CrossTenantGrant>();
  readonly #audit: PartnerAuditRecord[] = [];
  readonly #offboarding = new Map<string, TenantOffboardingState>();
  readonly #customerAssets = new Map<string, ScopedCustomerAssetRef>();
  readonly #hydratedDigests = new Map<string, string | undefined>();

  constructor(readonly now: () => Date = () => new Date()) {}

  addNode(node: PartnerNode): void {
    if (
      this.#nodes.has(node.id) ||
      node.id.trim() === "" ||
      node.tenantId.trim() === "" ||
      (node.kind !== "partner" && node.parentId === undefined) ||
      (node.kind === "partner" && node.parentId !== undefined)
    ) {
      throw new PartnerError("VALIDATION", "partner hierarchy node is invalid");
    }
    if (node.parentId !== undefined) {
      const parent = this.#nodes.get(node.parentId);
      if (parent === undefined || parent.tenantId !== node.tenantId || !allowedChild(parent.kind, node.kind)) {
        throw new PartnerError("AUTHORIZATION", "partner hierarchy parent is invalid or cross-tenant");
      }
      if (
        parent.dataDomains.length > 0 &&
        node.dataDomains.some((domain) => !parent.dataDomains.includes(domain))
      ) {
        throw new PartnerError(
          "AUTHORIZATION",
          "partner child node cannot widen dataDomains beyond its parent organization scope",
        );
      }
    }
    this.#nodes.set(node.id, Object.freeze(structuredClone(node)));
  }

  /**
   * B31-R01 + Negative Case `门店被转移到另一伙伴`:
   * Reparenting an organization node (such as a store or team) is permitted ONLY within the exact
   * same tenant AND root partner hierarchy, and only when the new parent's kind & dataDomains cover it.
   */
  reparentNode(input: {
    readonly nodeId: string;
    readonly newParentId: string;
    readonly actorTenantId: string;
  }): PartnerNode {
    const current = this.#nodes.get(input.nodeId);
    const targetParent = this.#nodes.get(input.newParentId);
    if (current === undefined || targetParent === undefined) {
      throw new PartnerError("NOT_FOUND", "organization node or target parent does not exist");
    }
    if (current.kind === "partner") {
      throw new PartnerError("VALIDATION", "root partner node cannot be reparented");
    }
    if (
      current.tenantId !== input.actorTenantId ||
      targetParent.tenantId !== current.tenantId ||
      this.#resolveRootPartnerId(current.id) !== this.#resolveRootPartnerId(targetParent.id)
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "CROSS_PARTNER_STORE_TRANSFER_FORBIDDEN: store or organization node cannot be transferred to another partner or tenant",
      );
    }
    if (!allowedChild(targetParent.kind, current.kind)) {
      throw new PartnerError("VALIDATION", `cannot attach '${current.kind}' directly under '${targetParent.kind}'`);
    }
    if (this.#isDescendant(input.newParentId, current.id)) {
      throw new PartnerError("CONFLICT", "organization hierarchy cycle detected");
    }
    if (
      targetParent.dataDomains.length > 0 &&
      current.dataDomains.some((domain) => !targetParent.dataDomains.includes(domain))
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "target parent does not authorize all dataDomains held by the reparented node",
      );
    }
    const updated: PartnerNode = Object.freeze({
      ...current,
      parentId: targetParent.id,
    });
    this.#nodes.set(updated.id, updated);
    return structuredClone(updated);
  }

  publishPolicy(policy: TenantPolicy): void {
    if (
      !policy.participantConsentRequired ||
      !policy.childSafetyRequired ||
      !policy.aiLabelRequired ||
      policy.regions.length === 0 ||
      policy.products.length === 0 ||
      policy.retentionDays < 1 ||
      policy.budgetMinor < 0
    ) {
      throw new PartnerError("AUTHORIZATION", "tenant policy cannot disable consent, child safety, or AI labels");
    }
    if (
      policy.whiteLabel?.hideAiDisclosure === true ||
      policy.whiteLabel?.hidePrivacyNotice === true ||
      policy.whiteLabel?.hideVendorDisclosure === true
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "WHITE_LABEL_STATUTORY_DISCLOSURE_LOCKED: white-label branding cannot hide statutory AI, privacy, or vendor disclosures",
      );
    }
    const prior = this.#policies.get(policy.tenantId);
    if (prior !== undefined && policy.version !== prior.version + 1) {
      throw new PartnerError("CONFLICT", "tenant policy version must advance exactly once");
    }
    this.#policies.set(policy.tenantId, Object.freeze(structuredClone(policy)));
  }

  effectivePolicy(tenantId: string): Readonly<TenantPolicy & { statutoryDisclosures: StatutoryDisclosureLock }> {
    const policy = this.#policies.get(tenantId);
    if (policy === undefined) {
      throw new PartnerError("NOT_FOUND", "tenant policy does not exist");
    }
    return Object.freeze({
      ...structuredClone(policy),
      statutoryDisclosures: STATUTORY_DISCLOSURE_LOCK,
    });
  }

  authorize(input: {
    readonly nodeId: string;
    readonly tenantId: string;
    readonly role: string;
    readonly dataDomain: string;
  }): PartnerNode {
    const offboarding = this.#offboarding.get(input.tenantId);
    if (offboarding !== undefined && (offboarding.keysRevoked || offboarding.state === "completed")) {
      throw new PartnerError("AUTHORIZATION", "TENANT_OFFBOARDING_KEYS_REVOKED: tenant access has been revoked");
    }
    const node = this.#nodes.get(input.nodeId);
    if (
      node === undefined ||
      !node.active ||
      node.tenantId !== input.tenantId ||
      !node.roles.includes(input.role) ||
      !node.dataDomains.includes(input.dataDomain)
    ) {
      throw new PartnerError("AUTHORIZATION", "partner node is outside its tenant, role, or data domain");
    }
    return structuredClone(node);
  }

  isolationKeys(tenantId: string, resourceId: string): TenantIsolationKeys {
    if (!this.#policies.has(tenantId) || resourceId.trim() === "" || resourceId.includes("..")) {
      throw new PartnerError("AUTHORIZATION", "tenant isolation key request is invalid");
    }
    return Object.freeze({
      databaseTenantId: tenantId,
      objectKey: `tenant/${tenantId}/${resourceId}`,
      cacheKey: `tenant:${tenantId}:${resourceId}`,
      queuePartition: sha256(tenantId).slice(0, 16),
      analyticsTenantId: tenantId,
    });
  }

  /**
   * B31-R02 + Negative Case `缓存键遗漏 tenant_id`:
   * Validate that every storage/cache/object/queue/analytics key carries the canonical tenant namespace.
   */
  assertTenantScopedKeys(tenantId: string, candidate: Partial<TenantIsolationKeys>): TenantIsolationKeys {
    if (!this.#policies.has(tenantId) || tenantId.trim() === "") {
      throw new PartnerError("AUTHORIZATION", "tenant policy is not active for isolation key verification");
    }
    const expectedPartition = sha256(tenantId).slice(0, 16);
    if (
      candidate.databaseTenantId !== tenantId ||
      typeof candidate.objectKey !== "string" ||
      !candidate.objectKey.startsWith(`tenant/${tenantId}/`) ||
      candidate.objectKey.slice(`tenant/${tenantId}/`.length).trim() === "" ||
      candidate.objectKey.includes("..") ||
      typeof candidate.cacheKey !== "string" ||
      !candidate.cacheKey.startsWith(`tenant:${tenantId}:`) ||
      candidate.cacheKey.slice(`tenant:${tenantId}:`.length).trim() === "" ||
      candidate.queuePartition !== expectedPartition ||
      candidate.analyticsTenantId !== tenantId
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "TENANT_KEY_ISOLATION_VIOLATION: cache, object, database, queue, or analytics key is missing canonical tenant_id namespace",
      );
    }
    return Object.freeze({
      databaseTenantId: candidate.databaseTenantId,
      objectKey: candidate.objectKey,
      cacheKey: candidate.cacheKey,
      queuePartition: candidate.queuePartition,
      analyticsTenantId: candidate.analyticsTenantId,
    });
  }

  /**
   * B31 Constraint #2: Partner administrators cannot access platform internal ledgers
   * or another tenant's settlement statements.
   */
  authorizeSettlementAccess(input: {
    readonly actorId: string;
    readonly actorTenantId: string;
    readonly actorRoles: readonly string[];
    readonly targetTenantId: string;
    readonly scope: "partner_settlement" | "platform_internal_ledger";
    readonly grantId?: string;
  }): Readonly<{ allowed: true; auditedCrossTenant: boolean }> {
    const isPlatformFinanceOrAdmin = input.actorRoles.some((r) =>
      ["platform_admin", "finance_operator", "auditor"].includes(r),
    );
    if (input.scope === "platform_internal_ledger") {
      if (!isPlatformFinanceOrAdmin || input.actorRoles.includes("partner_admin")) {
        throw new PartnerError(
          "AUTHORIZATION",
          "PARTNER_PLATFORM_SETTLEMENT_FORBIDDEN: partner administrators cannot access platform internal ledgers",
        );
      }
    }
    if (input.actorTenantId !== input.targetTenantId) {
      if (!isPlatformFinanceOrAdmin || input.grantId === undefined) {
        throw new PartnerError(
          "AUTHORIZATION",
          "CROSS_TENANT_SETTLEMENT_FORBIDDEN: partner administrators cannot read another tenant's settlement",
        );
      }
      this.assertPlatformAccess(input.grantId, input.actorId, input.targetTenantId);
      const grant = this.#grants.get(input.grantId)!;
      this.#audit.push({
        actorId: input.actorId,
        tenantId: input.targetTenantId,
        action: "platform.cross_tenant_settlement.accessed",
        ticketId: grant.ticketId,
        reason: grant.reason,
        occurredAt: this.now().toISOString(),
      });
      return Object.freeze({ allowed: true, auditedCrossTenant: true });
    }
    return Object.freeze({ allowed: true, auditedCrossTenant: false });
  }

  registerScopedCustomerAsset(asset: ScopedCustomerAssetRef): void {
    if (
      asset.tenantId.trim() === "" ||
      asset.partnerId.trim() === "" ||
      asset.assetId.trim() === "" ||
      asset.customerPseudonym.trim() === ""
    ) {
      throw new PartnerError("VALIDATION", "scoped customer asset reference is incomplete");
    }
    this.#customerAssets.set(`${asset.tenantId}:${asset.assetId}`, Object.freeze(structuredClone(asset)));
  }

  /**
   * B31-R04: Partners cannot search customers or assets belonging to other partners;
   * platform operators require an active <=1h audited CrossTenantGrant.
   */
  searchScopedCustomerAssets(input: {
    readonly actorId: string;
    readonly actorTenantId: string;
    readonly actorRoles: readonly string[];
    readonly targetTenantId: string;
    readonly query: string;
    readonly grantId?: string;
  }): readonly ScopedCustomerAssetRef[] {
    if (input.actorTenantId !== input.targetTenantId) {
      const isPlatformOperator = input.actorRoles.some((r) => ["platform_admin", "support_agent", "auditor"].includes(r));
      if (!isPlatformOperator || input.grantId === undefined) {
        throw new PartnerError(
          "AUTHORIZATION",
          "CROSS_PARTNER_SEARCH_FORBIDDEN: partners cannot search customers or media belonging to other tenants",
        );
      }
      this.assertPlatformAccess(input.grantId, input.actorId, input.targetTenantId);
      const grant = this.#grants.get(input.grantId)!;
      this.#audit.push({
        actorId: input.actorId,
        tenantId: input.targetTenantId,
        action: "platform.cross_tenant_assets.searched",
        ticketId: grant.ticketId,
        reason: grant.reason,
        occurredAt: this.now().toISOString(),
      });
    }
    const needle = input.query.trim().toLowerCase();
    return Object.freeze(
      [...this.#customerAssets.values()]
        .filter(
          (item) =>
            item.tenantId === input.targetTenantId &&
            (needle === "" ||
              item.customerPseudonym.toLowerCase().includes(needle) ||
              item.assetId.toLowerCase().includes(needle)),
        )
        .map((item) => structuredClone(item)),
    );
  }

  /**
   * B31 Constraint #3: Suppress small-sample analytics cohorts (< minimumCohortSize, floor k >= 5, default 10)
   * to prevent participant re-identification in partner analytics views.
   */
  aggregateKAnonymousAnalytics(input: {
    readonly tenantId: string;
    readonly cohorts: readonly AnalyticsCohortInput[];
    readonly minimumCohortSize?: number;
  }): readonly KAnonymousCohortResult[] {
    if (!this.#policies.has(input.tenantId)) {
      throw new PartnerError("NOT_FOUND", "tenant policy does not exist for analytics aggregation");
    }
    const minimumK = input.minimumCohortSize ?? 10;
    if (!Number.isSafeInteger(minimumK) || minimumK < 5) {
      throw new PartnerError("VALIDATION", "k-anonymity threshold minimumCohortSize must be an integer >= 5");
    }
    return Object.freeze(
      input.cohorts.map((cohort) => {
        const distinct = new Set(cohort.distinctParticipantIds.map((id) => id.trim()).filter(Boolean));
        if (distinct.size < minimumK) {
          return Object.freeze({
            dimensionKey: cohort.dimensionKey,
            participantCount: null,
            metricTotal: null,
            suppressedForKAnonymity: true,
            minimumK,
          });
        }
        return Object.freeze({
          dimensionKey: cohort.dimensionKey,
          participantCount: distinct.size,
          metricTotal: cohort.metricTotal,
          suppressedForKAnonymity: false,
          minimumK,
        });
      }),
    );
  }

  grantPlatformAccess(input: Omit<CrossTenantGrant, "id">): CrossTenantGrant {
    if (
      input.operatorId === input.approvedBy ||
      input.ticketId.trim() === "" ||
      input.reason.trim() === "" ||
      !strictUtc(input.expiresAt) ||
      input.expiresAt <= this.now().toISOString() ||
      Date.parse(input.expiresAt) > this.now().getTime() + 3_600_000
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "cross-tenant access requires independent approval and a maximum one-hour grant",
      );
    }
    const grant = Object.freeze({ id: sha256(stableJson(input)), ...input });
    this.#grants.set(grant.id, grant);
    this.#audit.push({
      actorId: input.operatorId,
      tenantId: input.tenantId,
      action: "platform.cross_tenant_access.granted",
      ticketId: input.ticketId,
      reason: grant.reason,
      occurredAt: this.now().toISOString(),
    });
    return grant;
  }

  assertPlatformAccess(grantId: string, operatorId: string, tenantId: string): void {
    const value = this.#grants.get(grantId);
    if (
      value === undefined ||
      value.operatorId !== operatorId ||
      value.tenantId !== tenantId ||
      value.expiresAt <= this.now().toISOString()
    ) {
      throw new PartnerError("AUTHORIZATION", "cross-tenant access grant is invalid or expired");
    }
  }

  beginOffboarding(tenantId: string): TenantOffboardingState {
    if (!this.#policies.has(tenantId)) throw new PartnerError("NOT_FOUND", "tenant does not exist");
    const initial: TenantOffboardingState = Object.freeze({ tenantId, keysRevoked: false, state: "requested" });
    this.#offboarding.set(tenantId, initial);
    return initial;
  }

  recordOffboarding(input: {
    readonly tenantId: string;
    readonly step: "export" | "revoke_keys" | "drain_orders" | "delete";
    readonly receiptSha256?: string;
    readonly inFlightDisposition?: string;
  }): TenantOffboardingState {
    const current = this.#offboarding.get(input.tenantId);
    if (current === undefined) throw new PartnerError("CONFLICT", "tenant offboarding was not requested");
    let next: TenantOffboardingState;
    if (input.step === "export" && digest(input.receiptSha256)) {
      next = { ...current, exportReceiptSha256: input.receiptSha256, state: "exported" };
    } else if (input.step === "revoke_keys" && current.exportReceiptSha256 !== undefined) {
      next = { ...current, keysRevoked: true, state: "revoked" };
    } else if (input.step === "drain_orders" && current.keysRevoked && input.inFlightDisposition !== undefined) {
      next = { ...current, inFlightDisposition: input.inFlightDisposition, state: "draining" };
    } else if (input.step === "delete" && current.inFlightDisposition !== undefined && digest(input.receiptSha256)) {
      next = { ...current, deletionReceiptSha256: input.receiptSha256, state: "completed" };
    } else {
      throw new PartnerError("CONFLICT", "tenant offboarding step is out of order or lacks evidence");
    }
    const frozen = Object.freeze(next);
    this.#offboarding.set(input.tenantId, frozen);
    return frozen;
  }

  offboardingStatus(tenantId: string): TenantOffboardingState | undefined {
    const status = this.#offboarding.get(tenantId);
    return status === undefined ? undefined : structuredClone(status);
  }

  audit(tenantId?: string): readonly PartnerAuditRecord[] {
    const records = tenantId === undefined ? this.#audit : this.#audit.filter((a) => a.tenantId === tenantId);
    return Object.freeze(structuredClone(records));
  }

  exportDurableState(tenantId: string): PartnerTenantDurableState {
    const policy = this.#policies.get(tenantId);
    const offboarding = this.#offboarding.get(tenantId);
    return Object.freeze({
      schemaVersion: 1,
      tenantId,
      nodes: Object.freeze(
        [...this.#nodes.values()].filter((n) => n.tenantId === tenantId).map((n) => structuredClone(n)),
      ),
      ...(policy === undefined ? {} : { policy: structuredClone(policy) }),
      grants: Object.freeze(
        [...this.#grants.values()].filter((g) => g.tenantId === tenantId).map((g) => structuredClone(g)),
      ),
      ...(offboarding === undefined ? {} : { offboarding: structuredClone(offboarding) }),
      customerAssets: Object.freeze(
        [...this.#customerAssets.values()].filter((a) => a.tenantId === tenantId).map((a) => structuredClone(a)),
      ),
      audit: Object.freeze(
        this.#audit.filter((a) => a.tenantId === tenantId).map((a) => structuredClone(a)),
      ),
    });
  }

  importDurableState(snapshot: PartnerTenantDurableState): void {
    const tenantId = snapshot.tenantId;
    for (const [id, node] of this.#nodes.entries()) {
      if (node.tenantId === tenantId) this.#nodes.delete(id);
    }
    for (const [id, grant] of this.#grants.entries()) {
      if (grant.tenantId === tenantId) this.#grants.delete(id);
    }
    for (const [key, asset] of this.#customerAssets.entries()) {
      if (asset.tenantId === tenantId) this.#customerAssets.delete(key);
    }
    this.#policies.delete(tenantId);
    this.#offboarding.delete(tenantId);
    for (let i = this.#audit.length - 1; i >= 0; i -= 1) {
      if (this.#audit[i]?.tenantId === tenantId) {
        this.#audit.splice(i, 1);
      }
    }

    if (snapshot.policy !== undefined) {
      this.#policies.set(tenantId, Object.freeze(structuredClone(snapshot.policy)));
    }
    for (const node of snapshot.nodes) {
      if (node.tenantId === tenantId) {
        this.#nodes.set(node.id, Object.freeze(structuredClone(node)));
      }
    }
    for (const grant of snapshot.grants) {
      if (grant.tenantId === tenantId) {
        this.#grants.set(grant.id, Object.freeze(structuredClone(grant)));
      }
    }
    if (snapshot.offboarding !== undefined && snapshot.offboarding.tenantId === tenantId) {
      this.#offboarding.set(tenantId, Object.freeze(structuredClone(snapshot.offboarding)));
    }
    for (const asset of snapshot.customerAssets) {
      if (asset.tenantId === tenantId) {
        this.#customerAssets.set(`${tenantId}:${asset.assetId}`, Object.freeze(structuredClone(asset)));
      }
    }
    for (const entry of snapshot.audit) {
      if (entry.tenantId === tenantId) {
        this.#audit.push(Object.freeze(structuredClone(entry)));
      }
    }
  }

  async hydrateFromRepository(repository: PartnerSettlementRepository, tenantId: string): Promise<void> {
    const stored = await repository.read(tenantId, (state) => state.tenancyControlPlane);
    if (stored !== undefined) {
      this.importDurableState(stored);
      this.#hydratedDigests.set(tenantId, sha256(stableJson(stored)));
    } else {
      this.#hydratedDigests.set(tenantId, undefined);
    }
  }

  async persistToRepository(repository: PartnerSettlementRepository, tenantId: string): Promise<void> {
    const expectedDigest = this.#hydratedDigests.get(tenantId);
    const hasBaseline = this.#hydratedDigests.has(tenantId);
    const exported = this.exportDurableState(tenantId);
    const nextDigest = sha256(stableJson(exported));
    await repository.transaction(tenantId, (state) => {
      const currentDigest =
        state.tenancyControlPlane === undefined ? undefined : sha256(stableJson(state.tenancyControlPlane));
      if (hasBaseline && currentDigest !== expectedDigest && currentDigest !== nextDigest) {
        throw new PartnerError("CONFLICT", "partner tenant control-plane state changed concurrently");
      }
      state.tenancyControlPlane = structuredClone(exported);
    });
    this.#hydratedDigests.set(tenantId, nextDigest);
  }

  #resolveRootPartnerId(nodeId: string): string {
    let cursor = this.#nodes.get(nodeId);
    let hops = 0;
    while (cursor !== undefined && cursor.parentId !== undefined && hops < 16) {
      cursor = this.#nodes.get(cursor.parentId);
      hops += 1;
    }
    if (cursor === undefined) {
      throw new PartnerError("NOT_FOUND", "unable to resolve root partner node");
    }
    return cursor.id;
  }

  #isDescendant(candidateId: string, ancestorId: string): boolean {
    let cursor = this.#nodes.get(candidateId);
    let hops = 0;
    while (cursor !== undefined && hops < 16) {
      if (cursor.id === ancestorId) return true;
      cursor = cursor.parentId === undefined ? undefined : this.#nodes.get(cursor.parentId);
      hops += 1;
    }
    return false;
  }
}

export type PartnerEnvironmentName = "sandbox" | "pilot" | "production";
export type PartnerApprovalDomain = "security" | "privacy" | "finance" | "business";

export interface PartnerDataProcessingAgreement {
  readonly signed: boolean;
  readonly version: string;
  readonly signedAt: string;
  readonly documentSha256: string;
  readonly signatory: string;
}

export interface PartnerSignedContractTerms {
  readonly contractId?: string;
  readonly version: string;
  readonly sourceAuthority?: "signed_contract" | "sales_verbal_promise" | "unsigned_draft";
  readonly signedDocumentSha256?: string;
  readonly products: readonly string[];
  readonly models: readonly string[];
  readonly retentionDays: number;
  readonly crossBorderAllowed: boolean;
  readonly brands: readonly string[];
  readonly feeScheduleId: string;
  readonly refundPolicyId: string;
  readonly terminationDays: number;
  readonly bundleConsentWithInsuranceOrRetirement?: boolean;
}

export interface PartnerApplication {
  readonly id: string;
  readonly tenantId?: string;
  readonly partnerId?: string;
  readonly registrationNumber?: string;
  readonly legalEntity: string;
  readonly contacts: readonly string[];
  readonly settlementProfileReference: string;
  readonly dataRole: "processor" | "controller" | "joint_controller";
  readonly processingPurposes: readonly string[];
  readonly regions: readonly string[];
  readonly subprocessors: readonly string[];
  readonly slaId: string;
  readonly allowedScenarios: readonly string[];
  readonly dpa?: PartnerDataProcessingAgreement;
  readonly contract: Readonly<PartnerSignedContractTerms>;
}

export interface CompiledPartnerMachinePolicy {
  readonly policySha256: string;
  readonly contractVersion: string;
  readonly products: readonly string[];
  readonly models: readonly string[];
  readonly maxRetentionDays: number;
  readonly crossBorderAllowed: boolean;
  readonly regions: readonly string[];
  readonly brands: readonly string[];
  readonly feeScheduleId: string;
  readonly refundPolicyId: string;
  readonly terminationNoticeDays: number;
  readonly aiLabelLocked: true;
  readonly platformTrustNoticeLocked: true;
  readonly participantConsentRequired: true;
  readonly regulatedServiceConsentUnbundled: true;
}

export interface CandidatePartnerConfiguration {
  readonly configVersion: number;
  readonly sourceAuthority: "signed_contract" | "sales_verbal_promise" | "manual_override";
  readonly products: readonly string[];
  readonly models: readonly string[];
  readonly regions: readonly string[];
  readonly brands: readonly string[];
  readonly retentionDays: number;
  readonly crossBorderTransferEnabled: boolean;
  readonly feeScheduleId: string;
  readonly refundPolicyId: string;
  readonly terminationNoticeDays: number;
  readonly bundleConsentWithInsuranceOrRetirement?: boolean;
}

export interface BrandAsset {
  readonly id: string;
  readonly mimeType: "image/svg+xml" | "image/png";
  readonly bytesSha256: string;
  readonly malwareScanSha256: string;
  readonly copyrightDeclared: boolean;
  readonly altText: string;
  readonly width: number;
  readonly height: number;
  readonly contrastRatio: number;
  readonly contentBase64: string;
  readonly attemptsToOverrideAiLabel: boolean;
  readonly attemptsToOverrideTrustNotice: boolean;
}

export interface VerifiedBrandAssetRecord {
  readonly id: string;
  readonly mimeType: "image/svg+xml" | "image/png";
  readonly bytesSha256: string;
  readonly malwareScanSha256: string;
  readonly assetReceiptSha256: string;
  readonly altText: string;
  readonly width: number;
  readonly height: number;
  readonly contrastRatio: number;
  readonly aiGeneratedLabelLocked: true;
  readonly platformTrustNoticeLocked: true;
  readonly verifiedAt: string;
}

export interface PartnerEnvironmentRecord {
  readonly environment: PartnerEnvironmentName;
  readonly credentialReference: string;
  readonly quota: number;
  readonly dataNamespace: string;
  readonly keyId: string;
  readonly keyVersion: number;
  readonly secretSha256?: string;
  readonly secretDisplayedOnce: boolean;
  readonly issuedAt?: string;
  readonly rotatedAt?: string;
  readonly previousKeyRevokedAt?: string;
  readonly rotationReason?: string;
}

export interface IssuedPartnerEnvironmentSecret {
  readonly applicationId: string;
  readonly environment: PartnerEnvironmentName;
  readonly keyId: string;
  readonly keyVersion: number;
  readonly plaintextSecret: string;
  readonly secretPreview: "SHOWN_ONCE_STORE_SECURELY";
  readonly quota: number;
  readonly dataNamespace: string;
  readonly issuedAt: string;
}

export interface PartnerLaunchPackRecord {
  readonly version: number;
  readonly artifactSha256: string;
  readonly dataInventorySha256: string;
  readonly dataProcessingInventory: Readonly<{
    readonly legalEntity: string;
    readonly dataRole: PartnerApplication["dataRole"];
    readonly processingPurposes: readonly string[];
    readonly regions: readonly string[];
    readonly subprocessors: readonly string[];
    readonly maxRetentionDays: number;
    readonly crossBorderAllowed: boolean;
    readonly dpaDocumentSha256?: string;
  }>;
  readonly supportPath: string;
  readonly testAccountReference: string;
  readonly rollbackPlanSha256: string;
  readonly rollbackSteps: readonly string[];
  readonly approvalsSnapshot: readonly string[];
  readonly generatedAt: string;
}

export interface StoredPartnerOnboardingRecord {
  readonly application: PartnerApplication;
  readonly policySha256: string;
  readonly machinePolicy: CompiledPartnerMachinePolicy;
  readonly activeConfiguration?: CandidatePartnerConfiguration;
  readonly brandAssets: readonly VerifiedBrandAssetRecord[];
  readonly approvals: readonly string[];
  readonly environments: Readonly<Record<PartnerEnvironmentName, PartnerEnvironmentRecord>>;
  readonly launchPacks: readonly PartnerLaunchPackRecord[];
}

export interface PartnerOnboardingIdempotencyEntry {
  readonly scopeKey: string;
  readonly requestSha256: string;
  readonly status: number;
  readonly recordedAt: string;
  readonly oneTimeSecretMeta?: Readonly<{
    readonly operation: "issue" | "rotate";
    readonly applicationId: string;
    readonly environment: PartnerEnvironmentName;
    readonly keyId: string;
    readonly keyVersion: number;
  }>;
  readonly response?: unknown;
}

export interface PartnerOnboardingDurableState {
  readonly schemaVersion: 1;
  readonly tenantId: string;
  readonly records: readonly StoredPartnerOnboardingRecord[];
  readonly idempotencyLedger?: Readonly<Record<string, PartnerOnboardingIdempotencyEntry>>;
}

const REGULATED_BUNDLING_PATTERNS = [
  /mandatory_consent_for_insurance/iu,
  /mandatory_consent_for_retirement/iu,
  /bundle_consent_with_pension/iu,
  /insurance_eligibility_requires_photo/iu,
];

const STRICT_BASE64_REGEX = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u;

const ALLOWED_XML_NAMED_ENTITIES: Readonly<Record<string, string>> = Object.freeze({
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
});

const SVG_PROHIBITED_ELEMENT_PATTERNS: readonly RegExp[] = [
  /<\s*\/?\s*script\b/iu,
  /<\s*\/?\s*foreignObject\b/iu,
  /<\s*\/?\s*iframe\b/iu,
  /<\s*\/?\s*frame\b/iu,
  /<\s*\/?\s*frameset\b/iu,
  /<\s*\/?\s*embed\b/iu,
  /<\s*\/?\s*object\b/iu,
  /<\s*\/?\s*applet\b/iu,
  /<\s*\/?\s*animate\b/iu,
  /<\s*\/?\s*animateMotion\b/iu,
  /<\s*\/?\s*animateTransform\b/iu,
  /<\s*\/?\s*animateColor\b/iu,
  /<\s*\/?\s*set\b/iu,
  /<\s*\/?\s*discard\b/iu,
  /<\s*\/?\s*link\b/iu,
  /<\s*\/?\s*meta\b/iu,
  /<\s*\/?\s*base\b/iu,
  /<\s*\/?\s*audio\b/iu,
  /<\s*\/?\s*video\b/iu,
];

const SVG_PROHIBITED_SCHEME_PATTERNS: readonly RegExp[] = [
  /javascript:/iu,
  /vbscript:/iu,
  /livescript:/iu,
  /mocha:/iu,
  /data:/iu,
  /blob:/iu,
  /file:/iu,
  /filesystem:/iu,
];

export class PartnerOnboardingService {
  readonly #applications = new Map<string, StoredPartnerOnboardingRecord>();
  readonly #idempotency = new Map<string, Map<string, PartnerOnboardingIdempotencyEntry>>();
  readonly #hydratedDigests = new Map<string, string | undefined>();
  readonly #now: () => Date;
  readonly #credentialPepper: string | undefined;

  constructor(options?: { readonly now?: () => Date; readonly credentialPepper?: string }) {
    this.#now = options?.now ?? (() => new Date());
    this.#credentialPepper = options?.credentialPepper;
  }

  hasApplication(applicationId: string): boolean {
    return this.#applications.has(applicationId);
  }

  /**
   * Strict B32-R01 & B32-R02 entrypoint requiring a signed Data Processing Agreement (DPA),
   * signed contract digest, no sales verbal promises, and no consent bundling with regulated services.
   */
  submitDossier(application: PartnerApplication): StoredPartnerOnboardingRecord {
    if (
      application.dpa === undefined ||
      application.dpa.signed !== true ||
      !digest(application.dpa.documentSha256) ||
      !strictUtc(application.dpa.signedAt) ||
      application.dpa.version.trim() === "" ||
      application.dpa.signatory.trim() === ""
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "DPA_NOT_COMPLETED: partner has not completed a signed Data Processing Agreement",
      );
    }
    if (
      application.contract.sourceAuthority !== "signed_contract" ||
      !digest(application.contract.signedDocumentSha256)
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "SALES_VERBAL_PROMISE_FORBIDDEN: production/partner policy requires a cryptographically digested signed contract, never sales verbal promises",
      );
    }
    this.#applyInternal(application);
    return this.getApplication(application.id);
  }

  /**
   * Sandbox capability draft registration used by legacy `/v1/capabilities/B32` synchronization.
   * Never fabricates a signed DPA or signed contract digest, and never overwrites an existing dossier.
   */
  registerSandboxCapabilityDraft(application: PartnerApplication): StoredPartnerOnboardingRecord {
    const { dpa: _omittedDpa, ...rest } = application;
    const {
      sourceAuthority: _omittedAuthority,
      signedDocumentSha256: _omittedSignedDigest,
      ...unsignedContract
    } = application.contract;
    this.#applyInternal({
      ...rest,
      contract: unsignedContract,
    });
    return this.getApplication(application.id);
  }

  apply(application: PartnerApplication): string {
    return this.#applyInternal(application);
  }

  #applyInternal(application: PartnerApplication): string {
    if (this.#applications.has(application.id)) {
      throw new PartnerError(
        "CONFLICT",
        `APPLICATION_ALREADY_EXISTS: partner onboarding application '${application.id}' already exists and cannot be overwritten`,
      );
    }
    if (
      application.id.trim() === "" ||
      application.legalEntity.trim() === "" ||
      application.contacts.length === 0 ||
      application.contacts.some((c) => c.trim() === "") ||
      !/^settlement_ref_/u.test(application.settlementProfileReference) ||
      application.processingPurposes.length === 0 ||
      application.regions.length === 0 ||
      application.slaId.trim() === "" ||
      application.allowedScenarios.length === 0 ||
      application.contract.products.length === 0 ||
      application.contract.models.length === 0 ||
      application.contract.brands.length === 0 ||
      application.contract.feeScheduleId.trim() === "" ||
      application.contract.refundPolicyId.trim() === "" ||
      application.contract.terminationDays < 1 ||
      application.contract.retentionDays < 1
    ) {
      throw new PartnerError("VALIDATION", "partner application is incomplete");
    }
    if (
      application.contract.sourceAuthority === "sales_verbal_promise" ||
      application.contract.sourceAuthority === "unsigned_draft"
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "SALES_VERBAL_PROMISE_FORBIDDEN: sales verbal promises cannot become partner configuration",
      );
    }
    if (
      application.contract.bundleConsentWithInsuranceOrRetirement === true ||
      [...application.allowedScenarios, ...application.processingPurposes].some((item) =>
        REGULATED_BUNDLING_PATTERNS.some((re) => re.test(item)),
      )
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "REGULATED_CONSENT_BUNDLING_FORBIDDEN: partner cannot bundle consumer consent as a condition of primary insurance or retirement services",
      );
    }
    if (
      application.dpa !== undefined &&
      (!application.dpa.signed ||
        !digest(application.dpa.documentSha256) ||
        !strictUtc(application.dpa.signedAt) ||
        application.dpa.version.trim() === "" ||
        application.dpa.signatory.trim() === "")
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "DPA_NOT_COMPLETED: partner Data Processing Agreement is unsigned or lacks documentSha256",
      );
    }

    const policySha256 = sha256(stableJson(application.contract));
    const machinePolicy: CompiledPartnerMachinePolicy = Object.freeze({
      policySha256,
      contractVersion: application.contract.version,
      products: Object.freeze([...application.contract.products]),
      models: Object.freeze([...application.contract.models]),
      maxRetentionDays: application.contract.retentionDays,
      crossBorderAllowed: application.contract.crossBorderAllowed,
      regions: Object.freeze([...application.regions]),
      brands: Object.freeze([...application.contract.brands]),
      feeScheduleId: application.contract.feeScheduleId,
      refundPolicyId: application.contract.refundPolicyId,
      terminationNoticeDays: application.contract.terminationDays,
      aiLabelLocked: true,
      platformTrustNoticeLocked: true,
      participantConsentRequired: true,
      regulatedServiceConsentUnbundled: true,
    });

    const namespaceRoot = application.partnerId ?? application.id;
    const environments: Record<PartnerEnvironmentName, PartnerEnvironmentRecord> = {
      sandbox: Object.freeze({
        environment: "sandbox",
        credentialReference: `credential_ref_${application.id}_sandbox`,
        quota: 100,
        dataNamespace: `${namespaceRoot}:sandbox`,
        keyId: `key_${application.id}_sandbox`,
        keyVersion: 0,
        secretDisplayedOnce: false,
      }),
      pilot: Object.freeze({
        environment: "pilot",
        credentialReference: `credential_ref_${application.id}_pilot`,
        quota: 1_000,
        dataNamespace: `${namespaceRoot}:pilot`,
        keyId: `key_${application.id}_pilot`,
        keyVersion: 0,
        secretDisplayedOnce: false,
      }),
      production: Object.freeze({
        environment: "production",
        credentialReference: `credential_ref_${application.id}_production`,
        quota: 10_000,
        dataNamespace: `${namespaceRoot}:production`,
        keyId: `key_${application.id}_production`,
        keyVersion: 0,
        secretDisplayedOnce: false,
      }),
    };

    this.#applications.set(
      application.id,
      Object.freeze({
        application: Object.freeze(structuredClone(application)),
        policySha256,
        machinePolicy,
        brandAssets: Object.freeze([]),
        approvals: Object.freeze([]),
        environments: Object.freeze(environments),
        launchPacks: Object.freeze([]),
      }),
    );
    return policySha256;
  }

  /**
   * B32-R02 + Constraint #1/#2 + Negative Case `合同与配置冲突`:
   * Validates requested technical/privacy/billing configuration against the compiled signed contract policy.
   */
  validateAndActivateConfiguration(
    applicationId: string,
    candidate: CandidatePartnerConfiguration,
  ): CompiledPartnerMachinePolicy {
    const current = this.#required(applicationId);
    if (candidate.sourceAuthority !== "signed_contract") {
      throw new PartnerError(
        "AUTHORIZATION",
        "SALES_VERBAL_PROMISE_FORBIDDEN: sales verbal promises or unverified overrides cannot directly become partner configuration",
      );
    }
    if (
      current.application.contract.sourceAuthority !== "signed_contract" ||
      !digest(current.application.contract.signedDocumentSha256)
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "SALES_VERBAL_PROMISE_FORBIDDEN: underlying application lacks a cryptographically digested signed contract",
      );
    }
    if (candidate.bundleConsentWithInsuranceOrRetirement === true) {
      throw new PartnerError(
        "AUTHORIZATION",
        "REGULATED_CONSENT_BUNDLING_FORBIDDEN: consumer AI consent cannot be bundled with primary insurance or retirement services",
      );
    }

    const policy = current.machinePolicy;
    const conflicts: string[] = [];
    if (candidate.products.length === 0 || candidate.products.some((p) => !policy.products.includes(p))) {
      conflicts.push("products");
    }
    if (candidate.models.length === 0 || candidate.models.some((m) => !policy.models.includes(m))) {
      conflicts.push("models");
    }
    if (candidate.regions.length === 0 || candidate.regions.some((r) => !policy.regions.includes(r))) {
      conflicts.push("regions");
    }
    if (candidate.brands.length === 0 || candidate.brands.some((b) => !policy.brands.includes(b))) {
      conflicts.push("brands");
    }
    if (
      !Number.isSafeInteger(candidate.retentionDays) ||
      candidate.retentionDays < 1 ||
      candidate.retentionDays > policy.maxRetentionDays
    ) {
      conflicts.push("retentionDays");
    }
    if (candidate.crossBorderTransferEnabled && !policy.crossBorderAllowed) {
      conflicts.push("crossBorderTransferEnabled");
    }
    if (candidate.feeScheduleId !== policy.feeScheduleId) {
      conflicts.push("feeScheduleId");
    }
    if (candidate.refundPolicyId !== policy.refundPolicyId) {
      conflicts.push("refundPolicyId");
    }
    if (candidate.terminationNoticeDays < policy.terminationNoticeDays) {
      conflicts.push("terminationNoticeDays");
    }

    if (conflicts.length > 0) {
      throw new PartnerError(
        "CONFLICT",
        `CONTRACT_CONFIG_CONFLICT: configuration conflicts with signed contract on [${conflicts.join(", ")}]`,
      );
    }

    const next: StoredPartnerOnboardingRecord = Object.freeze({
      ...current,
      activeConfiguration: Object.freeze(structuredClone(candidate)),
    });
    this.#applications.set(applicationId, next);
    return structuredClone(policy);
  }

  /**
   * B32-R03 + D02 Hardening + Negative Case `品牌资产含恶意脚本`:
   * Unconditionally requires canonical base64 asset bytes, pure buffer SHA-256 match, explicit WCAG contrast >= 4.5,
   * entity-decoded SVG XSS/XXE/SMIL/CSS/external-URI blocking or PNG IHDR verification, and locked AI/trust notices.
   */
  inspectAndRegisterBrandAsset(applicationId: string, asset: BrandAsset): VerifiedBrandAssetRecord {
    const current = this.#required(applicationId);
    const contrastRatio = asset.contrastRatio;
    if (
      typeof asset.id !== "string" ||
      asset.id.trim() === "" ||
      !digest(asset.bytesSha256) ||
      !digest(asset.malwareScanSha256) ||
      !asset.copyrightDeclared ||
      typeof asset.altText !== "string" ||
      asset.altText.trim().length < 2 ||
      typeof contrastRatio !== "number" ||
      !Number.isFinite(contrastRatio) ||
      contrastRatio < 4.5 ||
      !Number.isSafeInteger(asset.width) ||
      !Number.isSafeInteger(asset.height) ||
      asset.width < 32 ||
      asset.height < 32 ||
      asset.width > 4_096 ||
      asset.height > 4_096 ||
      asset.attemptsToOverrideAiLabel ||
      asset.attemptsToOverrideTrustNotice
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "brand asset failed security, rights, accessibility, size, or trust-invariant checks",
      );
    }

    if (typeof asset.contentBase64 !== "string" || asset.contentBase64.trim() === "") {
      throw new PartnerError(
        "VALIDATION",
        "BRAND_ASSET_CONTENT_REQUIRED: brand asset contentBase64 payload is required for byte-digest and active-content inspection",
      );
    }
    const normalizedBase64 = asset.contentBase64.trim();
    if (!STRICT_BASE64_REGEX.test(normalizedBase64)) {
      throw new PartnerError("VALIDATION", "BRAND_ASSET_INVALID_BASE64: contentBase64 is not canonical base64");
    }
    const rawBytes = Buffer.from(normalizedBase64, "base64");
    if (
      rawBytes.byteLength < 16 ||
      rawBytes.byteLength > 5 * 1024 * 1024 ||
      rawBytes.toString("base64") !== normalizedBase64
    ) {
      throw new PartnerError("VALIDATION", "brand asset payload size or base64 encoding is outside allowed bounds");
    }
    if (createBufferSha256(rawBytes) !== asset.bytesSha256) {
      throw new PartnerError(
        "AUTHORIZATION",
        "BRAND_ASSET_DIGEST_MISMATCH: brand asset bytes do not match declared bytesSha256",
      );
    }

    if (asset.mimeType === "image/svg+xml") {
      assertSafeBrandSvg(rawBytes);
    } else if (asset.mimeType === "image/png") {
      const pngMagic = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
      if (
        rawBytes.byteLength < 33 ||
        !rawBytes.subarray(0, 8).equals(pngMagic) ||
        rawBytes.readUInt32BE(8) !== 13 ||
        rawBytes.subarray(12, 16).toString("ascii") !== "IHDR" ||
        !rawBytes.includes(Buffer.from("IEND", "ascii"))
      ) {
        throw new PartnerError(
          "AUTHORIZATION",
          "BRAND_ASSET_INVALID_PNG: brand PNG magic bytes, IHDR chunk, or IEND trailer is invalid",
        );
      }
      const pngWidth = rawBytes.readUInt32BE(16);
      const pngHeight = rawBytes.readUInt32BE(20);
      if (pngWidth !== asset.width || pngHeight !== asset.height) {
        throw new PartnerError("VALIDATION", "brand PNG IHDR dimensions do not match declared width and height");
      }
    } else {
      throw new PartnerError("VALIDATION", "brand asset mimeType must be image/svg+xml or image/png");
    }

    const assetReceiptSha256 = sha256(
      stableJson({
        id: asset.id,
        mimeType: asset.mimeType,
        bytesSha256: asset.bytesSha256,
        malwareScanSha256: asset.malwareScanSha256,
        width: asset.width,
        height: asset.height,
        contrastRatio,
      }),
    );

    const record: VerifiedBrandAssetRecord = Object.freeze({
      id: asset.id,
      mimeType: asset.mimeType,
      bytesSha256: asset.bytesSha256,
      malwareScanSha256: asset.malwareScanSha256,
      assetReceiptSha256,
      altText: asset.altText.trim(),
      width: asset.width,
      height: asset.height,
      contrastRatio,
      aiGeneratedLabelLocked: true,
      platformTrustNoticeLocked: true,
      verifiedAt: this.#now().toISOString(),
    });

    const filtered = current.brandAssets.filter((item) => item.id !== asset.id);
    this.#applications.set(
      applicationId,
      Object.freeze({
        ...current,
        brandAssets: Object.freeze([...filtered, record]),
      }),
    );
    return structuredClone(record);
  }

  validateBrand(applicationId: string, asset: BrandAsset): string {
    return this.inspectAndRegisterBrandAsset(applicationId, asset).assetReceiptSha256;
  }

  approve(applicationId: string, role: PartnerApprovalDomain, actorId: string): readonly string[] {
    if (actorId.trim() === "" || !["security", "privacy", "finance", "business"].includes(role)) {
      throw new PartnerError("VALIDATION", "onboarding approval requires valid domain role and actorId");
    }
    const current = this.#required(applicationId);
    if (current.approvals.some((item) => item.startsWith(`${role}:`))) {
      throw new PartnerError("CONFLICT", "onboarding role already approved");
    }
    if (current.approvals.some((item) => item.split(":")[1] === actorId)) {
      throw new PartnerError(
        "AUTHORIZATION",
        "SEPARATION_OF_DUTIES_VIOLATION: a single actor cannot approve multiple onboarding governance domains",
      );
    }
    const approval = `${role}:${actorId}`;
    const next = Object.freeze({ ...current, approvals: Object.freeze([...current.approvals, approval]) });
    this.#applications.set(applicationId, next);
    return next.approvals;
  }

  /**
   * B32-R04 & Constraint #3 (`生产密钥只显示一次且可轮换`):
   * Issues an environment secret once (storing only its peppered SHA-256 hash). Subsequent reads never expose plaintext.
   */
  issueEnvironmentCredential(
    applicationId: string,
    environment: PartnerEnvironmentName,
  ): IssuedPartnerEnvironmentSecret {
    const pepper = this.#requirePepper();
    const current = this.#required(applicationId);
    const envRecord = current.environments[environment];
    if (envRecord === undefined) {
      throw new PartnerError("VALIDATION", "partner environment must be sandbox, pilot, or production");
    }
    if (environment === "production") {
      this.#assertProductionApproved(current);
    }
    if (envRecord.secretDisplayedOnce || envRecord.keyVersion >= 1) {
      throw new PartnerError(
        "CONFLICT",
        "SECRET_ALREADY_DISPLAYED_ONCE: environment secret was already shown once; rotate the credential to obtain a new secret",
      );
    }
    return this.#mintEnvironmentSecret(current, environment, pepper, 1, undefined);
  }

  rotateEnvironmentCredential(
    applicationId: string,
    environment: PartnerEnvironmentName,
    reason: string,
  ): IssuedPartnerEnvironmentSecret {
    if (reason.trim().length < 3) {
      throw new PartnerError("VALIDATION", "credential rotation requires an audit reason");
    }
    const pepper = this.#requirePepper();
    const current = this.#required(applicationId);
    const envRecord = current.environments[environment];
    if (envRecord === undefined) {
      throw new PartnerError("VALIDATION", "partner environment must be sandbox, pilot, or production");
    }
    if (environment === "production") {
      this.#assertProductionApproved(current);
    }
    if (envRecord.keyVersion < 1) {
      throw new PartnerError("CONFLICT", "credential has not been issued yet; issue initial credential before rotating");
    }
    return this.#mintEnvironmentSecret(current, environment, pepper, envRecord.keyVersion + 1, reason.trim());
  }

  verifyEnvironmentCredential(
    applicationId: string,
    environment: PartnerEnvironmentName,
    presentedSecret: string,
  ): Readonly<{ valid: boolean; keyId: string; keyVersion: number; dataNamespace: string; quota: number }> {
    const pepper = this.#requirePepper();
    const current = this.#required(applicationId);
    const envRecord = current.environments[environment];
    if (envRecord === undefined || envRecord.secretSha256 === undefined || envRecord.keyVersion < 1) {
      throw new PartnerError("AUTHORIZATION", "environment credential is not active");
    }
    const candidateHash = this.#hashSecret(pepper, presentedSecret);
    if (!safeEqual(candidateHash, envRecord.secretSha256)) {
      throw new PartnerError("AUTHORIZATION", "INVALID_OR_ROTATED_CREDENTIAL: partner environment key is invalid or revoked");
    }
    return Object.freeze({
      valid: true,
      keyId: envRecord.keyId,
      keyVersion: envRecord.keyVersion,
      dataNamespace: envRecord.dataNamespace,
      quota: envRecord.quota,
    });
  }

  launchPack(input: {
    readonly applicationId: string;
    readonly dataInventorySha256: string;
    readonly supportPath: string;
    readonly testAccountReference: string;
    readonly rollbackPlanSha256: string;
    readonly rollbackSteps?: readonly string[];
  }): PartnerLaunchPackRecord {
    const current = this.#required(input.applicationId);
    this.#assertProductionApproved(current);
    if (
      !digest(input.dataInventorySha256) ||
      !digest(input.rollbackPlanSha256) ||
      input.supportPath.trim() === "" ||
      !/^test_account_ref_/u.test(input.testAccountReference)
    ) {
      throw new PartnerError("AUTHORIZATION", "launch pack requires four-domain approval and complete artifacts");
    }
    const generatedAt = this.#now().toISOString();
    const rollbackSteps =
      input.rollbackSteps !== undefined && input.rollbackSteps.length > 0
        ? [...input.rollbackSteps]
        : [
            "1. Disable production traffic routing for partner namespace",
            "2. Revoke active production API key and drain in-flight jobs",
            "3. Restore previous approved partner policy version",
          ];
    const dataProcessingInventory = Object.freeze({
      legalEntity: current.application.legalEntity,
      dataRole: current.application.dataRole,
      processingPurposes: Object.freeze([...current.application.processingPurposes]),
      regions: Object.freeze([...current.application.regions]),
      subprocessors: Object.freeze([...current.application.subprocessors]),
      maxRetentionDays: current.application.contract.retentionDays,
      crossBorderAllowed: current.application.contract.crossBorderAllowed,
      ...(current.application.dpa === undefined ? {} : { dpaDocumentSha256: current.application.dpa.documentSha256 }),
    });
    const unsigned = {
      version: current.launchPacks.length + 1,
      dataInventorySha256: input.dataInventorySha256,
      dataProcessingInventory,
      supportPath: input.supportPath,
      testAccountReference: input.testAccountReference,
      rollbackPlanSha256: input.rollbackPlanSha256,
      rollbackSteps: Object.freeze(rollbackSteps),
      approvalsSnapshot: Object.freeze([...current.approvals]),
      generatedAt,
    };
    const pack: PartnerLaunchPackRecord = Object.freeze({
      ...unsigned,
      artifactSha256: sha256(
        stableJson({
          application: current.application,
          policySha256: current.policySha256,
          ...unsigned,
        }),
      ),
    });
    this.#applications.set(
      input.applicationId,
      Object.freeze({ ...current, launchPacks: Object.freeze([...current.launchPacks, pack]) }),
    );
    return structuredClone(pack);
  }

  listLaunchPacks(applicationId: string): readonly PartnerLaunchPackRecord[] {
    return structuredClone(this.#required(applicationId).launchPacks);
  }

  getApplication(applicationId: string): StoredPartnerOnboardingRecord {
    const current = this.#required(applicationId);
    // Redact secretSha256 in public projections while preserving show-once metadata
    const sanitizedEnvs = Object.fromEntries(
      (["sandbox", "pilot", "production"] as const).map((env) => {
        const rec = current.environments[env];
        const copy: PartnerEnvironmentRecord = {
          environment: rec.environment,
          credentialReference: rec.credentialReference,
          quota: rec.quota,
          dataNamespace: rec.dataNamespace,
          keyId: rec.keyId,
          keyVersion: rec.keyVersion,
          secretDisplayedOnce: rec.secretDisplayedOnce,
          ...(rec.issuedAt === undefined ? {} : { issuedAt: rec.issuedAt }),
          ...(rec.rotatedAt === undefined ? {} : { rotatedAt: rec.rotatedAt }),
          ...(rec.previousKeyRevokedAt === undefined ? {} : { previousKeyRevokedAt: rec.previousKeyRevokedAt }),
          ...(rec.rotationReason === undefined ? {} : { rotationReason: rec.rotationReason }),
        };
        return [env, copy];
      }),
    ) as unknown as Record<PartnerEnvironmentName, PartnerEnvironmentRecord>;
    return Object.freeze({
      ...structuredClone(current),
      environments: Object.freeze(sanitizedEnvs),
    });
  }

  /**
   * D06-B32 Durable Idempotency Ledger:
   * - Replays deterministic non-secret responses when (scopeKey, requestSha256) matches;
   * - Throws IDEMPOTENCY_KEY_PAYLOAD_MISMATCH when reused with a mutated payload;
   * - Refuses to double-issue or double-rotate one-time secrets without ever storing plaintextSecret.
   */
  lookupIdempotency(
    tenantId: string,
    scopeKey: string,
    requestSha256: string,
  ): PartnerOnboardingIdempotencyEntry | undefined {
    const bucket = this.#idempotency.get(tenantId);
    const entry = bucket?.get(scopeKey);
    if (entry === undefined) {
      return undefined;
    }
    if (entry.requestSha256 !== requestSha256) {
      throw new PartnerError(
        "CONFLICT",
        "IDEMPOTENCY_KEY_PAYLOAD_MISMATCH: Idempotency-Key cannot be reused with a different request payload",
      );
    }
    if (entry.oneTimeSecretMeta !== undefined) {
      throw new PartnerError(
        "CONFLICT",
        `SECRET_ALREADY_DISPLAYED_ONCE: credential ${entry.oneTimeSecretMeta.keyId} (v${entry.oneTimeSecretMeta.keyVersion}) was already returned once for this Idempotency-Key and plaintext secrets are never stored for replay`,
      );
    }
    return structuredClone(entry);
  }

  recordIdempotency(
    tenantId: string,
    input: {
      readonly scopeKey: string;
      readonly requestSha256: string;
      readonly status: number;
      readonly oneTimeSecretMeta?: PartnerOnboardingIdempotencyEntry["oneTimeSecretMeta"];
      readonly response?: unknown;
    },
  ): void {
    if (
      tenantId.trim() === "" ||
      input.scopeKey.trim() === "" ||
      !digest(input.requestSha256)
    ) {
      throw new PartnerError("VALIDATION", "idempotency ledger entry requires tenantId, scopeKey, and requestSha256");
    }
    let bucket = this.#idempotency.get(tenantId);
    if (bucket === undefined) {
      bucket = new Map<string, PartnerOnboardingIdempotencyEntry>();
      this.#idempotency.set(tenantId, bucket);
    }
    const sanitizedEntry: PartnerOnboardingIdempotencyEntry = Object.freeze({
      scopeKey: input.scopeKey,
      requestSha256: input.requestSha256,
      status: input.status,
      recordedAt: this.#now().toISOString(),
      ...(input.oneTimeSecretMeta === undefined
        ? input.response === undefined
          ? {}
          : { response: structuredClone(input.response) }
        : { oneTimeSecretMeta: Object.freeze(structuredClone(input.oneTimeSecretMeta)) }),
    });
    bucket.set(input.scopeKey, sanitizedEntry);
  }

  exportDurableState(tenantId: string): PartnerOnboardingDurableState {
    const records = [...this.#applications.values()]
      .filter((r) => (r.application.tenantId ?? tenantId) === tenantId)
      .map((r) => structuredClone(r));
    const bucket = this.#idempotency.get(tenantId);
    const idempotencyLedger: Record<string, PartnerOnboardingIdempotencyEntry> = {};
    if (bucket !== undefined) {
      for (const [k, v] of [...bucket.entries()].sort(([a], [b]) => a.localeCompare(b))) {
        idempotencyLedger[k] = structuredClone(v);
      }
    }
    return Object.freeze({
      schemaVersion: 1,
      tenantId,
      records: Object.freeze(records),
      idempotencyLedger: Object.freeze(idempotencyLedger),
    });
  }

  importDurableState(snapshot: PartnerOnboardingDurableState): void {
    const tenantId = snapshot.tenantId;
    for (const [id, rec] of this.#applications.entries()) {
      if ((rec.application.tenantId ?? tenantId) === tenantId) {
        this.#applications.delete(id);
      }
    }
    for (const rec of snapshot.records) {
      if ((rec.application.tenantId ?? tenantId) === tenantId) {
        this.#applications.set(rec.application.id, Object.freeze(structuredClone(rec)));
      }
    }
    const bucket = new Map<string, PartnerOnboardingIdempotencyEntry>();
    if (snapshot.idempotencyLedger !== undefined) {
      for (const [k, entry] of Object.entries(snapshot.idempotencyLedger)) {
        bucket.set(k, Object.freeze(structuredClone(entry)));
      }
    }
    this.#idempotency.set(tenantId, bucket);
  }

  async hydrateFromRepository(repository: PartnerSettlementRepository, tenantId: string): Promise<void> {
    const stored = await repository.read(tenantId, (state) => state.onboardingControlPlane);
    if (stored !== undefined) {
      this.importDurableState(stored);
      this.#hydratedDigests.set(tenantId, sha256(stableJson(stored)));
    } else {
      this.#hydratedDigests.set(tenantId, undefined);
    }
  }

  async persistToRepository(repository: PartnerSettlementRepository, tenantId: string): Promise<void> {
    const expectedDigest = this.#hydratedDigests.get(tenantId);
    const hasBaseline = this.#hydratedDigests.has(tenantId);
    const exported = this.exportDurableState(tenantId);
    const nextDigest = sha256(stableJson(exported));
    await repository.transaction(tenantId, (state) => {
      const currentDigest =
        state.onboardingControlPlane === undefined ? undefined : sha256(stableJson(state.onboardingControlPlane));
      if (hasBaseline && currentDigest !== expectedDigest && currentDigest !== nextDigest) {
        throw new PartnerError("CONFLICT", "partner onboarding control-plane state changed concurrently");
      }
      state.onboardingControlPlane = structuredClone(exported);
    });
    this.#hydratedDigests.set(tenantId, nextDigest);
  }

  #assertProductionApproved(current: StoredPartnerOnboardingRecord): void {
    if (
      current.application.dpa === undefined ||
      current.application.dpa.signed !== true ||
      !digest(current.application.dpa.documentSha256) ||
      !strictUtc(current.application.dpa.signedAt) ||
      current.application.dpa.version.trim() === "" ||
      current.application.dpa.signatory.trim() === ""
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "DPA_NOT_COMPLETED: a cryptographically digested signed DPA is required for production credentials and launch packs",
      );
    }
    if (
      current.application.contract.sourceAuthority !== "signed_contract" ||
      !digest(current.application.contract.signedDocumentSha256)
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "SALES_VERBAL_PROMISE_FORBIDDEN: a cryptographically digested signed contract is required for production launch",
      );
    }
    const domains = new Set(current.approvals.map((value) => value.split(":")[0]));
    if (
      !domains.has("security") ||
      !domains.has("privacy") ||
      !domains.has("finance") ||
      !domains.has("business")
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "PRODUCTION_APPROVALS_INCOMPLETE: production credentials and launch packs require independent security, privacy, finance, and business approvals",
      );
    }
  }

  #mintEnvironmentSecret(
    current: StoredPartnerOnboardingRecord,
    environment: PartnerEnvironmentName,
    pepper: string,
    nextVersion: number,
    rotationReason: string | undefined,
  ): IssuedPartnerEnvironmentSecret {
    const envPrefix = environment === "production" ? "live" : environment === "pilot" ? "plt" : "sbx";
    const keyId = `key_${current.application.id}_${environment}_v${nextVersion}`;
    const randomToken = randomBytes(24).toString("base64url");
    const plaintextSecret = `ltm_${envPrefix}_${keyId}_${randomToken}`;
    const secretSha256 = this.#hashSecret(pepper, plaintextSecret);
    const timestampIso = this.#now().toISOString();
    const prior = current.environments[environment];

    const updatedEnv: PartnerEnvironmentRecord = Object.freeze({
      environment,
      credentialReference: prior.credentialReference,
      quota: prior.quota,
      dataNamespace: prior.dataNamespace,
      keyId,
      keyVersion: nextVersion,
      secretSha256,
      secretDisplayedOnce: true,
      issuedAt: prior.issuedAt ?? timestampIso,
      ...(nextVersion > 1
        ? {
            rotatedAt: timestampIso,
            previousKeyRevokedAt: timestampIso,
            ...(rotationReason === undefined ? {} : { rotationReason }),
          }
        : {}),
    });

    this.#applications.set(
      current.application.id,
      Object.freeze({
        ...current,
        environments: Object.freeze({
          ...current.environments,
          [environment]: updatedEnv,
        }),
      }),
    );

    return Object.freeze({
      applicationId: current.application.id,
      environment,
      keyId,
      keyVersion: nextVersion,
      plaintextSecret,
      secretPreview: "SHOWN_ONCE_STORE_SECURELY",
      quota: updatedEnv.quota,
      dataNamespace: updatedEnv.dataNamespace,
      issuedAt: timestampIso,
    });
  }

  #requirePepper(): string {
    if (typeof this.#credentialPepper !== "string" || this.#credentialPepper.trim().length < 24) {
      throw new PartnerError(
        "DEPENDENCY",
        "CREDENTIAL_PEPPER_UNCONFIGURED: partnerCredentialPepper (>= 24 chars) is required to issue or verify partner secrets",
      );
    }
    return this.#credentialPepper;
  }

  #hashSecret(pepper: string, secret: string): string {
    return sha256(`ltm-partner-credential-v1:${pepper}:${secret}`);
  }

  #required(id: string): StoredPartnerOnboardingRecord {
    const value = this.#applications.get(id);
    if (value === undefined) throw new PartnerError("NOT_FOUND", "partner application does not exist");
    return value;
  }
}

function createBufferSha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function decodeXmlEntitiesAndValidate(rawSvg: string): string {
  let current = rawSvg;
  for (let pass = 0; pass < 3; pass += 1) {
    let changed = false;
    current = current.replace(/&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([a-zA-Z][a-zA-Z0-9]{0,16}));?/gu, (_match, hexGroup, decGroup, namedGroup) => {
      if (typeof hexGroup === "string") {
        const codePoint = Number.parseInt(hexGroup, 16);
        if (!Number.isSafeInteger(codePoint) || codePoint <= 0 || codePoint > 0x10ffff) {
          throw new PartnerError(
            "AUTHORIZATION",
            "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG contains invalid or NUL character entity obfuscation",
          );
        }
        changed = true;
        return String.fromCodePoint(codePoint);
      }
      if (typeof decGroup === "string") {
        const codePoint = Number.parseInt(decGroup, 10);
        if (!Number.isSafeInteger(codePoint) || codePoint <= 0 || codePoint > 0x10ffff) {
          throw new PartnerError(
            "AUTHORIZATION",
            "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG contains invalid or NUL character entity obfuscation",
          );
        }
        changed = true;
        return String.fromCodePoint(codePoint);
      }
      if (typeof namedGroup === "string") {
        const mapped = ALLOWED_XML_NAMED_ENTITIES[namedGroup.toLowerCase()];
        if (mapped === undefined) {
          throw new PartnerError(
            "AUTHORIZATION",
            `BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG contains disallowed named XML/HTML entity '&${namedGroup};'`,
          );
        }
        changed = true;
        return mapped;
      }
      return _match;
    });
    if (!changed) {
      break;
    }
  }
  return current;
}

function assertSafeBrandSvg(rawBytes: Buffer): void {
  const svgText = rawBytes.toString("utf8");
  if (svgText.includes("\uFFFD") || svgText.includes("\u0000")) {
    throw new PartnerError("VALIDATION", "SVG brand asset contains invalid UTF-8 or NUL bytes");
  }
  if (!/<\s*svg\b/iu.test(svgText)) {
    throw new PartnerError("VALIDATION", "SVG brand asset lacks a valid <svg> root element");
  }
  if (/<!\s*DOCTYPE\b/iu.test(svgText) || /<!\s*ENTITY\b/iu.test(svgText) || /<!\[CDATA\[/iu.test(svgText)) {
    throw new PartnerError(
      "AUTHORIZATION",
      "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG forbids DOCTYPE, ENTITY (XXE), and CDATA declarations",
    );
  }
  const withoutSafeXmlDecl = svgText.replace(
    /^\s*<\?xml\s+version=["']1\.0["'](?:\s+encoding=["']UTF-8["'])?\s*\?>/iu,
    "",
  );
  if (/<\?/u.test(withoutSafeXmlDecl)) {
    throw new PartnerError(
      "AUTHORIZATION",
      "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG forbids XML processing instructions such as <?xml-stylesheet?>",
    );
  }

  const decoded = decodeXmlEntitiesAndValidate(withoutSafeXmlDecl);
  const collapsed = decoded.replace(/[\u0000-\u0020\u007f]+/gu, "");

  for (const pattern of SVG_PROHIBITED_ELEMENT_PATTERNS) {
    if (pattern.test(decoded)) {
      throw new PartnerError(
        "AUTHORIZATION",
        "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG contains executable script, SMIL animation, or active embedded element",
      );
    }
  }
  if (/\bon[a-z0-9_]+\s*=/iu.test(decoded)) {
    throw new PartnerError(
      "AUTHORIZATION",
      "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG contains inline event handler attribute",
    );
  }
  for (const scheme of SVG_PROHIBITED_SCHEME_PATTERNS) {
    if (scheme.test(decoded) || scheme.test(collapsed)) {
      throw new PartnerError(
        "AUTHORIZATION",
        "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG contains prohibited active or embedded URI scheme",
      );
    }
  }
  if (
    /\b(?:xlink:)?href\s*=\s*["']?\s*(?:https?:|ftp:|\/\/)/iu.test(decoded) ||
    /\bsrc\s*=\s*["']?\s*(?:https?:|ftp:|\/\/)/iu.test(decoded) ||
    /@import\b/iu.test(decoded) ||
    /url\s*\(\s*["']?\s*(?!#)[^)"']+["']?\s*\)/iu.test(decoded)
  ) {
    throw new PartnerError(
      "AUTHORIZATION",
      "BRAND_ASSET_MALICIOUS_SCRIPT: brand SVG forbids external or protocol-relative network references",
    );
  }
}

function allowedChild(parent: PartnerNodeKind, child: PartnerNodeKind): boolean {
  const mapping: Record<PartnerNodeKind, readonly PartnerNodeKind[]> = {
    partner: ["brand", "store", "team", "service_account"],
    brand: ["store", "team"],
    store: ["team", "employee", "service_account", "device"],
    team: ["employee", "service_account", "device"],
    employee: [],
    service_account: [],
    device: [],
  };
  return mapping[parent].includes(child);
}
