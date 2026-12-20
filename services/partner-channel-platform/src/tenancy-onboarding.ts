import { PartnerError, digest, sha256, stableJson, strictUtc } from "./common.js";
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
      reason: input.reason,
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

export interface PartnerApplication {
  readonly id: string;
  readonly legalEntity: string;
  readonly contacts: readonly string[];
  readonly settlementProfileReference: string;
  readonly dataRole: "processor" | "controller" | "joint_controller";
  readonly processingPurposes: readonly string[];
  readonly regions: readonly string[];
  readonly subprocessors: readonly string[];
  readonly slaId: string;
  readonly allowedScenarios: readonly string[];
  readonly contract: Readonly<{
    version: string;
    products: readonly string[];
    models: readonly string[];
    retentionDays: number;
    crossBorderAllowed: boolean;
    brands: readonly string[];
    feeScheduleId: string;
    refundPolicyId: string;
    terminationDays: number;
  }>;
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
  readonly attemptsToOverrideAiLabel: boolean;
  readonly attemptsToOverrideTrustNotice: boolean;
}

export class PartnerOnboardingService {
  readonly #applications = new Map<
    string,
    Readonly<{
      application: PartnerApplication;
      policySha256: string;
      approvals: readonly string[];
      environments: Readonly<
        Record<"sandbox" | "pilot" | "production", { credentialReference: string; quota: number; dataNamespace: string }>
      >;
      launchPacks: readonly Readonly<{
        version: number;
        artifactSha256: string;
        supportPath: string;
        testAccountReference: string;
        rollbackPlanSha256: string;
      }>[];
    }>
  >();

  apply(application: PartnerApplication): string {
    if (
      application.legalEntity.trim() === "" ||
      application.contacts.length === 0 ||
      !/^settlement_ref_/u.test(application.settlementProfileReference) ||
      application.processingPurposes.length === 0 ||
      application.regions.length === 0 ||
      application.allowedScenarios.length === 0 ||
      application.contract.retentionDays < 1
    ) {
      throw new PartnerError("VALIDATION", "partner application is incomplete");
    }
    const policySha256 = sha256(stableJson(application.contract));
    const environments = {
      sandbox: {
        credentialReference: `credential_ref_${application.id}_sandbox`,
        quota: 100,
        dataNamespace: `${application.id}:sandbox`,
      },
      pilot: {
        credentialReference: `credential_ref_${application.id}_pilot`,
        quota: 1_000,
        dataNamespace: `${application.id}:pilot`,
      },
      production: {
        credentialReference: `credential_ref_${application.id}_production`,
        quota: 10_000,
        dataNamespace: `${application.id}:production`,
      },
    };
    this.#applications.set(
      application.id,
      Object.freeze({
        application: Object.freeze(structuredClone(application)),
        policySha256,
        approvals: [],
        environments: Object.freeze(environments),
        launchPacks: [],
      }),
    );
    return policySha256;
  }

  validateBrand(applicationId: string, asset: BrandAsset): string {
    this.#required(applicationId);
    if (
      !digest(asset.bytesSha256) ||
      !digest(asset.malwareScanSha256) ||
      !asset.copyrightDeclared ||
      asset.altText.trim() === "" ||
      asset.width < 32 ||
      asset.height < 32 ||
      asset.attemptsToOverrideAiLabel ||
      asset.attemptsToOverrideTrustNotice
    ) {
      throw new PartnerError(
        "AUTHORIZATION",
        "brand asset failed security, rights, accessibility, size, or trust-invariant checks",
      );
    }
    return sha256(stableJson(asset));
  }

  approve(applicationId: string, role: "security" | "privacy" | "finance" | "business", actorId: string): readonly string[] {
    const current = this.#required(applicationId);
    const approval = `${role}:${actorId}`;
    if (current.approvals.some((item) => item.startsWith(`${role}:`))) {
      throw new PartnerError("CONFLICT", "onboarding role already approved");
    }
    const next = Object.freeze({ ...current, approvals: Object.freeze([...current.approvals, approval]) });
    this.#applications.set(applicationId, next);
    return next.approvals;
  }

  launchPack(input: {
    readonly applicationId: string;
    readonly dataInventorySha256: string;
    readonly supportPath: string;
    readonly testAccountReference: string;
    readonly rollbackPlanSha256: string;
  }): Readonly<{
    version: number;
    artifactSha256: string;
    supportPath: string;
    testAccountReference: string;
    rollbackPlanSha256: string;
  }> {
    const current = this.#required(input.applicationId);
    if (
      new Set(current.approvals.map((value) => value.split(":")[0])).size !== 4 ||
      !digest(input.dataInventorySha256) ||
      !digest(input.rollbackPlanSha256) ||
      !/^test_account_ref_/u.test(input.testAccountReference)
    ) {
      throw new PartnerError("AUTHORIZATION", "launch pack requires four-domain approval and complete artifacts");
    }
    const unsigned = {
      version: current.launchPacks.length + 1,
      supportPath: input.supportPath,
      testAccountReference: input.testAccountReference,
      rollbackPlanSha256: input.rollbackPlanSha256,
    };
    const pack = Object.freeze({
      ...unsigned,
      artifactSha256: sha256(
        stableJson({
          application: current.application,
          policySha256: current.policySha256,
          dataInventorySha256: input.dataInventorySha256,
          ...unsigned,
        }),
      ),
    });
    this.#applications.set(
      input.applicationId,
      Object.freeze({ ...current, launchPacks: Object.freeze([...current.launchPacks, pack]) }),
    );
    return pack;
  }

  #required(id: string) {
    const value = this.#applications.get(id);
    if (value === undefined) throw new PartnerError("NOT_FOUND", "partner application does not exist");
    return value;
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
