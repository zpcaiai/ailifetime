import { randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DATA_DICTIONARY,
  DomainError,
  MAX_STEP_UP_TTL_MS,
  hasPermission,
  type ActorContext,
  type JsonObject,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";
import { TIMELINE_PROJECTS_COLLECTION } from "./age-timeline-orchestrator.js";
import {
  verifyB10ArtifactProvenanceAndImplicitWatermark,
  type B10ExportArtifactBundle,
} from "./b10-export-share-engine.js";
import {
  B10_EXPORTS_COLLECTION,
  B10_TENANT_SECRETS_COLLECTION,
} from "./b10-export-share-service.js";
import { type B17SignedProvenanceManifest } from "./b17-safety-provenance-engine.js";
import {
  B17_CERTIFICATES_COLLECTION,
  B17_RISK_CIRCUITS_COLLECTION,
  B17_SIGNING_KEYS_COLLECTION,
} from "./b17-safety-provenance-service.js";
import { B19_GRAPHS_COLLECTION } from "./b19-family-graph-service.js";
import { B20_SCENES_COLLECTION } from "./b20-multi-person-scenes-service.js";
import {
  B21_ESCALATIONS_COLLECTION,
  B21_PROJECTS_COLLECTION,
  B21_REDTEAM_RUNS_COLLECTION,
  B21_STAFF_LEASES_COLLECTION,
  B21_TENANT_SECRETS_COLLECTION,
} from "./b21-child-safeguards-service.js";
import {
  B23_CLASSIFIER_HEALTH_COLLECTION,
  B23_CRISIS_ESCALATIONS_COLLECTION,
  B23_KEYRING_COLLECTION,
  B23_SESSIONS_COLLECTION,
  B23_TENANT_SECRETS_COLLECTION,
} from "./b23-future-self-dialogue-service.js";
import {
  B44_AUDIT_TRIGGER_KINDS,
  B44_DATA_CLASSIFICATIONS,
  B44_FACIAL_STORAGE_FILING_THRESHOLD,
  B44_GOVERNED_STORES,
  B44_IMPLICIT_WATERMARK_REQUIRED_QUORUM,
  B44_LEGAL_BASES,
  B44_MANDATORY_POLICY_DOCUMENTS,
  B44_MANDATORY_THREAT_DOMAINS,
  B44_NON_LEGAL_ADVICE_DISCLAIMER,
  B44_REQUIRED_DSR_RIGHTS,
  B44_REQUIRED_SECURITY_SCANS,
  B44_SUPPORTED_POLICY_VERSIONS,
  B44_VULNERABILITY_SLA_HOURS,
  assertB44ClosedObjectKeys,
  b44CanonicalJson,
  b44Sha256,
  evaluateB44FacialAndGenAiReleaseGate,
  evaluateB44GovernanceAndLegalGate,
  evaluateB44MasterReleaseGate,
  evaluateB44RopaAndDsrControlMatrix,
  evaluateB44SecurityBaselineGate,
  evaluateB44SpecializedAssessmentsGate,
  evaluateB44VendorSubprocessorCompliance,
  parseB44PolicyVersion,
  requireB44IdempotencyKey,
  requireB44Identifier,
  requireB44SafeText,
  requireB44Sha256,
  requireB44StrictBoolean,
  requireB44UtcIso,
  type B44AuditTriggerKind,
  type B44CrossBorderTransferInput,
  type B44DataClassification,
  type B44DsrRight,
  type B44ExportDualLabelProbeInput,
  type B44FilingLifecycleStatus,
  type B44GovernedStore,
  type B44KeyRotationEntryInput,
  type B44LegalBasis,
  type B44LicensedCounselConfirmationInput,
  type B44MasterReleaseGateDecision,
  type B44OpenVulnerabilityInput,
  type B44PentestOrRedTeamInput,
  type B44PiComplianceAuditInput,
  type B44PolicyDocumentKind,
  type B44PolicyDocumentVersionInput,
  type B44RopaActivityInput,
  type B44SecurityScanEntryInput,
  type B44StaffTrainingSnapshotInput,
  type B44ThreatModelInput,
  type B44VendorComplianceEvaluation,
  type B44VendorSubprocessorInput,
} from "./b44-privacy-security-compliance-engine.js";

export const B44_ROPA_ACTIVITIES_COLLECTION = "compliance.b44-ropa-activities";
export const B44_REGULATORY_FILINGS_COLLECTION = "compliance.b44-regulatory-filings";
export const B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION = "compliance.b44-facial-volume-snapshots";
export const B44_EXPORT_WATERMARK_PROBES_COLLECTION = "compliance.b44-export-watermark-probes";
export const B44_THREAT_MODELS_COLLECTION = "compliance.b44-threat-models";
export const B44_SECURITY_SCANS_COLLECTION = "compliance.b44-security-scans";
export const B44_SBOM_ATTESTATIONS_COLLECTION = "compliance.b44-sbom-attestations";
export const B44_KEY_ROTATIONS_COLLECTION = "compliance.b44-key-rotations";
export const B44_VULNERABILITIES_COLLECTION = "compliance.b44-vulnerabilities";
export const B44_VENDORS_COLLECTION = "compliance.b44-vendors";
export const B44_CROSS_BORDER_COLLECTION = "compliance.b44-cross-border-transfers";
export const B44_SPECIALIZED_PIAS_COLLECTION = "compliance.b44-specialized-pias";
export const B44_PI_AUDITS_COLLECTION = "compliance.b44-pi-audits";
export const B44_ASSESSMENTS_COLLECTION = "compliance.b44-pentest-redteam";
export const B44_POLICY_VERSIONS_COLLECTION = "compliance.b44-policy-versions";
export const B44_STAFF_TRAINING_COLLECTION = "compliance.b44-staff-training";
export const B44_LEGAL_CONFIRMATIONS_COLLECTION = "compliance.b44-legal-confirmations";
export const B44_AUDIT_TRIGGERS_COLLECTION = "compliance.b44-audit-triggers";
export const B44_RELEASE_DECISIONS_COLLECTION = "compliance.b44-release-decisions";
export const B44_ACTIONS_COLLECTION = "compliance.b44-actions";

const MEDIA_INTAKE_RESULTS_COLLECTION = "media.intake-results";

export const B44_MANAGED_COLLECTIONS: ReadonlySet<string> = new Set([
  B44_ROPA_ACTIVITIES_COLLECTION,
  B44_REGULATORY_FILINGS_COLLECTION,
  B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION,
  B44_EXPORT_WATERMARK_PROBES_COLLECTION,
  B44_THREAT_MODELS_COLLECTION,
  B44_SECURITY_SCANS_COLLECTION,
  B44_SBOM_ATTESTATIONS_COLLECTION,
  B44_KEY_ROTATIONS_COLLECTION,
  B44_VULNERABILITIES_COLLECTION,
  B44_VENDORS_COLLECTION,
  B44_CROSS_BORDER_COLLECTION,
  B44_SPECIALIZED_PIAS_COLLECTION,
  B44_PI_AUDITS_COLLECTION,
  B44_ASSESSMENTS_COLLECTION,
  B44_POLICY_VERSIONS_COLLECTION,
  B44_STAFF_TRAINING_COLLECTION,
  B44_LEGAL_CONFIRMATIONS_COLLECTION,
  B44_AUDIT_TRIGGERS_COLLECTION,
  B44_RELEASE_DECISIONS_COLLECTION,
  B44_ACTIONS_COLLECTION,
]);

export const ALLOWED_B44_PURPOSES: ReadonlySet<string> = new Set([
  "compliance_audit",
  "privacy_rights",
  "privacy_compliance",
  "safety_moderation",
  "product_operation",
]);

const B44_GOVERNANCE_READ_ROLES: ReadonlySet<string> = new Set([
  "privacy_officer",
  "platform_admin",
  "auditor",
  "moderator",
]);

const B44_GOVERNANCE_WRITE_ROLES: ReadonlySet<string> = new Set([
  "privacy_officer",
  "platform_admin",
]);

const FACIAL_CONSENT_PURPOSES: ReadonlySet<string> = new Set([
  "age_transformation",
  "family_scene",
  "child_safeguarding",
]);

const TERMINAL_RIGHTS_REQUEST_STATES: ReadonlySet<string> = new Set([
  "completed",
  "denied",
  "fulfilled",
  "rejected",
  "cancelled",
  "closed",
]);

const STALE_ACTION_CLAIM_TTL_MS = 30_000;

const MAX_CAS_RETRIES = 6;

export interface B44RegulatoryFilingRecord {
  readonly filingId: string;
  readonly tenantId: string;
  readonly targetJurisdiction: string;
  readonly filingKind: "facial_pia" | "facial_100k_threshold_filing" | "genai_service_filing";
  readonly status: B44FilingLifecycleStatus | "approved_active";
  readonly receiptOrFilingNumber: string | null;
  readonly publicDisclosurePublished: boolean;
  readonly illustrativeNonPredictiveDisclosed: boolean;
  readonly deepSynthesisSubjectAuthEnforced: boolean;
  readonly deepSynthesisAbuseReportingActive: boolean;
  readonly recordedByActorId: string;
  readonly recordedAt: string;
  readonly expiresAt: string | null;
}

export interface B44VendorRecord extends B44VendorSubprocessorInput {
  readonly tenantId: string;
  readonly registeredByActorId: string;
  readonly evaluation: B44VendorComplianceEvaluation;
  readonly lastCircuitTrippedAt: string | null;
  readonly lastCircuitTrippedByActorId: string | null;
  readonly updatedAt: string;
}

export interface B44ExportWatermarkProbeRecord extends B44ExportDualLabelProbeInput {
  readonly probeId: string;
  readonly tenantId: string;
  readonly quarantinedUpstreamB10Export: boolean;
  readonly supersedesFailedProbeId: string | null;
  readonly supersededByProbeId: string | null;
  readonly recordedByActorId: string;
  readonly recordedAt: string;
}

export interface B44SbomAttestationRecord {
  readonly attestationId: string;
  readonly tenantId: string;
  readonly scans: readonly B44SecurityScanEntryInput[];
  readonly sbomSha256: string;
  readonly allDependenciesSignedOrPinned: boolean;
  readonly untrustedTransitiveDependencyCount: number;
  readonly recordedByActorId: string;
  readonly recordedAt: string;
}

export interface B44SpecializedPiaRecord {
  readonly piaId: string;
  readonly tenantId: string;
  readonly domain: "staff_access" | "minor_safeguards" | "anthropomorphic_dialogue";
  readonly piaApproved: boolean;
  readonly stepUpRequiredForSensitiveOps: boolean;
  readonly maxStaffLeaseMinutes: number;
  readonly rawCustomerMediaStaffAccessAllowed: boolean;
  readonly staffDataModelTrainingAllowed: boolean;
  readonly twoPersonControlForBulkAndDr: boolean;
  readonly strictPrivateByDefaultVerified: boolean;
  readonly guardianVerificationEnforced: boolean;
  readonly continuousAiDisclosureEnforced: boolean;
  readonly antiDependencyPacingEnforced: boolean;
  readonly minorFreeformBlockedWithoutPilotApproval: boolean;
  readonly recordedByActorId: string;
  readonly recordedAt: string;
}

export interface B44AuditTriggerRecord {
  readonly triggerId: string;
  readonly tenantId: string;
  readonly triggerKind: B44AuditTriggerKind;
  readonly sourceRefId: string;
  readonly triggeredAt: string;
}

export interface B44ReleaseDecisionRecord {
  readonly decisionId: string;
  readonly tenantId: string;
  readonly evaluatedByActorId: string;
  readonly decision: B44MasterReleaseGateDecision;
  readonly createdAt: string;
}

interface StoredB44ActionEnvelope {
  readonly actionId: string;
  readonly actionName: string;
  readonly actorId: string;
  readonly fingerprintSha256: string;
  readonly state: "in_flight" | "completed";
  readonly resultKind: string | null;
  readonly refId: string | null;
  readonly updatedAt: string;
}

function systemActor(tenantId: string, requestId: string, purpose = "compliance_audit"): ActorContext {
  return {
    actorId: "system:b44-compliance-governor",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    guardianVerified: true,
    permissions: [
      "*",
      "consent:read",
      "consent:read:any",
      "rights-request:read:any",
      "audit:read",
      "audit:append",
    ],
    purpose,
    requestId,
    stepUp: true,
  };
}

function isValidStepUpSession(actor: ActorContext, now: Date): boolean {
  if (actor.stepUp !== true) return false;
  const rawActor = actor as unknown as Record<string, unknown>;
  if (typeof rawActor.stepUpExpiresAt === "string") {
    const expMs = Date.parse(rawActor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= now.getTime()) return false;
  }
  if (typeof rawActor.stepUpIssuedAt === "string") {
    const issMs = Date.parse(rawActor.stepUpIssuedAt);
    if (!Number.isFinite(issMs) || now.getTime() - issMs > MAX_STEP_UP_TTL_MS) return false;
  }
  return true;
}

export function assertAuthorizedB44Actor(
  actor: ActorContext,
  mode: "read" | "write",
  now: Date,
  operationLabel: string,
): void {
  const roleStrings = actor.roles as readonly string[];
  if (
    !actor.actorId ||
    actor.identityKind === "anonymous_guest" ||
    roleStrings.includes("anonymous_guest") ||
    roleStrings.includes("guest")
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Anonymous or guest principals cannot access B44 privacy, security, and compliance governance",
    );
  }
  if (!ALLOWED_B44_PURPOSES.has(actor.purpose)) {
    throw new DomainError(
      "PURPOSE_REQUIRED",
      `Request purpose '${actor.purpose}' is not permitted on B44 compliance governance`,
    );
  }

  if (mode === "read") {
    if (!actor.roles.some((r) => B44_GOVERNANCE_READ_ROLES.has(r))) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        `Caller role is not authorized to read B44 compliance governance (${operationLabel})`,
      );
    }
    if (!hasPermission(actor, "record:read")) {
      throw new DomainError("AUTH_FORBIDDEN", "record:read permission is required for B44 read access");
    }
    return;
  }

  if (actor.roles.includes("auditor") && !actor.roles.some((r) => B44_GOVERNANCE_WRITE_ROLES.has(r))) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "Read-only auditor role cannot mutate B44 compliance controls",
    );
  }
  if (!actor.roles.some((r) => B44_GOVERNANCE_WRITE_ROLES.has(r))) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Caller lacks B44 compliance governance write role (${operationLabel})`,
    );
  }
  if (!hasPermission(actor, "record:create") || !hasPermission(actor, "record:update")) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      "record:create and record:update permissions are required for B44 compliance writes",
    );
  }
  if (!isValidStepUpSession(actor, now)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `Valid unexpired step-up authentication is required for B44 governance mutation (${operationLabel})`,
      { details: { reasonCode: "STEP_UP_REQUIRED" } },
    );
  }
}

async function tryGetRecord<T extends JsonObject>(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope<T> | undefined> {
  try {
    return (await runtime.getRecord(actor, collection, id)) as RecordEnvelope<T>;
  } catch (err) {
    if (err instanceof DomainError && err.code === "RESOURCE_NOT_FOUND") {
      return undefined;
    }
    throw err;
  }
}

function requireSafeNonNegativeInt(raw: unknown, label: string, max = 1_000_000_000): number {
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0 || raw > max) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an integer in 0..${max}`);
  }
  return raw;
}

function requireStringArray(raw: unknown, label: string, maxItems = 64): readonly string[] {
  if (!Array.isArray(raw) || raw.length > maxItems) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an array of <= ${maxItems} strings`);
  }
  return raw.map((v, idx) => requireB44SafeText(v, `${label}[${idx}]`, 160));
}

function requireOneOf<T extends string>(raw: unknown, allowed: readonly T[], label: string): T {
  if (typeof raw !== "string" || !allowed.includes(raw as T)) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be one of: ${allowed.join(", ")}`,
    );
  }
  return raw as T;
}

export class B44PrivacySecurityComplianceService {
  private readonly runtime: LifeTimeMachineRuntimePort;
  private readonly clock: () => Date;

  constructor(runtime: LifeTimeMachineRuntimePort, options?: { readonly now?: () => Date }) {
    this.runtime = runtime;
    this.clock = options?.now ?? (() => new Date());
  }

  private async scanAllInCollection<T = Record<string, unknown>>(
    sys: ActorContext,
    collection: string,
    predicate?: (data: T, env: RecordEnvelope<JsonObject>) => boolean,
  ): Promise<readonly RecordEnvelope<JsonObject>[]> {
    const matches: RecordEnvelope<JsonObject>[] = [];
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const page = await this.runtime.scanRecordPage(sys, {
        collection,
        limit: 200,
        ...(cursor === undefined ? {} : { cursor }),
      });
      for (const item of page.records) {
        if (item.deletedAt !== null) continue;
        if (!predicate || predicate(item.data as unknown as T, item)) {
          matches.push(item);
        }
      }
      if (!page.nextCursor) break;
      if (seenCursors.has(page.nextCursor)) break;
      seenCursors.add(page.nextCursor);
      cursor = page.nextCursor;
    }
    return matches;
  }

  private async runClaimedIdempotentAction<T>(params: {
    readonly sys: ActorContext;
    readonly actor: ActorContext;
    readonly actionName: string;
    readonly idempotencyKeyRaw: unknown;
    readonly fingerprintPayload: JsonObject;
    readonly onReplay: (stored: StoredB44ActionEnvelope, nowIso: string) => Promise<T>;
    readonly onExecute: (
      actionId: string,
      nowIso: string,
    ) => Promise<{ readonly result: T; readonly resultKind: string; readonly refId: string }>;
  }): Promise<{ readonly value: T; readonly replayed: boolean }> {
    const idemKey = requireB44IdempotencyKey(params.idempotencyKeyRaw);
    const actionId = `b44act_${b44Sha256(`${params.actor.tenantId}:${params.actor.actorId}:${params.actionName}:${idemKey}`).slice(0, 32)}`;
    const fingerprintSha256 = b44Sha256(params.fingerprintPayload);
    const nowIso = this.clock().toISOString();

    for (let attempt = 0; attempt < 8; attempt += 1) {
      const existing = await tryGetRecord<JsonObject>(
        this.runtime,
        params.sys,
        B44_ACTIONS_COLLECTION,
        actionId,
      );
      if (existing !== undefined) {
        const stored = existing.data as unknown as StoredB44ActionEnvelope;
        if (stored.fingerprintSha256 !== fingerprintSha256) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `Idempotency-Key '${idemKey}' was already used with a different B44 request payload`,
          );
        }
        if (stored.state === "completed") {
          const replayedVal = await params.onReplay(stored, nowIso);
          return { value: replayedVal, replayed: true };
        }
        const claimUpdatedMs = Date.parse(stored.updatedAt);
        const nowCheckMs = Date.parse(nowIso);
        if (!Number.isFinite(claimUpdatedMs) || nowCheckMs - claimUpdatedMs > STALE_ACTION_CLAIM_TTL_MS) {
          try {
            await this.runtime.deleteRecord(params.sys, {
              collection: B44_ACTIONS_COLLECTION,
              id: actionId,
              expectedVersion: existing.version,
              idempotencyKey: `b44-reclaim:${actionId}:v${existing.version}`,
            });
          } catch {
            // concurrent reclaim race
          }
          continue;
        }
        await delay(15);
        continue;
      }

      const initialEnvelope: StoredB44ActionEnvelope = {
        actionId,
        actionName: params.actionName,
        actorId: params.actor.actorId,
        fingerprintSha256,
        state: "in_flight",
        resultKind: null,
        refId: null,
        updatedAt: nowIso,
      };
      try {
        await this.runtime.createRecord(params.sys, {
          collection: B44_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "compliance_audit",
          ownerActorId: params.actor.actorId,
          participantIds: [],
          data: initialEnvelope as unknown as JsonObject,
          idempotencyKey: `b44-claim:${actionId}`,
        });
      } catch (err) {
        if (
          err instanceof DomainError &&
          (err.code === "VERSION_CONFLICT" || err.code === "IDEMPOTENCY_CONFLICT")
        ) {
          continue;
        }
        throw err;
      }

      try {
        const outcome = await params.onExecute(actionId, nowIso);
        const cur = await tryGetRecord<JsonObject>(
          this.runtime,
          params.sys,
          B44_ACTIONS_COLLECTION,
          actionId,
        );
        if (cur !== undefined) {
          const completedEnvelope: StoredB44ActionEnvelope = {
            actionId,
            actionName: params.actionName,
            actorId: params.actor.actorId,
            fingerprintSha256,
            state: "completed",
            resultKind: outcome.resultKind,
            refId: outcome.refId,
            updatedAt: this.clock().toISOString(),
          };
          await this.runtime.updateRecord(params.sys, {
            collection: B44_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: cur.version,
            data: completedEnvelope as unknown as JsonObject,
            idempotencyKey: `b44-complete:${actionId}:v${cur.version}`,
          });
        }
        return { value: outcome.result, replayed: false };
      } catch (execErr) {
        const cur = await tryGetRecord<JsonObject>(
          this.runtime,
          params.sys,
          B44_ACTIONS_COLLECTION,
          actionId,
        );
        if (cur !== undefined) {
          try {
            await this.runtime.deleteRecord(params.sys, {
              collection: B44_ACTIONS_COLLECTION,
              id: actionId,
              expectedVersion: cur.version,
              idempotencyKey: `b44-abort:${actionId}:v${cur.version}`,
            });
          } catch {
            // ignore rollback cleanup race
          }
        }
        throw execErr;
      }
    }

    throw new DomainError("VERSION_CONFLICT", "Concurrent B44 action contention exceeded retry bound");
  }

  private async upsertAuditTrigger(
    sys: ActorContext,
    triggerKind: B44AuditTriggerKind,
    sourceRefId: string,
    nowIso: string,
    options?: { readonly onlyIfAbsent?: boolean },
  ): Promise<void> {
    const triggerId = `b44trg_${b44Sha256(`${sys.tenantId}:${triggerKind}`).slice(0, 24)}`;
    for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
      const existing = await tryGetRecord<JsonObject>(
        this.runtime,
        sys,
        B44_AUDIT_TRIGGERS_COLLECTION,
        triggerId,
      );
      if (
        existing !== undefined &&
        (options?.onlyIfAbsent === true || existing.data.sourceRefId === sourceRefId)
      ) {
        return;
      }
      const rec: B44AuditTriggerRecord = {
        triggerId,
        tenantId: sys.tenantId,
        triggerKind,
        sourceRefId,
        triggeredAt: nowIso,
      };
      try {
        if (existing === undefined) {
          await this.runtime.createRecord(sys, {
            collection: B44_AUDIT_TRIGGERS_COLLECTION,
            id: triggerId,
            processingPurpose: "compliance_audit",
            ownerActorId: null,
            participantIds: [],
            data: rec as unknown as JsonObject,
            idempotencyKey: `b44-trg-c:${triggerId}:${sourceRefId}`,
          });
        } else {
          await this.runtime.updateRecord(sys, {
            collection: B44_AUDIT_TRIGGERS_COLLECTION,
            id: triggerId,
            expectedVersion: existing.version,
            data: rec as unknown as JsonObject,
            idempotencyKey: `b44-trg-u:${triggerId}:${sourceRefId}:v${existing.version}`,
          });
        }
        return;
      } catch (err) {
        if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
        return;
      }
    }
  }

  private async collectControlAuthorActorIds(sys: ActorContext): Promise<ReadonlySet<string>> {
    const authors = new Set<string>();
    const collectionsAndFields: readonly (readonly [string, string | null])[] = [
      [B44_ROPA_ACTIVITIES_COLLECTION, null],
      [B44_REGULATORY_FILINGS_COLLECTION, "recordedByActorId"],
      [B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION, "recordedByActorId"],
      [B44_EXPORT_WATERMARK_PROBES_COLLECTION, "recordedByActorId"],
      [B44_THREAT_MODELS_COLLECTION, null],
      [B44_SBOM_ATTESTATIONS_COLLECTION, "recordedByActorId"],
      [B44_KEY_ROTATIONS_COLLECTION, null],
      [B44_VENDORS_COLLECTION, "registeredByActorId"],
      [B44_CROSS_BORDER_COLLECTION, null],
      [B44_SPECIALIZED_PIAS_COLLECTION, "recordedByActorId"],
      [B44_POLICY_VERSIONS_COLLECTION, null],
      [B44_STAFF_TRAINING_COLLECTION, null],
    ];
    for (const [col, field] of collectionsAndFields) {
      const envs = await this.scanAllInCollection<Record<string, unknown>>(sys, col);
      for (const env of envs) {
        if (typeof env.ownerActorId === "string" && env.ownerActorId.length > 0) {
          authors.add(env.ownerActorId);
        }
        if (field !== null && typeof env.data[field] === "string" && (env.data[field] as string).length > 0) {
          authors.add(env.data[field] as string);
        }
      }
    }
    return authors;
  }

  // =========================================================================
  // 0. Policy & Data Map Descriptor (GET /policy)
  // =========================================================================

  async getPolicyAndDataMap(actor: ActorContext): Promise<JsonObject> {
    assertAuthorizedB44Actor(actor, "read", this.clock(), "getPolicyAndDataMap");
    return {
      batchId: "B44",
      supportedPolicyVersions: [...B44_SUPPORTED_POLICY_VERSIONS],
      engineeringControlOnlyNotLegalAdvice: true,
      legalDisclaimer: B44_NON_LEGAL_ADVICE_DISCLAIMER,
      facialStorageFilingThreshold: B44_FACIAL_STORAGE_FILING_THRESHOLD,
      requiredSecurityScans: [...B44_REQUIRED_SECURITY_SCANS],
      governedStores: [...B44_GOVERNED_STORES],
      requiredDsrRights: [...B44_REQUIRED_DSR_RIGHTS],
      mandatoryThreatDomains: [...B44_MANDATORY_THREAT_DOMAINS],
      mandatoryPolicyDocuments: [...B44_MANDATORY_POLICY_DOCUMENTS],
      vulnerabilitySlaHours: { ...B44_VULNERABILITY_SLA_HOURS },
      coreDataDictionaryTableCount: DATA_DICTIONARY.length,
      coreDataDictionaryTables: DATA_DICTIONARY.map((t) => ({
        table: t.table,
        tenantScoped: t.tenantScoped,
        deletionSemantics: t.deletionSemantics,
        fieldCount: t.fields.length,
      })),
    };
  }

  // =========================================================================
  // 1. B44-R01 + Constraint 3: Register RoPA Processing Activity & DSR Control
  // =========================================================================

  async upsertRopaActivity(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44RopaActivityInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertRopaActivity");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "activityId",
        "name",
        "processingPurpose",
        "legalBasis",
        "dataClassification",
        "targetStore",
        "involvesFacialData",
        "involvesMinorData",
        "separateSensitiveConsentEnforced",
        "guardianVerificationEnforced",
        "dataCategories",
        "unnecessaryFieldsCollected",
        "retentionDays",
        "postPurposeFacialFeatureRetentionMode",
        "retentionJustificationNote",
        "encryptionInTransitTls13",
        "encryptionAtRestKms",
        "supportedDsrRights",
        "maxDsrFulfillmentDays",
      ],
      "upsertRopaActivity",
    );

    const activity: B44RopaActivityInput = Object.freeze({
      activityId: requireB44Identifier(obj.activityId, "activityId", 96),
      name: requireB44SafeText(obj.name, "name", 200),
      processingPurpose: requireB44Identifier(obj.processingPurpose, "processingPurpose", 96),
      legalBasis: requireOneOf(obj.legalBasis, B44_LEGAL_BASES, "legalBasis") as B44LegalBasis,
      dataClassification: requireOneOf(
        obj.dataClassification,
        B44_DATA_CLASSIFICATIONS,
        "dataClassification",
      ) as B44DataClassification,
      targetStore: requireOneOf(obj.targetStore, B44_GOVERNED_STORES, "targetStore") as B44GovernedStore,
      involvesFacialData: requireB44StrictBoolean(obj.involvesFacialData, "involvesFacialData"),
      involvesMinorData: requireB44StrictBoolean(obj.involvesMinorData, "involvesMinorData"),
      separateSensitiveConsentEnforced: requireB44StrictBoolean(
        obj.separateSensitiveConsentEnforced,
        "separateSensitiveConsentEnforced",
      ),
      guardianVerificationEnforced: requireB44StrictBoolean(
        obj.guardianVerificationEnforced,
        "guardianVerificationEnforced",
      ),
      dataCategories: requireStringArray(obj.dataCategories, "dataCategories", 32),
      unnecessaryFieldsCollected:
        obj.unnecessaryFieldsCollected === undefined
          ? []
          : requireStringArray(obj.unnecessaryFieldsCollected, "unnecessaryFieldsCollected", 32),
      retentionDays: requireSafeNonNegativeInt(obj.retentionDays, "retentionDays", 3650),
      postPurposeFacialFeatureRetentionMode: requireOneOf(
        obj.postPurposeFacialFeatureRetentionMode,
        [
          "immediate_cryptographic_purge",
          "not_applicable",
          "hashed_facial_embedding_retained",
          "de_identified_feature_vector_retained",
          "indefinite_retention",
        ] as const,
        "postPurposeFacialFeatureRetentionMode",
      ),
      ...(obj.retentionJustificationNote === undefined
        ? {}
        : {
            retentionJustificationNote: requireB44SafeText(
              obj.retentionJustificationNote,
              "retentionJustificationNote",
              400,
            ),
          }),
      encryptionInTransitTls13: requireB44StrictBoolean(
        obj.encryptionInTransitTls13,
        "encryptionInTransitTls13",
      ),
      encryptionAtRestKms: requireB44StrictBoolean(obj.encryptionAtRestKms, "encryptionAtRestKms"),
      supportedDsrRights: requireStringArray(
        obj.supportedDsrRights,
        "supportedDsrRights",
        16,
      ) as readonly B44DsrRight[],
      maxDsrFulfillmentDays: requireSafeNonNegativeInt(
        obj.maxDsrFulfillmentDays,
        "maxDsrFulfillmentDays",
        90,
      ),
    });

    // Fail-closed validation on write: reject prohibited regulated purposes, store violations, or hashed facial retention!
    const evalSingle = evaluateB44RopaAndDsrControlMatrix({ activities: [activity] });
    if (!evalSingle.passed) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `B44-R01 RoPA activity '${activity.activityId}' failed privacy/retention/DSR control validation`,
        {
          httpStatus: 422,
          details: {
            reasonCode: evalSingle.blockingReasonCodes[0] ?? "ROPA_VALIDATION_FAILED",
            blockingReasonCodes: [...evalSingle.blockingReasonCodes],
          },
        },
      );
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44RopaActivityInput>({
      sys,
      actor,
      actionName: "b44.upsert_ropa_activity",
      idempotencyKeyRaw,
      fingerprintPayload: activity as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertRopaActivity:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_ROPA_ACTIVITIES_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored B44 RoPA activity not found");
        return env.data as unknown as B44RopaActivityInput;
      },
      onExecute: async (actionId) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_ROPA_ACTIVITIES_COLLECTION,
            activity.activityId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_ROPA_ACTIVITIES_COLLECTION,
                id: activity.activityId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: activity as unknown as JsonObject,
                idempotencyKey: `b44-ropa-c:${activity.activityId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_ROPA_ACTIVITIES_COLLECTION,
                id: activity.activityId,
                expectedVersion: cur.version,
                data: activity as unknown as JsonObject,
                idempotencyKey: `b44-ropa-u:${activity.activityId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.ropa_activity_upserted",
          resourceType: B44_ROPA_ACTIVITIES_COLLECTION,
          resourceId: activity.activityId,
          details: {
            actorId: actor.actorId,
            targetStore: activity.targetStore,
            dataClassification: activity.dataClassification,
            involvesFacialData: activity.involvesFacialData,
            involvesMinorData: activity.involvesMinorData,
          },
        });

        return {
          result: activity,
          resultKind: "ropa_activity_ref",
          refId: activity.activityId,
        };
      },
    });
  }

  async listRopaActivities(actor: ActorContext): Promise<{
    readonly activities: readonly B44RopaActivityInput[];
    readonly evaluation: ReturnType<typeof evaluateB44RopaAndDsrControlMatrix>;
  }> {
    assertAuthorizedB44Actor(actor, "read", this.clock(), "listRopaActivities");
    const sys = systemActor(actor.tenantId, actor.requestId);
    const envs = await this.scanAllInCollection<B44RopaActivityInput>(
      sys,
      B44_ROPA_ACTIVITIES_COLLECTION,
    );
    const activities = envs.map((e) => e.data as unknown as B44RopaActivityInput);
    return {
      activities,
      evaluation: evaluateB44RopaAndDsrControlMatrix({ activities }),
    };
  }

  // =========================================================================
  // 2. B44-R02 + Negative Cases 2 & 3: Regulatory Filings (Facial PIA, 100k
  //    Threshold Filing, GenAI Filing), Facial Volume Snapshot & Export Probes
  // =========================================================================

  async upsertRegulatoryFiling(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44RegulatoryFilingRecord; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertRegulatoryFiling");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "filingId",
        "targetJurisdiction",
        "filingKind",
        "status",
        "receiptOrFilingNumber",
        "publicDisclosurePublished",
        "illustrativeNonPredictiveDisclosed",
        "deepSynthesisSubjectAuthEnforced",
        "deepSynthesisAbuseReportingActive",
        "expiresAt",
      ],
      "upsertRegulatoryFiling",
    );

    const filingId = requireB44Identifier(obj.filingId, "filingId", 96);
    const targetJurisdiction = requireB44Identifier(obj.targetJurisdiction, "targetJurisdiction", 64);
    const filingKind = requireOneOf(
      obj.filingKind,
      ["facial_pia", "facial_100k_threshold_filing", "genai_service_filing"] as const,
      "filingKind",
    );
    const status = requireOneOf(
      obj.status,
      [
        "approved_active",
        "filed_active",
        "registered_active",
        "exempt_below_threshold_verified",
        "pending",
        "missing",
        "expired",
        "revoked",
        "uncertain",
      ] as const,
      "status",
    );
    const receiptOrFilingNumber =
      obj.receiptOrFilingNumber === null || obj.receiptOrFilingNumber === undefined
        ? null
        : requireB44SafeText(obj.receiptOrFilingNumber, "receiptOrFilingNumber", 160);
    const expiresAt =
      obj.expiresAt === null || obj.expiresAt === undefined
        ? null
        : requireB44UtcIso(obj.expiresAt, "expiresAt");

    const publicDisclosurePublished =
      obj.publicDisclosurePublished === undefined
        ? false
        : requireB44StrictBoolean(obj.publicDisclosurePublished, "publicDisclosurePublished");
    const illustrativeNonPredictiveDisclosed =
      obj.illustrativeNonPredictiveDisclosed === undefined
        ? false
        : requireB44StrictBoolean(
            obj.illustrativeNonPredictiveDisclosed,
            "illustrativeNonPredictiveDisclosed",
          );
    const deepSynthesisSubjectAuthEnforced =
      obj.deepSynthesisSubjectAuthEnforced === undefined
        ? false
        : requireB44StrictBoolean(
            obj.deepSynthesisSubjectAuthEnforced,
            "deepSynthesisSubjectAuthEnforced",
          );
    const deepSynthesisAbuseReportingActive =
      obj.deepSynthesisAbuseReportingActive === undefined
        ? false
        : requireB44StrictBoolean(
            obj.deepSynthesisAbuseReportingActive,
            "deepSynthesisAbuseReportingActive",
          );

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44RegulatoryFilingRecord>({
      sys,
      actor,
      actionName: "b44.upsert_regulatory_filing",
      idempotencyKeyRaw,
      fingerprintPayload: {
        filingId,
        targetJurisdiction,
        filingKind,
        status,
        receiptOrFilingNumber,
        publicDisclosurePublished,
        illustrativeNonPredictiveDisclosed,
        deepSynthesisSubjectAuthEnforced,
        deepSynthesisAbuseReportingActive,
        expiresAt,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertRegulatoryFiling:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_REGULATORY_FILINGS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored B44 filing not found");
        return env.data as unknown as B44RegulatoryFilingRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const rec: B44RegulatoryFilingRecord = Object.freeze({
          filingId,
          tenantId: actor.tenantId,
          targetJurisdiction,
          filingKind,
          status,
          receiptOrFilingNumber,
          publicDisclosurePublished,
          illustrativeNonPredictiveDisclosed,
          deepSynthesisSubjectAuthEnforced,
          deepSynthesisAbuseReportingActive,
          recordedByActorId: actor.actorId,
          recordedAt: nowIso,
          expiresAt,
        });

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_REGULATORY_FILINGS_COLLECTION,
            filingId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_REGULATORY_FILINGS_COLLECTION,
                id: filingId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: rec as unknown as JsonObject,
                idempotencyKey: `b44-fil-c:${filingId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_REGULATORY_FILINGS_COLLECTION,
                id: filingId,
                expectedVersion: cur.version,
                data: rec as unknown as JsonObject,
                idempotencyKey: `b44-fil-u:${filingId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.regulatory_filing_upserted",
          resourceType: B44_REGULATORY_FILINGS_COLLECTION,
          resourceId: filingId,
          details: {
            actorId: actor.actorId,
            targetJurisdiction,
            filingKind,
            status,
          },
        });

        return { result: rec, resultKind: "regulatory_filing_ref", refId: filingId };
      },
    });
  }

  async recordFacialSubjectVolumeSnapshot(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: JsonObject; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "recordFacialSubjectVolumeSnapshot");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "snapshotId",
        "reportedDistinctFacialSubjects",
        "projectedAdditionalFacialSubjects",
      ],
      "recordFacialSubjectVolumeSnapshot",
    );
    const explicitSnapshotId =
      obj.snapshotId === undefined ? null : requireB44Identifier(obj.snapshotId, "snapshotId", 96);
    const snapshotId =
      explicitSnapshotId ?? `b44fvol_${randomUUID().replace(/-/gu, "").slice(0, 20)}`;
    const reportedDistinctFacialSubjects = requireSafeNonNegativeInt(
      obj.reportedDistinctFacialSubjects,
      "reportedDistinctFacialSubjects",
    );
    const projectedAdditionalFacialSubjects =
      obj.projectedAdditionalFacialSubjects === undefined
        ? 0
        : requireSafeNonNegativeInt(
            obj.projectedAdditionalFacialSubjects,
            "projectedAdditionalFacialSubjects",
          );

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<JsonObject>({
      sys,
      actor,
      actionName: "b44.record_facial_volume_snapshot",
      idempotencyKeyRaw,
      fingerprintPayload: {
        snapshotId: explicitSnapshotId,
        reportedDistinctFacialSubjects,
        projectedAdditionalFacialSubjects,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "recordFacialSubjectVolumeSnapshot:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored facial volume snapshot not found");
        return env.data;
      },
      onExecute: async (actionId, nowIso) => {
        const collision = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION,
          snapshotId,
        );
        if (collision !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Facial volume snapshot '${snapshotId}' already exists`);
        }

        const prevSnapEnvs = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION,
        );
        let latestPrevTotal = 0;
        if (prevSnapEnvs.length > 0) {
          const sortedPrev = [...prevSnapEnvs].sort((a, b) => {
            const ta = Date.parse(String(a.data.recordedAt ?? a.createdAt));
            const tb = Date.parse(String(b.data.recordedAt ?? b.createdAt));
            return tb - ta;
          });
          const latestPrev = sortedPrev[0]!.data;
          latestPrevTotal =
            Number(latestPrev.effectiveFacialSubjectCount ?? 0) +
            Number(latestPrev.projectedAdditionalFacialSubjects ?? 0);
        }

        const liveDistinct = await this.countLiveDistinctFacialSubjects(sys);
        const effectiveCount = Math.max(reportedDistinctFacialSubjects, liveDistinct);
        const thresholdReached =
          effectiveCount + projectedAdditionalFacialSubjects >= B44_FACIAL_STORAGE_FILING_THRESHOLD;

        if (thresholdReached) {
          const newlyCrossed100k = latestPrevTotal < B44_FACIAL_STORAGE_FILING_THRESHOLD;
          await this.upsertAuditTrigger(
            sys,
            "100k_facial_threshold_crossed",
            `${snapshotId}:${actionId}`,
            nowIso,
            { onlyIfAbsent: !newlyCrossed100k },
          );
        }

        const snap: JsonObject = {
          snapshotId,
          tenantId: actor.tenantId,
          reportedDistinctFacialSubjects,
          liveObservedDistinctFacialSubjects: liveDistinct,
          effectiveFacialSubjectCount: effectiveCount,
          projectedAdditionalFacialSubjects,
          threshold100kReachedOrExceeded: thresholdReached,
          recordedByActorId: actor.actorId,
          recordedAt: nowIso,
        };

        await this.runtime.createRecord(sys, {
          collection: B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION,
          id: snapshotId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: snap,
          idempotencyKey: `b44-fvol:${snapshotId}:${actionId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.facial_volume_snapshot_recorded",
          resourceType: B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION,
          resourceId: snapshotId,
          details: {
            actorId: actor.actorId,
            effectiveFacialSubjectCount: effectiveCount,
            threshold100kReachedOrExceeded: thresholdReached,
          },
        });

        return { result: snap, resultKind: "facial_volume_ref", refId: snapshotId };
      },
    });
  }

  async recordExportDualLabelProbe(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44ExportWatermarkProbeRecord; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "recordExportDualLabelProbe");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "probeId",
        "exportId",
        "workId",
        "format",
        "visibleAiLabelPresent",
        "visibleLabelBurnedIntoPixels",
        "visibleAreaRatio",
        "visibleContrastRatio",
        "containerMetadataPresent",
        "containerSignatureValid",
        "implicitWatermarkPresent",
        "implicitWatermarkAlgorithm",
        "survivingWatermarkBands",
        "requiredWatermarkQuorum",
        "recoveredTraceIdMatches",
        "supersedesFailedProbeId",
      ],
      "recordExportDualLabelProbe",
    );

    const explicitProbeId =
      obj.probeId === undefined ? null : requireB44Identifier(obj.probeId, "probeId", 96);
    const probeId =
      explicitProbeId ?? `b44prb_${randomUUID().replace(/-/gu, "").slice(0, 20)}`;
    const supersedesFailedProbeId =
      obj.supersedesFailedProbeId === undefined || obj.supersedesFailedProbeId === null
        ? null
        : requireB44Identifier(obj.supersedesFailedProbeId, "supersedesFailedProbeId", 96);
    const exportId = requireB44Identifier(obj.exportId, "exportId", 128);
    const workId = requireB44Identifier(obj.workId, "workId", 128);
    const format = requireB44Identifier(obj.format, "format", 64);
    const visibleAiLabelPresent = requireB44StrictBoolean(
      obj.visibleAiLabelPresent,
      "visibleAiLabelPresent",
    );
    const visibleLabelBurnedIntoPixels = requireB44StrictBoolean(
      obj.visibleLabelBurnedIntoPixels,
      "visibleLabelBurnedIntoPixels",
    );
    const visibleAreaRatio = Number(obj.visibleAreaRatio);
    const visibleContrastRatio = Number(obj.visibleContrastRatio);
    if (
      !Number.isFinite(visibleAreaRatio) ||
      visibleAreaRatio < 0 ||
      visibleAreaRatio > 1 ||
      !Number.isFinite(visibleContrastRatio) ||
      visibleContrastRatio < 0 ||
      visibleContrastRatio > 21
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "visibleAreaRatio (0..1) and visibleContrastRatio (0..21) must be finite numbers",
      );
    }
    const containerMetadataPresent = requireB44StrictBoolean(
      obj.containerMetadataPresent,
      "containerMetadataPresent",
    );
    const containerSignatureValid = requireB44StrictBoolean(
      obj.containerSignatureValid,
      "containerSignatureValid",
    );
    const implicitWatermarkPresent = requireB44StrictBoolean(
      obj.implicitWatermarkPresent,
      "implicitWatermarkPresent",
    );
    const implicitWatermarkAlgorithm = requireB44SafeText(
      obj.implicitWatermarkAlgorithm,
      "implicitWatermarkAlgorithm",
      96,
    );
    const survivingWatermarkBands = requireSafeNonNegativeInt(
      obj.survivingWatermarkBands,
      "survivingWatermarkBands",
      32,
    );
    const requiredWatermarkQuorum =
      obj.requiredWatermarkQuorum === undefined
        ? B44_IMPLICIT_WATERMARK_REQUIRED_QUORUM
        : requireSafeNonNegativeInt(obj.requiredWatermarkQuorum, "requiredWatermarkQuorum", 32);
    const recoveredTraceIdMatches = requireB44StrictBoolean(
      obj.recoveredTraceIdMatches,
      "recoveredTraceIdMatches",
    );

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44ExportWatermarkProbeRecord>({
      sys,
      actor,
      actionName: "b44.record_export_dual_label_probe",
      idempotencyKeyRaw,
      fingerprintPayload: {
        probeId: explicitProbeId,
        exportId,
        workId,
        format,
        visibleAiLabelPresent,
        visibleLabelBurnedIntoPixels,
        visibleAreaRatio,
        visibleContrastRatio,
        containerMetadataPresent,
        containerSignatureValid,
        implicitWatermarkPresent,
        implicitWatermarkAlgorithm,
        survivingWatermarkBands,
        requiredWatermarkQuorum,
        recoveredTraceIdMatches,
        supersedesFailedProbeId,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "recordExportDualLabelProbe:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_EXPORT_WATERMARK_PROBES_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored B44 export probe not found");
        return env.data as unknown as B44ExportWatermarkProbeRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const collision = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_EXPORT_WATERMARK_PROBES_COLLECTION,
          probeId,
        );
        if (collision !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Export watermark probe '${probeId}' already exists`);
        }

        const effectiveQuorum = Math.max(
          B44_IMPLICIT_WATERMARK_REQUIRED_QUORUM,
          requiredWatermarkQuorum,
        );
        const implicitIntact =
          implicitWatermarkPresent &&
          implicitWatermarkAlgorithm === "ltm.spread-spectrum-8band-hmac.v1" &&
          survivingWatermarkBands >= effectiveQuorum &&
          recoveredTraceIdMatches;
        const explicitIntact =
          visibleAiLabelPresent &&
          visibleLabelBurnedIntoPixels &&
          visibleAreaRatio >= 0.015 &&
          visibleContrastRatio >= 4.5 &&
          (!containerMetadataPresent || containerSignatureValid);

        // Negative Case 3: If implicit or explicit AI label failed on a live B10 export, immediately quarantine/revoke that B10 export!
        let quarantinedUpstream = false;
        if (!implicitIntact || !explicitIntact) {
          const sharingSys = systemActor(actor.tenantId, actor.requestId, "sharing");
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const b10Exp = await tryGetRecord<JsonObject>(
              this.runtime,
              sharingSys,
              B10_EXPORTS_COLLECTION,
              exportId,
            );
            if (b10Exp === undefined || b10Exp.data.status === "revoked") break;
            try {
              await this.runtime.updateRecord(sharingSys, {
                collection: B10_EXPORTS_COLLECTION,
                id: exportId,
                expectedVersion: b10Exp.version,
                data: {
                  ...b10Exp.data,
                  status: "revoked",
                  revokedReason: "B44_EXPORT_DUAL_AI_LABEL_INTEGRITY_FAILED",
                  updatedAt: nowIso,
                },
                idempotencyKey: `b44-quar-exp:${exportId}:${actionId}:v${b10Exp.version}`,
              });
              quarantinedUpstream = true;
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        if (supersedesFailedProbeId !== null) {
          if (!implicitIntact || !explicitIntact) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              "Only a passing dual-AI-label probe can supersede a failed export-chain probe",
              { httpStatus: 422 },
            );
          }
          const prevEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_EXPORT_WATERMARK_PROBES_COLLECTION,
            supersedesFailedProbeId,
          );
          if (prevEnv === undefined) {
            throw new DomainError(
              "RESOURCE_NOT_FOUND",
              `Export probe '${supersedesFailedProbeId}' to supersede was not found`,
            );
          }
          if (String(prevEnv.data.workId ?? "") !== workId) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `Superseding export probe must belong to the same workId '${String(prevEnv.data.workId)}'`,
            );
          }
          const prevExportId = String(prevEnv.data.exportId ?? "");
          if (prevExportId.length > 0) {
            const sharingSys = systemActor(actor.tenantId, actor.requestId, "sharing");
            const prevExpEnv = await tryGetRecord<JsonObject>(
              this.runtime,
              sharingSys,
              B10_EXPORTS_COLLECTION,
              prevExportId,
            );
            if (prevExpEnv !== undefined && prevExpEnv.data.status !== "revoked") {
              await this.runtime.updateRecord(sharingSys, {
                collection: B10_EXPORTS_COLLECTION,
                id: prevExportId,
                expectedVersion: prevExpEnv.version,
                data: {
                  ...prevExpEnv.data,
                  status: "revoked",
                  revokedReason: "B44_SUPERSEDED_FAILED_WATERMARK_EXPORT_QUARANTINED",
                  updatedAt: nowIso,
                },
                idempotencyKey: `b44-quar-prev:${prevExportId}:${actionId}:v${prevExpEnv.version}`,
              });
            }
          }
          await this.runtime.updateRecord(sys, {
            collection: B44_EXPORT_WATERMARK_PROBES_COLLECTION,
            id: supersedesFailedProbeId,
            expectedVersion: prevEnv.version,
            data: {
              ...prevEnv.data,
              supersededByProbeId: probeId,
            },
            idempotencyKey: `b44-prb-sup:${supersedesFailedProbeId}:${actionId}:v${prevEnv.version}`,
          });
        }

        const rec: B44ExportWatermarkProbeRecord = Object.freeze({
          probeId,
          tenantId: actor.tenantId,
          exportId,
          workId,
          format,
          visibleAiLabelPresent,
          visibleLabelBurnedIntoPixels,
          visibleAreaRatio,
          visibleContrastRatio,
          containerMetadataPresent,
          containerSignatureValid,
          implicitWatermarkPresent,
          implicitWatermarkAlgorithm,
          survivingWatermarkBands,
          requiredWatermarkQuorum: effectiveQuorum,
          recoveredTraceIdMatches,
          quarantinedUpstreamB10Export: quarantinedUpstream,
          supersedesFailedProbeId,
          supersededByProbeId: null,
          recordedByActorId: actor.actorId,
          recordedAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B44_EXPORT_WATERMARK_PROBES_COLLECTION,
          id: probeId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: rec as unknown as JsonObject,
          idempotencyKey: `b44-prb:${probeId}:${actionId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.export_dual_label_probe_recorded",
          resourceType: B44_EXPORT_WATERMARK_PROBES_COLLECTION,
          resourceId: probeId,
          details: {
            actorId: actor.actorId,
            exportId,
            implicitIntact,
            explicitIntact,
            quarantinedUpstreamB10Export: quarantinedUpstream,
          },
        });

        return { result: rec, resultKind: "export_probe_ref", refId: probeId };
      },
    });
  }

  // =========================================================================
  // 3. B44-R03: Threat Models, Security Scans, SBOM, Key Rotations & Vuln SLAs
  // =========================================================================

  async upsertThreatModel(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44ThreatModelInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertThreatModel");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "modelId",
        "coveredDomains",
        "status",
        "unmitigatedCriticalCount",
        "unmitigatedHighCount",
        "reviewedAt",
      ],
      "upsertThreatModel",
    );

    const model: B44ThreatModelInput = Object.freeze({
      modelId: requireB44Identifier(obj.modelId, "modelId", 96),
      coveredDomains: requireStringArray(obj.coveredDomains, "coveredDomains", 32),
      status: requireOneOf(obj.status, ["approved", "draft", "expired", "unknown"] as const, "status"),
      unmitigatedCriticalCount: requireSafeNonNegativeInt(
        obj.unmitigatedCriticalCount,
        "unmitigatedCriticalCount",
        10_000,
      ),
      unmitigatedHighCount: requireSafeNonNegativeInt(
        obj.unmitigatedHighCount,
        "unmitigatedHighCount",
        10_000,
      ),
      reviewedAt:
        obj.reviewedAt === undefined ? now.toISOString() : requireB44UtcIso(obj.reviewedAt, "reviewedAt"),
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44ThreatModelInput>({
      sys,
      actor,
      actionName: "b44.upsert_threat_model",
      idempotencyKeyRaw,
      fingerprintPayload: model as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertThreatModel:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_THREAT_MODELS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored threat model not found");
        return env.data as unknown as B44ThreatModelInput;
      },
      onExecute: async (actionId) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_THREAT_MODELS_COLLECTION,
            model.modelId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_THREAT_MODELS_COLLECTION,
                id: model.modelId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: model as unknown as JsonObject,
                idempotencyKey: `b44-tm-c:${model.modelId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_THREAT_MODELS_COLLECTION,
                id: model.modelId,
                expectedVersion: cur.version,
                data: model as unknown as JsonObject,
                idempotencyKey: `b44-tm-u:${model.modelId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.threat_model_upserted",
          resourceType: B44_THREAT_MODELS_COLLECTION,
          resourceId: model.modelId,
          details: { actorId: actor.actorId, status: model.status },
        });
        return { result: model, resultKind: "threat_model_ref", refId: model.modelId };
      },
    });
  }

  async recordSecurityScanAndSbomBundle(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{
    readonly value: {
      readonly scans: readonly B44SecurityScanEntryInput[];
      readonly sbomAttestation: B44SbomAttestationRecord;
    };
    readonly replayed: boolean;
  }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "recordSecurityScanAndSbomBundle");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "attestationId",
        "scans",
        "sbomSha256",
        "allDependenciesSignedOrPinned",
        "untrustedTransitiveDependencyCount",
      ],
      "recordSecurityScanAndSbomBundle",
    );

    const explicitAttestationId =
      obj.attestationId === undefined
        ? null
        : requireB44Identifier(obj.attestationId, "attestationId", 96);
    const attestationId =
      explicitAttestationId ?? `b44sbom_${randomUUID().replace(/-/gu, "").slice(0, 20)}`;
    if (!Array.isArray(obj.scans) || obj.scans.length === 0 || obj.scans.length > 32) {
      throw new DomainError("VALIDATION_FAILED", "scans must be a non-empty array of <= 32 scan results");
    }
    const parsedScans: B44SecurityScanEntryInput[] = obj.scans.map((raw, idx) => {
      const sObj = assertB44ClosedObjectKeys(
        raw,
        ["scanClass", "status", "criticalFindings", "highFindings", "completedAt", "reportSha256"],
        `scans[${idx}]`,
      );
      return Object.freeze({
        scanClass: requireOneOf(sObj.scanClass, B44_REQUIRED_SECURITY_SCANS, `scans[${idx}].scanClass`),
        status: requireOneOf(sObj.status, ["passed", "failed", "unknown"] as const, `scans[${idx}].status`),
        criticalFindings: requireSafeNonNegativeInt(
          sObj.criticalFindings,
          `scans[${idx}].criticalFindings`,
          100_000,
        ),
        highFindings: requireSafeNonNegativeInt(
          sObj.highFindings,
          `scans[${idx}].highFindings`,
          100_000,
        ),
        completedAt:
          sObj.completedAt === undefined
            ? now.toISOString()
            : requireB44UtcIso(sObj.completedAt, `scans[${idx}].completedAt`),
        reportSha256: requireB44Sha256(sObj.reportSha256, `scans[${idx}].reportSha256`),
      });
    });

    const sbomSha256 = requireB44Sha256(obj.sbomSha256, "sbomSha256");
    const allDependenciesSignedOrPinned = requireB44StrictBoolean(
      obj.allDependenciesSignedOrPinned,
      "allDependenciesSignedOrPinned",
    );
    const untrustedTransitiveDependencyCount = requireSafeNonNegativeInt(
      obj.untrustedTransitiveDependencyCount,
      "untrustedTransitiveDependencyCount",
      100_000,
    );

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b44.record_security_scans_and_sbom",
      idempotencyKeyRaw,
      fingerprintPayload: {
        attestationId: explicitAttestationId,
        scans: parsedScans as unknown as JsonObject[],
        sbomSha256,
        allDependenciesSignedOrPinned,
        untrustedTransitiveDependencyCount,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "recordSecurityScanAndSbomBundle:replay");
        const sbomEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_SBOM_ATTESTATIONS_COLLECTION,
          String(stored.refId),
        );
        if (sbomEnv === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored SBOM attestation not found");
        const sbomAttestation = sbomEnv.data as unknown as B44SbomAttestationRecord;
        return {
          scans: sbomAttestation.scans,
          sbomAttestation,
        };
      },
      onExecute: async (actionId, nowIso) => {
        const collision = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_SBOM_ATTESTATIONS_COLLECTION,
          attestationId,
        );
        if (collision !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `SBOM attestation '${attestationId}' already exists`);
        }

        for (const sc of parsedScans) {
          for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
            const cur = await tryGetRecord<JsonObject>(
              this.runtime,
              sys,
              B44_SECURITY_SCANS_COLLECTION,
              sc.scanClass,
            );
            try {
              if (cur === undefined) {
                await this.runtime.createRecord(sys, {
                  collection: B44_SECURITY_SCANS_COLLECTION,
                  id: sc.scanClass,
                  processingPurpose: "compliance_audit",
                  ownerActorId: actor.actorId,
                  participantIds: [],
                  data: sc as unknown as JsonObject,
                  idempotencyKey: `b44-sc-c:${sc.scanClass}:${actionId}`,
                });
              } else {
                await this.runtime.updateRecord(sys, {
                  collection: B44_SECURITY_SCANS_COLLECTION,
                  id: sc.scanClass,
                  expectedVersion: cur.version,
                  data: sc as unknown as JsonObject,
                  idempotencyKey: `b44-sc-u:${sc.scanClass}:${actionId}:v${cur.version}`,
                });
              }
              break;
            } catch (err) {
              if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
              throw err;
            }
          }
        }

        const sbomRec: B44SbomAttestationRecord = Object.freeze({
          attestationId,
          tenantId: actor.tenantId,
          scans: Object.freeze([...parsedScans]),
          sbomSha256,
          allDependenciesSignedOrPinned,
          untrustedTransitiveDependencyCount,
          recordedByActorId: actor.actorId,
          recordedAt: nowIso,
        });
        await this.runtime.createRecord(sys, {
          collection: B44_SBOM_ATTESTATIONS_COLLECTION,
          id: attestationId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: sbomRec as unknown as JsonObject,
          idempotencyKey: `b44-sbom:${attestationId}:${actionId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.security_scans_and_sbom_recorded",
          resourceType: B44_SBOM_ATTESTATIONS_COLLECTION,
          resourceId: attestationId,
          details: {
            actorId: actor.actorId,
            scanCount: parsedScans.length,
            allDependenciesSignedOrPinned,
          },
        });

        return {
          result: { scans: parsedScans, sbomAttestation: sbomRec },
          resultKind: "sbom_bundle_ref",
          refId: attestationId,
        };
      },
    });
  }

  async upsertKeyRotation(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44KeyRotationEntryInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertKeyRotation");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      ["keyId", "keyPurpose", "status", "rotatedAt", "maxRotationDays"],
      "upsertKeyRotation",
    );

    const entry: B44KeyRotationEntryInput = Object.freeze({
      keyId: requireB44Identifier(obj.keyId, "keyId", 96),
      keyPurpose: requireOneOf(
        obj.keyPurpose,
        [
          "provenance_signing",
          "dialogue_envelope_encryption",
          "token_hmac",
          "evidence_signing",
        ] as const,
        "keyPurpose",
      ),
      status: requireOneOf(obj.status, ["active", "compromised", "retired"] as const, "status"),
      rotatedAt:
        obj.rotatedAt === undefined ? now.toISOString() : requireB44UtcIso(obj.rotatedAt, "rotatedAt"),
      maxRotationDays:
        obj.maxRotationDays === undefined
          ? 90
          : requireSafeNonNegativeInt(obj.maxRotationDays, "maxRotationDays", 365),
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44KeyRotationEntryInput>({
      sys,
      actor,
      actionName: "b44.upsert_key_rotation",
      idempotencyKeyRaw,
      fingerprintPayload: entry as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertKeyRotation:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_KEY_ROTATIONS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored key rotation not found");
        return env.data as unknown as B44KeyRotationEntryInput;
      },
      onExecute: async (actionId) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_KEY_ROTATIONS_COLLECTION,
            entry.keyId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_KEY_ROTATIONS_COLLECTION,
                id: entry.keyId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: entry as unknown as JsonObject,
                idempotencyKey: `b44-kr-c:${entry.keyId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_KEY_ROTATIONS_COLLECTION,
                id: entry.keyId,
                expectedVersion: cur.version,
                data: entry as unknown as JsonObject,
                idempotencyKey: `b44-kr-u:${entry.keyId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.key_rotation_upserted",
          resourceType: B44_KEY_ROTATIONS_COLLECTION,
          resourceId: entry.keyId,
          details: { actorId: actor.actorId, keyPurpose: entry.keyPurpose, status: entry.status },
        });
        return { result: entry, resultKind: "key_rotation_ref", refId: entry.keyId };
      },
    });
  }

  async upsertVulnerabilityRecord(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44OpenVulnerabilityInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertVulnerabilityRecord");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      ["vulnId", "severity", "detectedAt", "status"],
      "upsertVulnerabilityRecord",
    );

    const vuln: B44OpenVulnerabilityInput = Object.freeze({
      vulnId: requireB44Identifier(obj.vulnId, "vulnId", 96),
      severity: requireOneOf(obj.severity, ["critical", "high", "medium", "low"] as const, "severity"),
      detectedAt: requireB44UtcIso(obj.detectedAt, "detectedAt"),
      status: requireOneOf(
        obj.status,
        ["open", "mitigated", "accepted_false_positive_verified"] as const,
        "status",
      ),
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44OpenVulnerabilityInput>({
      sys,
      actor,
      actionName: "b44.upsert_vulnerability",
      idempotencyKeyRaw,
      fingerprintPayload: vuln as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertVulnerabilityRecord:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_VULNERABILITIES_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored vulnerability not found");
        return env.data as unknown as B44OpenVulnerabilityInput;
      },
      onExecute: async (actionId) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_VULNERABILITIES_COLLECTION,
            vuln.vulnId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_VULNERABILITIES_COLLECTION,
                id: vuln.vulnId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: vuln as unknown as JsonObject,
                idempotencyKey: `b44-vln-c:${vuln.vulnId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_VULNERABILITIES_COLLECTION,
                id: vuln.vulnId,
                expectedVersion: cur.version,
                data: vuln as unknown as JsonObject,
                idempotencyKey: `b44-vln-u:${vuln.vulnId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.vulnerability_upserted",
          resourceType: B44_VULNERABILITIES_COLLECTION,
          resourceId: vuln.vulnId,
          details: { actorId: actor.actorId, severity: vuln.severity, status: vuln.status },
        });
        return { result: vuln, resultKind: "vulnerability_ref", refId: vuln.vulnId };
      },
    });
  }

  // =========================================================================
  // 4. B44-R04 + Negative Case 1: Vendor/Subprocessor ToS & Zero-Training
  //    Circuit Breaker, Cross-Border Transfers, and Specialized PIAs
  // =========================================================================

  async upsertVendorSubprocessor(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44VendorRecord; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertVendorSubprocessor");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "vendorId",
        "vendorName",
        "role",
        "handlesFacialOrMinorData",
        "dpaSigned",
        "subprocessorFlowDownBound",
        "zeroDataRetentionContractSigned",
        "allowsVendorModelTraining",
        "allowsSecondaryBiometricUse",
        "retainsCustomerMediaBeyondSession",
        "maxEphemeralRetentionHours",
        "approvedTermsSha256",
        "observedTermsSha256",
      ],
      "upsertVendorSubprocessor",
    );

    const vendorId = requireB44Identifier(obj.vendorId, "vendorId", 96);
    const vendorName = requireB44SafeText(obj.vendorName, "vendorName", 160);
    const role = requireOneOf(
      obj.role,
      [
        "model_inference_provider",
        "cloud_storage",
        "print_fulfillment",
        "payment_processor",
        "cdn_delivery",
      ] as const,
      "role",
    );
    const handlesFacialOrMinorData = requireB44StrictBoolean(
      obj.handlesFacialOrMinorData,
      "handlesFacialOrMinorData",
    );
    const dpaSigned = requireB44StrictBoolean(obj.dpaSigned, "dpaSigned");
    const subprocessorFlowDownBound = requireB44StrictBoolean(
      obj.subprocessorFlowDownBound,
      "subprocessorFlowDownBound",
    );
    const zeroDataRetentionContractSigned = requireB44StrictBoolean(
      obj.zeroDataRetentionContractSigned,
      "zeroDataRetentionContractSigned",
    );
    const allowsVendorModelTraining = requireB44StrictBoolean(
      obj.allowsVendorModelTraining,
      "allowsVendorModelTraining",
    );
    const allowsSecondaryBiometricUse = requireB44StrictBoolean(
      obj.allowsSecondaryBiometricUse,
      "allowsSecondaryBiometricUse",
    );
    const retainsCustomerMediaBeyondSession = requireB44StrictBoolean(
      obj.retainsCustomerMediaBeyondSession,
      "retainsCustomerMediaBeyondSession",
    );
    const maxEphemeralRetentionHours = requireSafeNonNegativeInt(
      obj.maxEphemeralRetentionHours,
      "maxEphemeralRetentionHours",
      8760,
    );
    const approvedTermsSha256 = requireB44Sha256(obj.approvedTermsSha256, "approvedTermsSha256");
    const observedTermsSha256 = requireB44Sha256(obj.observedTermsSha256, "observedTermsSha256");

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44VendorRecord>({
      sys,
      actor,
      actionName: "b44.upsert_vendor_subprocessor",
      idempotencyKeyRaw,
      fingerprintPayload: {
        vendorId,
        vendorName,
        role,
        handlesFacialOrMinorData,
        dpaSigned,
        subprocessorFlowDownBound,
        zeroDataRetentionContractSigned,
        allowsVendorModelTraining,
        allowsSecondaryBiometricUse,
        retainsCustomerMediaBeyondSession,
        maxEphemeralRetentionHours,
        approvedTermsSha256,
        observedTermsSha256,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertVendorSubprocessor:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_VENDORS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored B44 vendor not found");
        return env.data as unknown as B44VendorRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const existingEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_VENDORS_COLLECTION,
          vendorId,
        );
        const existingVendor = existingEnv?.data as unknown as B44VendorRecord | undefined;

        // If previously circuit-tripped, simple upsert CANNOT self-reset without resetTrippedVendorCircuit two-person control!
        if (existingVendor && existingVendor.status === "circuit_tripped_blocked") {
          const candidateCheck = evaluateB44VendorSubprocessorCompliance({
            vendorId,
            vendorName,
            role,
            handlesFacialOrMinorData,
            dpaSigned,
            subprocessorFlowDownBound,
            zeroDataRetentionContractSigned,
            allowsVendorModelTraining,
            allowsSecondaryBiometricUse,
            retainsCustomerMediaBeyondSession,
            maxEphemeralRetentionHours,
            approvedTermsSha256,
            observedTermsSha256,
            status: "approved_active",
          });
          if (candidateCheck.compliant) {
            throw new DomainError(
              "AUTH_FORBIDDEN",
              `Tripped vendor circuit '${vendorId}' requires independent two-person reset via /vendors/${vendorId}/reset-circuit`,
              { details: { reasonCode: "TRIPPED_VENDOR_REQUIRES_TWO_PERSON_RESET" } },
            );
          }
        }

        const evalCandidate = evaluateB44VendorSubprocessorCompliance({
          vendorId,
          vendorName,
          role,
          handlesFacialOrMinorData,
          dpaSigned,
          subprocessorFlowDownBound,
          zeroDataRetentionContractSigned,
          allowsVendorModelTraining,
          allowsSecondaryBiometricUse,
          retainsCustomerMediaBeyondSession,
          maxEphemeralRetentionHours,
          approvedTermsSha256,
          observedTermsSha256,
          status: "approved_active",
        });

        const status: B44VendorRecord["status"] = evalCandidate.compliant
          ? "approved_active"
          : "circuit_tripped_blocked";

        if (!evalCandidate.compliant) {
          await this.upsertAuditTrigger(
            sys,
            "vendor_tos_drift_incident",
            `${vendorId}:${observedTermsSha256.slice(0, 16)}:${actionId}`,
            nowIso,
          );
        }

        const finalEval = evaluateB44VendorSubprocessorCompliance({
          vendorId,
          vendorName,
          role,
          handlesFacialOrMinorData,
          dpaSigned,
          subprocessorFlowDownBound,
          zeroDataRetentionContractSigned,
          allowsVendorModelTraining,
          allowsSecondaryBiometricUse,
          retainsCustomerMediaBeyondSession,
          maxEphemeralRetentionHours,
          approvedTermsSha256,
          observedTermsSha256,
          status,
        });

        const rec: B44VendorRecord = Object.freeze({
          vendorId,
          tenantId: actor.tenantId,
          vendorName,
          role,
          handlesFacialOrMinorData,
          dpaSigned,
          subprocessorFlowDownBound,
          zeroDataRetentionContractSigned,
          allowsVendorModelTraining,
          allowsSecondaryBiometricUse,
          retainsCustomerMediaBeyondSession,
          maxEphemeralRetentionHours,
          approvedTermsSha256,
          observedTermsSha256,
          status,
          registeredByActorId: existingVendor?.registeredByActorId ?? actor.actorId,
          evaluation: finalEval,
          lastCircuitTrippedAt: !evalCandidate.compliant
            ? nowIso
            : existingVendor?.lastCircuitTrippedAt ?? null,
          lastCircuitTrippedByActorId: !evalCandidate.compliant
            ? actor.actorId
            : existingVendor?.lastCircuitTrippedByActorId ?? null,
          updatedAt: nowIso,
        });

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(this.runtime, sys, B44_VENDORS_COLLECTION, vendorId);
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_VENDORS_COLLECTION,
                id: vendorId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: rec as unknown as JsonObject,
                idempotencyKey: `b44-vnd-c:${vendorId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_VENDORS_COLLECTION,
                id: vendorId,
                expectedVersion: cur.version,
                data: rec as unknown as JsonObject,
                idempotencyKey: `b44-vnd-u:${vendorId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        await this.runtime.appendAudit(sys, {
          action: evalCandidate.compliant
            ? "compliance.b44.vendor_approved"
            : "compliance.b44.vendor_circuit_tripped",
          resourceType: B44_VENDORS_COLLECTION,
          resourceId: vendorId,
          details: {
            actorId: actor.actorId,
            status,
            allowsVendorModelTraining,
            termsDrifted: finalEval.termsDrifted,
            reasonCodes: [...finalEval.reasonCodes],
          },
        });

        return { result: rec, resultKind: "vendor_ref", refId: vendorId };
      },
    });
  }

  async resetTrippedVendorCircuit(
    actor: ActorContext,
    vendorIdRaw: unknown,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44VendorRecord; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "resetTrippedVendorCircuit");
    const vendorId = requireB44Identifier(vendorIdRaw, "vendorId", 96);
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "remediatedApprovedTermsSha256",
        "remediatedObservedTermsSha256",
        "allowsVendorModelTraining",
        "allowsSecondaryBiometricUse",
        "retainsCustomerMediaBeyondSession",
        "dpaSigned",
        "subprocessorFlowDownBound",
        "zeroDataRetentionContractSigned",
        "maxEphemeralRetentionHours",
        "dpaAmendmentRef",
      ],
      "resetTrippedVendorCircuit",
    );

    const remediatedApprovedTermsSha256 = requireB44Sha256(
      obj.remediatedApprovedTermsSha256,
      "remediatedApprovedTermsSha256",
    );
    const remediatedObservedTermsSha256 = requireB44Sha256(
      obj.remediatedObservedTermsSha256,
      "remediatedObservedTermsSha256",
    );
    const allowsVendorModelTraining = requireB44StrictBoolean(
      obj.allowsVendorModelTraining,
      "allowsVendorModelTraining",
    );
    const allowsSecondaryBiometricUse = requireB44StrictBoolean(
      obj.allowsSecondaryBiometricUse,
      "allowsSecondaryBiometricUse",
    );
    const retainsCustomerMediaBeyondSession = requireB44StrictBoolean(
      obj.retainsCustomerMediaBeyondSession,
      "retainsCustomerMediaBeyondSession",
    );
    const optDpaSigned =
      obj.dpaSigned === undefined ? null : requireB44StrictBoolean(obj.dpaSigned, "dpaSigned");
    const optFlowDown =
      obj.subprocessorFlowDownBound === undefined
        ? null
        : requireB44StrictBoolean(obj.subprocessorFlowDownBound, "subprocessorFlowDownBound");
    const optZeroRet =
      obj.zeroDataRetentionContractSigned === undefined
        ? null
        : requireB44StrictBoolean(
            obj.zeroDataRetentionContractSigned,
            "zeroDataRetentionContractSigned",
          );
    const optMaxEphemeralHours =
      obj.maxEphemeralRetentionHours === undefined
        ? null
        : requireSafeNonNegativeInt(
            obj.maxEphemeralRetentionHours,
            "maxEphemeralRetentionHours",
            8760,
          );
    const dpaAmendmentRef = requireB44SafeText(obj.dpaAmendmentRef, "dpaAmendmentRef", 160);

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44VendorRecord>({
      sys,
      actor,
      actionName: "b44.reset_tripped_vendor_circuit",
      idempotencyKeyRaw,
      fingerprintPayload: {
        vendorId,
        remediatedApprovedTermsSha256,
        remediatedObservedTermsSha256,
        allowsVendorModelTraining,
        allowsSecondaryBiometricUse,
        retainsCustomerMediaBeyondSession,
        dpaSigned: optDpaSigned,
        subprocessorFlowDownBound: optFlowDown,
        zeroDataRetentionContractSigned: optZeroRet,
        maxEphemeralRetentionHours: optMaxEphemeralHours,
        dpaAmendmentRef,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "resetTrippedVendorCircuit:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_VENDORS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored B44 vendor not found");
        return env.data as unknown as B44VendorRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const cur = await tryGetRecord<JsonObject>(this.runtime, sys, B44_VENDORS_COLLECTION, vendorId);
        if (cur === undefined) {
          throw new DomainError("RESOURCE_NOT_FOUND", `B44 vendor '${vendorId}' not found`);
        }
        const existing = cur.data as unknown as B44VendorRecord;
        const trippingOfficer =
          existing.lastCircuitTrippedByActorId ?? existing.registeredByActorId;
        if (trippingOfficer === actor.actorId) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Two-person separation of duties required: vendor circuit reset must be approved by an independent governance officer distinct from the tripping actor",
            { details: { reasonCode: "TWO_PERSON_SEPARATION_REQUIRED" } },
          );
        }

        const nextDpaSigned = optDpaSigned ?? existing.dpaSigned;
        const nextFlowDown = optFlowDown ?? existing.subprocessorFlowDownBound;
        const nextZeroRet = optZeroRet ?? existing.zeroDataRetentionContractSigned;
        const nextMaxHours = optMaxEphemeralHours ?? existing.maxEphemeralRetentionHours;

        const evalReset = evaluateB44VendorSubprocessorCompliance({
          ...existing,
          dpaSigned: nextDpaSigned,
          subprocessorFlowDownBound: nextFlowDown,
          zeroDataRetentionContractSigned: nextZeroRet,
          maxEphemeralRetentionHours: nextMaxHours,
          allowsVendorModelTraining,
          allowsSecondaryBiometricUse,
          retainsCustomerMediaBeyondSession,
          approvedTermsSha256: remediatedApprovedTermsSha256,
          observedTermsSha256: remediatedObservedTermsSha256,
          status: "approved_active",
        });
        if (!evalReset.compliant) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `Vendor '${vendorId}' still violates zero-training/DPA terms and cannot be reset`,
            {
              httpStatus: 422,
              details: {
                reasonCode: evalReset.reasonCodes[0] ?? "VENDOR_STILL_NON_COMPLIANT",
                reasonCodes: [...evalReset.reasonCodes],
              },
            },
          );
        }

        const updated: B44VendorRecord = Object.freeze({
          ...existing,
          dpaSigned: nextDpaSigned,
          subprocessorFlowDownBound: nextFlowDown,
          zeroDataRetentionContractSigned: nextZeroRet,
          maxEphemeralRetentionHours: nextMaxHours,
          allowsVendorModelTraining,
          allowsSecondaryBiometricUse,
          retainsCustomerMediaBeyondSession,
          approvedTermsSha256: remediatedApprovedTermsSha256,
          observedTermsSha256: remediatedObservedTermsSha256,
          status: "approved_active",
          evaluation: evalReset,
          updatedAt: nowIso,
        });

        await this.runtime.updateRecord(sys, {
          collection: B44_VENDORS_COLLECTION,
          id: vendorId,
          expectedVersion: cur.version,
          data: updated as unknown as JsonObject,
          idempotencyKey: `b44-vnd-rst:${vendorId}:${actionId}:v${cur.version}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.vendor_circuit_reset",
          resourceType: B44_VENDORS_COLLECTION,
          resourceId: vendorId,
          details: { actorId: actor.actorId, dpaAmendmentRef },
        });

        return { result: updated, resultKind: "vendor_ref", refId: vendorId };
      },
    });
  }

  async assertVendorRoutingAllowed(actor: ActorContext, vendorIdRaw: unknown): Promise<JsonObject> {
    assertAuthorizedB44Actor(actor, "read", this.clock(), "assertVendorRoutingAllowed");
    const vendorId = requireB44Identifier(vendorIdRaw, "vendorId", 96);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord<JsonObject>(this.runtime, sys, B44_VENDORS_COLLECTION, vendorId);
    if (env === undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Vendor '${vendorId}' has no approved B44 DPA/zero-training assessment (fail-closed)`,
        { httpStatus: 422, details: { reasonCode: "UNREGISTERED_VENDOR_BLOCKED" } },
      );
    }
    const vendor = env.data as unknown as B44VendorRecord;
    const liveEval = evaluateB44VendorSubprocessorCompliance(vendor);
    if (!liveEval.compliant || !liveEval.trafficAllowed) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `Vendor '${vendorId}' routing is blocked by B44 compliance circuit breaker`,
        {
          httpStatus: 422,
          details: {
            reasonCode: liveEval.reasonCodes[0] ?? "VENDOR_CIRCUIT_TRIPPED",
            reasonCodes: [...liveEval.reasonCodes],
          },
        },
      );
    }
    return {
      vendorId: vendor.vendorId,
      trafficAllowed: true,
      circuitStatus: liveEval.circuitStatus,
      approvedTermsSha256: vendor.approvedTermsSha256,
    };
  }

  async upsertCrossBorderTransfer(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44CrossBorderTransferInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertCrossBorderTransfer");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "transferId",
        "sourceRegion",
        "destinationRegion",
        "involvesFacialData",
        "involvesMinorData",
        "legalMechanism",
        "transferPiaApproved",
        "separateCrossBorderConsentEnforced",
        "recipientDpaActive",
        "filingExpiresAt",
      ],
      "upsertCrossBorderTransfer",
    );

    const transfer: B44CrossBorderTransferInput = Object.freeze({
      transferId: requireB44Identifier(obj.transferId, "transferId", 96),
      sourceRegion: requireB44Identifier(obj.sourceRegion, "sourceRegion", 64),
      destinationRegion: requireB44Identifier(obj.destinationRegion, "destinationRegion", 64),
      involvesFacialData: requireB44StrictBoolean(obj.involvesFacialData, "involvesFacialData"),
      involvesMinorData: requireB44StrictBoolean(obj.involvesMinorData, "involvesMinorData"),
      legalMechanism: requireOneOf(
        obj.legalMechanism,
        [
          "localized_in_jurisdiction_no_export",
          "cac_security_assessment_approved",
          "standard_contract_filed",
          "personal_info_protection_certified",
          "none",
          "unknown",
        ] as const,
        "legalMechanism",
      ),
      transferPiaApproved: requireB44StrictBoolean(obj.transferPiaApproved, "transferPiaApproved"),
      separateCrossBorderConsentEnforced: requireB44StrictBoolean(
        obj.separateCrossBorderConsentEnforced,
        "separateCrossBorderConsentEnforced",
      ),
      recipientDpaActive: requireB44StrictBoolean(obj.recipientDpaActive, "recipientDpaActive"),
      filingExpiresAt:
        obj.filingExpiresAt === null || obj.filingExpiresAt === undefined
          ? null
          : requireB44UtcIso(obj.filingExpiresAt, "filingExpiresAt"),
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44CrossBorderTransferInput>({
      sys,
      actor,
      actionName: "b44.upsert_cross_border_transfer",
      idempotencyKeyRaw,
      fingerprintPayload: transfer as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertCrossBorderTransfer:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_CROSS_BORDER_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored cross-border transfer not found");
        return env.data as unknown as B44CrossBorderTransferInput;
      },
      onExecute: async (actionId, nowIso) => {
        if (transfer.sourceRegion !== transfer.destinationRegion) {
          await this.upsertAuditTrigger(
            sys,
            "new_cross_border_route",
            `${transfer.transferId}:${transfer.destinationRegion}:${actionId}`,
            nowIso,
          );
        }

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_CROSS_BORDER_COLLECTION,
            transfer.transferId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_CROSS_BORDER_COLLECTION,
                id: transfer.transferId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: transfer as unknown as JsonObject,
                idempotencyKey: `b44-xbt-c:${transfer.transferId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_CROSS_BORDER_COLLECTION,
                id: transfer.transferId,
                expectedVersion: cur.version,
                data: transfer as unknown as JsonObject,
                idempotencyKey: `b44-xbt-u:${transfer.transferId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.cross_border_transfer_upserted",
          resourceType: B44_CROSS_BORDER_COLLECTION,
          resourceId: transfer.transferId,
          details: {
            actorId: actor.actorId,
            sourceRegion: transfer.sourceRegion,
            destinationRegion: transfer.destinationRegion,
            legalMechanism: transfer.legalMechanism,
          },
        });
        return { result: transfer, resultKind: "cross_border_ref", refId: transfer.transferId };
      },
    });
  }

  async upsertSpecializedPia(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44SpecializedPiaRecord; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertSpecializedPia");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "domain",
        "piaApproved",
        "stepUpRequiredForSensitiveOps",
        "maxStaffLeaseMinutes",
        "rawCustomerMediaStaffAccessAllowed",
        "staffDataModelTrainingAllowed",
        "twoPersonControlForBulkAndDr",
        "strictPrivateByDefaultVerified",
        "guardianVerificationEnforced",
        "continuousAiDisclosureEnforced",
        "antiDependencyPacingEnforced",
        "minorFreeformBlockedWithoutPilotApproval",
      ],
      "upsertSpecializedPia",
    );

    const domain = requireOneOf(
      obj.domain,
      ["staff_access", "minor_safeguards", "anthropomorphic_dialogue"] as const,
      "domain",
    );
    const piaApproved = requireB44StrictBoolean(obj.piaApproved, "piaApproved");

    const stepUpRequiredForSensitiveOps =
      obj.stepUpRequiredForSensitiveOps === undefined
        ? false
        : requireB44StrictBoolean(
            obj.stepUpRequiredForSensitiveOps,
            "stepUpRequiredForSensitiveOps",
          );
    const maxStaffLeaseMinutes =
      obj.maxStaffLeaseMinutes === undefined
        ? 30
        : requireSafeNonNegativeInt(obj.maxStaffLeaseMinutes, "maxStaffLeaseMinutes", 1440);
    const rawCustomerMediaStaffAccessAllowed =
      obj.rawCustomerMediaStaffAccessAllowed === undefined
        ? false
        : requireB44StrictBoolean(
            obj.rawCustomerMediaStaffAccessAllowed,
            "rawCustomerMediaStaffAccessAllowed",
          );
    const staffDataModelTrainingAllowed =
      obj.staffDataModelTrainingAllowed === undefined
        ? false
        : requireB44StrictBoolean(
            obj.staffDataModelTrainingAllowed,
            "staffDataModelTrainingAllowed",
          );
    const twoPersonControlForBulkAndDr =
      obj.twoPersonControlForBulkAndDr === undefined
        ? false
        : requireB44StrictBoolean(obj.twoPersonControlForBulkAndDr, "twoPersonControlForBulkAndDr");
    const strictPrivateByDefaultVerified =
      obj.strictPrivateByDefaultVerified === undefined
        ? false
        : requireB44StrictBoolean(
            obj.strictPrivateByDefaultVerified,
            "strictPrivateByDefaultVerified",
          );
    const guardianVerificationEnforced =
      obj.guardianVerificationEnforced === undefined
        ? false
        : requireB44StrictBoolean(obj.guardianVerificationEnforced, "guardianVerificationEnforced");
    const continuousAiDisclosureEnforced =
      obj.continuousAiDisclosureEnforced === undefined
        ? false
        : requireB44StrictBoolean(
            obj.continuousAiDisclosureEnforced,
            "continuousAiDisclosureEnforced",
          );
    const antiDependencyPacingEnforced =
      obj.antiDependencyPacingEnforced === undefined
        ? false
        : requireB44StrictBoolean(obj.antiDependencyPacingEnforced, "antiDependencyPacingEnforced");
    const minorFreeformBlockedWithoutPilotApproval =
      obj.minorFreeformBlockedWithoutPilotApproval === undefined
        ? false
        : requireB44StrictBoolean(
            obj.minorFreeformBlockedWithoutPilotApproval,
            "minorFreeformBlockedWithoutPilotApproval",
          );

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44SpecializedPiaRecord>({
      sys,
      actor,
      actionName: "b44.upsert_specialized_pia",
      idempotencyKeyRaw,
      fingerprintPayload: {
        domain,
        piaApproved,
        stepUpRequiredForSensitiveOps,
        maxStaffLeaseMinutes,
        rawCustomerMediaStaffAccessAllowed,
        staffDataModelTrainingAllowed,
        twoPersonControlForBulkAndDr,
        strictPrivateByDefaultVerified,
        guardianVerificationEnforced,
        continuousAiDisclosureEnforced,
        antiDependencyPacingEnforced,
        minorFreeformBlockedWithoutPilotApproval,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertSpecializedPia:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_SPECIALIZED_PIAS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored specialized PIA not found");
        return env.data as unknown as B44SpecializedPiaRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const piaId = `pia_${domain}`;
        const rec: B44SpecializedPiaRecord = Object.freeze({
          piaId,
          tenantId: actor.tenantId,
          domain,
          piaApproved,
          stepUpRequiredForSensitiveOps,
          maxStaffLeaseMinutes,
          rawCustomerMediaStaffAccessAllowed,
          staffDataModelTrainingAllowed,
          twoPersonControlForBulkAndDr,
          strictPrivateByDefaultVerified,
          guardianVerificationEnforced,
          continuousAiDisclosureEnforced,
          antiDependencyPacingEnforced,
          minorFreeformBlockedWithoutPilotApproval,
          recordedByActorId: actor.actorId,
          recordedAt: nowIso,
        });

        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_SPECIALIZED_PIAS_COLLECTION,
            piaId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_SPECIALIZED_PIAS_COLLECTION,
                id: piaId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: rec as unknown as JsonObject,
                idempotencyKey: `b44-pia-c:${piaId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_SPECIALIZED_PIAS_COLLECTION,
                id: piaId,
                expectedVersion: cur.version,
                data: rec as unknown as JsonObject,
                idempotencyKey: `b44-pia-u:${piaId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.specialized_pia_upserted",
          resourceType: B44_SPECIALIZED_PIAS_COLLECTION,
          resourceId: piaId,
          details: { actorId: actor.actorId, domain, piaApproved },
        });

        return { result: rec, resultKind: "specialized_pia_ref", refId: piaId };
      },
    });
  }

  // =========================================================================
  // 5. B44-R05 + Constraints 1 & 2: Annual/Triggered PI Audits, Pentest/Red-Team,
  //    Policy Versions, Staff Training, and Independent Licensed-Counsel Sign-Off
  // =========================================================================

  async recordPiComplianceAudit(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44PiComplianceAuditInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "recordPiComplianceAudit");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "auditId",
        "cadence",
        "coveredTriggers",
        "submitterActorId",
        "status",
        "unresolvedNonConformities",
        "completedAt",
      ],
      "recordPiComplianceAudit",
    );

    const auditId = requireB44Identifier(obj.auditId, "auditId", 96);
    const cadence = requireOneOf(obj.cadence, ["annual", "event_triggered"] as const, "cadence");
    const rawTriggers = obj.coveredTriggers === undefined ? [] : requireStringArray(obj.coveredTriggers, "coveredTriggers", 16);
    const coveredTriggers = rawTriggers.map((t, i) =>
      requireOneOf(t, B44_AUDIT_TRIGGER_KINDS, `coveredTriggers[${i}]`),
    );
    const submitterActorId = requireB44Identifier(obj.submitterActorId, "submitterActorId", 128);
    if (submitterActorId === actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Separation of duties required: PI compliance audit must be attested by an independent officer different from submitterActorId",
        { details: { reasonCode: "PI_AUDIT_SEPARATION_OF_DUTIES_VIOLATION" } },
      );
    }
    const status = requireOneOf(obj.status, ["passed", "failed", "in_progress"] as const, "status");
    const unresolvedNonConformities = requireSafeNonNegativeInt(
      obj.unresolvedNonConformities,
      "unresolvedNonConformities",
      10_000,
    );
    const completedAt =
      obj.completedAt === undefined ? now.toISOString() : requireB44UtcIso(obj.completedAt, "completedAt");

    const auditRec: B44PiComplianceAuditInput = Object.freeze({
      auditId,
      cadence,
      coveredTriggers,
      submitterActorId,
      independentAuditorActorId: actor.actorId,
      status,
      unresolvedNonConformities,
      completedAt,
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44PiComplianceAuditInput>({
      sys,
      actor,
      actionName: "b44.record_pi_compliance_audit",
      idempotencyKeyRaw,
      fingerprintPayload: auditRec as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "recordPiComplianceAudit:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_PI_AUDITS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored PI compliance audit not found");
        return env.data as unknown as B44PiComplianceAuditInput;
      },
      onExecute: async (actionId) => {
        const controlAuthors = await this.collectControlAuthorActorIds(sys);
        if (controlAuthors.has(actor.actorId)) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Multi-party separation of duties required: PI compliance auditor cannot be an author of the audited B44 controls",
            { details: { reasonCode: "PI_AUDIT_SEPARATION_OF_DUTIES_VIOLATION" } },
          );
        }
        const collision = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_PI_AUDITS_COLLECTION,
          auditId,
        );
        if (collision !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `PI compliance audit '${auditId}' already exists`);
        }

        await this.runtime.createRecord(sys, {
          collection: B44_PI_AUDITS_COLLECTION,
          id: auditId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: auditRec as unknown as JsonObject,
          idempotencyKey: `b44-piaud:${auditId}:${actionId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.pi_compliance_audit_recorded",
          resourceType: B44_PI_AUDITS_COLLECTION,
          resourceId: auditId,
          details: {
            actorId: actor.actorId,
            cadence,
            status,
            coveredTriggers: [...coveredTriggers],
          },
        });

        return { result: auditRec, resultKind: "pi_audit_ref", refId: auditId };
      },
    });
  }

  async recordPentestOrRedTeamReport(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44PentestOrRedTeamInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "recordPentestOrRedTeamReport");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "assessmentId",
        "kind",
        "independentTester",
        "status",
        "openCriticalFindings",
        "openHighFindings",
        "completedAt",
        "reportSha256",
      ],
      "recordPentestOrRedTeamReport",
    );

    const rec: B44PentestOrRedTeamInput = Object.freeze({
      assessmentId: requireB44Identifier(obj.assessmentId, "assessmentId", 96),
      kind: requireOneOf(obj.kind, ["penetration_test", "adversarial_red_team"] as const, "kind"),
      independentTester: requireB44StrictBoolean(obj.independentTester, "independentTester"),
      status: requireOneOf(obj.status, ["passed", "failed"] as const, "status"),
      openCriticalFindings: requireSafeNonNegativeInt(
        obj.openCriticalFindings,
        "openCriticalFindings",
        10_000,
      ),
      openHighFindings: requireSafeNonNegativeInt(obj.openHighFindings, "openHighFindings", 10_000),
      completedAt:
        obj.completedAt === undefined ? now.toISOString() : requireB44UtcIso(obj.completedAt, "completedAt"),
      reportSha256: requireB44Sha256(obj.reportSha256, "reportSha256"),
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44PentestOrRedTeamInput>({
      sys,
      actor,
      actionName: "b44.record_pentest_or_redteam",
      idempotencyKeyRaw,
      fingerprintPayload: rec as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "recordPentestOrRedTeamReport:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_ASSESSMENTS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored assessment not found");
        return env.data as unknown as B44PentestOrRedTeamInput;
      },
      onExecute: async (actionId) => {
        const collision = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_ASSESSMENTS_COLLECTION,
          rec.assessmentId,
        );
        if (collision !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Assessment '${rec.assessmentId}' already exists`);
        }

        await this.runtime.createRecord(sys, {
          collection: B44_ASSESSMENTS_COLLECTION,
          id: rec.assessmentId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: rec as unknown as JsonObject,
          idempotencyKey: `b44-asmt:${rec.assessmentId}:${actionId}`,
        });
        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.pentest_or_redteam_recorded",
          resourceType: B44_ASSESSMENTS_COLLECTION,
          resourceId: rec.assessmentId,
          details: { actorId: actor.actorId, kind: rec.kind, status: rec.status },
        });
        return { result: rec, resultKind: "assessment_ref", refId: rec.assessmentId };
      },
    });
  }

  async upsertPolicyDocumentVersion(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44PolicyDocumentVersionInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "upsertPolicyDocumentVersion");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "documentKind",
        "versionTag",
        "status",
        "requiresReconsentOnMaterialChange",
        "effectiveAt",
        "contentSha256",
      ],
      "upsertPolicyDocumentVersion",
    );

    const doc: B44PolicyDocumentVersionInput = Object.freeze({
      documentKind: requireOneOf(
        obj.documentKind,
        B44_MANDATORY_POLICY_DOCUMENTS,
        "documentKind",
      ) as B44PolicyDocumentKind,
      versionTag: requireB44Identifier(obj.versionTag, "versionTag", 64),
      status: requireOneOf(obj.status, ["published_active", "draft", "retired"] as const, "status"),
      requiresReconsentOnMaterialChange: requireB44StrictBoolean(
        obj.requiresReconsentOnMaterialChange,
        "requiresReconsentOnMaterialChange",
      ),
      effectiveAt:
        obj.effectiveAt === undefined ? now.toISOString() : requireB44UtcIso(obj.effectiveAt, "effectiveAt"),
      contentSha256: requireB44Sha256(obj.contentSha256, "contentSha256"),
    });

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44PolicyDocumentVersionInput>({
      sys,
      actor,
      actionName: "b44.upsert_policy_document_version",
      idempotencyKeyRaw,
      fingerprintPayload: doc as unknown as JsonObject,
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "upsertPolicyDocumentVersion:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_POLICY_VERSIONS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored policy version not found");
        return env.data as unknown as B44PolicyDocumentVersionInput;
      },
      onExecute: async (actionId) => {
        const docId = doc.documentKind;
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_POLICY_VERSIONS_COLLECTION,
            docId,
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_POLICY_VERSIONS_COLLECTION,
                id: docId,
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: doc as unknown as JsonObject,
                idempotencyKey: `b44-pdoc-c:${docId}:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_POLICY_VERSIONS_COLLECTION,
                id: docId,
                expectedVersion: cur.version,
                data: doc as unknown as JsonObject,
                idempotencyKey: `b44-pdoc-u:${docId}:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.policy_document_version_upserted",
          resourceType: B44_POLICY_VERSIONS_COLLECTION,
          resourceId: docId,
          details: { actorId: actor.actorId, versionTag: doc.versionTag, status: doc.status },
        });
        return { result: doc, resultKind: "policy_doc_ref", refId: docId };
      },
    });
  }

  async recordStaffTrainingSnapshot(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44StaffTrainingSnapshotInput; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "recordStaffTrainingSnapshot");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "campaignId",
        "privilegedStaffTotal",
        "privilegedStaffCompleted",
        "generalStaffTotal",
        "generalStaffCompleted",
        "overduePrivilegedStaffCount",
      ],
      "recordStaffTrainingSnapshot",
    );

    const snap: B44StaffTrainingSnapshotInput = Object.freeze({
      campaignId: requireB44Identifier(obj.campaignId, "campaignId", 96),
      privilegedStaffTotal: requireSafeNonNegativeInt(
        obj.privilegedStaffTotal,
        "privilegedStaffTotal",
        1_000_000,
      ),
      privilegedStaffCompleted: requireSafeNonNegativeInt(
        obj.privilegedStaffCompleted,
        "privilegedStaffCompleted",
        1_000_000,
      ),
      generalStaffTotal: requireSafeNonNegativeInt(
        obj.generalStaffTotal,
        "generalStaffTotal",
        1_000_000,
      ),
      generalStaffCompleted: requireSafeNonNegativeInt(
        obj.generalStaffCompleted,
        "generalStaffCompleted",
        1_000_000,
      ),
      overduePrivilegedStaffCount: requireSafeNonNegativeInt(
        obj.overduePrivilegedStaffCount,
        "overduePrivilegedStaffCount",
        1_000_000,
      ),
      recordedAt: now.toISOString(),
    });
    if (
      snap.privilegedStaffCompleted > snap.privilegedStaffTotal ||
      snap.generalStaffCompleted > snap.generalStaffTotal
    ) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "Completed staff counts cannot exceed total staff counts",
      );
    }

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44StaffTrainingSnapshotInput>({
      sys,
      actor,
      actionName: "b44.record_staff_training",
      idempotencyKeyRaw,
      fingerprintPayload: {
        campaignId: snap.campaignId,
        privilegedStaffTotal: snap.privilegedStaffTotal,
        privilegedStaffCompleted: snap.privilegedStaffCompleted,
        generalStaffTotal: snap.generalStaffTotal,
        generalStaffCompleted: snap.generalStaffCompleted,
        overduePrivilegedStaffCount: snap.overduePrivilegedStaffCount,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "recordStaffTrainingSnapshot:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_STAFF_TRAINING_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored staff training snapshot not found");
        return env.data as unknown as B44StaffTrainingSnapshotInput;
      },
      onExecute: async (actionId) => {
        for (let cas = 0; cas < MAX_CAS_RETRIES; cas += 1) {
          const cur = await tryGetRecord<JsonObject>(
            this.runtime,
            sys,
            B44_STAFF_TRAINING_COLLECTION,
            "latest",
          );
          try {
            if (cur === undefined) {
              await this.runtime.createRecord(sys, {
                collection: B44_STAFF_TRAINING_COLLECTION,
                id: "latest",
                processingPurpose: "compliance_audit",
                ownerActorId: actor.actorId,
                participantIds: [],
                data: snap as unknown as JsonObject,
                idempotencyKey: `b44-trn-c:${actionId}`,
              });
            } else {
              await this.runtime.updateRecord(sys, {
                collection: B44_STAFF_TRAINING_COLLECTION,
                id: "latest",
                expectedVersion: cur.version,
                data: snap as unknown as JsonObject,
                idempotencyKey: `b44-trn-u:${actionId}:v${cur.version}`,
              });
            }
            break;
          } catch (err) {
            if (err instanceof DomainError && err.code === "VERSION_CONFLICT") continue;
            throw err;
          }
        }
        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.staff_training_recorded",
          resourceType: B44_STAFF_TRAINING_COLLECTION,
          resourceId: snap.campaignId,
          details: { actorId: actor.actorId, campaignId: snap.campaignId },
        });
        return { result: snap, resultKind: "training_ref", refId: "latest" };
      },
    });
  }

  async recordLicensedCounselConfirmation(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44LicensedCounselConfirmationInput & { readonly engineeringControlOnlyNotLegalAdvice: true; readonly legalDisclaimer: string }; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "recordLicensedCounselConfirmation");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      [
        "confirmationId",
        "targetJurisdiction",
        "requesterActorId",
        "lawFirmOrCounselRef",
        "reviewedPolicyVersion",
        "coveredScopes",
        "status",
        "legalOpinionDigestSha256",
        "expiresAt",
      ],
      "recordLicensedCounselConfirmation",
    );

    const confirmationId = requireB44Identifier(obj.confirmationId, "confirmationId", 96);
    const targetJurisdiction = requireB44Identifier(obj.targetJurisdiction, "targetJurisdiction", 64);
    const requesterActorId = requireB44Identifier(obj.requesterActorId, "requesterActorId", 128);
    if (requesterActorId === actor.actorId) {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Separation of duties required: licensed-counsel legal confirmation cannot be self-attested by requesterActorId",
        { details: { reasonCode: "LEGAL_CONFIRMATION_SELF_SIGNOFF_FORBIDDEN" } },
      );
    }
    const lawFirmOrCounselRef = requireB44SafeText(obj.lawFirmOrCounselRef, "lawFirmOrCounselRef", 200);
    const reviewedPolicyVersion = parseB44PolicyVersion(obj.reviewedPolicyVersion);
    const coveredScopes = requireStringArray(obj.coveredScopes, "coveredScopes", 16);
    const status = requireOneOf(
      obj.status,
      [
        "confirmed_active",
        "pending_counsel_review",
        "conditional_hold",
        "expired",
        "revoked",
      ] as const,
      "status",
    );
    const legalOpinionDigestSha256 = requireB44Sha256(
      obj.legalOpinionDigestSha256,
      "legalOpinionDigestSha256",
    );
    const expiresAt = requireB44UtcIso(obj.expiresAt, "expiresAt");

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction({
      sys,
      actor,
      actionName: "b44.record_licensed_counsel_confirmation",
      idempotencyKeyRaw,
      fingerprintPayload: {
        confirmationId,
        targetJurisdiction,
        requesterActorId,
        lawFirmOrCounselRef,
        reviewedPolicyVersion,
        coveredScopes: [...coveredScopes],
        status,
        legalOpinionDigestSha256,
        expiresAt,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "recordLicensedCounselConfirmation:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_LEGAL_CONFIRMATIONS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored legal confirmation not found");
        return env.data as unknown as B44LicensedCounselConfirmationInput & {
          readonly engineeringControlOnlyNotLegalAdvice: true;
          readonly legalDisclaimer: string;
        };
      },
      onExecute: async (actionId, nowIso) => {
        const controlAuthors = await this.collectControlAuthorActorIds(sys);
        const piAudits = await this.scanAllInCollection<B44PiComplianceAuditInput>(
          sys,
          B44_PI_AUDITS_COLLECTION,
        );
        const piAuditorIds = new Set(
          piAudits.map((e) => (e.data as unknown as B44PiComplianceAuditInput).independentAuditorActorId),
        );
        if (controlAuthors.has(actor.actorId) || piAuditorIds.has(actor.actorId)) {
          throw new DomainError(
            "AUTH_FORBIDDEN",
            "Multi-party separation of duties required: licensed-counsel confirmation attestor must be independent from B44 control authors and PI compliance auditors",
            { details: { reasonCode: "LEGAL_CONFIRMATION_SEPARATION_OF_DUTIES_VIOLATION" } },
          );
        }
        const collision = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_LEGAL_CONFIRMATIONS_COLLECTION,
          confirmationId,
        );
        if (collision !== undefined) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Legal confirmation '${confirmationId}' already exists`,
          );
        }

        const rec = Object.freeze({
          confirmationId,
          targetJurisdiction,
          requesterActorId,
          counselAttestorActorId: actor.actorId,
          lawFirmOrCounselRef,
          reviewedPolicyVersion,
          coveredScopes,
          status,
          legalOpinionDigestSha256,
          confirmedAt: nowIso,
          expiresAt,
          engineeringControlOnlyNotLegalAdvice: true as const,
          legalDisclaimer: B44_NON_LEGAL_ADVICE_DISCLAIMER,
        });

        await this.runtime.createRecord(sys, {
          collection: B44_LEGAL_CONFIRMATIONS_COLLECTION,
          id: confirmationId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: rec as unknown as JsonObject,
          idempotencyKey: `b44-lgl:${confirmationId}:${actionId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: "compliance.b44.licensed_counsel_confirmation_recorded",
          resourceType: B44_LEGAL_CONFIRMATIONS_COLLECTION,
          resourceId: confirmationId,
          details: {
            actorId: actor.actorId,
            targetJurisdiction,
            status,
            reviewedPolicyVersion,
          },
        });

        return { result: rec, resultKind: "legal_confirmation_ref", refId: confirmationId };
      },
    });
  }

  // =========================================================================
  // 6. Live Cross-Batch State Collection & Master Release Gate Evaluation
  // =========================================================================

  private async countLiveDistinctFacialSubjects(sys: ActorContext): Promise<number> {
    const distinctPids = new Set<string>();
    const addPidsFromEnvelope = (env: RecordEnvelope<JsonObject>): void => {
      if (typeof env.data.participantId === "string" && env.data.participantId.length > 0) {
        distinctPids.add(env.data.participantId);
      }
      if (Array.isArray(env.data.participantIds)) {
        for (const pid of env.data.participantIds) {
          if (typeof pid === "string" && pid.length > 0) distinctPids.add(pid);
        }
      }
      if (Array.isArray(env.participantIds)) {
        for (const pid of env.participantIds) {
          if (typeof pid === "string" && pid.length > 0) distinctPids.add(pid);
        }
      }
    };

    const consents = await this.runtime.listConsents(sys);
    for (const c of consents) {
      if (FACIAL_CONSENT_PURPOSES.has(c.purpose) && typeof c.participantId === "string") {
        distinctPids.add(c.participantId);
      }
    }

    for (const col of [
      MEDIA_INTAKE_RESULTS_COLLECTION,
      B21_PROJECTS_COLLECTION,
      B17_CERTIFICATES_COLLECTION,
      TIMELINE_PROJECTS_COLLECTION,
      B20_SCENES_COLLECTION,
      B10_EXPORTS_COLLECTION,
    ]) {
      const envs = await this.scanAllInCollection<Record<string, unknown>>(sys, col);
      for (const env of envs) addPidsFromEnvelope(env);
    }

    const b19Graphs = await this.scanAllInCollection<Record<string, unknown>>(
      sys,
      B19_GRAPHS_COLLECTION,
    );
    for (const gEnv of b19Graphs) {
      if (Array.isArray(gEnv.data.participants)) {
        for (const p of gEnv.data.participants) {
          if (
            p !== null &&
            typeof p === "object" &&
            typeof (p as Record<string, unknown>).participantId === "string"
          ) {
            distinctPids.add((p as Record<string, unknown>).participantId as string);
          }
        }
      }
    }

    return distinctPids.size;
  }

  private async hasOverdueDsrRequests(sys: ActorContext, nowMs: number, maxDays = 15): Promise<boolean> {
    const maxAgeMs = maxDays * 86_400_000;
    const seenCursors = new Set<string>();
    let cursor: string | undefined;
    for (;;) {
      const requests = await this.runtime.listRightsRequests(
        { ...sys, purpose: "privacy_rights" },
        {
          limit: 200,
          ...(cursor === undefined ? {} : { cursor }),
        },
      );
      for (const rr of requests) {
        if (TERMINAL_RIGHTS_REQUEST_STATES.has(rr.status)) continue;
        if (rr.overdue === true) return true;
        const dueMs = Date.parse(rr.dueAt);
        if (Number.isFinite(dueMs) && dueMs <= nowMs) return true;
        const subMs = Date.parse(rr.submittedAt);
        if (Number.isFinite(subMs) && nowMs - subMs > maxAgeMs) return true;
      }
      if (requests.length < 200) break;
      const nextCursor = requests[requests.length - 1]!.requestId;
      if (!nextCursor || seenCursors.has(nextCursor)) break;
      seenCursors.add(nextCursor);
      cursor = nextCursor;
    }
    return false;
  }

  async evaluateAndRecordReleaseGate(
    actor: ActorContext,
    payloadRaw: unknown,
    idempotencyKeyRaw: unknown,
  ): Promise<{ readonly value: B44ReleaseDecisionRecord; readonly replayed: boolean }> {
    const now = this.clock();
    assertAuthorizedB44Actor(actor, "write", now, "evaluateAndRecordReleaseGate");
    const obj = assertB44ClosedObjectKeys(
      payloadRaw,
      ["decisionId", "targetJurisdiction", "policyVersion", "projectedAdditionalFacialSubjects"],
      "evaluateAndRecordReleaseGate",
    );

    const explicitDecisionId =
      obj.decisionId === undefined
        ? null
        : requireB44Identifier(obj.decisionId, "decisionId", 96);
    const decisionId =
      explicitDecisionId ?? `b44rel_${randomUUID().replace(/-/gu, "").slice(0, 20)}`;
    const targetJurisdiction = requireB44Identifier(obj.targetJurisdiction, "targetJurisdiction", 64);
    const policyVersion = parseB44PolicyVersion(obj.policyVersion);
    const projectedAdditional =
      obj.projectedAdditionalFacialSubjects === undefined
        ? 0
        : requireSafeNonNegativeInt(
            obj.projectedAdditionalFacialSubjects,
            "projectedAdditionalFacialSubjects",
          );

    const sys = systemActor(actor.tenantId, actor.requestId);
    return this.runClaimedIdempotentAction<B44ReleaseDecisionRecord>({
      sys,
      actor,
      actionName: "b44.evaluate_release_gate",
      idempotencyKeyRaw,
      fingerprintPayload: {
        decisionId: explicitDecisionId,
        targetJurisdiction,
        policyVersion,
        projectedAdditional,
      },
      onReplay: async (stored) => {
        assertAuthorizedB44Actor(actor, "write", this.clock(), "evaluateAndRecordReleaseGate:replay");
        const env = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_RELEASE_DECISIONS_COLLECTION,
          String(stored.refId),
        );
        if (env === undefined) throw new DomainError("RESOURCE_NOT_FOUND", "Stored release gate decision not found");
        return env.data as unknown as B44ReleaseDecisionRecord;
      },
      onExecute: async (actionId, nowIso) => {
        const collision = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_RELEASE_DECISIONS_COLLECTION,
          decisionId,
        );
        if (collision !== undefined) {
          throw new DomainError("VERSION_CONFLICT", `Release decision '${decisionId}' already exists`);
        }

        const nowMs = Date.parse(nowIso);

        // 1. Live B44-R01 RoPA + Live B04 DSR SLA probe
        const ropaEnvs = await this.scanAllInCollection<B44RopaActivityInput>(
          sys,
          B44_ROPA_ACTIVITIES_COLLECTION,
        );
        const ropaActivities = ropaEnvs.map((e) => e.data as unknown as B44RopaActivityInput);
        let ropaEval = evaluateB44RopaAndDsrControlMatrix({ activities: ropaActivities });
        const overdueDsr = await this.hasOverdueDsrRequests(sys, nowMs, 15);
        if (overdueDsr) {
          const nextReasons = Array.from(
            new Set([...ropaEval.blockingReasonCodes, "LIVE_B04_DSR_FULFILLMENT_SLA_OVERDUE"]),
          );
          ropaEval = Object.freeze({
            ...ropaEval,
            passed: false,
            allRequiredDsrRightsCovered: false,
            blockingReasonCodes: Object.freeze(nextReasons),
          });
        }

        // 2. Live B44-R02 Facial PIA, 100k Threshold, GenAI Filing, B17 Risk Circuit, & B10 Export Dual-Label Probes
        const filingEnvs = await this.scanAllInCollection<B44RegulatoryFilingRecord>(
          sys,
          B44_REGULATORY_FILINGS_COLLECTION,
          (f) => f.targetJurisdiction === targetJurisdiction,
        );
        const sortedFilings = [...filingEnvs]
          .sort((a, b) => {
            const ta = Date.parse(String((a.data as unknown as B44RegulatoryFilingRecord).recordedAt ?? a.updatedAt));
            const tb = Date.parse(String((b.data as unknown as B44RegulatoryFilingRecord).recordedAt ?? b.updatedAt));
            if (tb !== ta) return tb - ta;
            return Date.parse(b.updatedAt) - Date.parse(a.updatedAt);
          })
          .map((e) => e.data as unknown as B44RegulatoryFilingRecord);
        const facialPia = sortedFilings.find((f) => f.filingKind === "facial_pia");
        const facial100k = sortedFilings.find((f) => f.filingKind === "facial_100k_threshold_filing");
        const genaiFiling = sortedFilings.find((f) => f.filingKind === "genai_service_filing");

        const volEnvs = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B44_FACIAL_VOLUME_SNAPSHOTS_COLLECTION,
        );
        let maxReportedFacial = 0;
        let maxProjectedAdd = projectedAdditional;
        for (const v of volEnvs) {
          const rep = Number(v.data.reportedDistinctFacialSubjects ?? 0);
          const proj = Number(v.data.projectedAdditionalFacialSubjects ?? 0);
          if (Number.isSafeInteger(rep) && rep > maxReportedFacial) maxReportedFacial = rep;
          if (Number.isSafeInteger(proj) && proj > maxProjectedAdd) maxProjectedAdd = proj;
        }
        const liveFacialCount = await this.countLiveDistinctFacialSubjects(sys);

        // Collect ALL unsuperseded external export probes (never overwriting failed probes by exportId!)
        // AND cryptographically verify EVERY live active B10 export without shadowing!
        const probeEnvs = await this.scanAllInCollection<B44ExportWatermarkProbeRecord>(
          sys,
          B44_EXPORT_WATERMARK_PROBES_COLLECTION,
          (p) => p.supersededByProbeId === null || p.supersededByProbeId === undefined,
        );
        const allExportProbes: B44ExportDualLabelProbeInput[] = [...probeEnvs]
          .sort(
            (a, b) =>
              Date.parse(String((a.data as unknown as B44ExportWatermarkProbeRecord).recordedAt)) -
              Date.parse(String((b.data as unknown as B44ExportWatermarkProbeRecord).recordedAt)),
          )
          .map((e) => e.data as unknown as B44ExportWatermarkProbeRecord);

        const liveB10Exports = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B10_EXPORTS_COLLECTION,
          (e) => e.status === "active",
        );
        if (liveB10Exports.length > 0) {
          const sharingSys = systemActor(actor.tenantId, actor.requestId, "sharing");
          let b10SecretEnv = await tryGetRecord<JsonObject>(
            this.runtime,
            sharingSys,
            B10_TENANT_SECRETS_COLLECTION,
            `b10-secrets:${sys.tenantId}`,
          );
          if (b10SecretEnv === undefined) {
            const allSecrets = await this.scanAllInCollection<Record<string, unknown>>(
              sys,
              B10_TENANT_SECRETS_COLLECTION,
            );
            b10SecretEnv = allSecrets[0];
          }
          const tenantWatermarkSecret =
            typeof b10SecretEnv?.data.watermarkSecretHex === "string"
              ? b10SecretEnv.data.watermarkSecretHex
              : "";

          for (const b10Env of liveB10Exports) {
            const expId = String(b10Env.data.exportId ?? b10Env.id);
            const workId = String(b10Env.data.workId ?? "");
            const bundle = b10Env.data.bundle as unknown as B10ExportArtifactBundle | undefined;
            const vis = bundle?.visibleOverlay;
            const meta = bundle?.containerMetadata;
            const wm = bundle?.implicitWatermark;

            let cryptoVerified = false;
            let sigValid = false;
            let wmDetected = false;
            let matchedBands = 0;
            let traceMatches = false;

            if (
              bundle &&
              vis &&
              meta &&
              wm &&
              tenantWatermarkSecret.length > 0 &&
              workId.length > 0 &&
              typeof meta.b17SigningKeyId === "string"
            ) {
              const certEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B17_CERTIFICATES_COLLECTION,
                workId,
              );
              const keyEnv = await tryGetRecord<JsonObject>(
                this.runtime,
                sys,
                B17_SIGNING_KEYS_COLLECTION,
                meta.b17SigningKeyId,
              );
              const b17Manifest = certEnv?.data.provenanceManifest as unknown as
                | B17SignedProvenanceManifest
                | undefined;
              const b17PublicKeyPem =
                typeof keyEnv?.data.publicKeyPem === "string" ? keyEnv.data.publicKeyPem : "";
              if (b17Manifest && b17PublicKeyPem.length > 0) {
                try {
                  const verifyRes = verifyB10ArtifactProvenanceAndImplicitWatermark({
                    expectedBundle: bundle,
                    expectedB17Manifest: b17Manifest,
                    b17PublicKeyPem,
                    expectedTenantId: sys.tenantId,
                    tenantWatermarkSecret,
                    observedContainerMetadata: meta,
                    observedImplicitBands: Array.isArray(wm.bands) ? wm.bands : null,
                  });
                  cryptoVerified = verifyRes.verified;
                  sigValid = verifyRes.containerSignatureValid;
                  wmDetected = verifyRes.implicitWatermarkDetected;
                  matchedBands = verifyRes.matchedBandCount;
                  traceMatches =
                    verifyRes.recoveredTraceId !== null &&
                    verifyRes.recoveredTraceId === vis.traceId;
                } catch {
                  cryptoVerified = false;
                }
              }
            }

            const visibleOk =
              typeof vis?.labelText === "string" &&
              vis.labelText.length > 0 &&
              vis.burnedIntoPixels === true &&
              typeof vis.areaRatio === "number" &&
              vis.areaRatio >= 0.015 &&
              typeof vis.contrastRatio === "number" &&
              vis.contrastRatio >= 4.5;

            if (!cryptoVerified || !sigValid || !wmDetected || !traceMatches || !visibleOk) {
              try {
                await this.runtime.updateRecord(sharingSys, {
                  collection: B10_EXPORTS_COLLECTION,
                  id: b10Env.id,
                  expectedVersion: b10Env.version,
                  data: {
                    ...b10Env.data,
                    status: "revoked",
                    revokedReason: "B44_LIVE_EXPORT_CRYPTO_PROVENANCE_OR_WATERMARK_INVALID",
                    updatedAt: nowIso,
                  },
                  idempotencyKey: `b44-quar-live-b10:${b10Env.id}:${actionId}:v${b10Env.version}`,
                });
              } catch {
                // ignore concurrent quarantine race
              }
            }

            allExportProbes.push({
              exportId: expId,
              workId: workId || "unknown",
              format: String(bundle?.entitlement?.format ?? "single_image"),
              visibleAiLabelPresent: typeof vis?.labelText === "string" && vis.labelText.length > 0,
              visibleLabelBurnedIntoPixels: vis?.burnedIntoPixels === true,
              visibleAreaRatio: typeof vis?.areaRatio === "number" ? vis.areaRatio : 0,
              visibleContrastRatio: typeof vis?.contrastRatio === "number" ? vis.contrastRatio : 0,
              containerMetadataPresent: true,
              containerSignatureValid: sigValid,
              implicitWatermarkPresent: wmDetected,
              implicitWatermarkAlgorithm: String(wm?.algorithm ?? "missing"),
              survivingWatermarkBands: matchedBands,
              requiredWatermarkQuorum:
                typeof wm?.quorumRequired === "number"
                  ? wm.quorumRequired
                  : B44_IMPLICIT_WATERMARK_REQUIRED_QUORUM,
              recoveredTraceIdMatches: traceMatches,
            });
          }
        }

        let r02Eval = evaluateB44FacialAndGenAiReleaseGate({
          nowIso,
          targetJurisdiction,
          facialPiaStatus:
            facialPia?.status === "approved_active"
              ? "approved_active"
              : (facialPia?.status as "pending" | "expired" | "missing" | "uncertain" | undefined) ??
                "missing",
          facialPiaExpiresAt: facialPia?.expiresAt ?? null,
          reportedDistinctFacialSubjects: maxReportedFacial,
          liveObservedDistinctFacialSubjects: liveFacialCount,
          projectedAdditionalFacialSubjects: maxProjectedAdd,
          facial100kFilingStatus:
            (facial100k?.status as B44FilingLifecycleStatus | undefined) ?? "missing",
          facial100kFilingReceiptNumber: facial100k?.receiptOrFilingNumber ?? null,
          facial100kFilingExpiresAt: facial100k?.expiresAt ?? null,
          genaiFilingStatus:
            (genaiFiling?.status as B44FilingLifecycleStatus | undefined) ?? "missing",
          genaiFilingNumber: genaiFiling?.receiptOrFilingNumber ?? null,
          genaiPublicDisclosurePublished: genaiFiling?.publicDisclosurePublished === true,
          illustrativeNonPredictiveDisclosureActive:
            genaiFiling?.illustrativeNonPredictiveDisclosed === true,
          deepSynthesisSubjectAuthEnforced:
            genaiFiling?.deepSynthesisSubjectAuthEnforced === true,
          deepSynthesisAbuseReportingActive:
            genaiFiling?.deepSynthesisAbuseReportingActive === true,
          exportDualLabelProbes: allExportProbes,
        });

        if (r02Eval.threshold100kReachedOrExceeded) {
          await this.upsertAuditTrigger(
            sys,
            "100k_facial_threshold_crossed",
            "live_100k_threshold_crossed",
            nowIso,
            { onlyIfAbsent: true },
          );
        }

        // Check live B17 risk circuits & taken-down certificates
        const openB17Circuits = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B17_RISK_CIRCUITS_COLLECTION,
          (c) => typeof c.status !== "string" || c.status !== "closed",
        );
        if (openB17Circuits.length > 0) {
          const nextReasons = Array.from(
            new Set([...r02Eval.blockingReasonCodes, "UPSTREAM_B17_RISK_CIRCUIT_OPEN"]),
          );
          r02Eval = Object.freeze({
            ...r02Eval,
            passed: false,
            blockingReasonCodes: Object.freeze(nextReasons),
          });
        }

        // 3. Live B44-R03 Security Baseline + Live B17/B23/B10/B21 Cryptographic Key Floor (No Ledger Shadowing!)
        const tmEnvs = await this.scanAllInCollection<B44ThreatModelInput>(
          sys,
          B44_THREAT_MODELS_COLLECTION,
        );
        const sortedTms = [...tmEnvs]
          .sort((a, b) => {
            const ta = Date.parse(String((a.data as unknown as B44ThreatModelInput).reviewedAt ?? a.updatedAt));
            const tb = Date.parse(String((b.data as unknown as B44ThreatModelInput).reviewedAt ?? b.updatedAt));
            if (tb !== ta) return tb - ta;
            return Date.parse(b.updatedAt) - Date.parse(a.updatedAt);
          })
          .map((e) => e.data as unknown as B44ThreatModelInput);
        let latestTm: B44ThreatModelInput | null = sortedTms.length > 0 ? sortedTms[0]! : null;
        if (latestTm !== null) {
          let maxCrit = latestTm.unmitigatedCriticalCount;
          let maxHigh = latestTm.unmitigatedHighCount;
          for (const tm of sortedTms) {
            if (tm.status !== "expired") {
              if (tm.unmitigatedCriticalCount > maxCrit) maxCrit = tm.unmitigatedCriticalCount;
              if (tm.unmitigatedHighCount > maxHigh) maxHigh = tm.unmitigatedHighCount;
            }
          }
          latestTm = Object.freeze({
            ...latestTm,
            unmitigatedCriticalCount: maxCrit,
            unmitigatedHighCount: maxHigh,
          });
        }

        const scanEnvs = await this.scanAllInCollection<B44SecurityScanEntryInput>(
          sys,
          B44_SECURITY_SCANS_COLLECTION,
        );
        const sbomEnvs = await this.scanAllInCollection<B44SbomAttestationRecord>(
          sys,
          B44_SBOM_ATTESTATIONS_COLLECTION,
        );
        const sortedSboms = [...sbomEnvs]
          .sort((a, b) => {
            const ta = Date.parse(String((a.data as unknown as B44SbomAttestationRecord).recordedAt ?? a.updatedAt));
            const tb = Date.parse(String((b.data as unknown as B44SbomAttestationRecord).recordedAt ?? b.updatedAt));
            if (tb !== ta) return tb - ta;
            return Date.parse(b.updatedAt) - Date.parse(a.updatedAt);
          })
          .map((e) => e.data as unknown as B44SbomAttestationRecord);
        const latestSbom = sortedSboms.length > 0 ? sortedSboms[0]! : null;

        const keysById = new Map<string, B44KeyRotationEntryInput>();
        const keyEnvs = await this.scanAllInCollection<B44KeyRotationEntryInput>(
          sys,
          B44_KEY_ROTATIONS_COLLECTION,
        );
        for (const e of keyEnvs) {
          const kr = e.data as unknown as B44KeyRotationEntryInput;
          keysById.set(kr.keyId, kr);
        }

        const mergeLiveKey = (liveEntry: B44KeyRotationEntryInput): void => {
          const existing = keysById.get(liveEntry.keyId);
          if (!existing) {
            keysById.set(liveEntry.keyId, liveEntry);
            return;
          }
          const mergedStatus: "active" | "compromised" | "retired" =
            liveEntry.status === "compromised" || existing.status === "compromised"
              ? "compromised"
              : liveEntry.status === "active"
                ? "active"
                : existing.status;
          const liveMs = Date.parse(liveEntry.rotatedAt);
          const existMs = Date.parse(existing.rotatedAt);
          const olderRotatedAt =
            Number.isFinite(liveMs) && Number.isFinite(existMs)
              ? liveMs <= existMs
                ? liveEntry.rotatedAt
                : existing.rotatedAt
              : Number.isFinite(liveMs)
                ? liveEntry.rotatedAt
                : existing.rotatedAt;
          keysById.set(liveEntry.keyId, {
            keyId: liveEntry.keyId,
            keyPurpose: liveEntry.keyPurpose,
            status: mergedStatus,
            rotatedAt: olderRotatedAt,
            maxRotationDays: Math.min(liveEntry.maxRotationDays, existing.maxRotationDays),
          });
        };

        const b17KeyEnvs = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B17_SIGNING_KEYS_COLLECTION,
        );
        for (const bk of b17KeyEnvs) {
          const kid = String(bk.data.keyId ?? bk.id);
          const statusRaw = String(bk.data.status ?? "active");
          const st: "active" | "compromised" | "retired" =
            statusRaw === "revoked" || statusRaw === "compromised"
              ? "compromised"
              : statusRaw === "retired"
                ? "retired"
                : "active";
          mergeLiveKey({
            keyId: kid,
            keyPurpose: "provenance_signing",
            status: st,
            rotatedAt:
              typeof bk.data.rotatedAt === "string"
                ? bk.data.rotatedAt
                : typeof bk.data.createdAt === "string"
                  ? bk.data.createdAt
                  : bk.createdAt,
            maxRotationDays: 90,
          });
        }

        const b23KeyEnvs = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B23_KEYRING_COLLECTION,
        );
        for (const dk of b23KeyEnvs) {
          const kid = `b23kr:${String(dk.data.keyId ?? dk.id)}`;
          const statusRaw = String(dk.data.status ?? "active");
          const st: "active" | "compromised" | "retired" =
            statusRaw === "compromised"
              ? "compromised"
              : statusRaw === "destroyed" || statusRaw === "retired"
                ? "retired"
                : "active";
          mergeLiveKey({
            keyId: kid,
            keyPurpose: "dialogue_envelope_encryption",
            status: st,
            rotatedAt:
              typeof dk.data.rotatedAt === "string"
                ? dk.data.rotatedAt
                : typeof dk.data.updatedAt === "string"
                  ? dk.data.updatedAt
                  : dk.createdAt,
            maxRotationDays: 90,
          });
        }

        for (const [secCol, prefix] of [
          [B10_TENANT_SECRETS_COLLECTION, "b10sec"],
          [B21_TENANT_SECRETS_COLLECTION, "b21sec"],
          [B23_TENANT_SECRETS_COLLECTION, "b23sec"],
        ] as const) {
          const secEnvs = await this.scanAllInCollection<Record<string, unknown>>(sys, secCol);
          for (const sEnv of secEnvs) {
            mergeLiveKey({
              keyId: `${prefix}:${sEnv.id}`,
              keyPurpose: "token_hmac",
              status: "active",
              rotatedAt:
                typeof sEnv.data.rotatedAt === "string"
                  ? sEnv.data.rotatedAt
                  : typeof sEnv.data.createdAt === "string"
                    ? sEnv.data.createdAt
                    : sEnv.createdAt,
              maxRotationDays: 90,
            });
          }
        }

        const keyRotations = Array.from(keysById.values());

        const vulnEnvs = await this.scanAllInCollection<B44OpenVulnerabilityInput>(
          sys,
          B44_VULNERABILITIES_COLLECTION,
        );
        const r03Eval = evaluateB44SecurityBaselineGate({
          nowIso,
          threatModel: latestTm,
          scans: scanEnvs.map((e) => e.data as unknown as B44SecurityScanEntryInput),
          sbomSha256: latestSbom?.sbomSha256 ?? null,
          allDependenciesSignedOrPinned: latestSbom?.allDependenciesSignedOrPinned === true,
          untrustedTransitiveDependencyCount:
            latestSbom?.untrustedTransitiveDependencyCount ?? 1,
          keyRotations,
          vulnerabilities: vulnEnvs.map((e) => e.data as unknown as B44OpenVulnerabilityInput),
        });

        // 4. Live B44-R04 Vendors, Cross-Border, Staff Leases (B21), Minor Safeguards (B21), Dialogue (B23)
        const vendorEnvs = await this.scanAllInCollection<B44VendorRecord>(
          sys,
          B44_VENDORS_COLLECTION,
        );
        const xbtEnvs = await this.scanAllInCollection<B44CrossBorderTransferInput>(
          sys,
          B44_CROSS_BORDER_COLLECTION,
        );
        const staffPiaEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_SPECIALIZED_PIAS_COLLECTION,
          "pia_staff_access",
        );
        const minorPiaEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_SPECIALIZED_PIAS_COLLECTION,
          "pia_minor_safeguards",
        );
        const dlgPiaEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_SPECIALIZED_PIAS_COLLECTION,
          "pia_anthropomorphic_dialogue",
        );
        const staffPia = staffPiaEnv?.data as unknown as B44SpecializedPiaRecord | undefined;
        const minorPia = minorPiaEnv?.data as unknown as B44SpecializedPiaRecord | undefined;
        const dlgPia = dlgPiaEnv?.data as unknown as B44SpecializedPiaRecord | undefined;

        // Live B21 staff lease violations / expired active leases
        const b21Leases = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B21_STAFF_LEASES_COLLECTION,
        );
        let expiredActiveLeasesCount = 0;
        let liveLeaseRawExposed = false;
        let liveLeaseTrainingExposed = false;
        for (const lEnv of b21Leases) {
          if (lEnv.data.rawMediaAccessAllowed === true) liveLeaseRawExposed = true;
          if (lEnv.data.modelTrainingAllowed === true) liveLeaseTrainingExposed = true;
          if (
            lEnv.data.status === "active" &&
            typeof lEnv.data.expiresAt === "string" &&
            Date.parse(lEnv.data.expiresAt) <= nowMs
          ) {
            expiredActiveLeasesCount += 1;
          }
        }

        // Live B21 minor projects, open child escalations & latest red-team run (reading evaluation.allPassed sorted by executedAt!)
        const activeB21Projects = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B21_PROJECTS_COLLECTION,
          (p) => p.status !== "purged_by_guardian",
        );
        const openB21Escalations = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B21_ESCALATIONS_COLLECTION,
          (e) => e.status === "open",
        );
        const b21RedTeamRuns = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B21_REDTEAM_RUNS_COLLECTION,
        );
        let latestB21RedTeamPassed = false;
        if (b21RedTeamRuns.length === 0) {
          latestB21RedTeamPassed = activeB21Projects.length === 0 && minorPia?.piaApproved === true;
        } else {
          const sortedRuns = [...b21RedTeamRuns].sort((a, b) => {
            const ta = Date.parse(String(a.data.executedAt ?? a.createdAt));
            const tb = Date.parse(String(b.data.executedAt ?? b.createdAt));
            return tb - ta;
          });
          const latestRun = sortedRuns[0]!.data;
          const evalObj = latestRun.evaluation as Record<string, unknown> | undefined;
          latestB21RedTeamPassed =
            evalObj !== null && evalObj !== undefined && typeof evalObj.allPassed === "boolean"
              ? evalObj.allPassed === true
              : latestRun.allPassed === true;
        }

        // Live B23 crisis classifier health (status + lastHeartbeatAt freshness), open crisis escalations & minor open_ended guard
        const activeB23Sessions = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B23_SESSIONS_COLLECTION,
          (s) => s.status !== "purged_by_owner",
        );
        const openB23CrisisEscalations = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B23_CRISIS_ESCALATIONS_COLLECTION,
          (e) => e.status === "open_human_review" || e.status === "open",
        );
        const b23HealthEnvs = await this.scanAllInCollection<Record<string, unknown>>(
          sys,
          B23_CLASSIFIER_HEALTH_COLLECTION,
        );
        let liveB23Healthy = false;
        if (openB23CrisisEscalations.length > 0) {
          liveB23Healthy = false;
        } else if (b23HealthEnvs.length === 0) {
          liveB23Healthy = activeB23Sessions.length === 0 && dlgPia?.piaApproved === true;
        } else {
          liveB23Healthy = b23HealthEnvs.every((h) => {
            const st = h.data.status ?? h.data.state;
            if (st !== "healthy") return false;
            if (typeof h.data.lastHeartbeatAt === "string") {
              const hbMs = Date.parse(h.data.lastHeartbeatAt);
              const maxAgeMs =
                typeof h.data.maxHeartbeatAgeMs === "number" && h.data.maxHeartbeatAgeMs > 0
                  ? h.data.maxHeartbeatAgeMs
                  : 15 * 60_000;
              if (!Number.isFinite(hbMs) || nowMs - hbMs > maxAgeMs || hbMs > nowMs + 60_000) {
                return false;
              }
            }
            return true;
          });
        }
        const b23MinorUnapprovedFreeform = activeB23Sessions.filter((env) => {
          const s = env.data;
          const isMinorOrUncertain =
            s.containsMinor === true ||
            (typeof s.subjectAgeBand === "string" && s.subjectAgeBand !== "adult_18_plus");
          if (!isMinorOrUncertain) return false;
          return (
            s.interactionFormat === "open_ended" ||
            s.interactionFormat === "freeform_chat" ||
            !s.pilotTemplateId ||
            !s.pilotIndependentReviewId
          );
        });

        const r04Eval = evaluateB44SpecializedAssessmentsGate({
          nowIso,
          vendors: vendorEnvs.map((e) => e.data as unknown as B44VendorRecord),
          crossBorderTransfers: xbtEnvs.map(
            (e) => e.data as unknown as B44CrossBorderTransferInput,
          ),
          staffAccessGovernance: {
            stepUpRequiredForSensitiveOps: staffPia?.stepUpRequiredForSensitiveOps === true,
            maxStaffLeaseMinutes: staffPia?.maxStaffLeaseMinutes ?? 999,
            rawCustomerMediaStaffAccessAllowed:
              staffPia === undefined ||
              staffPia.rawCustomerMediaStaffAccessAllowed ||
              liveLeaseRawExposed,
            staffDataModelTrainingAllowed:
              staffPia === undefined ||
              staffPia.staffDataModelTrainingAllowed ||
              liveLeaseTrainingExposed,
            twoPersonControlForBulkAndDr: staffPia?.twoPersonControlForBulkAndDr === true,
            expiredActiveLeasesCount,
          },
          minorSafeguardsAssessment: {
            piaApproved: minorPia?.piaApproved === true,
            strictPrivateByDefaultVerified: minorPia?.strictPrivateByDefaultVerified === true,
            guardianVerificationEnforced: minorPia?.guardianVerificationEnforced === true,
            openCriticalChildEscalations: openB21Escalations.length,
            latestChildRedTeamPassed: latestB21RedTeamPassed,
          },
          anthropomorphicDialogueAssessment: {
            piaApproved: dlgPia?.piaApproved === true,
            continuousAiDisclosureEnforced: dlgPia?.continuousAiDisclosureEnforced === true,
            crisisClassifierHealthy: liveB23Healthy,
            antiDependencyPacingEnforced: dlgPia?.antiDependencyPacingEnforced === true,
            minorFreeformBlockedWithoutPilotApproval:
              dlgPia?.minorFreeformBlockedWithoutPilotApproval === true &&
              b23MinorUnapprovedFreeform.length === 0,
          },
        });

        // 5. Live B44-R05 Audits, Triggers (with timestamps), Multi-Party SoD, Pentest/Red-Team, Policies, Training & Licensed Counsel
        const triggerEnvs = await this.scanAllInCollection<B44AuditTriggerRecord>(
          sys,
          B44_AUDIT_TRIGGERS_COLLECTION,
        );
        const triggerTimestampsMap: Partial<Record<B44AuditTriggerKind, string>> = {};
        for (const e of triggerEnvs) {
          const trg = e.data as unknown as B44AuditTriggerRecord;
          const prevTs = triggerTimestampsMap[trg.triggerKind];
          if (
            prevTs === undefined ||
            Date.parse(trg.triggeredAt) > Date.parse(prevTs)
          ) {
            triggerTimestampsMap[trg.triggerKind] = trg.triggeredAt;
          }
        }
        const activeTriggers = Object.keys(triggerTimestampsMap) as B44AuditTriggerKind[];
        const controlAuthors = await this.collectControlAuthorActorIds(sys);
        const piAuditEnvs = await this.scanAllInCollection<B44PiComplianceAuditInput>(
          sys,
          B44_PI_AUDITS_COLLECTION,
        );
        const asmtEnvs = await this.scanAllInCollection<B44PentestOrRedTeamInput>(
          sys,
          B44_ASSESSMENTS_COLLECTION,
        );
        const pdocEnvs = await this.scanAllInCollection<B44PolicyDocumentVersionInput>(
          sys,
          B44_POLICY_VERSIONS_COLLECTION,
        );
        const trnEnv = await tryGetRecord<JsonObject>(
          this.runtime,
          sys,
          B44_STAFF_TRAINING_COLLECTION,
          "latest",
        );
        const legalEnvs = await this.scanAllInCollection<B44LicensedCounselConfirmationInput>(
          sys,
          B44_LEGAL_CONFIRMATIONS_COLLECTION,
        );

        const r05Eval = evaluateB44GovernanceAndLegalGate({
          nowIso,
          targetJurisdiction,
          expectedPolicyVersion: policyVersion,
          activeAuditTriggers: activeTriggers,
          activeAuditTriggerTimestamps: triggerTimestampsMap,
          controlAuthorActorIds: Array.from(controlAuthors),
          evaluatingGateActorId: actor.actorId,
          piAudits: piAuditEnvs.map((e) => e.data as unknown as B44PiComplianceAuditInput),
          pentestAndRedTeamReports: asmtEnvs.map(
            (e) => e.data as unknown as B44PentestOrRedTeamInput,
          ),
          policyDocuments: pdocEnvs.map(
            (e) => e.data as unknown as B44PolicyDocumentVersionInput,
          ),
          staffTraining:
            trnEnv === undefined ? null : (trnEnv.data as unknown as B44StaffTrainingSnapshotInput),
          legalConfirmations: legalEnvs.map(
            (e) => e.data as unknown as B44LicensedCounselConfirmationInput,
          ),
        });

        const masterDecision = evaluateB44MasterReleaseGate({
          policyVersion,
          targetJurisdiction,
          nowIso,
          ropaAndDsr: ropaEval,
          facialAndGenAi: r02Eval,
          securityBaseline: r03Eval,
          specializedAssessments: r04Eval,
          governanceAndLegal: r05Eval,
        });

        const decisionRecord: B44ReleaseDecisionRecord = Object.freeze({
          decisionId,
          tenantId: actor.tenantId,
          evaluatedByActorId: actor.actorId,
          decision: masterDecision,
          createdAt: nowIso,
        });

        await this.runtime.createRecord(sys, {
          collection: B44_RELEASE_DECISIONS_COLLECTION,
          id: decisionId,
          processingPurpose: "compliance_audit",
          ownerActorId: actor.actorId,
          participantIds: [],
          data: decisionRecord as unknown as JsonObject,
          idempotencyKey: `b44-rel:${decisionId}:${actionId}`,
        });

        await this.runtime.appendAudit(sys, {
          action: masterDecision.passed
            ? "compliance.b44.release_gate_approved"
            : "compliance.b44.release_gate_blocked",
          resourceType: B44_RELEASE_DECISIONS_COLLECTION,
          resourceId: decisionId,
          details: {
            actorId: actor.actorId,
            targetJurisdiction,
            passed: masterDecision.passed,
            gateStatus: masterDecision.gateStatus,
            blockingReasonCodes: [...masterDecision.blockingReasonCodes],
            decisionDigestSha256: masterDecision.decisionDigestSha256,
          },
        });

        return { result: decisionRecord, resultKind: "release_decision_ref", refId: decisionId };
      },
    });
  }

  async getReleaseDecision(actor: ActorContext, decisionIdRaw: unknown): Promise<B44ReleaseDecisionRecord> {
    assertAuthorizedB44Actor(actor, "read", this.clock(), "getReleaseDecision");
    const decisionId = requireB44Identifier(decisionIdRaw, "decisionId", 96);
    const sys = systemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord<JsonObject>(
      this.runtime,
      sys,
      B44_RELEASE_DECISIONS_COLLECTION,
      decisionId,
    );
    if (env === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `B44 release decision '${decisionId}' not found`);
    }
    return env.data as unknown as B44ReleaseDecisionRecord;
  }
}

export function createB44PrivacySecurityComplianceService(
  runtime: LifeTimeMachineRuntimePort,
  options?: { readonly now?: () => Date },
): B44PrivacySecurityComplianceService {
  return new B44PrivacySecurityComplianceService(runtime, options);
}

export { b44CanonicalJson };
