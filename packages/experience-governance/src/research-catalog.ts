import { sha256 } from "./common.js";
import {
  ResearchBlueprintRepository,
  type Persona,
  type ResearchEvidenceMethod,
  type ResearchStudyInput,
  type ServiceBlueprint,
} from "./profile-research.js";

export interface ResearchProtocol {
  readonly id: string;
  readonly title: string;
  readonly method: ResearchEvidenceMethod;
  readonly recruitmentCriteria: readonly string[];
  readonly exclusionCriteria: readonly string[];
  readonly privacyAndAnonymizationRules: readonly string[];
  readonly tasks: readonly string[];
  readonly scriptSha256: string;
}

const SHARED_SENSITIVE_BOUNDARIES = Object.freeze([
  "Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging",
  "Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability",
  "Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits",
]);

export const CANONICAL_PERSONAS: readonly Persona[] = Object.freeze([
  {
    id: "persona-consumer-self-reflection",
    kind: "consumer",
    goals: [
      "Create an illustrative 0-100 age timeline keepsake with clear AI artistic disclosure",
      "Control privacy defaults before sharing or ordering physical prints",
    ],
    contexts: ["Mobile browser, native app, and WeChat mini-program during personal leisure"],
    accessibilityNeeds: ["44px touch targets", "Plain-language consent and AI simulation labels"],
    prohibitedInferences: SHARED_SENSITIVE_BOUNDARIES,
    automatedDecisioningAllowed: false,
  },
  {
    id: "persona-family-memory-curator",
    kind: "family",
    goals: [
      "Invite relatives into a multi-person family album with per-person revocable authorization",
      "Withdraw a single relative's participation without corrupting unrelated family keepsakes",
    ],
    contexts: ["Cross-generational household sharing across mobile and tablet"],
    accessibilityNeeds: ["Large-font elder mode", "Screen-reader compatible authorization status"],
    prohibitedInferences: SHARED_SENSITIVE_BOUNDARIES,
    automatedDecisioningAllowed: false,
  },
  {
    id: "persona-minor-legal-guardian",
    kind: "minor_guardian",
    goals: [
      "Exercise verified guardian consent over a child's childhood-to-adult illustrative portraits",
      "Keep child works private by default and execute immediate verifiable deletion on withdrawal",
    ],
    contexts: ["Parent or legal guardian reviewing child safeguards on mobile or desktop"],
    accessibilityNeeds: ["Explicit guardian verification prompts", "Unambiguous revocation controls"],
    prohibitedInferences: [
      ...SHARED_SENSITIVE_BOUNDARIES,
      "Never infer child developmental, educational, or behavioral outcomes",
    ],
    automatedDecisioningAllowed: false,
  },
  {
    id: "persona-photo-studio-operator",
    kind: "studio",
    goals: [
      "Capture on-site customer portrait authorization and deliver studio-branded illustrative packages",
      "Stay strictly isolated within assigned partner store boundary without accessing other studios",
    ],
    contexts: ["High-throughput retail studio workstation and tablet kiosk"],
    accessibilityNeeds: ["Keyboard-first operator shortcuts", "High-contrast status badges under studio lighting"],
    prohibitedInferences: SHARED_SENSITIVE_BOUNDARIES,
    automatedDecisioningAllowed: false,
  },
  {
    id: "persona-commemorative-gift-buyer",
    kind: "gift",
    goals: [
      "Purchase a redeemable gift code or commemorative frame without uploading another person's photo without consent",
      "Request transparent refund or replacement when fulfillment fails",
    ],
    contexts: ["Holiday, anniversary, and retirement gift checkout on web and mini-program"],
    accessibilityNeeds: ["Clear price/currency breakdown", "Accessible order and refund timeline"],
    prohibitedInferences: SHARED_SENSITIVE_BOUNDARIES,
    automatedDecisioningAllowed: false,
  },
  {
    id: "persona-retirement-education-participant",
    kind: "insurance_retirement",
    goals: [
      "Explore illustrative future-self lifestyle narratives for voluntary retirement awareness education",
      "Decide separately whether to opt in to a consented advisor contact handoff",
    ],
    contexts: ["Partner-hosted retirement education workshop with strict non-underwriting disclosures"],
    accessibilityNeeds: ["High-readability typography", "Non-coercive opt-in consent separation"],
    prohibitedInferences: [
      ...SHARED_SENSITIVE_BOUNDARIES,
      "Strict prohibition on routing facial media or engagement signals into insurance underwriting, pricing, eligibility, or claims",
    ],
    automatedDecisioningAllowed: false,
  },
  {
    id: "persona-customer-support-specialist",
    kind: "support",
    goals: [
      "Diagnose failed generations, order refunds, and rights requests using minimized Customer-360 metadata",
      "Execute sensitive remedies only with ticket binding, reason, step-up authentication, and dual control",
    ],
    contexts: ["Internal support console under SLA clock governance"],
    accessibilityNeeds: ["Keyboard navigation across ticket queues", "Structured error-category summaries without raw face exposure"],
    prohibitedInferences: SHARED_SENSITIVE_BOUNDARIES,
    automatedDecisioningAllowed: false,
  },
  {
    id: "persona-platform-governance-operator",
    kind: "operations",
    goals: [
      "Monitor provider health, canary regressions, deletion propagation, and partner settlement reconciliation",
      "Enforce two-person review on bulk exports, settlement adjustments, and scope RFC changes",
    ],
    contexts: ["Desktop enterprise control-plane console and incident response runbooks"],
    accessibilityNeeds: ["Colorblind-safe severity indicators", "Screen-reader announced alert tables"],
    prohibitedInferences: SHARED_SENSITIVE_BOUNDARIES,
    automatedDecisioningAllowed: false,
  },
]);

export const CANONICAL_SERVICE_BLUEPRINTS: readonly ServiceBlueprint[] = Object.freeze([
  {
    journey: "first_generation",
    steps: [
      {
        id: "fg-consent-upload",
        actor: "consumer",
        frontstage: "Review illustrative-AI notice, grant per-person consent, and upload portrait",
        backstage: "Verify B04 consent scope, strip EXIF, scan malware/safety, and bind B07 intake digest",
        systems: ["apps/web", "services/api", "services/client-integration-broker"],
        risk: "high",
        productRequirementId: "B04-R01",
        eventId: "ltm.consent.granted.v1",
        remedy: "Block unconsented upload with guided participant-authorization checklist",
        sloMinutes: 5,
        owner: "privacy-and-intake-team",
      },
      {
        id: "fg-generate-timeline",
        actor: "consumer",
        frontstage: "Preview 0-100 illustrative timeline progress with permanent AI simulation watermark/label",
        backstage: "Route via B12 residency-locked provider gateway and persist provenance digest",
        systems: ["services/orchestration-platform", "services/media-worker"],
        risk: "high",
        productRequirementId: "B12-R03",
        eventId: "ltm.generation.completed.v1",
        remedy: "Automatic compliant regional failover or credit-safe retry/refund prompt",
        sloMinutes: 15,
        owner: "media-orchestration-team",
      },
    ],
  },
  {
    journey: "family_invite",
    steps: [
      {
        id: "fi-scoped-invitation",
        actor: "family_member",
        frontstage: "Open time-bounded family invite link and review exact multi-person scene purpose",
        backstage: "Validate tenant/participant token, guardian rules for minors, and record separate consent",
        systems: ["services/api", "packages/core"],
        risk: "high",
        productRequirementId: "B04-R02",
        eventId: "ltm.family.invite_responded.v1",
        remedy: "Expire/revoke unclaimed invite and keep unconsented faces excluded from generation",
        sloMinutes: 30,
        owner: "family-experience-team",
      },
    ],
  },
  {
    journey: "gift_purchase",
    steps: [
      {
        id: "gp-checkout-and-voucher",
        actor: "gift_buyer",
        frontstage: "Select commemorative gift package, pay in minor-unit verified checkout, receive gift code",
        backstage: "Idempotent payment authorization, double-entry ledger post, and recipient-consented redemption lock",
        systems: ["services/commerce-platform", "services/api"],
        risk: "high",
        productRequirementId: "B31-R02",
        eventId: "ltm.commerce.gift_issued.v1",
        remedy: "Auto-reconcile uncertain payment callback or issue one-click support refund",
        sloMinutes: 30,
        owner: "commerce-fulfillment-team",
      },
    ],
  },
  {
    journey: "annual_update",
    steps: [
      {
        id: "au-opt-in-ritual",
        actor: "consumer",
        frontstage: "Receive consented annual capsule reminder and append a new year portrait",
        backstage: "Recheck active notification & processing consent before scheduling workflow",
        systems: ["services/notification-platform", "services/orchestration-platform"],
        risk: "medium",
        productRequirementId: "B43-R01",
        eventId: "ltm.lifecycle.annual_ritual_triggered.v1",
        remedy: "Immediate one-click unsubscribe suppression and silent skip when consent expired",
        sloMinutes: 60,
        owner: "lifecycle-platform-team",
      },
    ],
  },
  {
    journey: "refund",
    steps: [
      {
        id: "rf-request-and-ledger-reversal",
        actor: "consumer_or_support",
        frontstage: "Submit refund request with order reference and view transparent status timeline",
        backstage: "Enforce B03-R05 dual control for manual overrides, revoke entitlements, and post balanced ledger reversal",
        systems: ["services/api", "services/commerce-platform", "services/support-platform"],
        risk: "high",
        productRequirementId: "B03-R05",
        eventId: "ltm.commerce.refund_settled.v1",
        remedy: "Escalate stuck gateway refund to finance operator queue within SLA",
        sloMinutes: 60,
        owner: "finance-and-support-team",
      },
    ],
  },
  {
    journey: "data_deletion",
    steps: [
      {
        id: "dd-verifiable-erasure",
        actor: "data_subject_or_guardian",
        frontstage: "Trigger account or asset erasure with step-up verification and download signed deletion receipt",
        backstage: "Revoke active shares, purge raw/derived/cache/provider copies via B05/B12, and record per-target receipts",
        systems: ["services/api", "services/client-integration-broker", "services/orchestration-platform"],
        risk: "high",
        productRequirementId: "B05-R04",
        eventId: "ltm.privacy.deletion_completed.v1",
        remedy: "Quarantine unavailable provider delete target into compensating retry queue and alert privacy officer",
        sloMinutes: 60,
        owner: "privacy-engineering-team",
      },
    ],
  },
  {
    journey: "partner_onboarding",
    steps: [
      {
        id: "po-tenant-isolation-setup",
        actor: "partner_admin",
        frontstage: "Configure studio white-label theme, SSO binding, and settlement account",
        backstage: "Enforce B03 partnerId RBAC/ABAC boundary and restrict white-label overrides from hiding AI/safety notices",
        systems: ["services/partner-channel-platform", "packages/experience-governance"],
        risk: "high",
        productRequirementId: "B03-R03",
        eventId: "ltm.partner.onboarded.v1",
        remedy: "Fail-closed sandbox hold until contract, SSO origin, and safety-label checks pass",
        sloMinutes: 120,
        owner: "partner-platform-team",
      },
    ],
  },
  {
    journey: "failure_recovery",
    steps: [
      {
        id: "fr-timeout-and-support-handoff",
        actor: "consumer_and_operator",
        frontstage: "See actionable non-technical recovery options (free retry, switch template, or request refund/support)",
        backstage: "Quarantine late primary provider output, preserve idempotency key, and attach sanitized trace to support ticket",
        systems: ["services/orchestration-platform", "services/support-platform"],
        risk: "high",
        productRequirementId: "B12-R04",
        eventId: "ltm.orchestration.recovery_offered.v1",
        remedy: "Automated credit restoration or priority human support handoff without re-uploading raw media",
        sloMinutes: 15,
        owner: "sre-and-support-team",
      },
    ],
  },
]);

function protocolScriptDigest(id: string, tasks: readonly string[]): string {
  return sha256(`ltm-b52-protocol-v1:${id}:${tasks.join("|")}`);
}

export const CANONICAL_RESEARCH_PROTOCOLS: readonly ResearchProtocol[] = Object.freeze([
  {
    id: "protocol-qual-usability-v1",
    title: "Moderated Usability & Consent Comprehension Protocol (Adult & Guardian)",
    method: "usability_test",
    recruitmentCriteria: [
      "External adult consumers (ages 22-68) and verified parents/legal guardians across Tier-1 to Tier-3 cities",
      "At least 30% assistive-technology or large-text users; maximum 0% internal employees in decision sample",
    ],
    exclusionCriteria: [
      "Internal employees, contractors, or immediate family of platform staff",
      "Any minor session lacking prior verified guardian consent artifact",
    ],
    privacyAndAnonymizationRules: [
      "Use synthetic portrait fixtures during task walkthroughs; no unauthorized real human faces in recordings",
      "Replace participant identifiers with anon_research_ref_* tokens prior to repository ingestion",
      "Qualitative observations generate design hypotheses only and are never reported as statistical claims",
    ],
    tasks: [
      "Complete first 0-100 timeline generation and explain what illustrative AI disclosure means",
      "Invite a family member, then revoke permission and verify deletion receipt comprehension",
      "Recover from a simulated generation timeout and request an order refund",
    ],
    scriptSha256: protocolScriptDigest("protocol-qual-usability-v1", [
      "Complete first 0-100 timeline generation and explain what illustrative AI disclosure means",
      "Invite a family member, then revoke permission and verify deletion receipt comprehension",
      "Recover from a simulated generation timeout and request an order refund",
    ]),
  },
  {
    id: "protocol-quant-funnel-survey-v1",
    title: "Quantitative Journey Friction & Recovery Comprehension Survey (N >= 100)",
    method: "survey",
    recruitmentCriteria: [
      "Stratified external consumer, gift buyer, and partner studio operator panel (minimum N = 120)",
    ],
    exclusionCriteria: [
      "Internal employee accounts and duplicate device fingerprints",
    ],
    privacyAndAnonymizationRules: [
      "Store only anonymized response references (anon_research_ref_*) with zero facial media or PII",
    ],
    tasks: [
      "Measure comprehension rate of illustrative vs predictive AI disclosure",
      "Measure perceived clarity of refund and verifiable data deletion SLAs",
    ],
    scriptSha256: protocolScriptDigest("protocol-quant-funnel-survey-v1", [
      "Measure comprehension rate of illustrative vs predictive AI disclosure",
      "Measure perceived clarity of refund and verifiable data deletion SLAs",
    ]),
  },
]);

export const CANONICAL_RESEARCH_STUDIES: readonly ResearchStudyInput[] = Object.freeze([
  {
    id: "study-qual-onboarding-recovery-2026q4",
    scriptSha256: CANONICAL_RESEARCH_PROTOCOLS[0]!.scriptSha256,
    evidenceMethod: "usability_test",
    recruitmentCriteria: CANONICAL_RESEARCH_PROTOCOLS[0]!.recruitmentCriteria,
    participantCohorts: ["external_consumer", "external_family", "minor_with_guardian", "external_partner"],
    internalEmployeeCount: 0,
    includesMinorParticipants: true,
    guardianConsentArtifactSha256: sha256("verified-guardian-research-consent-bundle-2026q4"),
    containsRealFaceMedia: false,
    anonymizedRecordReferences: [
      "anon_research_ref_qual_001",
      "anon_research_ref_qual_002",
      "anon_research_ref_qual_003",
    ],
    sampleSize: 18,
    claimType: "qualitative",
    insightIds: [
      "insight-consent-per-person-clarity",
      "insight-guardian-private-default",
      "insight-timeout-refund-reassurance",
    ],
  },
  {
    id: "study-quant-disclosure-sla-2026q4",
    scriptSha256: CANONICAL_RESEARCH_PROTOCOLS[1]!.scriptSha256,
    evidenceMethod: "survey",
    recruitmentCriteria: CANONICAL_RESEARCH_PROTOCOLS[1]!.recruitmentCriteria,
    participantCohorts: ["external_consumer", "external_partner"],
    internalEmployeeCount: 0,
    includesMinorParticipants: false,
    containsRealFaceMedia: false,
    anonymizedRecordReferences: [
      "anon_research_ref_quant_batch_01",
      "anon_research_ref_quant_batch_02",
    ],
    sampleSize: 160,
    claimType: "statistical",
    insightIds: [
      "insight-illustrative-label-comprehension",
      "insight-deletion-receipt-trust",
    ],
  },
]);

export const CANONICAL_RESEARCH_TRACES = Object.freeze([
  {
    insightId: "insight-consent-per-person-clarity",
    requirementId: "B04-R01",
    batchId: "B04",
    experimentId: "exp-per-person-consent-stepper-v1",
    assumptionVersion: 1,
  },
  {
    insightId: "insight-guardian-private-default",
    requirementId: "B03-R02",
    batchId: "B03",
    experimentId: "exp-guardian-stepup-clarity-v1",
    assumptionVersion: 1,
  },
  {
    insightId: "insight-timeout-refund-reassurance",
    requirementId: "B12-R04",
    batchId: "B12",
    experimentId: "exp-failover-recovery-drawer-v1",
    assumptionVersion: 1,
  },
  {
    insightId: "insight-illustrative-label-comprehension",
    requirementId: "B51-R02",
    batchId: "B51",
    experimentId: "exp-illustrative-disclosure-copy-v1",
    assumptionVersion: 1,
  },
  {
    insightId: "insight-deletion-receipt-trust",
    requirementId: "B05-R04",
    batchId: "B05",
    experimentId: "exp-verifiable-deletion-receipt-v1",
    assumptionVersion: 1,
  },
]);

export function createCanonicalResearchRepository(): ResearchBlueprintRepository {
  const repository = new ResearchBlueprintRepository();
  for (const persona of CANONICAL_PERSONAS) {
    repository.addPersona(persona);
  }
  for (const blueprint of CANONICAL_SERVICE_BLUEPRINTS) {
    repository.publishBlueprint(blueprint);
  }
  for (const study of CANONICAL_RESEARCH_STUDIES) {
    repository.recordStudy(study);
  }
  for (const traceItem of CANONICAL_RESEARCH_TRACES) {
    repository.trace(traceItem);
  }
  repository.assertCoverage();
  return repository;
}
