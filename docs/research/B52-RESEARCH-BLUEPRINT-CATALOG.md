# B52 Canonical Personas, Service Blueprints & Research Traceability Catalog

- **Schema**: `ltm.b52-research-blueprint-catalog.v1`
- **Snapshot SHA-256**: `a36211127da872744c08af3669bdb2f8dd12a656576477487cf6e59dd62dca60`
- **Governance Invariants**:
  1. Illustrative AI simulation only; never predictive of real health, lifespan, wealth, or life outcomes.
  2. Personas are strictly for UX/service design and forbidden from automated consequential decisioning.
  3. Research materials prohibit unauthorized real human faces, require verified guardian consent for minor studies, reject internal-employee-only samples, and separate qualitative from statistical claims.

## 1. Canonical Role Personas (`B52-R01`)

| Persona ID | Kind | Primary Goals | Contexts | Accessibility Needs | Automated Decisioning |
|---|---|---|---|---|---|
| `persona-commemorative-gift-buyer` | `gift` | Purchase a redeemable gift code or commemorative frame without uploading another person's photo without consent; Request transparent refund or replacement when fulfillment fails | Holiday, anniversary, and retirement gift checkout on web and mini-program | Clear price/currency breakdown; Accessible order and refund timeline | `false` |
| `persona-consumer-self-reflection` | `consumer` | Create an illustrative 0-100 age timeline keepsake with clear AI artistic disclosure; Control privacy defaults before sharing or ordering physical prints | Mobile browser, native app, and WeChat mini-program during personal leisure | 44px touch targets; Plain-language consent and AI simulation labels | `false` |
| `persona-customer-support-specialist` | `support` | Diagnose failed generations, order refunds, and rights requests using minimized Customer-360 metadata; Execute sensitive remedies only with ticket binding, reason, step-up authentication, and dual control | Internal support console under SLA clock governance | Keyboard navigation across ticket queues; Structured error-category summaries without raw face exposure | `false` |
| `persona-family-memory-curator` | `family` | Invite relatives into a multi-person family album with per-person revocable authorization; Withdraw a single relative's participation without corrupting unrelated family keepsakes | Cross-generational household sharing across mobile and tablet | Large-font elder mode; Screen-reader compatible authorization status | `false` |
| `persona-minor-legal-guardian` | `minor_guardian` | Exercise verified guardian consent over a child's childhood-to-adult illustrative portraits; Keep child works private by default and execute immediate verifiable deletion on withdrawal | Parent or legal guardian reviewing child safeguards on mobile or desktop | Explicit guardian verification prompts; Unambiguous revocation controls | `false` |
| `persona-photo-studio-operator` | `studio` | Capture on-site customer portrait authorization and deliver studio-branded illustrative packages; Stay strictly isolated within assigned partner store boundary without accessing other studios | High-throughput retail studio workstation and tablet kiosk | Keyboard-first operator shortcuts; High-contrast status badges under studio lighting | `false` |
| `persona-platform-governance-operator` | `operations` | Monitor provider health, canary regressions, deletion propagation, and partner settlement reconciliation; Enforce two-person review on bulk exports, settlement adjustments, and scope RFC changes | Desktop enterprise control-plane console and incident response runbooks | Colorblind-safe severity indicators; Screen-reader announced alert tables | `false` |
| `persona-retirement-education-participant` | `insurance_retirement` | Explore illustrative future-self lifestyle narratives for voluntary retirement awareness education; Decide separately whether to opt in to a consented advisor contact handoff | Partner-hosted retirement education workshop with strict non-underwriting disclosures | High-readability typography; Non-coercive opt-in consent separation | `false` |

### Sensitive Inference Prohibitions

- **`gift` (`persona-commemorative-gift-buyer`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits
- **`consumer` (`persona-consumer-self-reflection`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits
- **`support` (`persona-customer-support-specialist`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits
- **`family` (`persona-family-memory-curator`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits
- **`minor_guardian` (`persona-minor-legal-guardian`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits / Never infer child developmental, educational, or behavioral outcomes
- **`studio` (`persona-photo-studio-operator`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits
- **`operations` (`persona-platform-governance-operator`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits
- **`insurance_retirement` (`persona-retirement-education-participant`)**: Never infer or predict real health, longevity, lifespan, medical diagnosis, or biological aging / Never infer wealth, creditworthiness, insurance underwriting risk, or employment suitability / Never infer race, ethnicity, religion, political belief, or sexual orientation from portraits / Strict prohibition on routing facial media or engagement signals into insurance underwriting, pricing, eligibility, or claims

## 2. End-to-End Service Blueprints & Risk-Node Mappings (`B52-R02`, `B52-R03`)

| Journey | Step ID | Actor | Risk | Requirement | Telemetry Event | Support / System Remedy | SLO (min) | Owner |
|---|---|---|---|---|---|---|---|---|
| `annual_update` | `au-opt-in-ritual` | `consumer` | `medium` | `B43-R01` | `ltm.lifecycle.annual_ritual_triggered.v1` | Immediate one-click unsubscribe suppression and silent skip when consent expired | 60 | `lifecycle-platform-team` |
| `data_deletion` | `dd-verifiable-erasure` | `data_subject_or_guardian` | `high` | `B05-R04` | `ltm.privacy.deletion_completed.v1` | Quarantine unavailable provider delete target into compensating retry queue and alert privacy officer | 60 | `privacy-engineering-team` |
| `failure_recovery` | `fr-timeout-and-support-handoff` | `consumer_and_operator` | `high` | `B12-R04` | `ltm.orchestration.recovery_offered.v1` | Automated credit restoration or priority human support handoff without re-uploading raw media | 15 | `sre-and-support-team` |
| `family_invite` | `fi-scoped-invitation` | `family_member` | `high` | `B04-R02` | `ltm.family.invite_responded.v1` | Expire/revoke unclaimed invite and keep unconsented faces excluded from generation | 30 | `family-experience-team` |
| `first_generation` | `fg-consent-upload` | `consumer` | `high` | `B04-R01` | `ltm.consent.granted.v1` | Block unconsented upload with guided participant-authorization checklist | 5 | `privacy-and-intake-team` |
| `first_generation` | `fg-generate-timeline` | `consumer` | `high` | `B12-R03` | `ltm.generation.completed.v1` | Automatic compliant regional failover or credit-safe retry/refund prompt | 15 | `media-orchestration-team` |
| `gift_purchase` | `gp-checkout-and-voucher` | `gift_buyer` | `high` | `B31-R02` | `ltm.commerce.gift_issued.v1` | Auto-reconcile uncertain payment callback or issue one-click support refund | 30 | `commerce-fulfillment-team` |
| `partner_onboarding` | `po-tenant-isolation-setup` | `partner_admin` | `high` | `B03-R03` | `ltm.partner.onboarded.v1` | Fail-closed sandbox hold until contract, SSO origin, and safety-label checks pass | 120 | `partner-platform-team` |
| `refund` | `rf-request-and-ledger-reversal` | `consumer_or_support` | `high` | `B03-R05` | `ltm.commerce.refund_settled.v1` | Escalate stuck gateway refund to finance operator queue within SLA | 60 | `finance-and-support-team` |

## 3. Interview & Usability Test Protocols (`B52-R04`)

### `protocol-qual-usability-v1` — Moderated Usability & Consent Comprehension Protocol (Adult & Guardian)
- **Method**: `usability_test`
- **Script SHA-256**: `2d6f78b7071b418482c3da5eccde10a01da2cd592979e3d7eaf01a14cabbf410`
- **Recruitment Criteria**: External adult consumers (ages 22-68) and verified parents/legal guardians across Tier-1 to Tier-3 cities; At least 30% assistive-technology or large-text users; maximum 0% internal employees in decision sample
- **Exclusion Criteria**: Internal employees, contractors, or immediate family of platform staff; Any minor session lacking prior verified guardian consent artifact
- **Privacy & Anonymization**: Use synthetic portrait fixtures during task walkthroughs; no unauthorized real human faces in recordings; Replace participant identifiers with anon_research_ref_* tokens prior to repository ingestion; Qualitative observations generate design hypotheses only and are never reported as statistical claims
- **Evaluation Tasks**: Complete first 0-100 timeline generation and explain what illustrative AI disclosure means -> Invite a family member, then revoke permission and verify deletion receipt comprehension -> Recover from a simulated generation timeout and request an order refund

### `protocol-quant-funnel-survey-v1` — Quantitative Journey Friction & Recovery Comprehension Survey (N >= 100)
- **Method**: `survey`
- **Script SHA-256**: `9ea5722c6843288993d72544e83982456e89260d746adb432af55c1d85c97168`
- **Recruitment Criteria**: Stratified external consumer, gift buyer, and partner studio operator panel (minimum N = 120)
- **Exclusion Criteria**: Internal employee accounts and duplicate device fingerprints
- **Privacy & Anonymization**: Store only anonymized response references (anon_research_ref_*) with zero facial media or PII
- **Evaluation Tasks**: Measure comprehension rate of illustrative vs predictive AI disclosure -> Measure perceived clarity of refund and verifiable data deletion SLAs

## 4. Anonymized Study Records (`B52-R04`)

| Study ID | Method | Claim Type | Sample Size | Internal Employees | Minor Guardian Consent | Anonymized Refs | Insights |
|---|---|---|---|---|---|---|---|
| `study-qual-onboarding-recovery-2026q4` | `usability_test` | `qualitative` | 18 | 0 | `ebee6da3f3d8a4bee8c129515f26733a58e2837d7629c4325518236d5a39c132` | `anon_research_ref_qual_001`, `anon_research_ref_qual_002`, `anon_research_ref_qual_003` | `insight-consent-per-person-clarity`, `insight-guardian-private-default`, `insight-timeout-refund-reassurance` |
| `study-quant-disclosure-sla-2026q4` | `survey` | `statistical` | 160 | 0 | `not_applicable` | `anon_research_ref_quant_batch_01`, `anon_research_ref_quant_batch_02` | `insight-illustrative-label-comprehension`, `insight-deletion-receipt-trust` |

## 5. Insight -> Requirement -> Batch -> Experiment Traceability (`B52-R05`)

| Insight ID | Requirement ID | Batch ID | Experiment ID | Assumption Version | State |
|---|---|---|---|---|---|
| `insight-consent-per-person-clarity` | `B04-R01` | `B04` | `exp-per-person-consent-stepper-v1` | 1 | `current` |
| `insight-deletion-receipt-trust` | `B05-R04` | `B05` | `exp-verifiable-deletion-receipt-v1` | 1 | `current` |
| `insight-guardian-private-default` | `B03-R02` | `B03` | `exp-guardian-stepup-clarity-v1` | 1 | `current` |
| `insight-illustrative-label-comprehension` | `B51-R02` | `B51` | `exp-illustrative-disclosure-copy-v1` | 1 | `current` |
| `insight-timeout-refund-reassurance` | `B12-R04` | `B12` | `exp-failover-recovery-drawer-v1` | 1 | `current` |
