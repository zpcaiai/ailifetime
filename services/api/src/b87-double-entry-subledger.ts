import { createHash, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  MAX_STEP_UP_TTL_MS,
  canonicalJson,
  hasPermission,
  type ActorContext,
  type JsonObject,
  type LedgerDirection,
  type LedgerLine,
  type LedgerTransaction,
  type LifeTimeMachineRuntimePort,
  type RecordEnvelope,
} from "@ltm/core";

export const B87_CHARTS_COLLECTION = "finance.b87-charts";
export const B87_PERIODS_COLLECTION = "finance.b87-periods";
export const B87_CALLBACKS_COLLECTION = "finance.b87-raw-callbacks";
export const B87_JOURNALS_COLLECTION = "finance.b87-journal-index";
export const B87_SOURCE_REFS_COLLECTION = "finance.b87-source-refs";
export const B87_ACTIONS_COLLECTION = "finance.b87-actions";
export const B87_BALANCE_BUCKETS_COLLECTION = "finance.b87-balance-buckets";
export const B87_LINEAGE_INDEX_COLLECTION = "finance.b87-lineage-index";
export const B87_PAYMENT_ACCUMULATORS_COLLECTION = "finance.b87-payment-accumulators";

export const B87_POSTING_EVENT_KINDS = [
  "payment",
  "refund",
  "credit",
  "gift",
  "tax",
  "fee",
  "partner_share",
  "vendor_cost",
] as const;

export type B87PostingEventKind = (typeof B87_POSTING_EVENT_KINDS)[number];
export type B87AccountClass = "asset" | "liability" | "equity" | "revenue" | "expense";
export type B87PeriodState = "open" | "soft_closed" | "hard_closed";
export type B87CallbackKind = "payment_succeeded" | "refund_settled";

const ISO_CURRENCY_EXPONENTS: Readonly<Record<string, 0 | 2 | 3>> = Object.freeze({
  BHD: 3,
  CAD: 2,
  CHF: 2,
  CNY: 2,
  EUR: 2,
  GBP: 2,
  HKD: 2,
  IDR: 0,
  JOD: 3,
  JPY: 0,
  KRW: 0,
  KWD: 3,
  MYR: 2,
  OMR: 3,
  SGD: 2,
  TWD: 2,
  USD: 2,
  VND: 0,
});

export interface B87ChartAccount {
  readonly code: string;
  readonly name: string;
  readonly accountClass: B87AccountClass;
  readonly normalSide: LedgerDirection;
}

export interface B87PostingRuleSplitLeg {
  readonly accountCode: string;
  readonly direction: LedgerDirection;
  readonly shareBps?: number;
  readonly componentKey?: string;
}

export interface B87PostingRule {
  readonly eventKind: B87PostingEventKind;
  readonly version: string;
  readonly debitAccount?: string;
  readonly creditAccount?: string;
  readonly splitLegs?: readonly B87PostingRuleSplitLeg[];
  readonly effectiveFrom: string;
  readonly effectiveUntil: string | null;
}

export interface B87ChartRecord {
  readonly tenantId: string;
  readonly legalEntityId: string;
  readonly currency: string;
  readonly minorExponent: 0 | 2 | 3;
  readonly chartVersion: string;
  readonly accounts: readonly B87ChartAccount[];
  readonly postingRules: readonly B87PostingRule[];
  readonly approvedByActorId: string;
  readonly updatedAt: string;
}

export interface B87PeriodRecord {
  readonly tenantId: string;
  readonly legalEntityId: string;
  readonly period: string;
  readonly state: B87PeriodState;
  readonly approvals: readonly string[];
  readonly checklistDigest: string | null;
  readonly reason: string;
  readonly ticketId: string | null;
  readonly reopenedAt: string | null;
  readonly updatedByActorId: string;
  readonly updatedAt: string;
}

export interface B87SealedPaymentCallback {
  readonly callbackId: string;
  readonly tenantId: string;
  readonly legalEntityId: string;
  readonly provider: string;
  readonly providerTransactionId: string;
  readonly orderId: string;
  readonly callbackKind: B87CallbackKind;
  readonly parentPaymentReference: string | null;
  readonly currency: string;
  readonly amountMinor: number;
  readonly amountDecimal: string;
  readonly occurredAt: string;
  readonly rawPayloadSha256: string;
  readonly immutableSealSha256: string;
  readonly recordedByActorId: string;
  readonly recordedAt: string;
}

export interface B87JournalLineView {
  readonly accountCode: string;
  readonly ledgerAccountKey: string;
  readonly direction: LedgerDirection;
  readonly amountMinor: number;
  readonly amountDecimal: string;
  readonly currency: string;
  readonly memo?: string;
}

export interface B87JournalIndexRecord {
  readonly journalId: string;
  readonly ledgerTransactionId: string;
  readonly tenantId: string;
  readonly legalEntityId: string;
  readonly currency: string;
  readonly period: string;
  readonly sourcePeriod: string;
  readonly adjustmentOfPeriod: string | null;
  readonly occurredAt: string;
  readonly eventKind: B87PostingEventKind | "manual_balanced" | "reversal" | "adjustment";
  readonly businessEventKind: B87PostingEventKind | "manual_balanced";
  readonly sourceType: string;
  readonly sourceReference: string;
  readonly orderId: string | null;
  readonly paymentReference: string | null;
  readonly ruleVersion: string;
  readonly debitTotalMinor: number;
  readonly creditTotalMinor: number;
  readonly totalDecimal: string;
  readonly lines: readonly B87JournalLineView[];
  readonly reversalOfJournalId: string | null;
  readonly reversedByJournalId: string | null;
  readonly status: "staging" | "posted" | "reversed" | "aborted";
  readonly postedByActorId: string;
  readonly postedAt: string;
  readonly journalSha256: string;
}

interface B87PaymentAccumulatorRecord {
  readonly legalEntityId: string;
  readonly paymentReference: string;
  readonly currency: string;
  readonly orderId: string | null;
  readonly callbackSettledMinor: number;
  readonly callbackRefundedMinor: number;
  readonly callbackRefundIds: readonly string[];
  readonly postedPaymentMinor: number;
  readonly reversedPaymentMinor: number;
  readonly postedRefundMinor: number;
  readonly reversedRefundMinor: number;
  readonly appliedJournalIds: readonly string[];
}

interface B87EntityCurrencySummaryBucket {
  readonly legalEntityId: string;
  readonly currency: string;
  readonly periods: readonly string[];
  readonly lastJournalId: string | null;
  readonly appliedCount: number;
  readonly accounts: Readonly<Record<string, { readonly debitMinor: number; readonly creditMinor: number }>>;
}

interface B87PeriodBalanceBucket {
  readonly legalEntityId: string;
  readonly currency: string;
  readonly period: string;
  readonly lastJournalId: string | null;
  readonly appliedCount: number;
  readonly accounts: Readonly<Record<string, { readonly debitMinor: number; readonly creditMinor: number }>>;
}

function journalBucketMarkerId(journalId: string): string {
  return `balmark_${b87Sha256(journalId).slice(0, 44)}`;
}

interface B87LineageBucket {
  readonly legalEntityId: string;
  readonly keyKind: "order" | "source" | "payment";
  readonly keyValue: string;
  readonly callbackIds: readonly string[];
  readonly journalIds: readonly string[];
}

export function b87Sha256(value: unknown): string {
  const text = typeof value === "string" ? value : canonicalJson(value);
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function getIsoCurrencyExponent(currencyValue: unknown): 0 | 2 | 3 {
  if (typeof currencyValue !== "string" || !/^[A-Z]{3}$/u.test(currencyValue)) {
    throw new DomainError("VALIDATION_FAILED", "currency must be a 3-letter uppercase ISO-4217 code");
  }
  const exponent = ISO_CURRENCY_EXPONENTS[currencyValue];
  if (exponent === undefined) {
    throw new DomainError("VALIDATION_FAILED", `Unsupported ISO-4217 currency minor-unit rule: ${currencyValue}`);
  }
  return exponent;
}

export function parseIsoCurrencyDecimalToMinor(
  decimalValue: unknown,
  currencyCode: string,
  label = "amountDecimal",
  allowZero = false,
): number {
  const exponent = getIsoCurrencyExponent(currencyCode);
  if (typeof decimalValue !== "string" || !/^(?:0|[1-9]\d*)(?:\.\d+)?$/u.test(decimalValue)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an unsigned exact decimal string`);
  }
  const [wholeRaw = "0", fractionRaw = ""] = decimalValue.split(".");
  if (fractionRaw.length > exponent) {
    const excess = fractionRaw.slice(exponent);
    if (!/^0+$/u.test(excess)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `${label} violates ${currencyCode} minor-unit precision (${exponent} decimal places)`,
      );
    }
  }
  const paddedFraction = fractionRaw.slice(0, exponent).padEnd(exponent, "0");
  const combined = `${wholeRaw}${paddedFraction}`.replace(/^0+(?=\d)/u, "");
  const parsed = Number(combined);
  const minimum = allowZero ? 0 : 1;
  if (!Number.isSafeInteger(parsed) || parsed < minimum || String(parsed) !== combined) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must resolve to a ${allowZero ? "non-negative" : "positive"} safe integer in minor units`,
    );
  }
  return parsed;
}

export function formatMinorToIsoDecimal(amountMinor: number, currencyCode: string): string {
  const exponent = getIsoCurrencyExponent(currencyCode);
  if (!Number.isSafeInteger(amountMinor)) {
    throw new DomainError("VALIDATION_FAILED", "amountMinor must be a safe integer");
  }
  const negative = amountMinor < 0;
  const abs = Math.abs(amountMinor);
  const digits = String(abs).padStart(exponent + 1, "0");
  if (exponent === 0) return `${negative ? "-" : ""}${digits}`;
  const splitAt = digits.length - exponent;
  return `${negative ? "-" : ""}${digits.slice(0, splitAt)}.${digits.slice(splitAt)}`;
}

export function resolveMinorAndDecimal(
  amountMinor: unknown,
  amountDecimal: unknown,
  currencyCode: string,
  label = "amount",
  allowZero = false,
): { readonly amountMinor: number; readonly amountDecimal: string } {
  getIsoCurrencyExponent(currencyCode);
  if (amountMinor === undefined && amountDecimal === undefined) {
    throw new DomainError("VALIDATION_FAILED", `${label} requires amountMinor or amountDecimal`);
  }
  let resolvedMinor: number;
  if (amountDecimal !== undefined) {
    resolvedMinor = parseIsoCurrencyDecimalToMinor(amountDecimal, currencyCode, `${label}Decimal`, allowZero);
    if (amountMinor !== undefined) {
      if (typeof amountMinor !== "number" || !Number.isSafeInteger(amountMinor) || amountMinor !== resolvedMinor) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `${label}Minor does not match exact ${label}Decimal for ${currencyCode}`,
        );
      }
    }
  } else {
    const minimum = allowZero ? 0 : 1;
    if (typeof amountMinor !== "number" || !Number.isSafeInteger(amountMinor) || amountMinor < minimum) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `${label}Minor must be an integer >= ${minimum} in ${currencyCode} minor units`,
      );
    }
    resolvedMinor = amountMinor;
  }
  return Object.freeze({
    amountMinor: resolvedMinor,
    amountDecimal: formatMinorToIsoDecimal(resolvedMinor, currencyCode),
  });
}

function asPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertAllowedKeys(obj: Record<string, unknown>, allowed: readonly string[], label: string): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected field '${key}' in ${label}`);
    }
  }
}

function requireIdentifier(value: unknown, label: string, maxLen = 120): string {
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > maxLen ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]*$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid identifier`);
  }
  return value;
}

function requireAccountCode(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    value.length < 2 ||
    value.length > 32 ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid account code (2..32 chars, no colons)`);
  }
  return value;
}

function requireEntityToken(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    value.length < 2 ||
    value.length > 32 ||
    !/^[A-Za-z0-9][A-Za-z0-9_-]*$/u.test(value)
  ) {
    throw new DomainError(
      "VALIDATION_FAILED",
      `${label} must be a valid legal-entity identifier (2..32 chars, alphanumeric/underscore/hyphen)`,
    );
  }
  return value;
}

function requirePrintableText(value: unknown, label: string, minLen = 2, maxLen = 400): string {
  if (
    typeof value !== "string" ||
    value.trim().length < minLen ||
    value.length > maxLen ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be ${minLen}..${maxLen} printable characters`);
  }
  return value.trim();
}

function requireExactUtc(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be an ISO-8601 UTC timestamp`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a valid calendar UTC timestamp`);
  }
  const iso = new Date(ms).toISOString();
  const expected = value.endsWith(".000Z") || /\.\d{3}Z$/u.test(value) ? iso : iso.replace(".000Z", "Z");
  if (expected !== value) {
    throw new DomainError("VALIDATION_FAILED", `${label} is not a canonical calendar UTC timestamp`);
  }
  return value;
}

function requirePeriod(value: unknown, label = "period"): string {
  if (typeof value !== "string" || !/^\d{4}-(?:0[1-9]|1[0-2])$/u.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be formatted as YYYY-MM`);
  }
  return value;
}

function requireSha256(value: unknown, label: string): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/u.test(value)) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a 64-character lowercase SHA-256 hex digest`);
  }
  return value;
}

function requireUniqueApprovers(
  value: unknown,
  executorActorId: string,
  minimumCount: number,
  label: string,
): readonly string[] {
  if (!Array.isArray(value) || value.length < minimumCount || value.length > 16) {
    throw new DomainError("VALIDATION_FAILED", `${label} requires at least ${minimumCount} distinct approvers`);
  }
  const normalized = value.map((item, idx) => requireIdentifier(item, `${label}[${idx}]`, 120));
  if (new Set(normalized).size !== normalized.length) {
    throw new DomainError("VALIDATION_FAILED", `${label} must not contain duplicate approvers`);
  }
  if (normalized.includes(executorActorId)) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `TWO_PERSON_CONTROL_VIOLATION: executor '${executorActorId}' must be independent from ${label}`,
    );
  }
  return Object.freeze([...normalized].sort());
}

export function ledgerAccountKey(legalEntityId: string, accountCode: string): string {
  return `b87.${legalEntityId}.${accountCode}`;
}

function chartDocId(legalEntityId: string, currencyCode: string): string {
  return `chart_${legalEntityId}_${currencyCode}`;
}

function periodDocId(legalEntityId: string, period: string): string {
  return `period_${legalEntityId}_${period}`;
}

function callbackDocId(legalEntityId: string, callbackId: string): string {
  return `cb_${b87Sha256(`${legalEntityId}\u0000${callbackId}`).slice(0, 44)}`;
}

function callbackTxLookupId(legalEntityId: string, providerTransactionId: string): string {
  return `cbtx_${b87Sha256(`${legalEntityId}\u0000${providerTransactionId}`).slice(0, 44)}`;
}

function sourceRefDocId(legalEntityId: string, sourceReference: string): string {
  return `src_${b87Sha256(`${legalEntityId}\u0000${sourceReference}`).slice(0, 44)}`;
}

function paymentAccumulatorDocId(legalEntityId: string, paymentReference: string): string {
  return `payacc_${b87Sha256(`${legalEntityId}\u0000${paymentReference}`).slice(0, 44)}`;
}

function summaryBalanceDocId(legalEntityId: string, currencyCode: string): string {
  return `balsum_${legalEntityId}_${currencyCode}`;
}

function periodBalanceDocId(legalEntityId: string, currencyCode: string, period: string): string {
  return `balper_${legalEntityId}_${currencyCode}_${period}`;
}

function lineageDocId(legalEntityId: string, keyKind: "order" | "source" | "payment", keyValue: string): string {
  return `lin_${keyKind}_${b87Sha256(`${legalEntityId}\u0000${keyValue}`).slice(0, 44)}`;
}

function subledgerSystemActor(tenantId: string, requestId: string): ActorContext {
  return {
    actorId: "b87-double-entry-subledger",
    tenantId,
    identityKind: "service_account",
    roles: ["service_account", "platform_admin"],
    permissions: [
      "record:create",
      "record:read",
      "record:update",
      "record:list",
      "ledger:post",
      "ledger:read",
      "audit:append",
      "audit:read",
    ],
    purpose: "finance_operations",
    requestId,
    stepUp: true,
  };
}

function assertFinancePurpose(actor: ActorContext): void {
  if (actor.purpose !== "finance_operations") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B87 subledger requires purpose 'finance_operations', received '${actor.purpose}'`,
    );
  }
}

function assertFreshStepUpWindow(actor: ActorContext, now: Date, operationLabel: string): void {
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires step-up authentication`);
  }
  const nowMs = now.getTime();
  if (actor.stepUpExpiresAt !== undefined) {
    const expMs = Date.parse(actor.stepUpExpiresAt);
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up authentication has expired`);
    }
    if (expMs - nowMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up TTL exceeds maximum short-lived window`);
    }
    if (actor.stepUpIssuedAt !== undefined) {
      const iatMs = Date.parse(actor.stepUpIssuedAt);
      if (!Number.isFinite(iatMs) || iatMs > nowMs + 5_000 || expMs <= iatMs || expMs - iatMs > MAX_STEP_UP_TTL_MS) {
        throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up window is invalid`);
      }
    }
  } else if (actor.stepUpIssuedAt !== undefined) {
    const iatMs = Date.parse(actor.stepUpIssuedAt);
    if (!Number.isFinite(iatMs) || iatMs > nowMs + 5_000 || nowMs - iatMs > MAX_STEP_UP_TTL_MS) {
      throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} step-up authentication has expired`);
    }
  }
}

function assertHumanFinanceStepUp(
  actor: ActorContext,
  allowedRoles: readonly string[],
  now: Date,
  operationLabel: string,
): void {
  assertFinancePurpose(actor);
  if (
    actor.roles.includes("consumer") ||
    actor.roles.includes("service_account") ||
    actor.identityKind === "anonymous_guest" ||
    actor.identityKind === "service_account" ||
    !actor.roles.some((role) => allowedRoles.includes(role))
  ) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires an authorized human finance role (${allowedRoles.join(", ")})`,
    );
  }
  if (!hasPermission(actor, "ledger:post")) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires explicit ledger:post permission`);
  }
  assertFreshStepUpWindow(actor, now, operationLabel);
}

function assertFinancePosterOrService(actor: ActorContext, now: Date, operationLabel: string): void {
  assertFinancePurpose(actor);
  if (actor.roles.includes("consumer") || actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Consumers cannot invoke ${operationLabel}`);
  }
  if (!hasPermission(actor, "ledger:post")) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires explicit ledger:post permission`);
  }
  const isTrustedService = actor.roles.includes("service_account");
  if (isTrustedService) return;
  if (!actor.roles.some((r) => r === "finance_operator" || r === "platform_admin")) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires a step-up finance_operator/platform_admin or ledger:post service_account`,
    );
  }
  assertFreshStepUpWindow(actor, now, operationLabel);
}

function assertFinanceReader(actor: ActorContext, operationLabel: string): void {
  assertFinancePurpose(actor);
  if (
    actor.roles.includes("consumer") ||
    actor.identityKind === "anonymous_guest" ||
    !actor.roles.some((r) =>
      ["finance_operator", "platform_admin", "auditor", "service_account"].includes(r),
    ) ||
    !hasPermission(actor, "ledger:read")
  ) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires finance role and ledger:read permission`);
  }
}

async function tryGetRecord(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
  id: string,
): Promise<RecordEnvelope | undefined> {
  try {
    return await runtime.getRecord(actor, collection, id);
  } catch (error) {
    if (error instanceof DomainError && error.code === "RESOURCE_NOT_FOUND") return undefined;
    throw error;
  }
}

function validateChartAccount(raw: unknown, idx: number): B87ChartAccount {
  const obj = asPlainObject(raw, `accounts[${idx}]`);
  assertAllowedKeys(obj, ["code", "name", "accountClass", "normalSide"], `accounts[${idx}]`);
  const code = requireAccountCode(obj.code, `accounts[${idx}].code`);
  const name = requirePrintableText(obj.name, `accounts[${idx}].name`, 2, 160);
  const accountClass = obj.accountClass;
  if (
    typeof accountClass !== "string" ||
    !["asset", "liability", "equity", "revenue", "expense"].includes(accountClass)
  ) {
    throw new DomainError("VALIDATION_FAILED", `accounts[${idx}].accountClass is invalid`);
  }
  const normalSide = obj.normalSide;
  if (normalSide !== "debit" && normalSide !== "credit") {
    throw new DomainError("VALIDATION_FAILED", `accounts[${idx}].normalSide must be debit or credit`);
  }
  return Object.freeze({
    code,
    name,
    accountClass: accountClass as B87AccountClass,
    normalSide,
  });
}

function validatePostingRule(
  raw: unknown,
  idx: number,
  knownAccountCodes: ReadonlySet<string>,
): B87PostingRule {
  const obj = asPlainObject(raw, `postingRules[${idx}]`);
  assertAllowedKeys(
    obj,
    ["eventKind", "version", "debitAccount", "creditAccount", "splitLegs", "effectiveFrom", "effectiveUntil"],
    `postingRules[${idx}]`,
  );
  const eventKind = obj.eventKind;
  if (typeof eventKind !== "string" || !(B87_POSTING_EVENT_KINDS as readonly string[]).includes(eventKind)) {
    throw new DomainError("VALIDATION_FAILED", `postingRules[${idx}].eventKind is unsupported`);
  }
  const version = requireIdentifier(obj.version, `postingRules[${idx}].version`, 64);
  const effectiveFrom = requireExactUtc(obj.effectiveFrom, `postingRules[${idx}].effectiveFrom`);
  const effectiveUntil =
    obj.effectiveUntil === null || obj.effectiveUntil === undefined
      ? null
      : requireExactUtc(obj.effectiveUntil, `postingRules[${idx}].effectiveUntil`);
  if (effectiveUntil !== null && Date.parse(effectiveUntil) < Date.parse(effectiveFrom)) {
    throw new DomainError("VALIDATION_FAILED", `postingRules[${idx}] effectiveUntil precedes effectiveFrom`);
  }

  if (obj.splitLegs !== undefined) {
    if (!Array.isArray(obj.splitLegs) || obj.splitLegs.length < 2 || obj.splitLegs.length > 32) {
      throw new DomainError("VALIDATION_FAILED", `postingRules[${idx}].splitLegs requires 2..32 legs`);
    }
    const usesBps = obj.splitLegs.some(
      (leg) => typeof leg === "object" && leg !== null && "shareBps" in (leg as Record<string, unknown>),
    );
    const usesComponent = obj.splitLegs.some(
      (leg) => typeof leg === "object" && leg !== null && "componentKey" in (leg as Record<string, unknown>),
    );
    if (usesBps === usesComponent) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `postingRules[${idx}].splitLegs must uniformly specify either shareBps or componentKey`,
      );
    }
    let debitBps = 0;
    let creditBps = 0;
    let hasDebit = false;
    let hasCredit = false;
    const legs: B87PostingRuleSplitLeg[] = obj.splitLegs.map((rawLeg, legIdx) => {
      const leg = asPlainObject(rawLeg, `postingRules[${idx}].splitLegs[${legIdx}]`);
      assertAllowedKeys(
        leg,
        ["accountCode", "direction", "shareBps", "componentKey"],
        `postingRules[${idx}].splitLegs[${legIdx}]`,
      );
      const accountCode = requireAccountCode(leg.accountCode, `splitLegs[${legIdx}].accountCode`);
      if (!knownAccountCodes.has(accountCode)) {
        throw new DomainError("VALIDATION_FAILED", `Unknown account '${accountCode}' in splitLegs[${legIdx}]`);
      }
      if (leg.direction !== "debit" && leg.direction !== "credit") {
        throw new DomainError("VALIDATION_FAILED", `splitLegs[${legIdx}].direction must be debit or credit`);
      }
      if (leg.direction === "debit") hasDebit = true;
      else hasCredit = true;
      if (usesBps) {
        if (
          typeof leg.shareBps !== "number" ||
          !Number.isSafeInteger(leg.shareBps) ||
          leg.shareBps < 1 ||
          leg.shareBps > 10_000
        ) {
          throw new DomainError("VALIDATION_FAILED", `splitLegs[${legIdx}].shareBps must be 1..10000`);
        }
        if (leg.direction === "debit") debitBps += leg.shareBps;
        else creditBps += leg.shareBps;
        return Object.freeze({ accountCode, direction: leg.direction, shareBps: leg.shareBps });
      }
      const componentKey = requireIdentifier(leg.componentKey, `splitLegs[${legIdx}].componentKey`, 64);
      return Object.freeze({ accountCode, direction: leg.direction, componentKey });
    });
    if (!hasDebit || !hasCredit) {
      throw new DomainError("VALIDATION_FAILED", `postingRules[${idx}].splitLegs requires both debit and credit legs`);
    }
    if (usesBps && (debitBps !== 10_000 || creditBps !== 10_000)) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `postingRules[${idx}].splitLegs shareBps must sum to 10000 on both debit and credit sides`,
      );
    }
    return Object.freeze({
      eventKind: eventKind as B87PostingEventKind,
      version,
      splitLegs: Object.freeze(legs),
      effectiveFrom,
      effectiveUntil,
    });
  }

  const debitAccount = requireAccountCode(obj.debitAccount, `postingRules[${idx}].debitAccount`);
  const creditAccount = requireAccountCode(obj.creditAccount, `postingRules[${idx}].creditAccount`);
  if (!knownAccountCodes.has(debitAccount) || !knownAccountCodes.has(creditAccount)) {
    throw new DomainError("VALIDATION_FAILED", `postingRules[${idx}] references an unconfigured account code`);
  }
  if (debitAccount === creditAccount) {
    throw new DomainError("VALIDATION_FAILED", `postingRules[${idx}] debitAccount and creditAccount must differ`);
  }
  return Object.freeze({
    eventKind: eventKind as B87PostingEventKind,
    version,
    debitAccount,
    creditAccount,
    effectiveFrom,
    effectiveUntil,
  });
}

export class B87DoubleEntrySubledgerService {
  private readonly clock: () => Date;

  constructor(
    private readonly runtime: LifeTimeMachineRuntimePort,
    clock?: () => Date,
  ) {
    this.clock = clock ?? (() => new Date());
  }

  /**
   * Tenant-wide operation-bound idempotency (`(tenantId, idempotencyKey)`):
   * - Same `Idempotency-Key` + same `operation` + same `requestPayload` -> exact replay across workers/operators.
   * - Same `Idempotency-Key` + different `operation` OR different `requestPayload` -> `409 IDEMPOTENCY_CONFLICT`.
   */
  private async runIdempotentAction<T>(
    sys: ActorContext,
    operation: string,
    idempotencyKey: string,
    requestPayload: unknown,
    execute: () => Promise<T>,
  ): Promise<T> {
    if (typeof idempotencyKey !== "string" || idempotencyKey.trim().length < 8 || idempotencyKey.length > 200) {
      throw new DomainError(
        "IDEMPOTENCY_CONFLICT",
        "Idempotency-Key (8..200 chars) is required for B87 ledger mutations",
      );
    }
    const cleanKey = idempotencyKey.trim();
    const actionId = `b87act_${b87Sha256(`${sys.tenantId}\u0000${cleanKey}`).slice(0, 44)}`;
    const fingerprint = b87Sha256({ operation, requestPayload });
    const claimNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    let ownsClaim = false;

    const existing = await tryGetRecord(this.runtime, sys, B87_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.fingerprint !== fingerprint || existing.data.operation !== operation) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different B87 operation or payload",
        );
      }
      if (existing.data.status === "completed") {
        return existing.data.result as unknown as T;
      }
      if (existing.data.status === "failed_rolled_back") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B87_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: existing.version,
            data: { operation, fingerprint, status: "in_flight", claimNonce },
            idempotencyKey: `reclaim:${actionId}:${claimNonce}`,
          });
          ownsClaim = true;
        } catch (error) {
          if (!(error instanceof DomainError && error.code === "VERSION_CONFLICT")) throw error;
        }
      }
    } else {
      try {
        await this.runtime.createRecord(sys, {
          collection: B87_ACTIONS_COLLECTION,
          id: actionId,
          processingPurpose: "finance_operations",
          ownerActorId: null,
          participantIds: [],
          data: { operation, fingerprint, status: "in_flight", claimNonce },
          idempotencyKey: `claim:${actionId}`,
        });
        ownsClaim = true;
      } catch (error) {
        if (
          !(error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code))
        ) {
          throw error;
        }
      }
    }

    if (!ownsClaim) {
      for (let poll = 0; poll < 40; poll += 1) {
        const current = await tryGetRecord(this.runtime, sys, B87_ACTIONS_COLLECTION, actionId);
        if (current !== undefined) {
          if (current.data.fingerprint !== fingerprint || current.data.operation !== operation) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency-Key was reused with a different B87 operation or payload",
            );
          }
          if (current.data.status === "completed") {
            return current.data.result as unknown as T;
          }
          if (current.data.status === "failed_rolled_back") {
            throw new DomainError("VERSION_CONFLICT", "Concurrent B87 mutation rolled back; retry request");
          }
        }
        await delay(15);
      }
      const finalEnv = await tryGetRecord(this.runtime, sys, B87_ACTIONS_COLLECTION, actionId);
      if (finalEnv?.data.status === "completed" && finalEnv.data.fingerprint === fingerprint) {
        return finalEnv.data.result as unknown as T;
      }
      throw new DomainError("VERSION_CONFLICT", "B87 subledger operation is in flight; retry shortly");
    }

    try {
      const result = await execute();
      const claimEnv = await tryGetRecord(this.runtime, sys, B87_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined) {
        await this.runtime.updateRecord(sys, {
          collection: B87_ACTIONS_COLLECTION,
          id: actionId,
          expectedVersion: claimEnv.version,
          data: {
            operation,
            fingerprint,
            status: "completed",
            result: JSON.parse(canonicalJson(result)) as JsonObject,
          },
          idempotencyKey: `done:${actionId}:${claimNonce}`,
        });
      }
      return result;
    } catch (error) {
      const claimEnv = await tryGetRecord(this.runtime, sys, B87_ACTIONS_COLLECTION, actionId);
      if (claimEnv !== undefined && claimEnv.data.status === "in_flight") {
        try {
          await this.runtime.updateRecord(sys, {
            collection: B87_ACTIONS_COLLECTION,
            id: actionId,
            expectedVersion: claimEnv.version,
            data: { operation, fingerprint, status: "failed_rolled_back", claimNonce },
            idempotencyKey: `rb:${actionId}:${claimNonce}`,
          });
        } catch {
          // Best-effort status rollback
        }
      }
      throw error;
    }
  }

  async configureChartAndRules(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B87ChartRecord> {
    const now = this.clock();
    assertHumanFinanceStepUp(actor, ["finance_operator", "platform_admin"], now, "B87 chart configuration");
    const obj = asPlainObject(rawInput, "chartConfiguration");
    assertAllowedKeys(
      obj,
      ["legalEntityId", "currency", "chartVersion", "accounts", "postingRules", "reason"],
      "chartConfiguration",
    );
    const legalEntityId = requireEntityToken(obj.legalEntityId, "legalEntityId");
    const currencyCode = typeof obj.currency === "string" ? obj.currency.toUpperCase() : "";
    const minorExponent = getIsoCurrencyExponent(currencyCode);
    const chartVersion = requireIdentifier(obj.chartVersion, "chartVersion", 64);
    const reason = requirePrintableText(obj.reason ?? "configure B87 chart and posting rules", "reason", 4, 400);

    if (!Array.isArray(obj.accounts) || obj.accounts.length < 2 || obj.accounts.length > 500) {
      throw new DomainError("VALIDATION_FAILED", "accounts must contain 2..500 unique account definitions");
    }
    const accounts = obj.accounts.map((item, idx) => validateChartAccount(item, idx));
    const codeSet = new Set(accounts.map((a) => a.code));
    if (codeSet.size !== accounts.length) {
      throw new DomainError("VALIDATION_FAILED", "accounts must have unique account codes");
    }

    if (!Array.isArray(obj.postingRules) || obj.postingRules.length < 1 || obj.postingRules.length > 500) {
      throw new DomainError("VALIDATION_FAILED", "postingRules must contain 1..500 versioned rules");
    }
    const postingRules = obj.postingRules.map((item, idx) => validatePostingRule(item, idx, codeSet));
    const ruleIds = new Set(postingRules.map((r) => `${r.eventKind}:${r.version}`));
    if (ruleIds.size !== postingRules.length) {
      throw new DomainError("VALIDATION_FAILED", "postingRules contains duplicate (eventKind, version) entries");
    }

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const canonicalReq = { legalEntityId, currency: currencyCode, chartVersion, accounts, postingRules, reason };
    return this.runIdempotentAction(sys, "b87.configureChartAndRules", idempotencyKey, canonicalReq, async () => {
      const id = chartDocId(legalEntityId, currencyCode);
      const existing = await tryGetRecord(this.runtime, sys, B87_CHARTS_COLLECTION, id);
      if (existing !== undefined) {
        const prev = existing.data as unknown as B87ChartRecord;
        const nextAccountMap = new Map(accounts.map((a) => [a.code, a]));
        for (const prevAcc of prev.accounts) {
          const nextAcc = nextAccountMap.get(prevAcc.code);
          if (nextAcc === undefined) {
            throw new DomainError(
              "LEDGER_IMMUTABLE",
              `Chart upgrades cannot delete historical account code '${prevAcc.code}'`,
            );
          }
          if (nextAcc.accountClass !== prevAcc.accountClass || nextAcc.normalSide !== prevAcc.normalSide) {
            throw new DomainError(
              "LEDGER_IMMUTABLE",
              `Chart upgrades cannot mutate accountClass or normalSide of existing account '${prevAcc.code}'`,
            );
          }
        }
        const nextRuleMap = new Map(
          postingRules.map((r) => [`${r.eventKind}:${r.version}`, canonicalJson(r)]),
        );
        for (const prevRule of prev.postingRules) {
          const ruleKey = `${prevRule.eventKind}:${prevRule.version}`;
          const nextJson = nextRuleMap.get(ruleKey);
          if (nextJson === undefined || nextJson !== canonicalJson(prevRule)) {
            throw new DomainError(
              "LEDGER_IMMUTABLE",
              `Chart upgrades cannot delete or mutate historical posting rule '${ruleKey}'`,
            );
          }
        }
      }
      const updatedAt = this.clock().toISOString();
      const record: B87ChartRecord = Object.freeze({
        tenantId: actor.tenantId,
        legalEntityId,
        currency: currencyCode,
        minorExponent,
        chartVersion,
        accounts: Object.freeze(accounts),
        postingRules: Object.freeze(postingRules),
        approvedByActorId: actor.actorId,
        updatedAt,
      });
      if (existing === undefined) {
        await this.runtime.createRecord(sys, {
          collection: B87_CHARTS_COLLECTION,
          id,
          processingPurpose: "finance_operations",
          ownerActorId: null,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b87-chart-create:${id}:${b87Sha256(canonicalReq).slice(0, 24)}`,
        });
      } else {
        await this.runtime.updateRecord(sys, {
          collection: B87_CHARTS_COLLECTION,
          id,
          expectedVersion: existing.version,
          data: record as unknown as JsonObject,
          idempotencyKey: `b87-chart-upd:${id}:${existing.version}:${b87Sha256(canonicalReq).slice(0, 24)}`,
        });
      }
      await this.runtime.appendAudit(sys, {
        action: "finance.b87.chart_configured",
        resourceType: "b87_chart",
        resourceId: id,
        details: {
          legalEntityId,
          currency: currencyCode,
          chartVersion,
          accountCount: accounts.length,
          ruleCount: postingRules.length,
          actorId: actor.actorId,
          reason,
        },
      });
      return record;
    });
  }

  async getChart(actor: ActorContext, legalEntityIdValue: string, currencyValue: string): Promise<B87ChartRecord> {
    assertFinanceReader(actor, "B87 getChart");
    const legalEntityId = requireEntityToken(legalEntityIdValue, "legalEntityId");
    const currencyCode = currencyValue.toUpperCase();
    getIsoCurrencyExponent(currencyCode);
    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B87_CHARTS_COLLECTION, chartDocId(legalEntityId, currencyCode));
    if (env === undefined) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `B87 chart for '${legalEntityId}:${currencyCode}' was not found`,
      );
    }
    return env.data as unknown as B87ChartRecord;
  }

  async ingestPaymentCallback(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B87SealedPaymentCallback> {
    assertFinancePosterOrService(actor, this.clock(), "B87 payment callback ingestion");
    const obj = asPlainObject(rawInput, "paymentCallback");
    assertAllowedKeys(
      obj,
      [
        "callbackId",
        "legalEntityId",
        "provider",
        "providerTransactionId",
        "orderId",
        "callbackKind",
        "parentPaymentReference",
        "currency",
        "amountMinor",
        "amountDecimal",
        "occurredAt",
        "rawPayloadSha256",
      ],
      "paymentCallback",
    );
    const callbackId = requireIdentifier(obj.callbackId, "callbackId", 120);
    const legalEntityId = requireEntityToken(obj.legalEntityId, "legalEntityId");
    const provider = requireIdentifier(obj.provider, "provider", 64);
    const providerTransactionId = requireIdentifier(obj.providerTransactionId, "providerTransactionId", 120);
    const orderId = requireIdentifier(obj.orderId, "orderId", 120);
    const callbackKindRaw = obj.callbackKind;
    if (callbackKindRaw !== "payment_succeeded" && callbackKindRaw !== "refund_settled") {
      throw new DomainError("VALIDATION_FAILED", "callbackKind must be payment_succeeded or refund_settled");
    }
    const callbackKind: B87CallbackKind = callbackKindRaw;
    const parentPaymentReference =
      obj.parentPaymentReference === undefined || obj.parentPaymentReference === null
        ? null
        : requireIdentifier(obj.parentPaymentReference, "parentPaymentReference", 120);
    if (callbackKind === "refund_settled" && parentPaymentReference === null) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "refund_settled callback requires parentPaymentReference",
      );
    }
    const currencyCode = typeof obj.currency === "string" ? obj.currency.toUpperCase() : "";
    const resolved = resolveMinorAndDecimal(obj.amountMinor, obj.amountDecimal, currencyCode, "amount");
    const occurredAt = requireExactUtc(obj.occurredAt, "occurredAt");
    const rawPayloadSha256 = requireSha256(obj.rawPayloadSha256, "rawPayloadSha256");

    const sealInput = {
      tenantId: actor.tenantId,
      callbackId,
      legalEntityId,
      provider,
      providerTransactionId,
      orderId,
      callbackKind,
      parentPaymentReference,
      currency: currencyCode,
      amountMinor: resolved.amountMinor,
      occurredAt,
      rawPayloadSha256,
    };
    const immutableSealSha256 = b87Sha256(sealInput);
    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);

    return this.runIdempotentAction(sys, "b87.ingestPaymentCallback", idempotencyKey, sealInput, async () => {
      const cbId = callbackDocId(legalEntityId, callbackId);
      const txId = callbackTxLookupId(legalEntityId, providerTransactionId);
      const existingCb = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, cbId);
      if (existingCb !== undefined && existingCb.data.recordState !== "aborted") {
        const prev = existingCb.data as unknown as B87SealedPaymentCallback;
        if (prev.immutableSealSha256 !== immutableSealSha256) {
          throw new DomainError(
            "LEDGER_IMMUTABLE",
            "RAW_CALLBACK_IMMUTABLE: raw payment callbacks cannot be modified or overwritten",
          );
        }
        return prev;
      }

      const recordedAt = this.clock().toISOString();
      const record: B87SealedPaymentCallback = Object.freeze({
        ...sealInput,
        amountDecimal: resolved.amountDecimal,
        immutableSealSha256,
        recordedByActorId: actor.actorId,
        recordedAt,
      });

      // Step 1: Claim cbtx_ uniqueness BEFORE mutating payment accumulator or cb_ (prevents B87-P2-02 ceiling leak & cb_ orphans)
      let claimedTxHere = false;
      const existingTx = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, txId);
      if (existingTx !== undefined) {
        if (existingTx.data.recordState === "aborted") {
          await this.runtime.updateRecord(sys, {
            collection: B87_CALLBACKS_COLLECTION,
            id: txId,
            expectedVersion: existingTx.version,
            data: { ...(record as unknown as JsonObject), recordState: "staging" },
            idempotencyKey: `b87-cbtx-reclaim:${txId}:${existingTx.version}`,
          });
          claimedTxHere = true;
        } else {
          const prev = existingTx.data as unknown as B87SealedPaymentCallback;
          if (prev.immutableSealSha256 !== immutableSealSha256) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              `providerTransactionId '${providerTransactionId}' was already recorded with a different callback payload`,
            );
          }
          if (existingTx.data.recordState !== "staging") {
            return prev;
          }
        }
      } else {
        try {
          await this.runtime.createRecord(sys, {
            collection: B87_CALLBACKS_COLLECTION,
            id: txId,
            processingPurpose: "finance_operations",
            ownerActorId: null,
            participantIds: [],
            data: { ...(record as unknown as JsonObject), recordState: "staging" },
            idempotencyKey: `b87-cbtx:${txId}`,
          });
          claimedTxHere = true;
        } catch (error) {
          if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
            const racedTx = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, txId);
            if (
              racedTx !== undefined &&
              racedTx.data.recordState !== "aborted" &&
              (racedTx.data as unknown as B87SealedPaymentCallback).immutableSealSha256 === immutableSealSha256
            ) {
              if (racedTx.data.recordState !== "staging") {
                return racedTx.data as unknown as B87SealedPaymentCallback;
              }
            } else {
              throw new DomainError(
                "IDEMPOTENCY_CONFLICT",
                `providerTransactionId '${providerTransactionId}' was concurrently claimed by another callback`,
              );
            }
          } else {
            throw error;
          }
        }
      }

      // Step 2: Reserve & validate payment/refund accumulator (deduplicated by providerTransactionId). On failure, abort cbtx_ lock!
      const targetPaymentRef = callbackKind === "payment_succeeded" ? providerTransactionId : parentPaymentReference!;
      try {
        await this.applyCallbackToPaymentAccumulator(sys, {
          legalEntityId,
          paymentReference: targetPaymentRef,
          currency: currencyCode,
          orderId,
          callbackId,
          providerTransactionId,
          callbackKind,
          amountMinor: resolved.amountMinor,
        });
      } catch (error) {
        if (claimedTxHere) {
          const curTx = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, txId);
          if (curTx !== undefined && curTx.data.recordState === "staging") {
            try {
              await this.runtime.updateRecord(sys, {
                collection: B87_CALLBACKS_COLLECTION,
                id: txId,
                expectedVersion: curTx.version,
                data: { ...curTx.data, recordState: "aborted" },
                idempotencyKey: `b87-cbtx-abort:${txId}:${curTx.version}`,
              });
            } catch {
              // Best-effort unlock
            }
          }
        }
        throw error;
      }

      // Step 3: Seal cbtx_ and cb_ documents + lineage index
      const stagedTx = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, txId);
      if (stagedTx !== undefined && stagedTx.data.recordState !== "sealed") {
        await this.runtime.updateRecord(sys, {
          collection: B87_CALLBACKS_COLLECTION,
          id: txId,
          expectedVersion: stagedTx.version,
          data: { ...(record as unknown as JsonObject), recordState: "sealed" },
          idempotencyKey: `b87-cbtx-seal:${txId}:${stagedTx.version}`,
        });
      }

      const lateCb = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, cbId);
      if (lateCb === undefined) {
        await this.runtime.createRecord(sys, {
          collection: B87_CALLBACKS_COLLECTION,
          id: cbId,
          processingPurpose: "finance_operations",
          ownerActorId: null,
          participantIds: [],
          data: { ...(record as unknown as JsonObject), recordState: "sealed" },
          idempotencyKey: `b87-cb:${cbId}`,
        });
      } else if (lateCb.data.recordState === "aborted") {
        await this.runtime.updateRecord(sys, {
          collection: B87_CALLBACKS_COLLECTION,
          id: cbId,
          expectedVersion: lateCb.version,
          data: { ...(record as unknown as JsonObject), recordState: "sealed" },
          idempotencyKey: `b87-cb-reclaim:${cbId}:${lateCb.version}`,
        });
      }

      await this.appendLineageIndex(sys, legalEntityId, "order", orderId, { callbackDocId: cbId });
      await this.appendLineageIndex(sys, legalEntityId, "source", providerTransactionId, { callbackDocId: cbId });
      await this.appendLineageIndex(sys, legalEntityId, "payment", targetPaymentRef, { callbackDocId: cbId });

      await this.runtime.appendAudit(sys, {
        action: "finance.b87.callback_sealed",
        resourceType: "b87_payment_callback",
        resourceId: callbackId,
        details: {
          legalEntityId,
          provider,
          providerTransactionId,
          orderId,
          callbackKind,
          currency: currencyCode,
          amountMinor: resolved.amountMinor,
          immutableSealSha256,
        },
      });
      return record;
    });
  }

  async rejectRawCallbackTamper(
    actor: ActorContext,
    callbackIdValue: string,
  ): Promise<never> {
    assertFinancePosterOrService(actor, this.clock(), "B87 raw callback mutation guard");
    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    await this.runtime.appendAudit(sys, {
      action: "finance.b87.callback_tamper_rejected",
      resourceType: "b87_payment_callback",
      resourceId: callbackIdValue.slice(0, 120) || "unknown",
      details: { actorId: actor.actorId, roles: [...actor.roles] },
    });
    throw new DomainError(
      "LEDGER_IMMUTABLE",
      "RAW_CALLBACK_IMMUTABLE: finance administrators and operators are strictly prohibited from modifying raw payment callbacks",
    );
  }

  async postBusinessEventJournal(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B87JournalIndexRecord> {
    assertFinancePosterOrService(actor, this.clock(), "B87 business-event journal posting");
    const obj = asPlainObject(rawInput, "businessEventJournal");
    assertAllowedKeys(
      obj,
      [
        "journalId",
        "legalEntityId",
        "currency",
        "eventKind",
        "ruleVersion",
        "amountMinor",
        "amountDecimal",
        "componentAmountsMinor",
        "componentAmountsDecimal",
        "sourceType",
        "sourceReference",
        "orderId",
        "paymentReference",
        "occurredAt",
        "description",
        "adjustmentPeriod",
        "softCloseApprovals",
      ],
      "businessEventJournal",
    );

    const journalId = requireIdentifier(obj.journalId, "journalId", 120);
    const legalEntityId = requireEntityToken(obj.legalEntityId, "legalEntityId");
    const currencyCode = typeof obj.currency === "string" ? obj.currency.toUpperCase() : "";
    getIsoCurrencyExponent(currencyCode);
    const eventKind = obj.eventKind;
    if (typeof eventKind !== "string" || !(B87_POSTING_EVENT_KINDS as readonly string[]).includes(eventKind)) {
      throw new DomainError("VALIDATION_FAILED", `Unsupported B87 business eventKind '${String(eventKind)}'`);
    }
    const typedEventKind = eventKind as B87PostingEventKind;
    const ruleVersion = requireIdentifier(obj.ruleVersion, "ruleVersion", 64);
    const sourceType = requireIdentifier(obj.sourceType ?? `b87_${typedEventKind}`, "sourceType", 64);
    const sourceReference = requireIdentifier(obj.sourceReference, "sourceReference", 120);
    const orderId = obj.orderId === undefined || obj.orderId === null ? null : requireIdentifier(obj.orderId, "orderId", 120);
    const paymentReference =
      obj.paymentReference === undefined || obj.paymentReference === null
        ? typedEventKind === "payment"
          ? sourceReference
          : null
        : requireIdentifier(obj.paymentReference, "paymentReference", 120);
    if (typedEventKind === "refund" && paymentReference === null) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "REFUND_BEFORE_PAYMENT_CALLBACK: refund posting requires a settled parent paymentReference",
      );
    }
    const occurredAt = requireExactUtc(obj.occurredAt, "occurredAt");
    const description = requirePrintableText(
      obj.description ?? `B87 ${typedEventKind} journal for ${sourceReference}`,
      "description",
      4,
      400,
    );
    const adjustmentPeriod =
      obj.adjustmentPeriod === undefined ? undefined : requirePeriod(obj.adjustmentPeriod, "adjustmentPeriod");
    const softCloseApprovals =
      obj.softCloseApprovals === undefined
        ? undefined
        : requireUniqueApprovers(obj.softCloseApprovals, actor.actorId, 2, "softCloseApprovals");

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const requestEnvelope = {
      journalId,
      legalEntityId,
      currency: currencyCode,
      eventKind: typedEventKind,
      ruleVersion,
      amountMinor: obj.amountMinor ?? null,
      amountDecimal: obj.amountDecimal ?? null,
      componentAmountsMinor: obj.componentAmountsMinor ?? null,
      componentAmountsDecimal: obj.componentAmountsDecimal ?? null,
      sourceType,
      sourceReference,
      orderId,
      paymentReference,
      occurredAt,
      description,
      adjustmentPeriod: adjustmentPeriod ?? null,
      softCloseApprovals: softCloseApprovals ?? null,
    };

    return this.runIdempotentAction(sys, "b87.postBusinessEventJournal", idempotencyKey, requestEnvelope, async () => {
      const chartEnv = await tryGetRecord(
        this.runtime,
        sys,
        B87_CHARTS_COLLECTION,
        chartDocId(legalEntityId, currencyCode),
      );
      if (chartEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Chart of accounts '${legalEntityId}:${currencyCode}' must be configured before posting`,
        );
      }
      const chart = chartEnv.data as unknown as B87ChartRecord;
      const rule = chart.postingRules.find(
        (candidate) =>
          candidate.eventKind === typedEventKind &&
          candidate.version === ruleVersion &&
          Date.parse(candidate.effectiveFrom) <= Date.parse(occurredAt) &&
          (candidate.effectiveUntil === null || Date.parse(candidate.effectiveUntil) >= Date.parse(occurredAt)),
      );
      if (rule === undefined) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `RULE_NOT_EFFECTIVE: no effective posting rule (${typedEventKind}:${ruleVersion}) at ${occurredAt}`,
        );
      }

      const { postingPeriod, sourcePeriod, adjustmentOfPeriod } = await this.resolvePostingPeriod(
        sys,
        actor,
        legalEntityId,
        occurredAt,
        adjustmentPeriod,
        softCloseApprovals,
      );

      const lineViews = this.buildLinesFromRule(
        legalEntityId,
        currencyCode,
        rule,
        obj.amountMinor,
        obj.amountDecimal,
        obj.componentAmountsMinor,
        obj.componentAmountsDecimal,
      );
      const { debitTotalMinor, creditTotalMinor } = assertBalancedJournalLines(lineViews, currencyCode);

      if (typedEventKind === "refund") {
        await this.assertRefundJournalEligible(
          sys,
          legalEntityId,
          currencyCode,
          paymentReference!,
          debitTotalMinor,
          orderId,
          journalId,
        );
      }

      return this.commitBalancedJournal(sys, {
        journalId,
        legalEntityId,
        currency: currencyCode,
        period: postingPeriod,
        sourcePeriod,
        adjustmentOfPeriod,
        occurredAt,
        eventKind: adjustmentOfPeriod === null ? typedEventKind : "adjustment",
        businessEventKind: typedEventKind,
        sourceType,
        sourceReference,
        orderId,
        paymentReference,
        ruleVersion,
        description,
        lineViews,
        debitTotalMinor,
        creditTotalMinor,
        postedByActorId: actor.actorId,
        reversalOfJournalId: null,
        reversedLedgerTransactionId: null,
      });
    });
  }

  async postExplicitBalancedJournal(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B87JournalIndexRecord> {
    assertHumanFinanceStepUp(
      actor,
      ["finance_operator", "platform_admin"],
      this.clock(),
      "B87 explicit balanced journal posting",
    );
    const obj = asPlainObject(rawInput, "explicitBalancedJournal");
    assertAllowedKeys(
      obj,
      [
        "journalId",
        "legalEntityId",
        "currency",
        "businessEventKind",
        "sourceType",
        "sourceReference",
        "orderId",
        "paymentReference",
        "occurredAt",
        "description",
        "lines",
        "adjustmentPeriod",
        "softCloseApprovals",
      ],
      "explicitBalancedJournal",
    );
    const journalId = requireIdentifier(obj.journalId, "journalId", 120);
    const legalEntityId = requireEntityToken(obj.legalEntityId, "legalEntityId");
    const currencyCode = typeof obj.currency === "string" ? obj.currency.toUpperCase() : "";
    getIsoCurrencyExponent(currencyCode);
    const businessEventKindRaw = obj.businessEventKind ?? "manual_balanced";
    if (
      businessEventKindRaw !== "manual_balanced" &&
      (typeof businessEventKindRaw !== "string" ||
        !(B87_POSTING_EVENT_KINDS as readonly string[]).includes(businessEventKindRaw))
    ) {
      throw new DomainError("VALIDATION_FAILED", "businessEventKind is unsupported");
    }
    const businessEventKind = businessEventKindRaw as B87PostingEventKind | "manual_balanced";
    const sourceType = requireIdentifier(obj.sourceType, "sourceType", 64);
    const sourceReference = requireIdentifier(obj.sourceReference, "sourceReference", 120);
    const orderId = obj.orderId === undefined || obj.orderId === null ? null : requireIdentifier(obj.orderId, "orderId", 120);
    const paymentReference =
      obj.paymentReference === undefined || obj.paymentReference === null
        ? businessEventKind === "payment"
          ? sourceReference
          : null
        : requireIdentifier(obj.paymentReference, "paymentReference", 120);
    if (businessEventKind === "refund" && paymentReference === null) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        "REFUND_BEFORE_PAYMENT_CALLBACK: explicit refund journal requires a settled parent paymentReference",
      );
    }
    const occurredAt = requireExactUtc(obj.occurredAt, "occurredAt");
    const description = requirePrintableText(obj.description, "description", 4, 400);
    const adjustmentPeriod =
      obj.adjustmentPeriod === undefined ? undefined : requirePeriod(obj.adjustmentPeriod, "adjustmentPeriod");
    const softCloseApprovals =
      obj.softCloseApprovals === undefined
        ? undefined
        : requireUniqueApprovers(obj.softCloseApprovals, actor.actorId, 2, "softCloseApprovals");

    if (!Array.isArray(obj.lines) || obj.lines.length < 2 || obj.lines.length > 500) {
      throw new DomainError("VALIDATION_FAILED", "lines must contain 2..500 journal lines");
    }
    const rawLines: readonly unknown[] = obj.lines;

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const requestEnvelope = {
      journalId,
      legalEntityId,
      currency: currencyCode,
      businessEventKind,
      sourceType,
      sourceReference,
      orderId,
      paymentReference,
      occurredAt,
      description,
      lines: rawLines,
      adjustmentPeriod: adjustmentPeriod ?? null,
      softCloseApprovals: softCloseApprovals ?? null,
    };

    return this.runIdempotentAction(sys, "b87.postExplicitBalancedJournal", idempotencyKey, requestEnvelope, async () => {
      const chartEnv = await tryGetRecord(
        this.runtime,
        sys,
        B87_CHARTS_COLLECTION,
        chartDocId(legalEntityId, currencyCode),
      );
      if (chartEnv === undefined) {
        throw new DomainError(
          "RESOURCE_NOT_FOUND",
          `Chart of accounts '${legalEntityId}:${currencyCode}' must be configured before posting`,
        );
      }
      const chart = chartEnv.data as unknown as B87ChartRecord;
      const accountSet = new Set(chart.accounts.map((a) => a.code));

      const lineViews: B87JournalLineView[] = rawLines.map((rawLine: unknown, idx: number) => {
        const line = asPlainObject(rawLine, `lines[${idx}]`);
        assertAllowedKeys(
          line,
          ["accountCode", "direction", "amountMinor", "amountDecimal", "currency", "memo"],
          `lines[${idx}]`,
        );
        const accountCode = requireAccountCode(line.accountCode, `lines[${idx}].accountCode`);
        if (!accountSet.has(accountCode)) {
          throw new DomainError("VALIDATION_FAILED", `Account '${accountCode}' is not in chart '${legalEntityId}:${currencyCode}'`);
        }
        if (line.direction !== "debit" && line.direction !== "credit") {
          throw new DomainError("VALIDATION_FAILED", `lines[${idx}].direction must be debit or credit`);
        }
        const lineCurrency = typeof line.currency === "string" ? line.currency.toUpperCase() : currencyCode;
        if (lineCurrency !== currencyCode) {
          throw new DomainError(
            "LEDGER_UNBALANCED",
            `CROSS_CURRENCY_PROHIBITED: journal currency is '${currencyCode}' but lines[${idx}] specified '${lineCurrency}'`,
          );
        }
        const resolved = resolveMinorAndDecimal(
          line.amountMinor,
          line.amountDecimal,
          currencyCode,
          `lines[${idx}].amount`,
        );
        const memo = line.memo === undefined ? undefined : requirePrintableText(line.memo, `lines[${idx}].memo`, 1, 240);
        return Object.freeze({
          accountCode,
          ledgerAccountKey: ledgerAccountKey(legalEntityId, accountCode),
          direction: line.direction,
          amountMinor: resolved.amountMinor,
          amountDecimal: resolved.amountDecimal,
          currency: currencyCode,
          ...(memo === undefined ? {} : { memo }),
        });
      });

      const { debitTotalMinor, creditTotalMinor } = assertBalancedJournalLines(lineViews, currencyCode);
      const { postingPeriod, sourcePeriod, adjustmentOfPeriod } = await this.resolvePostingPeriod(
        sys,
        actor,
        legalEntityId,
        occurredAt,
        adjustmentPeriod,
        softCloseApprovals,
      );

      if (businessEventKind === "refund" || (paymentReference !== null && sourceType.toLowerCase().includes("refund"))) {
        if (paymentReference === null) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "REFUND_BEFORE_PAYMENT_CALLBACK: explicit refund journal requires paymentReference",
          );
        }
        await this.assertRefundJournalEligible(
          sys,
          legalEntityId,
          currencyCode,
          paymentReference,
          debitTotalMinor,
          orderId,
          journalId,
        );
      }

      const effectiveBusinessKind =
        businessEventKind === "manual_balanced" && paymentReference !== null && sourceType.toLowerCase().includes("refund")
          ? "refund"
          : businessEventKind;

      return this.commitBalancedJournal(sys, {
        journalId,
        legalEntityId,
        currency: currencyCode,
        period: postingPeriod,
        sourcePeriod,
        adjustmentOfPeriod,
        occurredAt,
        eventKind: adjustmentOfPeriod === null ? effectiveBusinessKind : "adjustment",
        businessEventKind: effectiveBusinessKind,
        sourceType,
        sourceReference,
        orderId,
        paymentReference,
        ruleVersion: "manual-v1",
        description,
        lineViews,
        debitTotalMinor,
        creditTotalMinor,
        postedByActorId: actor.actorId,
        reversalOfJournalId: null,
        reversedLedgerTransactionId: null,
      });
    });
  }

  async reversePostedJournal(
    actor: ActorContext,
    originalJournalIdValue: string,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B87JournalIndexRecord> {
    assertHumanFinanceStepUp(actor, ["finance_operator", "platform_admin"], this.clock(), "B87 journal reversal");
    const originalJournalId = requireIdentifier(originalJournalIdValue, "originalJournalId", 120);
    const obj = asPlainObject(rawInput, "reverseJournal");
    assertAllowedKeys(
      obj,
      ["reversalJournalId", "reason", "ticketId", "occurredAt", "adjustmentPeriod", "softCloseApprovals"],
      "reverseJournal",
    );
    const reversalJournalId = requireIdentifier(obj.reversalJournalId, "reversalJournalId", 120);
    if (reversalJournalId === originalJournalId) {
      throw new DomainError("VALIDATION_FAILED", "reversalJournalId must be distinct from originalJournalId");
    }
    const reason = requirePrintableText(obj.reason, "reason", 6, 400);
    const ticketId = requireIdentifier(obj.ticketId, "ticketId", 120);
    const occurredAt = requireExactUtc(obj.occurredAt, "occurredAt");
    const adjustmentPeriod =
      obj.adjustmentPeriod === undefined ? undefined : requirePeriod(obj.adjustmentPeriod, "adjustmentPeriod");
    const softCloseApprovals =
      obj.softCloseApprovals === undefined
        ? undefined
        : requireUniqueApprovers(obj.softCloseApprovals, actor.actorId, 2, "softCloseApprovals");

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const requestEnvelope = {
      originalJournalId,
      reversalJournalId,
      reason,
      ticketId,
      occurredAt,
      adjustmentPeriod: adjustmentPeriod ?? null,
      softCloseApprovals: softCloseApprovals ?? null,
    };

    return this.runIdempotentAction(sys, "b87.reversePostedJournal", idempotencyKey, requestEnvelope, async () => {
      const origEnv = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, originalJournalId);
      if (origEnv === undefined || (origEnv.data as unknown as B87JournalIndexRecord).status === "aborted") {
        throw new DomainError("RESOURCE_NOT_FOUND", `Journal '${originalJournalId}' was not found`);
      }
      const orig = origEnv.data as unknown as B87JournalIndexRecord;
      if (orig.status === "staging") {
        throw new DomainError("VERSION_CONFLICT", `Journal '${originalJournalId}' is still staging`);
      }
      if (orig.eventKind === "reversal") {
        throw new DomainError("LEDGER_IMMUTABLE", "Reversal entries cannot be reversed again; post a new entry");
      }
      if (Date.parse(occurredAt) < Date.parse(orig.occurredAt)) {
        throw new DomainError(
          "VALIDATION_FAILED",
          `Reversal occurredAt (${occurredAt}) cannot precede original journal occurredAt (${orig.occurredAt})`,
        );
      }
      if (orig.status === "reversed" || orig.reversedByJournalId !== null) {
        if (orig.reversedByJournalId === reversalJournalId) {
          const existingRevEnv = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, reversalJournalId);
          if (existingRevEnv !== undefined && (existingRevEnv.data as unknown as B87JournalIndexRecord).status === "posted") {
            return existingRevEnv.data as unknown as B87JournalIndexRecord;
          }
        } else {
          throw new DomainError("LEDGER_IMMUTABLE", `Journal '${originalJournalId}' has already been reversed`);
        }
      }

      // Pre-check reversalJournalId collision BEFORE locking orig.reversedByJournalId (prevents B87-P2-02 permanent wedge)
      const preExistingRev = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, reversalJournalId);
      if (preExistingRev !== undefined) {
        const prevRev = preExistingRev.data as unknown as B87JournalIndexRecord;
        if (prevRev.status !== "aborted" && prevRev.reversalOfJournalId !== originalJournalId) {
          throw new DomainError(
            "VERSION_CONFLICT",
            `Reversal journalId '${reversalJournalId}' already exists for another journal`,
          );
        }
      }

      // Pre-check payment reversal vs active refunds BEFORE locking orig.reversedByJournalId (B87-P2-01)
      if (orig.businessEventKind === "payment") {
        const paymentRef = orig.paymentReference ?? orig.sourceReference;
        const accEnv = await tryGetRecord(
          this.runtime,
          sys,
          B87_PAYMENT_ACCUMULATORS_COLLECTION,
          paymentAccumulatorDocId(orig.legalEntityId, paymentRef),
        );
        if (accEnv !== undefined) {
          const acc = accEnv.data as unknown as B87PaymentAccumulatorRecord;
          if (!acc.appliedJournalIds.includes(reversalJournalId)) {
            const remainingNetPayment = acc.postedPaymentMinor - (acc.reversedPaymentMinor + orig.debitTotalMinor);
            const activeNetRefund = acc.postedRefundMinor - acc.reversedRefundMinor;
            if (remainingNetPayment < activeNetRefund || remainingNetPayment < acc.callbackRefundedMinor) {
              throw new DomainError(
                "PROCESSING_RESTRICTED",
                `PAYMENT_HAS_ACTIVE_REFUNDS: cannot reverse payment '${paymentRef}' while active refunds (${activeNetRefund}) or settled refund callbacks (${acc.callbackRefundedMinor}) exceed remaining net payment (${remainingNetPayment})`,
              );
            }
          }
        }
      }

      const { postingPeriod, sourcePeriod, adjustmentOfPeriod } = await this.resolvePostingPeriod(
        sys,
        actor,
        orig.legalEntityId,
        occurredAt,
        adjustmentPeriod,
        softCloseApprovals,
      );

      // Lock original journal reversal pointer BEFORE committing core ledger contra-transaction (prevents B87-F04 split-brain)
      let lockedHere = false;
      if (orig.reversedByJournalId === null) {
        const lockedOrig: B87JournalIndexRecord = Object.freeze({
          ...orig,
          reversedByJournalId: reversalJournalId,
        });
        await this.runtime.updateRecord(sys, {
          collection: B87_JOURNALS_COLLECTION,
          id: originalJournalId,
          expectedVersion: origEnv.version,
          data: lockedOrig as unknown as JsonObject,
          idempotencyKey: `b87-lock-rev:${originalJournalId}:${reversalJournalId}:${origEnv.version}`,
        });
        lockedHere = true;
      }

      const invertedLines: B87JournalLineView[] = orig.lines.map((line) =>
        Object.freeze({
          ...line,
          direction: line.direction === "debit" ? ("credit" as const) : ("debit" as const),
          memo: `reversal:${originalJournalId}`,
        }),
      );
      const { debitTotalMinor, creditTotalMinor } = assertBalancedJournalLines(invertedLines, orig.currency);

      let reversalRecord: B87JournalIndexRecord;
      try {
        reversalRecord = await this.commitBalancedJournal(sys, {
          journalId: reversalJournalId,
          legalEntityId: orig.legalEntityId,
          currency: orig.currency,
          period: postingPeriod,
          sourcePeriod,
          adjustmentOfPeriod,
          occurredAt,
          eventKind: "reversal",
          businessEventKind: orig.businessEventKind,
          sourceType: "b87_reversal",
          sourceReference: `reversal:${originalJournalId}`,
          orderId: orig.orderId,
          paymentReference: orig.paymentReference,
          ruleVersion: orig.ruleVersion,
          description: `Reversal of ${originalJournalId} (${ticketId}): ${reason}`,
          lineViews: invertedLines,
          debitTotalMinor,
          creditTotalMinor,
          postedByActorId: actor.actorId,
          reversalOfJournalId: originalJournalId,
          reversedLedgerTransactionId: orig.ledgerTransactionId,
        });
      } catch (error) {
        if (lockedHere) {
          const revLedgerTxId = `b87tx_${b87Sha256(`${orig.legalEntityId}\u0000${reversalJournalId}`).slice(0, 36)}`;
          let coreCommitted = false;
          try {
            await this.runtime.getLedgerTransaction(sys, revLedgerTxId);
            coreCommitted = true;
          } catch (txErr) {
            if (!(txErr instanceof DomainError && txErr.code === "RESOURCE_NOT_FOUND")) {
              coreCommitted = true;
            }
          }
          if (!coreCommitted) {
            const curOrig = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, originalJournalId);
            if (curOrig !== undefined) {
              const curOrigData = curOrig.data as unknown as B87JournalIndexRecord;
              if (curOrigData.status === "posted" && curOrigData.reversedByJournalId === reversalJournalId) {
                try {
                  await this.runtime.updateRecord(sys, {
                    collection: B87_JOURNALS_COLLECTION,
                    id: originalJournalId,
                    expectedVersion: curOrig.version,
                    data: Object.freeze({ ...curOrigData, reversedByJournalId: null }) as unknown as JsonObject,
                    idempotencyKey: `b87-unlock-rev:${originalJournalId}:${curOrig.version}`,
                  });
                } catch {
                  // Best-effort unlock
                }
              }
            }
          }
        }
        throw error;
      }

      const refreshedOrig = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, originalJournalId);
      if (refreshedOrig !== undefined && (refreshedOrig.data as unknown as B87JournalIndexRecord).status !== "reversed") {
        const finalizedOriginal: B87JournalIndexRecord = Object.freeze({
          ...(refreshedOrig.data as unknown as B87JournalIndexRecord),
          status: "reversed",
          reversedByJournalId: reversalJournalId,
        });
        await this.runtime.updateRecord(sys, {
          collection: B87_JOURNALS_COLLECTION,
          id: originalJournalId,
          expectedVersion: refreshedOrig.version,
          data: finalizedOriginal as unknown as JsonObject,
          idempotencyKey: `b87-mark-rev:${originalJournalId}:${reversalJournalId}`,
        });
      }

      await this.runtime.appendAudit(sys, {
        action: "finance.b87.journal_reversed",
        resourceType: "b87_journal",
        resourceId: originalJournalId,
        details: {
          reversalJournalId,
          legalEntityId: orig.legalEntityId,
          ticketId,
          reason,
          actorId: actor.actorId,
        },
      });
      return reversalRecord;
    });
  }

  async rejectDirectJournalMutation(
    actor: ActorContext,
    journalIdValue: string,
    attemptedMethod: string,
  ): Promise<never> {
    assertHumanFinanceStepUp(
      actor,
      ["finance_operator", "platform_admin"],
      this.clock(),
      "B87 posted journal mutation guard",
    );
    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    await this.runtime.appendAudit(sys, {
      action: "finance.b87.immutable_mutation_rejected",
      resourceType: "b87_journal",
      resourceId: journalIdValue.slice(0, 120) || "unknown",
      details: { actorId: actor.actorId, attemptedMethod },
    });
    throw new DomainError(
      "LEDGER_IMMUTABLE",
      `JOURNAL_IMMUTABLE: posted journals cannot be modified or deleted (${attemptedMethod}); use contra-reversal or adjustment entries`,
    );
  }

  async getJournal(
    actor: ActorContext,
    journalIdValue: string,
  ): Promise<{ readonly journal: B87JournalIndexRecord; readonly coreLedgerTransaction: LedgerTransaction }> {
    assertFinanceReader(actor, "B87 getJournal");
    const journalId = requireIdentifier(journalIdValue, "journalId", 120);
    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const env = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, journalId);
    if (
      env === undefined ||
      (env.data as unknown as B87JournalIndexRecord).status === "staging" ||
      (env.data as unknown as B87JournalIndexRecord).status === "aborted"
    ) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Journal '${journalId}' was not found`);
    }
    const journal = env.data as unknown as B87JournalIndexRecord;
    const coreLedgerTransaction = await this.runtime.getLedgerTransaction(sys, journal.ledgerTransactionId);
    return Object.freeze({ journal, coreLedgerTransaction });
  }

  async setAccountingPeriodState(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B87PeriodRecord> {
    assertHumanFinanceStepUp(actor, ["finance_operator", "platform_admin"], this.clock(), "B87 period lock management");
    const obj = asPlainObject(rawInput, "periodStateUpdate");
    assertAllowedKeys(
      obj,
      ["legalEntityId", "period", "state", "approvals", "checklistDigest", "reason", "ticketId"],
      "periodStateUpdate",
    );
    const legalEntityId = requireEntityToken(obj.legalEntityId, "legalEntityId");
    const period = requirePeriod(obj.period);
    const state = obj.state;
    if (state !== "open" && state !== "soft_closed" && state !== "hard_closed") {
      throw new DomainError("VALIDATION_FAILED", "state must be open, soft_closed, or hard_closed");
    }
    const reason = requirePrintableText(obj.reason, "reason", 4, 400);
    const ticketId = obj.ticketId === undefined || obj.ticketId === null ? null : requireIdentifier(obj.ticketId, "ticketId", 120);
    const checklistDigest =
      obj.checklistDigest === undefined || obj.checklistDigest === null
        ? null
        : requireSha256(obj.checklistDigest, "checklistDigest");

    const approvals =
      state === "hard_closed"
        ? requireUniqueApprovers(obj.approvals, actor.actorId, 2, "approvals")
        : Array.isArray(obj.approvals) && obj.approvals.length > 0
          ? requireUniqueApprovers(obj.approvals, actor.actorId, 1, "approvals")
          : Object.freeze<string[]>([]);
    if (state === "hard_closed" && checklistDigest === null) {
      throw new DomainError("VALIDATION_FAILED", "hard_closed period state requires a 64-char checklistDigest");
    }

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const req = { legalEntityId, period, state, approvals, checklistDigest, reason, ticketId };
    return this.runIdempotentAction(sys, "b87.setAccountingPeriodState", idempotencyKey, req, async () => {
      const id = periodDocId(legalEntityId, period);
      const current = await tryGetRecord(this.runtime, sys, B87_PERIODS_COLLECTION, id);
      const currentState = current === undefined ? "open" : (current.data as unknown as B87PeriodRecord).state;
      if (currentState === "hard_closed" && state !== "hard_closed") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `PERIOD_HARD_CLOSED: period '${period}' is hard-closed; use the dedicated two-person reopen endpoint`,
        );
      }
      const updatedAt = this.clock().toISOString();
      const record: B87PeriodRecord = Object.freeze({
        tenantId: actor.tenantId,
        legalEntityId,
        period,
        state,
        approvals,
        checklistDigest,
        reason,
        ticketId,
        reopenedAt: current === undefined ? null : (current.data as unknown as B87PeriodRecord).reopenedAt,
        updatedByActorId: actor.actorId,
        updatedAt,
      });
      if (current === undefined) {
        await this.runtime.createRecord(sys, {
          collection: B87_PERIODS_COLLECTION,
          id,
          processingPurpose: "finance_operations",
          ownerActorId: null,
          participantIds: [],
          data: record as unknown as JsonObject,
          idempotencyKey: `b87-per-create:${id}:${b87Sha256(req).slice(0, 24)}`,
        });
      } else {
        await this.runtime.updateRecord(sys, {
          collection: B87_PERIODS_COLLECTION,
          id,
          expectedVersion: current.version,
          data: record as unknown as JsonObject,
          idempotencyKey: `b87-per-upd:${id}:${current.version}:${b87Sha256(req).slice(0, 24)}`,
        });
      }
      await this.runtime.appendAudit(sys, {
        action: `finance.b87.period_${state}`,
        resourceType: "b87_period",
        resourceId: `${legalEntityId}:${period}`,
        details: { from: currentState, to: state, approvals: [...approvals], checklistDigest, ticketId, reason },
      });
      return record;
    });
  }

  async reopenAccountingPeriod(
    actor: ActorContext,
    rawInput: unknown,
    idempotencyKey: string,
  ): Promise<B87PeriodRecord> {
    assertHumanFinanceStepUp(actor, ["platform_admin", "finance_operator"], this.clock(), "B87 hard-closed period reopen");
    const obj = asPlainObject(rawInput, "periodReopen");
    assertAllowedKeys(obj, ["legalEntityId", "period", "approvals", "reason", "ticketId"], "periodReopen");
    const legalEntityId = requireEntityToken(obj.legalEntityId, "legalEntityId");
    const period = requirePeriod(obj.period);
    const approvals = requireUniqueApprovers(obj.approvals, actor.actorId, 2, "approvals");
    const reason = requirePrintableText(obj.reason, "reason", 8, 400);
    const ticketId = requireIdentifier(obj.ticketId, "ticketId", 120);

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const req = { legalEntityId, period, approvals, reason, ticketId };
    return this.runIdempotentAction(sys, "b87.reopenAccountingPeriod", idempotencyKey, req, async () => {
      const id = periodDocId(legalEntityId, period);
      const current = await tryGetRecord(this.runtime, sys, B87_PERIODS_COLLECTION, id);
      if (current === undefined || (current.data as unknown as B87PeriodRecord).state !== "hard_closed") {
        throw new DomainError("PROCESSING_RESTRICTED", `Period '${legalEntityId}:${period}' is not hard_closed`);
      }
      const prev = current.data as unknown as B87PeriodRecord;
      const reopenedAt = this.clock().toISOString();
      const record: B87PeriodRecord = Object.freeze({
        ...prev,
        state: "soft_closed",
        approvals,
        reason,
        ticketId,
        reopenedAt,
        updatedByActorId: actor.actorId,
        updatedAt: reopenedAt,
      });
      await this.runtime.updateRecord(sys, {
        collection: B87_PERIODS_COLLECTION,
        id,
        expectedVersion: current.version,
        data: record as unknown as JsonObject,
        idempotencyKey: `b87-per-reopen:${id}:${current.version}`,
      });
      await this.runtime.appendAudit(sys, {
        action: "finance.b87.period_reopened",
        resourceType: "b87_period",
        resourceId: `${legalEntityId}:${period}`,
        details: { approvals: [...approvals], reason, ticketId, reopenedAt, actorId: actor.actorId },
      });
      return record;
    });
  }

  async getAccountBalanceReport(
    actor: ActorContext,
    query: {
      readonly legalEntityId: string;
      readonly currency: string;
      readonly accountCode: string;
      readonly throughPeriod?: string;
    },
  ): Promise<Readonly<Record<string, unknown>>> {
    assertFinanceReader(actor, "B87 account balance query");
    const legalEntityId = requireEntityToken(query.legalEntityId, "legalEntityId");
    const currencyCode = query.currency.toUpperCase();
    getIsoCurrencyExponent(currencyCode);
    const accountCode = requireAccountCode(query.accountCode, "accountCode");
    const throughPeriod =
      query.throughPeriod === undefined ? undefined : requirePeriod(query.throughPeriod, "throughPeriod");

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const chartEnv = await tryGetRecord(
      this.runtime,
      sys,
      B87_CHARTS_COLLECTION,
      chartDocId(legalEntityId, currencyCode),
    );
    if (chartEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Chart '${legalEntityId}:${currencyCode}' was not found`);
    }
    const chart = chartEnv.data as unknown as B87ChartRecord;
    const account = chart.accounts.find((a) => a.code === accountCode);
    if (account === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Account '${accountCode}' was not found in chart`);
    }

    const totals = await this.computeVerifiedBalances(sys, chart, legalEntityId, currencyCode, throughPeriod);
    const bal = totals.get(accountCode) ?? { debitMinor: 0, creditMinor: 0 };
    const debitMinor = bal.debitMinor;
    const creditMinor = bal.creditMinor;
    const netDebitMinusCreditMinor = debitMinor - creditMinor;
    const normalBalanceMinor =
      account.normalSide === "debit" ? netDebitMinusCreditMinor : creditMinor - debitMinor;
    return Object.freeze({
      tenantId: actor.tenantId,
      legalEntityId,
      currency: currencyCode,
      throughPeriod: throughPeriod ?? null,
      accountCode,
      accountName: account.name,
      accountClass: account.accountClass,
      normalSide: account.normalSide,
      debitMinor,
      creditMinor,
      debitDecimal: formatMinorToIsoDecimal(debitMinor, currencyCode),
      creditDecimal: formatMinorToIsoDecimal(creditMinor, currencyCode),
      netDebitMinusCreditMinor,
      normalBalanceMinor,
      normalBalanceDecimal: formatMinorToIsoDecimal(normalBalanceMinor, currencyCode),
    });
  }

  async getTrialBalanceReport(
    actor: ActorContext,
    query: {
      readonly legalEntityId: string;
      readonly currency: string;
      readonly throughPeriod?: string;
    },
  ): Promise<Readonly<Record<string, unknown>>> {
    assertFinanceReader(actor, "B87 trial balance query");
    const legalEntityId = requireEntityToken(query.legalEntityId, "legalEntityId");
    const currencyCode = query.currency.toUpperCase();
    getIsoCurrencyExponent(currencyCode);
    const throughPeriod =
      query.throughPeriod === undefined ? undefined : requirePeriod(query.throughPeriod, "throughPeriod");

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const chartEnv = await tryGetRecord(
      this.runtime,
      sys,
      B87_CHARTS_COLLECTION,
      chartDocId(legalEntityId, currencyCode),
    );
    if (chartEnv === undefined) {
      throw new DomainError("RESOURCE_NOT_FOUND", `Chart '${legalEntityId}:${currencyCode}' was not found`);
    }
    const chart = chartEnv.data as unknown as B87ChartRecord;
    const accountMap = new Map(chart.accounts.map((a) => [a.code, a]));

    const totals = await this.computeVerifiedBalances(sys, chart, legalEntityId, currencyCode, throughPeriod);

    let totalDebitMinor = 0;
    let totalCreditMinor = 0;
    const accounts = [...totals.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([code, bal]) => {
        const meta = accountMap.get(code);
        if (meta === undefined) {
          throw new DomainError(
            "LEDGER_UNBALANCED",
            `Unconfigured account '${code}' detected in B87 subledger trial balance`,
          );
        }
        totalDebitMinor += bal.debitMinor;
        totalCreditMinor += bal.creditMinor;
        const normalBalanceMinor =
          meta.normalSide === "debit" ? bal.debitMinor - bal.creditMinor : bal.creditMinor - bal.debitMinor;
        return Object.freeze({
          accountCode: code,
          accountName: meta.name,
          accountClass: meta.accountClass,
          normalSide: meta.normalSide,
          debitMinor: bal.debitMinor,
          creditMinor: bal.creditMinor,
          debitDecimal: formatMinorToIsoDecimal(bal.debitMinor, currencyCode),
          creditDecimal: formatMinorToIsoDecimal(bal.creditMinor, currencyCode),
          netDebitMinusCreditMinor: bal.debitMinor - bal.creditMinor,
          normalBalanceMinor,
          normalBalanceDecimal: formatMinorToIsoDecimal(normalBalanceMinor, currencyCode),
        });
      });

    if (totalDebitMinor !== totalCreditMinor) {
      throw new DomainError("LEDGER_UNBALANCED", "Trial balance control totals are out of balance");
    }

    return Object.freeze({
      tenantId: actor.tenantId,
      legalEntityId,
      currency: currencyCode,
      throughPeriod: throughPeriod ?? null,
      balanced: true,
      totalDebitMinor,
      totalCreditMinor,
      totalDebitDecimal: formatMinorToIsoDecimal(totalDebitMinor, currencyCode),
      totalCreditDecimal: formatMinorToIsoDecimal(totalCreditMinor, currencyCode),
      accounts: Object.freeze(accounts),
    });
  }

  async traceSourceLineage(
    actor: ActorContext,
    query: {
      readonly legalEntityId: string;
      readonly orderId?: string;
      readonly sourceReference?: string;
      readonly paymentReference?: string;
    },
  ): Promise<Readonly<Record<string, unknown>>> {
    assertFinanceReader(actor, "B87 transaction lineage query");
    const legalEntityId = requireEntityToken(query.legalEntityId, "legalEntityId");
    const orderId = query.orderId === undefined ? undefined : requireIdentifier(query.orderId, "orderId", 120);
    const sourceReference =
      query.sourceReference === undefined
        ? undefined
        : requireIdentifier(query.sourceReference, "sourceReference", 120);
    const paymentReference =
      query.paymentReference === undefined
        ? undefined
        : requireIdentifier(query.paymentReference, "paymentReference", 120);
    if (orderId === undefined && sourceReference === undefined && paymentReference === undefined) {
      throw new DomainError(
        "VALIDATION_FAILED",
        "Lineage trace requires at least one of orderId, sourceReference, or paymentReference",
      );
    }

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const lookupIds: string[] = [];
    if (orderId !== undefined) lookupIds.push(lineageDocId(legalEntityId, "order", orderId));
    if (sourceReference !== undefined) {
      lookupIds.push(lineageDocId(legalEntityId, "source", sourceReference));
      lookupIds.push(lineageDocId(legalEntityId, "source", `reversal:${sourceReference}`));
    }
    if (paymentReference !== undefined) lookupIds.push(lineageDocId(legalEntityId, "payment", paymentReference));

    const cbDocIds = new Set<string>();
    const journalIds = new Set<string>();
    for (const lid of lookupIds) {
      const env = await tryGetRecord(this.runtime, sys, B87_LINEAGE_INDEX_COLLECTION, lid);
      if (env === undefined) continue;
      const bucket = env.data as unknown as B87LineageBucket;
      for (const cid of bucket.callbackIds) cbDocIds.add(cid);
      for (const jid of bucket.journalIds) journalIds.add(jid);
    }

    const callbacks: B87SealedPaymentCallback[] = [];
    for (const cid of cbDocIds) {
      const env = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, cid);
      if (env === undefined || env.data.recordState === "aborted" || env.data.recordState === "staging") continue;
      const cb = env.data as unknown as B87SealedPaymentCallback;
      if (
        (orderId === undefined || cb.orderId === orderId) &&
        (sourceReference === undefined || cb.providerTransactionId === sourceReference) &&
        (paymentReference === undefined ||
          cb.providerTransactionId === paymentReference ||
          cb.parentPaymentReference === paymentReference)
      ) {
        callbacks.push(cb);
      }
    }
    callbacks.sort((a, b) => Date.parse(a.occurredAt) - Date.parse(b.occurredAt) || a.callbackId.localeCompare(b.callbackId));

    const journals: B87JournalIndexRecord[] = [];
    for (const jid of journalIds) {
      const env = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, jid);
      if (env === undefined) continue;
      const j = env.data as unknown as B87JournalIndexRecord;
      if (j.status === "staging" || j.status === "aborted") continue;
      if (
        (orderId === undefined || j.orderId === orderId) &&
        (sourceReference === undefined ||
          j.sourceReference === sourceReference ||
          j.sourceReference === `reversal:${sourceReference}`) &&
        (paymentReference === undefined || j.paymentReference === paymentReference)
      ) {
        journals.push(j);
      }
    }
    journals.sort((a, b) => Date.parse(a.occurredAt) - Date.parse(b.occurredAt) || a.journalId.localeCompare(b.journalId));

    return Object.freeze({
      tenantId: actor.tenantId,
      legalEntityId,
      decoupledFromMutableOrderFields: true,
      callbacks: Object.freeze(callbacks),
      journals: Object.freeze(journals),
      journalCount: journals.length,
    });
  }

  private async computeVerifiedBalances(
    sys: ActorContext,
    chart: B87ChartRecord,
    legalEntityId: string,
    currencyCode: string,
    throughPeriod: string | undefined,
  ): Promise<Map<string, { debitMinor: number; creditMinor: number }>> {
    const knownCodes = new Set(chart.accounts.map((a) => a.code));
    const sumEnv = await tryGetRecord(
      this.runtime,
      sys,
      B87_BALANCE_BUCKETS_COLLECTION,
      summaryBalanceDocId(legalEntityId, currencyCode),
    );
    const summary: B87EntityCurrencySummaryBucket | undefined =
      sumEnv === undefined ? undefined : (sumEnv.data as unknown as B87EntityCurrencySummaryBucket);

    // Always cross-check B87 governed summary bucket against core SQL ledger (`b87.<legalEntityId>.*`) to detect any bypass!
    const prefix = `b87.${legalEntityId}.`;
    const coreRows = (await this.runtime.getTrialBalance(sys)).filter(
      (r) => r.currency === currencyCode && r.accountCode.startsWith(prefix),
    );
    const coreMap = new Map<string, { debitMinor: number; creditMinor: number }>();
    for (const row of coreRows) {
      const code = row.accountCode.slice(prefix.length);
      if (!knownCodes.has(code)) {
        throw new DomainError(
          "LEDGER_UNBALANCED",
          `Unconfigured account '${code}' detected in core ledger namespace '${prefix}*'`,
        );
      }
      coreMap.set(code, { debitMinor: row.debitMinor, creditMinor: row.creditMinor });
    }
    const summaryAccounts = summary?.accounts ?? {};
    const allCodes = new Set([...coreMap.keys(), ...Object.keys(summaryAccounts)]);
    for (const code of allCodes) {
      const coreVal = coreMap.get(code) ?? { debitMinor: 0, creditMinor: 0 };
      const sumVal = summaryAccounts[code] ?? { debitMinor: 0, creditMinor: 0 };
      if (coreVal.debitMinor !== sumVal.debitMinor || coreVal.creditMinor !== sumVal.creditMinor) {
        throw new DomainError(
          "LEDGER_UNBALANCED",
          `B87 subledger parity check failed for '${legalEntityId}:${currencyCode}:${code}'`,
        );
      }
    }

    if (throughPeriod === undefined) {
      return coreMap;
    }

    const periodTotals = new Map<string, { debitMinor: number; creditMinor: number }>();
    const periods = (summary?.periods ?? []).filter((p) => p <= throughPeriod);
    for (const per of periods) {
      const perEnv = await tryGetRecord(
        this.runtime,
        sys,
        B87_BALANCE_BUCKETS_COLLECTION,
        periodBalanceDocId(legalEntityId, currencyCode, per),
      );
      if (perEnv === undefined) continue;
      const bucket = perEnv.data as unknown as B87PeriodBalanceBucket;
      for (const [code, bal] of Object.entries(bucket.accounts)) {
        if (!knownCodes.has(code)) {
          throw new DomainError("LEDGER_UNBALANCED", `Unconfigured account '${code}' in period bucket '${per}'`);
        }
        const cur = periodTotals.get(code) ?? { debitMinor: 0, creditMinor: 0 };
        periodTotals.set(code, {
          debitMinor: cur.debitMinor + bal.debitMinor,
          creditMinor: cur.creditMinor + bal.creditMinor,
        });
      }
    }
    return periodTotals;
  }

  private async resolvePostingPeriod(
    sys: ActorContext,
    actor: ActorContext,
    legalEntityId: string,
    occurredAt: string,
    adjustmentPeriod: string | undefined,
    softCloseApprovals: readonly string[] | undefined,
  ): Promise<{
    readonly postingPeriod: string;
    readonly sourcePeriod: string;
    readonly adjustmentOfPeriod: string | null;
  }> {
    const sourcePeriod = occurredAt.slice(0, 7);
    const periodEnv = await tryGetRecord(
      this.runtime,
      sys,
      B87_PERIODS_COLLECTION,
      periodDocId(legalEntityId, sourcePeriod),
    );
    const periodState: B87PeriodState =
      periodEnv === undefined ? "open" : (periodEnv.data as unknown as B87PeriodRecord).state;

    if (periodState === "hard_closed") {
      if (adjustmentPeriod === undefined) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `PERIOD_HARD_CLOSED: period '${sourcePeriod}' is hard-closed; late events require an explicit open adjustmentPeriod`,
        );
      }
      if (adjustmentPeriod <= sourcePeriod) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `PERIOD_HARD_CLOSED: adjustmentPeriod '${adjustmentPeriod}' must follow locked period '${sourcePeriod}'`,
        );
      }
      const adjEnv = await tryGetRecord(
        this.runtime,
        sys,
        B87_PERIODS_COLLECTION,
        periodDocId(legalEntityId, adjustmentPeriod),
      );
      const adjState: B87PeriodState =
        adjEnv === undefined ? "open" : (adjEnv.data as unknown as B87PeriodRecord).state;
      if (adjState !== "open") {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `PERIOD_LOCKED: adjustmentPeriod '${adjustmentPeriod}' must be open (currently '${adjState}')`,
        );
      }
      return { postingPeriod: adjustmentPeriod, sourcePeriod, adjustmentOfPeriod: sourcePeriod };
    }

    if (periodState === "soft_closed") {
      if (softCloseApprovals === undefined || softCloseApprovals.length < 2) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `PERIOD_SOFT_CLOSED: period '${sourcePeriod}' is soft-closed and requires two independent softCloseApprovals`,
        );
      }
      if (softCloseApprovals.includes(actor.actorId)) {
        throw new DomainError("AUTH_FORBIDDEN", "Executor must be independent from softCloseApprovals");
      }
    }

    return { postingPeriod: sourcePeriod, sourcePeriod, adjustmentOfPeriod: null };
  }

  private buildLinesFromRule(
    legalEntityId: string,
    currencyCode: string,
    rule: B87PostingRule,
    amountMinor: unknown,
    amountDecimal: unknown,
    componentAmountsMinorRaw: unknown,
    componentAmountsDecimalRaw: unknown,
  ): readonly B87JournalLineView[] {
    if (rule.splitLegs !== undefined && rule.splitLegs.length > 0) {
      const usesComponents = rule.splitLegs.some((leg) => leg.componentKey !== undefined);
      if (usesComponents) {
        if (amountMinor !== undefined && amountMinor !== null) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "Component split posting rule cannot mix top-level amountMinor with componentAmounts",
          );
        }
        if (amountDecimal !== undefined && amountDecimal !== null) {
          throw new DomainError(
            "VALIDATION_FAILED",
            "Component split posting rule cannot mix top-level amountDecimal with componentAmounts",
          );
        }
        const compMinor =
          componentAmountsMinorRaw === undefined || componentAmountsMinorRaw === null
            ? {}
            : asPlainObject(componentAmountsMinorRaw, "componentAmountsMinor");
        const compDecimal =
          componentAmountsDecimalRaw === undefined || componentAmountsDecimalRaw === null
            ? {}
            : asPlainObject(componentAmountsDecimalRaw, "componentAmountsDecimal");
        const declaredKeys = new Set(rule.splitLegs.map((leg) => leg.componentKey!));
        for (const providedKey of [...Object.keys(compMinor), ...Object.keys(compDecimal)]) {
          if (!declaredKeys.has(providedKey)) {
            throw new DomainError(
              "VALIDATION_FAILED",
              `Unknown component key '${providedKey}' for posting rule ${rule.eventKind}:${rule.version}`,
            );
          }
        }
        const lines: B87JournalLineView[] = [];
        for (const leg of rule.splitLegs) {
          const key = leg.componentKey!;
          const rawM = compMinor[key];
          const rawD = compDecimal[key];
          if (rawM === undefined && rawD === undefined) continue;
          const resolved = resolveMinorAndDecimal(rawM, rawD, currencyCode, `component.${key}`, true);
          if (resolved.amountMinor === 0) continue;
          lines.push(
            Object.freeze({
              accountCode: leg.accountCode,
              ledgerAccountKey: ledgerAccountKey(legalEntityId, leg.accountCode),
              direction: leg.direction,
              amountMinor: resolved.amountMinor,
              amountDecimal: resolved.amountDecimal,
              currency: currencyCode,
              memo: `component:${key}`,
            }),
          );
        }
        return Object.freeze(lines);
      }

      if (
        (componentAmountsMinorRaw !== undefined && componentAmountsMinorRaw !== null) ||
        (componentAmountsDecimalRaw !== undefined && componentAmountsDecimalRaw !== null)
      ) {
        throw new DomainError("VALIDATION_FAILED", "shareBps split rule does not accept componentAmounts");
      }
      const gross = resolveMinorAndDecimal(amountMinor, amountDecimal, currencyCode, "amount");
      const allocateSide = (direction: LedgerDirection): B87JournalLineView[] => {
        const sideLegs = rule.splitLegs!.filter((l) => l.direction === direction);
        let allocated = 0;
        return sideLegs.map((leg, idx) => {
          const legMinor =
            idx === sideLegs.length - 1
              ? gross.amountMinor - allocated
              : Math.floor((gross.amountMinor * (leg.shareBps ?? 0)) / 10_000);
          allocated += legMinor;
          if (legMinor < 1) {
            throw new DomainError("VALIDATION_FAILED", "Split posting rule produced a zero minor-unit allocation");
          }
          return Object.freeze({
            accountCode: leg.accountCode,
            ledgerAccountKey: ledgerAccountKey(legalEntityId, leg.accountCode),
            direction,
            amountMinor: legMinor,
            amountDecimal: formatMinorToIsoDecimal(legMinor, currencyCode),
            currency: currencyCode,
          });
        });
      };
      return Object.freeze([...allocateSide("debit"), ...allocateSide("credit")]);
    }

    if (
      (componentAmountsMinorRaw !== undefined && componentAmountsMinorRaw !== null) ||
      (componentAmountsDecimalRaw !== undefined && componentAmountsDecimalRaw !== null)
    ) {
      throw new DomainError("VALIDATION_FAILED", "Two-leg posting rule does not accept componentAmounts");
    }
    const resolved = resolveMinorAndDecimal(amountMinor, amountDecimal, currencyCode, "amount");
    return Object.freeze([
      Object.freeze({
        accountCode: rule.debitAccount!,
        ledgerAccountKey: ledgerAccountKey(legalEntityId, rule.debitAccount!),
        direction: "debit" as const,
        amountMinor: resolved.amountMinor,
        amountDecimal: resolved.amountDecimal,
        currency: currencyCode,
      }),
      Object.freeze({
        accountCode: rule.creditAccount!,
        ledgerAccountKey: ledgerAccountKey(legalEntityId, rule.creditAccount!),
        direction: "credit" as const,
        amountMinor: resolved.amountMinor,
        amountDecimal: resolved.amountDecimal,
        currency: currencyCode,
      }),
    ]);
  }

  private async applyCallbackToPaymentAccumulator(
    sys: ActorContext,
    input: {
      readonly legalEntityId: string;
      readonly paymentReference: string;
      readonly currency: string;
      readonly orderId: string;
      readonly callbackId: string;
      readonly providerTransactionId: string;
      readonly callbackKind: B87CallbackKind;
      readonly amountMinor: number;
    },
  ): Promise<void> {
    const accId = paymentAccumulatorDocId(input.legalEntityId, input.paymentReference);
    for (let attempt = 0; attempt < 15; attempt += 1) {
      const env = await tryGetRecord(this.runtime, sys, B87_PAYMENT_ACCUMULATORS_COLLECTION, accId);
      if (env === undefined) {
        if (input.callbackKind === "refund_settled") {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `REFUND_BEFORE_PAYMENT_CALLBACK: refund callback '${input.callbackId}' arrived before settled payment '${input.paymentReference}'`,
          );
        }
        const initial: B87PaymentAccumulatorRecord = Object.freeze({
          legalEntityId: input.legalEntityId,
          paymentReference: input.paymentReference,
          currency: input.currency,
          orderId: input.orderId,
          callbackSettledMinor: input.amountMinor,
          callbackRefundedMinor: 0,
          callbackRefundIds: [],
          postedPaymentMinor: 0,
          reversedPaymentMinor: 0,
          postedRefundMinor: 0,
          reversedRefundMinor: 0,
          appliedJournalIds: [],
        });
        try {
          await this.runtime.createRecord(sys, {
            collection: B87_PAYMENT_ACCUMULATORS_COLLECTION,
            id: accId,
            processingPurpose: "finance_operations",
            ownerActorId: null,
            participantIds: [],
            data: initial as unknown as JsonObject,
            idempotencyKey: `b87-payacc-init:${accId}:${input.callbackId}`,
          });
          return;
        } catch (error) {
          if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
            continue;
          }
          throw error;
        }
      }

      const cur = env.data as unknown as B87PaymentAccumulatorRecord;
      if (cur.currency !== input.currency) {
        throw new DomainError(
          "LEDGER_UNBALANCED",
          `CROSS_CURRENCY_PROHIBITED: callback currency '${input.currency}' differs from payment currency '${cur.currency}'`,
        );
      }
      if (cur.orderId !== null && cur.orderId !== input.orderId) {
        throw new DomainError(
          "VERSION_CONFLICT",
          `Callback orderId '${input.orderId}' conflicts with settled payment orderId '${cur.orderId}'`,
        );
      }

      if (input.callbackKind === "payment_succeeded") {
        const next: B87PaymentAccumulatorRecord = Object.freeze({
          ...cur,
          orderId: cur.orderId ?? input.orderId,
          callbackSettledMinor: Math.max(cur.callbackSettledMinor, input.amountMinor),
        });
        try {
          await this.runtime.updateRecord(sys, {
            collection: B87_PAYMENT_ACCUMULATORS_COLLECTION,
            id: accId,
            expectedVersion: env.version,
            data: next as unknown as JsonObject,
            idempotencyKey: `b87-payacc-cbpay:${accId}:${env.version}:${input.callbackId}`,
          });
          return;
        } catch (error) {
          if (error instanceof DomainError && error.code === "VERSION_CONFLICT") continue;
          throw error;
        }
      }

      if (
        cur.callbackRefundIds.includes(input.providerTransactionId) ||
        cur.callbackRefundIds.includes(input.callbackId)
      ) {
        return;
      }

      const netPostedPayment = cur.postedPaymentMinor - cur.reversedPaymentMinor;
      if (cur.reversedPaymentMinor > 0 && netPostedPayment < 1) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `REFUND_AFTER_PAYMENT_REVERSAL_BLOCKED: payment '${input.paymentReference}' was reversed and cannot accept refunds`,
        );
      }
      const ceilingMinor = cur.postedPaymentMinor > 0 ? netPostedPayment : cur.callbackSettledMinor;
      if (ceilingMinor < 1) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `REFUND_BEFORE_PAYMENT_CALLBACK: refund callback '${input.callbackId}' arrived before settled payment '${input.paymentReference}'`,
        );
      }
      const netPostedRefund = cur.postedRefundMinor - cur.reversedRefundMinor;
      if (
        cur.callbackRefundedMinor + input.amountMinor > ceilingMinor ||
        netPostedRefund + input.amountMinor > ceilingMinor
      ) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `OVER_REFUND_BLOCKED: cumulative refund callbacks (${cur.callbackRefundedMinor + input.amountMinor}) exceed settled payment (${ceilingMinor})`,
        );
      }

      const next: B87PaymentAccumulatorRecord = Object.freeze({
        ...cur,
        callbackRefundedMinor: cur.callbackRefundedMinor + input.amountMinor,
        callbackRefundIds: [...cur.callbackRefundIds, input.providerTransactionId],
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B87_PAYMENT_ACCUMULATORS_COLLECTION,
          id: accId,
          expectedVersion: env.version,
          data: next as unknown as JsonObject,
          idempotencyKey: `b87-payacc-cbref:${accId}:${env.version}:${input.callbackId}`,
        });
        return;
      } catch (error) {
        if (error instanceof DomainError && error.code === "VERSION_CONFLICT") continue;
        throw error;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "Payment accumulator contention exceeded retry bound");
  }

  private async assertRefundJournalEligible(
    sys: ActorContext,
    legalEntityId: string,
    currencyCode: string,
    paymentReference: string,
    refundMinor: number,
    orderId: string | null,
    journalId: string,
  ): Promise<void> {
    const accId = paymentAccumulatorDocId(legalEntityId, paymentReference);
    const env = await tryGetRecord(this.runtime, sys, B87_PAYMENT_ACCUMULATORS_COLLECTION, accId);
    if (env === undefined) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `REFUND_BEFORE_PAYMENT_CALLBACK: cannot post refund before settled payment journal for '${paymentReference}'`,
      );
    }
    const cur = env.data as unknown as B87PaymentAccumulatorRecord;
    if (cur.appliedJournalIds.includes(journalId)) return;
    if (cur.currency !== currencyCode) {
      throw new DomainError(
        "LEDGER_UNBALANCED",
        `CROSS_CURRENCY_PROHIBITED: refund currency '${currencyCode}' differs from posted payment '${cur.currency}'`,
      );
    }
    if (orderId !== null && cur.orderId !== null && orderId !== cur.orderId) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Refund orderId '${orderId}' conflicts with settled payment orderId '${cur.orderId}'`,
      );
    }
    const netPostedPayment = cur.postedPaymentMinor - cur.reversedPaymentMinor;
    if (netPostedPayment < 1) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        cur.reversedPaymentMinor > 0
          ? `REFUND_AFTER_PAYMENT_REVERSAL_BLOCKED: payment '${paymentReference}' was reversed`
          : `REFUND_BEFORE_POSTED_PAYMENT: payment journal for '${paymentReference}' has not been posted to ledger`,
      );
    }
    const netPostedRefund = cur.postedRefundMinor - cur.reversedRefundMinor;
    if (netPostedRefund + refundMinor > netPostedPayment) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `OVER_REFUND_BLOCKED: cumulative refunds (${netPostedRefund + refundMinor}) exceed net posted payment (${netPostedPayment})`,
      );
    }
  }

  private async applyJournalToPaymentAccumulator(
    sys: ActorContext,
    journal: B87JournalIndexRecord,
  ): Promise<void> {
    const paymentRef =
      journal.businessEventKind === "payment"
        ? journal.paymentReference ?? journal.sourceReference
        : journal.businessEventKind === "refund"
          ? journal.paymentReference
          : null;
    if (paymentRef === null) return;

    const accId = paymentAccumulatorDocId(journal.legalEntityId, paymentRef);
    const isReversal = journal.eventKind === "reversal";

    for (let attempt = 0; attempt < 15; attempt += 1) {
      const env = await tryGetRecord(this.runtime, sys, B87_PAYMENT_ACCUMULATORS_COLLECTION, accId);
      if (env === undefined) {
        if (journal.businessEventKind === "refund" || isReversal) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            `REFUND_BEFORE_PAYMENT_CALLBACK: missing payment accumulator for '${paymentRef}'`,
          );
        }
        const initial: B87PaymentAccumulatorRecord = Object.freeze({
          legalEntityId: journal.legalEntityId,
          paymentReference: paymentRef,
          currency: journal.currency,
          orderId: journal.orderId,
          callbackSettledMinor: 0,
          callbackRefundedMinor: 0,
          callbackRefundIds: [],
          postedPaymentMinor: journal.debitTotalMinor,
          reversedPaymentMinor: 0,
          postedRefundMinor: 0,
          reversedRefundMinor: 0,
          appliedJournalIds: [journal.journalId],
        });
        try {
          await this.runtime.createRecord(sys, {
            collection: B87_PAYMENT_ACCUMULATORS_COLLECTION,
            id: accId,
            processingPurpose: "finance_operations",
            ownerActorId: null,
            participantIds: [],
            data: initial as unknown as JsonObject,
            idempotencyKey: `b87-payacc-jinit:${accId}:${journal.journalId}`,
          });
          return;
        } catch (error) {
          if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
            continue;
          }
          throw error;
        }
      }

      const cur = env.data as unknown as B87PaymentAccumulatorRecord;
      if (cur.appliedJournalIds.includes(journal.journalId)) return;
      if (cur.currency !== journal.currency) {
        throw new DomainError("LEDGER_UNBALANCED", "Journal currency conflicts with payment accumulator currency");
      }
      if (journal.orderId !== null && cur.orderId !== null && journal.orderId !== cur.orderId) {
        throw new DomainError("VERSION_CONFLICT", "Journal orderId conflicts with payment accumulator orderId");
      }

      let postedPaymentMinor = cur.postedPaymentMinor;
      let reversedPaymentMinor = cur.reversedPaymentMinor;
      let postedRefundMinor = cur.postedRefundMinor;
      let reversedRefundMinor = cur.reversedRefundMinor;

      if (journal.businessEventKind === "payment") {
        if (isReversal) {
          const nextReversedPayment = reversedPaymentMinor + journal.debitTotalMinor;
          const remainingNetPayment = postedPaymentMinor - nextReversedPayment;
          const activeNetRefund = postedRefundMinor - reversedRefundMinor;
          if (remainingNetPayment < activeNetRefund || remainingNetPayment < cur.callbackRefundedMinor) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `PAYMENT_HAS_ACTIVE_REFUNDS: cannot reverse payment '${paymentRef}' while active refunds (${activeNetRefund}) or settled refund callbacks (${cur.callbackRefundedMinor}) exceed remaining net payment (${remainingNetPayment})`,
            );
          }
          reversedPaymentMinor = nextReversedPayment;
        } else {
          postedPaymentMinor += journal.debitTotalMinor;
        }
      } else if (journal.businessEventKind === "refund") {
        if (isReversal) {
          reversedRefundMinor += journal.debitTotalMinor;
        } else {
          const netPostedPayment = postedPaymentMinor - reversedPaymentMinor;
          const netPostedRefund = postedRefundMinor - reversedRefundMinor;
          if (netPostedPayment < 1 || netPostedRefund + journal.debitTotalMinor > netPostedPayment) {
            throw new DomainError(
              "PROCESSING_RESTRICTED",
              `OVER_REFUND_BLOCKED: refund '${journal.journalId}' exceeds net posted payment for '${paymentRef}'`,
            );
          }
          postedRefundMinor += journal.debitTotalMinor;
        }
      }

      const next: B87PaymentAccumulatorRecord = Object.freeze({
        ...cur,
        orderId: cur.orderId ?? journal.orderId,
        postedPaymentMinor,
        reversedPaymentMinor,
        postedRefundMinor,
        reversedRefundMinor,
        appliedJournalIds: [...cur.appliedJournalIds, journal.journalId],
      });
      try {
        await this.runtime.updateRecord(sys, {
          collection: B87_PAYMENT_ACCUMULATORS_COLLECTION,
          id: accId,
          expectedVersion: env.version,
          data: next as unknown as JsonObject,
          idempotencyKey: `b87-payacc-jupd:${accId}:${env.version}:${journal.journalId}`,
        });
        return;
      } catch (error) {
        if (error instanceof DomainError && error.code === "VERSION_CONFLICT") continue;
        throw error;
      }
    }
    throw new DomainError("VERSION_CONFLICT", "Payment accumulator update exceeded retry bound");
  }

  private async applyJournalToBalanceBuckets(
    sys: ActorContext,
    journal: B87JournalIndexRecord,
  ): Promise<void> {
    // O(1) per-journal idempotency marker (`balmark_<sha256(journalId)>`) avoids growing array payloads on 10,000+ entries!
    const markerId = journalBucketMarkerId(journal.journalId);
    let markerEnv = await tryGetRecord(this.runtime, sys, B87_BALANCE_BUCKETS_COLLECTION, markerId);
    if (markerEnv !== undefined && markerEnv.data.periodApplied === true && markerEnv.data.summaryApplied === true) {
      return;
    }
    if (markerEnv === undefined) {
      try {
        await this.runtime.createRecord(sys, {
          collection: B87_BALANCE_BUCKETS_COLLECTION,
          id: markerId,
          processingPurpose: "finance_operations",
          ownerActorId: null,
          participantIds: [],
          data: {
            journalId: journal.journalId,
            legalEntityId: journal.legalEntityId,
            currency: journal.currency,
            period: journal.period,
            periodApplied: false,
            summaryApplied: false,
          },
          idempotencyKey: `b87-balmark-init:${markerId}`,
        });
      } catch (error) {
        if (!(error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code))) {
          throw error;
        }
      }
      markerEnv = await tryGetRecord(this.runtime, sys, B87_BALANCE_BUCKETS_COLLECTION, markerId);
    }

    // 1. Update period-specific balance bucket
    if (markerEnv?.data.periodApplied !== true) {
      const perId = periodBalanceDocId(journal.legalEntityId, journal.currency, journal.period);
      for (let attempt = 0; attempt < 15; attempt += 1) {
        const env = await tryGetRecord(this.runtime, sys, B87_BALANCE_BUCKETS_COLLECTION, perId);
        if (env === undefined) {
          const accounts: Record<string, { debitMinor: number; creditMinor: number }> = {};
          for (const line of journal.lines) {
            const cur = accounts[line.accountCode] ?? { debitMinor: 0, creditMinor: 0 };
            accounts[line.accountCode] = {
              debitMinor: cur.debitMinor + (line.direction === "debit" ? line.amountMinor : 0),
              creditMinor: cur.creditMinor + (line.direction === "credit" ? line.amountMinor : 0),
            };
          }
          const bucket: B87PeriodBalanceBucket = Object.freeze({
            legalEntityId: journal.legalEntityId,
            currency: journal.currency,
            period: journal.period,
            lastJournalId: journal.journalId,
            appliedCount: 1,
            accounts,
          });
          try {
            await this.runtime.createRecord(sys, {
              collection: B87_BALANCE_BUCKETS_COLLECTION,
              id: perId,
              processingPurpose: "finance_operations",
              ownerActorId: null,
              participantIds: [],
              data: bucket as unknown as JsonObject,
              idempotencyKey: `b87-balper-init:${perId}:${journal.journalId}`,
            });
            break;
          } catch (error) {
            if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
              continue;
            }
            throw error;
          }
        } else {
          const curBucket = env.data as unknown as B87PeriodBalanceBucket;
          const accounts: Record<string, { debitMinor: number; creditMinor: number }> = { ...curBucket.accounts };
          for (const line of journal.lines) {
            const cur = accounts[line.accountCode] ?? { debitMinor: 0, creditMinor: 0 };
            accounts[line.accountCode] = {
              debitMinor: cur.debitMinor + (line.direction === "debit" ? line.amountMinor : 0),
              creditMinor: cur.creditMinor + (line.direction === "credit" ? line.amountMinor : 0),
            };
          }
          const next: B87PeriodBalanceBucket = Object.freeze({
            ...curBucket,
            lastJournalId: journal.journalId,
            appliedCount: curBucket.appliedCount + 1,
            accounts,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B87_BALANCE_BUCKETS_COLLECTION,
              id: perId,
              expectedVersion: env.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b87-balper-upd:${perId}:${env.version}:${journal.journalId}`,
            });
            break;
          } catch (error) {
            if (error instanceof DomainError && error.code === "VERSION_CONFLICT") continue;
            throw error;
          }
        }
      }
      markerEnv = await tryGetRecord(this.runtime, sys, B87_BALANCE_BUCKETS_COLLECTION, markerId);
      if (markerEnv !== undefined && markerEnv.data.periodApplied !== true) {
        await this.runtime.updateRecord(sys, {
          collection: B87_BALANCE_BUCKETS_COLLECTION,
          id: markerId,
          expectedVersion: markerEnv.version,
          data: { ...markerEnv.data, periodApplied: true },
          idempotencyKey: `b87-balmark-per:${markerId}:${markerEnv.version}`,
        });
        markerEnv = await tryGetRecord(this.runtime, sys, B87_BALANCE_BUCKETS_COLLECTION, markerId);
      }
    }

    // 2. Update entity+currency summary bucket
    if (markerEnv?.data.summaryApplied !== true) {
      const sumId = summaryBalanceDocId(journal.legalEntityId, journal.currency);
      let appliedSummary = false;
      for (let attempt = 0; attempt < 15; attempt += 1) {
        const env = await tryGetRecord(this.runtime, sys, B87_BALANCE_BUCKETS_COLLECTION, sumId);
        if (env === undefined) {
          const accounts: Record<string, { debitMinor: number; creditMinor: number }> = {};
          for (const line of journal.lines) {
            const cur = accounts[line.accountCode] ?? { debitMinor: 0, creditMinor: 0 };
            accounts[line.accountCode] = {
              debitMinor: cur.debitMinor + (line.direction === "debit" ? line.amountMinor : 0),
              creditMinor: cur.creditMinor + (line.direction === "credit" ? line.amountMinor : 0),
            };
          }
          const bucket: B87EntityCurrencySummaryBucket = Object.freeze({
            legalEntityId: journal.legalEntityId,
            currency: journal.currency,
            periods: [journal.period],
            lastJournalId: journal.journalId,
            appliedCount: 1,
            accounts,
          });
          try {
            await this.runtime.createRecord(sys, {
              collection: B87_BALANCE_BUCKETS_COLLECTION,
              id: sumId,
              processingPurpose: "finance_operations",
              ownerActorId: null,
              participantIds: [],
              data: bucket as unknown as JsonObject,
              idempotencyKey: `b87-balsum-init:${sumId}:${journal.journalId}`,
            });
            appliedSummary = true;
            break;
          } catch (error) {
            if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
              continue;
            }
            throw error;
          }
        } else {
          const curBucket = env.data as unknown as B87EntityCurrencySummaryBucket;
          const accounts: Record<string, { debitMinor: number; creditMinor: number }> = { ...curBucket.accounts };
          for (const line of journal.lines) {
            const cur = accounts[line.accountCode] ?? { debitMinor: 0, creditMinor: 0 };
            accounts[line.accountCode] = {
              debitMinor: cur.debitMinor + (line.direction === "debit" ? line.amountMinor : 0),
              creditMinor: cur.creditMinor + (line.direction === "credit" ? line.amountMinor : 0),
            };
          }
          const periods = curBucket.periods.includes(journal.period)
            ? curBucket.periods
            : [...curBucket.periods, journal.period].sort();
          const next: B87EntityCurrencySummaryBucket = Object.freeze({
            ...curBucket,
            periods,
            lastJournalId: journal.journalId,
            appliedCount: curBucket.appliedCount + 1,
            accounts,
          });
          try {
            await this.runtime.updateRecord(sys, {
              collection: B87_BALANCE_BUCKETS_COLLECTION,
              id: sumId,
              expectedVersion: env.version,
              data: next as unknown as JsonObject,
              idempotencyKey: `b87-balsum-upd:${sumId}:${env.version}:${journal.journalId}`,
            });
            appliedSummary = true;
            break;
          } catch (error) {
            if (error instanceof DomainError && error.code === "VERSION_CONFLICT") continue;
            throw error;
          }
        }
      }
      if (!appliedSummary) {
        throw new DomainError("VERSION_CONFLICT", "Balance summary contention exceeded retry bound");
      }
      markerEnv = await tryGetRecord(this.runtime, sys, B87_BALANCE_BUCKETS_COLLECTION, markerId);
      if (markerEnv !== undefined && markerEnv.data.summaryApplied !== true) {
        await this.runtime.updateRecord(sys, {
          collection: B87_BALANCE_BUCKETS_COLLECTION,
          id: markerId,
          expectedVersion: markerEnv.version,
          data: { ...markerEnv.data, periodApplied: true, summaryApplied: true },
          idempotencyKey: `b87-balmark-sum:${markerId}:${markerEnv.version}`,
        });
      }
    }
  }

  private async appendLineageIndex(
    sys: ActorContext,
    legalEntityId: string,
    keyKind: "order" | "source" | "payment",
    keyValue: string,
    addition: { readonly callbackDocId?: string; readonly journalId?: string },
  ): Promise<void> {
    const id = lineageDocId(legalEntityId, keyKind, keyValue);
    for (let attempt = 0; attempt < 15; attempt += 1) {
      const env = await tryGetRecord(this.runtime, sys, B87_LINEAGE_INDEX_COLLECTION, id);
      if (env === undefined) {
        const bucket: B87LineageBucket = Object.freeze({
          legalEntityId,
          keyKind,
          keyValue,
          callbackIds: addition.callbackDocId === undefined ? [] : [addition.callbackDocId],
          journalIds: addition.journalId === undefined ? [] : [addition.journalId],
        });
        try {
          await this.runtime.createRecord(sys, {
            collection: B87_LINEAGE_INDEX_COLLECTION,
            id,
            processingPurpose: "finance_operations",
            ownerActorId: null,
            participantIds: [],
            data: bucket as unknown as JsonObject,
            idempotencyKey: `b87-lin-init:${id}:${addition.callbackDocId ?? addition.journalId ?? "0"}`,
          });
          return;
        } catch (error) {
          if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
            continue;
          }
          throw error;
        }
      } else {
        const cur = env.data as unknown as B87LineageBucket;
        const hasCb = addition.callbackDocId === undefined || cur.callbackIds.includes(addition.callbackDocId);
        const hasJrnl = addition.journalId === undefined || cur.journalIds.includes(addition.journalId);
        if (hasCb && hasJrnl) return;
        const next: B87LineageBucket = Object.freeze({
          ...cur,
          callbackIds: hasCb ? cur.callbackIds : [...cur.callbackIds, addition.callbackDocId!],
          journalIds: hasJrnl ? cur.journalIds : [...cur.journalIds, addition.journalId!],
        });
        try {
          await this.runtime.updateRecord(sys, {
            collection: B87_LINEAGE_INDEX_COLLECTION,
            id,
            expectedVersion: env.version,
            data: next as unknown as JsonObject,
            idempotencyKey: `b87-lin-upd:${id}:${env.version}:${addition.callbackDocId ?? addition.journalId ?? "0"}`,
          });
          return;
        } catch (error) {
          if (error instanceof DomainError && error.code === "VERSION_CONFLICT") continue;
          throw error;
        }
      }
    }
  }

  /**
   * Pre-staged crash-recoverable journal commit (remediating B87-F04 & B87-F05):
   * 1. Claim `B87_SOURCE_REFS_COLLECTION` scoped strictly to `(legalEntityId, sourceReference)` BEFORE touching `postLedgerTransaction`.
   * 2. Stage `B87_JOURNALS_COLLECTION` in `"staging"` state BEFORE touching `postLedgerTransaction`.
   * 3. Update payment/refund accumulator BEFORE touching `postLedgerTransaction`.
   * 4. Execute `runtime.postLedgerTransaction` in isolated `b87.<legalEntityId>.*` namespace.
   * 5. Finalize period/summary balance buckets, lineage indexes, and flip journal `"staging" -> "posted"`.
   * If a crash or transient error occurs at steps 4-5, retrying with the same journal payload forward-recovers cleanly.
   */
  private async commitBalancedJournal(
    sys: ActorContext,
    input: {
      readonly journalId: string;
      readonly legalEntityId: string;
      readonly currency: string;
      readonly period: string;
      readonly sourcePeriod: string;
      readonly adjustmentOfPeriod: string | null;
      readonly occurredAt: string;
      readonly eventKind: B87JournalIndexRecord["eventKind"];
      readonly businessEventKind: B87JournalIndexRecord["businessEventKind"];
      readonly sourceType: string;
      readonly sourceReference: string;
      readonly orderId: string | null;
      readonly paymentReference: string | null;
      readonly ruleVersion: string;
      readonly description: string;
      readonly lineViews: readonly B87JournalLineView[];
      readonly debitTotalMinor: number;
      readonly creditTotalMinor: number;
      readonly postedByActorId: string;
      readonly reversalOfJournalId: string | null;
      readonly reversedLedgerTransactionId: string | null;
    },
  ): Promise<B87JournalIndexRecord> {
    const ledgerTxId = `b87tx_${b87Sha256(`${input.legalEntityId}\u0000${input.journalId}`).slice(0, 36)}`;
    const postedAt = this.clock().toISOString();
    const canonicalIdentityPayload = {
      journalId: input.journalId,
      ledgerTransactionId: ledgerTxId,
      tenantId: sys.tenantId,
      legalEntityId: input.legalEntityId,
      currency: input.currency,
      period: input.period,
      sourcePeriod: input.sourcePeriod,
      adjustmentOfPeriod: input.adjustmentOfPeriod,
      occurredAt: input.occurredAt,
      eventKind: input.eventKind,
      businessEventKind: input.businessEventKind,
      sourceType: input.sourceType,
      sourceReference: input.sourceReference,
      orderId: input.orderId,
      paymentReference: input.paymentReference,
      ruleVersion: input.ruleVersion,
      debitTotalMinor: input.debitTotalMinor,
      creditTotalMinor: input.creditTotalMinor,
      totalDecimal: formatMinorToIsoDecimal(input.debitTotalMinor, input.currency),
      lines: input.lineViews,
      reversalOfJournalId: input.reversalOfJournalId,
    };
    const journalSha256 = b87Sha256(canonicalIdentityPayload);

    // Step 0: Check journalId collision upfront BEFORE claiming sourceRef (prevents B87-P2-02 sourceReference poisoning!)
    const preJournalEnv = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, input.journalId);
    if (preJournalEnv !== undefined) {
      const prev = preJournalEnv.data as unknown as B87JournalIndexRecord;
      if (prev.status !== "aborted") {
        if (prev.journalSha256 !== journalSha256) {
          throw new DomainError("VERSION_CONFLICT", `Journal ID '${input.journalId}' already exists with different data`);
        }
        if (prev.status === "posted" || prev.status === "reversed") {
          return prev;
        }
      }
    }

    const stagedRecord: B87JournalIndexRecord = Object.freeze({
      ...canonicalIdentityPayload,
      reversedByJournalId: null,
      status: "staging",
      postedByActorId: input.postedByActorId,
      postedAt,
      journalSha256,
    });

    const srcRefId = sourceRefDocId(input.legalEntityId, input.sourceReference);
    let claimedSrcRefHere = false;
    let stagedJournalHere = false;

    try {
      // Step 1: Claim (legalEntityId, sourceReference) uniqueness across ALL sourceTypes/eventKinds (B87-F05)
      const existingRef = await tryGetRecord(this.runtime, sys, B87_SOURCE_REFS_COLLECTION, srcRefId);
      if (existingRef !== undefined) {
        if (existingRef.data.status === "aborted") {
          await this.runtime.updateRecord(sys, {
            collection: B87_SOURCE_REFS_COLLECTION,
            id: srcRefId,
            expectedVersion: existingRef.version,
            data: {
              journalId: input.journalId,
              journalSha256,
              ledgerTransactionId: ledgerTxId,
              legalEntityId: input.legalEntityId,
              sourceType: input.sourceType,
              sourceReference: input.sourceReference,
              status: "claimed",
            },
            idempotencyKey: `b87-srcref-reclaim:${srcRefId}:${existingRef.version}`,
          });
          claimedSrcRefHere = true;
        } else if (existingRef.data.journalId !== input.journalId || existingRef.data.journalSha256 !== journalSha256) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `DUPLICATE_SOURCE_REFERENCE: (${input.legalEntityId}, ${input.sourceReference}) has already been posted`,
          );
        }
      } else {
        try {
          await this.runtime.createRecord(sys, {
            collection: B87_SOURCE_REFS_COLLECTION,
            id: srcRefId,
            processingPurpose: "finance_operations",
            ownerActorId: null,
            participantIds: [],
            data: {
              journalId: input.journalId,
              journalSha256,
              ledgerTransactionId: ledgerTxId,
              legalEntityId: input.legalEntityId,
              sourceType: input.sourceType,
              sourceReference: input.sourceReference,
              status: "claimed",
            },
            idempotencyKey: `b87-srcref:${srcRefId}`,
          });
          claimedSrcRefHere = true;
        } catch (error) {
          if (error instanceof DomainError && ["VERSION_CONFLICT", "IDEMPOTENCY_CONFLICT"].includes(error.code)) {
            const racedRef = await tryGetRecord(this.runtime, sys, B87_SOURCE_REFS_COLLECTION, srcRefId);
            if (
              racedRef === undefined ||
              racedRef.data.status === "aborted" ||
              racedRef.data.journalSha256 !== journalSha256
            ) {
              throw new DomainError(
                "IDEMPOTENCY_CONFLICT",
                `DUPLICATE_SOURCE_REFERENCE: (${input.legalEntityId}, ${input.sourceReference}) has already been posted`,
              );
            }
          } else {
            throw error;
          }
        }
      }

      // Step 2: Stage journal index record BEFORE committing immutable core ledger lines (B87-F04)
      const journalEnv = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, input.journalId);
      if (journalEnv !== undefined) {
        const prev = journalEnv.data as unknown as B87JournalIndexRecord;
        if (prev.status === "aborted") {
          await this.runtime.updateRecord(sys, {
            collection: B87_JOURNALS_COLLECTION,
            id: input.journalId,
            expectedVersion: journalEnv.version,
            data: stagedRecord as unknown as JsonObject,
            idempotencyKey: `b87-jstage-reclaim:${input.journalId}:${journalEnv.version}`,
          });
          stagedJournalHere = true;
        } else {
          if (prev.journalSha256 !== journalSha256) {
            throw new DomainError("VERSION_CONFLICT", `Journal ID '${input.journalId}' already exists with different data`);
          }
          if (prev.status === "posted" || prev.status === "reversed") {
            return prev;
          }
        }
      } else {
        await this.runtime.createRecord(sys, {
          collection: B87_JOURNALS_COLLECTION,
          id: input.journalId,
          processingPurpose: "finance_operations",
          ownerActorId: null,
          participantIds: [],
          data: stagedRecord as unknown as JsonObject,
          idempotencyKey: `b87-jstage:${input.journalId}`,
        });
        stagedJournalHere = true;
      }

      // Step 3: Atomically reserve payment/refund accumulator BEFORE posting immutable core ledger lines
      await this.applyJournalToPaymentAccumulator(sys, stagedRecord);
    } catch (preLedgerError) {
      if (stagedJournalHere) {
        const curJ = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, input.journalId);
        if (curJ !== undefined && (curJ.data as unknown as B87JournalIndexRecord).status === "staging") {
          try {
            await this.runtime.updateRecord(sys, {
              collection: B87_JOURNALS_COLLECTION,
              id: input.journalId,
              expectedVersion: curJ.version,
              data: Object.freeze({ ...(curJ.data as unknown as B87JournalIndexRecord), status: "aborted" }) as unknown as JsonObject,
              idempotencyKey: `b87-jabort:${input.journalId}:${curJ.version}`,
            });
          } catch {
            // Best-effort abort cleanup
          }
        }
      }
      if (claimedSrcRefHere) {
        const curRef = await tryGetRecord(this.runtime, sys, B87_SOURCE_REFS_COLLECTION, srcRefId);
        if (curRef !== undefined && curRef.data.status === "claimed") {
          try {
            await this.runtime.updateRecord(sys, {
              collection: B87_SOURCE_REFS_COLLECTION,
              id: srcRefId,
              expectedVersion: curRef.version,
              data: { ...curRef.data, status: "aborted" },
              idempotencyKey: `b87-srcref-abort:${srcRefId}:${curRef.version}`,
            });
          } catch {
            // Best-effort abort cleanup
          }
        }
      }
      throw preLedgerError;
    }

    // Step 4: Post immutable transaction into isolated b87.<legalEntityId>.* core SQL ledger namespace
    const coreLines: LedgerLine[] = input.lineViews.map((l) => ({
      accountCode: l.ledgerAccountKey,
      direction: l.direction,
      amountMinor: l.amountMinor,
      currency: l.currency,
      ...(l.memo === undefined ? {} : { memo: l.memo }),
    }));

    const corePosted = await this.runtime.postLedgerTransaction(sys, {
      transactionId: ledgerTxId,
      sourceType: `b87.${input.legalEntityId}.${input.sourceType}`,
      sourceId: input.sourceReference,
      description: input.description,
      occurredAt: input.occurredAt,
      reversedTransactionId: input.reversedLedgerTransactionId,
      lines: coreLines,
      idempotencyKey: `b87-core-ledger:${ledgerTxId}`,
    });

    const curRefAfterLedger = await tryGetRecord(this.runtime, sys, B87_SOURCE_REFS_COLLECTION, srcRefId);
    if (curRefAfterLedger !== undefined && curRefAfterLedger.data.status !== "committed") {
      await this.runtime.updateRecord(sys, {
        collection: B87_SOURCE_REFS_COLLECTION,
        id: srcRefId,
        expectedVersion: curRefAfterLedger.version,
        data: { ...curRefAfterLedger.data, status: "committed" },
        idempotencyKey: `b87-srcref-commit:${srcRefId}:${curRefAfterLedger.version}`,
      });
    }

    const finalizedRecord: B87JournalIndexRecord = Object.freeze({
      ...stagedRecord,
      ledgerTransactionId: corePosted.value.id,
      status: "posted",
    });

    // Step 5: Update O(1) period/summary balance buckets + O(1) lineage buckets + flip staging -> posted
    await this.applyJournalToBalanceBuckets(sys, finalizedRecord);
    if (input.orderId !== null) {
      await this.appendLineageIndex(sys, input.legalEntityId, "order", input.orderId, { journalId: input.journalId });
    }
    await this.appendLineageIndex(sys, input.legalEntityId, "source", input.sourceReference, {
      journalId: input.journalId,
    });
    if (input.paymentReference !== null) {
      await this.appendLineageIndex(sys, input.legalEntityId, "payment", input.paymentReference, {
        journalId: input.journalId,
      });
    }

    const latestJournalEnv = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, input.journalId);
    if (latestJournalEnv !== undefined && (latestJournalEnv.data as unknown as B87JournalIndexRecord).status === "staging") {
      await this.runtime.updateRecord(sys, {
        collection: B87_JOURNALS_COLLECTION,
        id: input.journalId,
        expectedVersion: latestJournalEnv.version,
        data: finalizedRecord as unknown as JsonObject,
        idempotencyKey: `b87-jpost:${input.journalId}`,
      });
    }

    return finalizedRecord;
  }
}

function assertBalancedJournalLines(
  lines: readonly B87JournalLineView[],
  expectedCurrency: string,
): { readonly debitTotalMinor: number; readonly creditTotalMinor: number } {
  if (lines.length < 2) {
    throw new DomainError("LEDGER_UNBALANCED", "A balanced journal requires at least two lines");
  }
  let debitTotalMinor = 0;
  let creditTotalMinor = 0;
  for (const line of lines) {
    if (line.currency !== expectedCurrency) {
      throw new DomainError(
        "LEDGER_UNBALANCED",
        `CROSS_CURRENCY_PROHIBITED: journal line currency '${line.currency}' does not match '${expectedCurrency}'`,
      );
    }
    if (!Number.isSafeInteger(line.amountMinor) || line.amountMinor < 1) {
      throw new DomainError("VALIDATION_FAILED", "Journal line amountMinor must be a positive safe integer");
    }
    if (line.direction === "debit") debitTotalMinor += line.amountMinor;
    else creditTotalMinor += line.amountMinor;
  }
  if (debitTotalMinor < 1 || debitTotalMinor !== creditTotalMinor) {
    throw new DomainError(
      "LEDGER_UNBALANCED",
      `Journal debits (${debitTotalMinor}) and credits (${creditTotalMinor}) are not balanced for ${expectedCurrency}`,
    );
  }
  return { debitTotalMinor, creditTotalMinor };
}
