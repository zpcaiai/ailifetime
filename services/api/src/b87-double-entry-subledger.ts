import { createHash, randomUUID } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import {
  DomainError,
  canonicalJson,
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
  readonly status: "posted" | "reversed";
  readonly postedByActorId: string;
  readonly postedAt: string;
  readonly journalSha256: string;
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
    value.length > 40 ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid account code (no colons)`);
  }
  return value;
}

function requireEntityToken(value: unknown, label: string): string {
  if (
    typeof value !== "string" ||
    value.length < 2 ||
    value.length > 40 ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]*$/u.test(value)
  ) {
    throw new DomainError("VALIDATION_FAILED", `${label} must be a valid legal-entity identifier (no colons)`);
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
  return `${legalEntityId}.${accountCode}`;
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

function sourceRefDocId(legalEntityId: string, sourceType: string, sourceReference: string): string {
  return `src_${b87Sha256(`${legalEntityId}\u0000${sourceType}\u0000${sourceReference}`).slice(0, 44)}`;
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

function assertHumanFinanceStepUp(
  actor: ActorContext,
  allowedRoles: readonly string[],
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
  if (actor.stepUp !== true) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires step-up authentication`);
  }
}

function assertFinancePosterOrService(actor: ActorContext, operationLabel: string): void {
  assertFinancePurpose(actor);
  if (actor.roles.includes("consumer") || actor.identityKind === "anonymous_guest") {
    throw new DomainError("AUTH_FORBIDDEN", `Consumers cannot invoke ${operationLabel}`);
  }
  const isTrustedService = actor.roles.includes("service_account");
  const isStepUpHuman =
    actor.roles.some((r) => r === "finance_operator" || r === "platform_admin") && actor.stepUp === true;
  if (!isTrustedService && !isStepUpHuman) {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `${operationLabel} requires a step-up finance_operator/platform_admin or trusted finance service_account`,
    );
  }
}

function assertFinanceReader(actor: ActorContext, operationLabel: string): void {
  assertFinancePurpose(actor);
  if (
    actor.roles.includes("consumer") ||
    actor.identityKind === "anonymous_guest" ||
    !actor.roles.some((r) =>
      ["finance_operator", "platform_admin", "auditor", "service_account"].includes(r),
    )
  ) {
    throw new DomainError("AUTH_FORBIDDEN", `${operationLabel} requires finance read authorization`);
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

async function listAllCollectionRecords(
  runtime: LifeTimeMachineRuntimePort,
  actor: ActorContext,
  collection: string,
): Promise<readonly RecordEnvelope[]> {
  const out: RecordEnvelope[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 100; page += 1) {
    const batch = await runtime.listRecords(actor, {
      collection,
      limit: 200,
      ...(cursor === undefined ? {} : { cursor }),
    });
    out.push(...batch);
    if (batch.length < 200) return out;
    cursor = batch.at(-1)!.id;
  }
  throw new DomainError("DEPENDENCY_UNAVAILABLE", `B87 collection '${collection}' exceeded bounded pagination limit`);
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

  private async runIdempotentAction<T>(
    sys: ActorContext,
    scopeKey: string,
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
    const actionId = `b87act_${b87Sha256(`${sys.tenantId}\u0000${scopeKey}\u0000${cleanKey}`).slice(0, 44)}`;
    const fingerprint = b87Sha256(requestPayload);
    const claimNonce = randomUUID().replace(/-/gu, "").slice(0, 12);
    let ownsClaim = false;

    const existing = await tryGetRecord(this.runtime, sys, B87_ACTIONS_COLLECTION, actionId);
    if (existing !== undefined) {
      if (existing.data.fingerprint !== fingerprint) {
        throw new DomainError(
          "IDEMPOTENCY_CONFLICT",
          "Idempotency-Key was reused with a different B87 subledger payload",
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
            data: { fingerprint, status: "in_flight", claimNonce },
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
          data: { fingerprint, status: "in_flight", claimNonce },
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
          if (current.data.fingerprint !== fingerprint) {
            throw new DomainError(
              "IDEMPOTENCY_CONFLICT",
              "Idempotency-Key was reused with a different B87 subledger payload",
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
      if (finalEnv?.data.status === "completed") {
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
            data: { fingerprint, status: "failed_rolled_back", claimNonce },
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
    assertHumanFinanceStepUp(actor, ["finance_operator", "platform_admin"], "B87 chart configuration");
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
    return this.runIdempotentAction(sys, `chart:${actor.actorId}`, idempotencyKey, canonicalReq, async () => {
      const id = chartDocId(legalEntityId, currencyCode);
      const existing = await tryGetRecord(this.runtime, sys, B87_CHARTS_COLLECTION, id);
      if (existing !== undefined) {
        const prev = existing.data as unknown as B87ChartRecord;
        const prevCodes = new Set(prev.accounts.map((a) => a.code));
        for (const prevCode of prevCodes) {
          if (!codeSet.has(prevCode)) {
            throw new DomainError(
              "LEDGER_IMMUTABLE",
              `Chart upgrades cannot delete historical account code '${prevCode}'`,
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
    assertFinancePosterOrService(actor, "B87 payment callback ingestion");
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

    return this.runIdempotentAction(sys, `callback:${actor.actorId}`, idempotencyKey, sealInput, async () => {
      const cbId = callbackDocId(legalEntityId, callbackId);
      const txId = callbackTxLookupId(legalEntityId, providerTransactionId);
      const existingCb = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, cbId);
      if (existingCb !== undefined) {
        const prev = existingCb.data as unknown as B87SealedPaymentCallback;
        if (prev.immutableSealSha256 !== immutableSealSha256) {
          throw new DomainError(
            "LEDGER_IMMUTABLE",
            "RAW_CALLBACK_IMMUTABLE: raw payment callbacks cannot be modified or overwritten",
          );
        }
        return prev;
      }
      const existingTx = await tryGetRecord(this.runtime, sys, B87_CALLBACKS_COLLECTION, txId);
      if (existingTx !== undefined) {
        const prev = existingTx.data as unknown as B87SealedPaymentCallback;
        if (prev.immutableSealSha256 !== immutableSealSha256) {
          throw new DomainError(
            "IDEMPOTENCY_CONFLICT",
            `providerTransactionId '${providerTransactionId}' was already recorded with a different callback payload`,
          );
        }
        return prev;
      }

      if (callbackKind === "refund_settled") {
        await this.assertRefundBackedBySettledPayment(
          sys,
          legalEntityId,
          currencyCode,
          parentPaymentReference!,
          resolved.amountMinor,
          orderId,
          false,
        );
      }

      const recordedAt = this.clock().toISOString();
      const record: B87SealedPaymentCallback = Object.freeze({
        ...sealInput,
        amountDecimal: resolved.amountDecimal,
        immutableSealSha256,
        recordedByActorId: actor.actorId,
        recordedAt,
      });

      await this.runtime.createRecord(sys, {
        collection: B87_CALLBACKS_COLLECTION,
        id: cbId,
        processingPurpose: "finance_operations",
        ownerActorId: null,
        participantIds: [],
        data: record as unknown as JsonObject,
        idempotencyKey: `b87-cb:${cbId}`,
      });
      await this.runtime.createRecord(sys, {
        collection: B87_CALLBACKS_COLLECTION,
        id: txId,
        processingPurpose: "finance_operations",
        ownerActorId: null,
        participantIds: [],
        data: record as unknown as JsonObject,
        idempotencyKey: `b87-cbtx:${txId}`,
      });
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
    assertFinancePurpose(actor);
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
    assertFinancePosterOrService(actor, "B87 business-event journal posting");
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
    const ruleVersion = requireIdentifier(obj.ruleVersion, "ruleVersion", 64);
    const sourceType = requireIdentifier(obj.sourceType ?? `b87_${eventKind}`, "sourceType", 64);
    const sourceReference = requireIdentifier(obj.sourceReference, "sourceReference", 120);
    const orderId = obj.orderId === undefined || obj.orderId === null ? null : requireIdentifier(obj.orderId, "orderId", 120);
    const paymentReference =
      obj.paymentReference === undefined || obj.paymentReference === null
        ? eventKind === "payment"
          ? sourceReference
          : null
        : requireIdentifier(obj.paymentReference, "paymentReference", 120);
    const occurredAt = requireExactUtc(obj.occurredAt, "occurredAt");
    const description = requirePrintableText(
      obj.description ?? `B87 ${eventKind} journal for ${sourceReference}`,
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
      eventKind,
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

    return this.runIdempotentAction(sys, `postEvent:${actor.actorId}`, idempotencyKey, requestEnvelope, async () => {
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
          candidate.eventKind === eventKind &&
          candidate.version === ruleVersion &&
          Date.parse(candidate.effectiveFrom) <= Date.parse(occurredAt) &&
          (candidate.effectiveUntil === null || Date.parse(candidate.effectiveUntil) >= Date.parse(occurredAt)),
      );
      if (rule === undefined) {
        throw new DomainError(
          "PROCESSING_RESTRICTED",
          `RULE_NOT_EFFECTIVE: no effective posting rule (${eventKind}:${ruleVersion}) at ${occurredAt}`,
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

      if (eventKind === "refund") {
        if (paymentReference === null) {
          throw new DomainError(
            "PROCESSING_RESTRICTED",
            "REFUND_BEFORE_PAYMENT_CALLBACK: refund posting requires a settled parent paymentReference",
          );
        }
        await this.assertRefundBackedBySettledPayment(
          sys,
          legalEntityId,
          currencyCode,
          paymentReference,
          debitTotalMinor,
          orderId,
          true,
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
        eventKind: adjustmentOfPeriod === null ? (eventKind as B87PostingEventKind) : "adjustment",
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
    assertHumanFinanceStepUp(actor, ["finance_operator", "platform_admin"], "B87 explicit balanced journal posting");
    const obj = asPlainObject(rawInput, "explicitBalancedJournal");
    assertAllowedKeys(
      obj,
      [
        "journalId",
        "legalEntityId",
        "currency",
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
    const sourceType = requireIdentifier(obj.sourceType, "sourceType", 64);
    const sourceReference = requireIdentifier(obj.sourceReference, "sourceReference", 120);
    const orderId = obj.orderId === undefined || obj.orderId === null ? null : requireIdentifier(obj.orderId, "orderId", 120);
    const paymentReference =
      obj.paymentReference === undefined || obj.paymentReference === null
        ? null
        : requireIdentifier(obj.paymentReference, "paymentReference", 120);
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

    return this.runIdempotentAction(sys, `postExplicit:${actor.actorId}`, idempotencyKey, requestEnvelope, async () => {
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

      return this.commitBalancedJournal(sys, {
        journalId,
        legalEntityId,
        currency: currencyCode,
        period: postingPeriod,
        sourcePeriod,
        adjustmentOfPeriod,
        occurredAt,
        eventKind: adjustmentOfPeriod === null ? "manual_balanced" : "adjustment",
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
    assertHumanFinanceStepUp(actor, ["finance_operator", "platform_admin"], "B87 journal reversal");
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

    return this.runIdempotentAction(sys, `reverse:${actor.actorId}`, idempotencyKey, requestEnvelope, async () => {
      const origEnv = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, originalJournalId);
      if (origEnv === undefined) {
        throw new DomainError("RESOURCE_NOT_FOUND", `Journal '${originalJournalId}' was not found`);
      }
      const orig = origEnv.data as unknown as B87JournalIndexRecord;
      if (orig.status === "reversed" || orig.reversedByJournalId !== null) {
        throw new DomainError("LEDGER_IMMUTABLE", `Journal '${originalJournalId}' has already been reversed`);
      }
      if (orig.eventKind === "reversal") {
        throw new DomainError("LEDGER_IMMUTABLE", "Reversal entries cannot be reversed again; post a new entry");
      }

      const { postingPeriod, sourcePeriod, adjustmentOfPeriod } = await this.resolvePostingPeriod(
        sys,
        actor,
        orig.legalEntityId,
        occurredAt,
        adjustmentPeriod,
        softCloseApprovals,
      );

      const invertedLines: B87JournalLineView[] = orig.lines.map((line) =>
        Object.freeze({
          ...line,
          direction: line.direction === "debit" ? ("credit" as const) : ("debit" as const),
          memo: `reversal:${originalJournalId}`,
        }),
      );
      const { debitTotalMinor, creditTotalMinor } = assertBalancedJournalLines(invertedLines, orig.currency);

      const reversalRecord = await this.commitBalancedJournal(sys, {
        journalId: reversalJournalId,
        legalEntityId: orig.legalEntityId,
        currency: orig.currency,
        period: postingPeriod,
        sourcePeriod,
        adjustmentOfPeriod,
        occurredAt,
        eventKind: "reversal",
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

      const updatedOriginal: B87JournalIndexRecord = Object.freeze({
        ...orig,
        status: "reversed",
        reversedByJournalId: reversalJournalId,
      });
      await this.runtime.updateRecord(sys, {
        collection: B87_JOURNALS_COLLECTION,
        id: originalJournalId,
        expectedVersion: origEnv.version,
        data: updatedOriginal as unknown as JsonObject,
        idempotencyKey: `b87-mark-rev:${originalJournalId}:${reversalJournalId}`,
      });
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
    assertFinancePurpose(actor);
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
    if (env === undefined) {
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
    assertHumanFinanceStepUp(actor, ["finance_operator", "platform_admin"], "B87 period lock management");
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
    return this.runIdempotentAction(sys, `period:${actor.actorId}`, idempotencyKey, req, async () => {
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
    assertHumanFinanceStepUp(actor, ["platform_admin", "finance_operator"], "B87 hard-closed period reopen");
    const obj = asPlainObject(rawInput, "periodReopen");
    assertAllowedKeys(obj, ["legalEntityId", "period", "approvals", "reason", "ticketId"], "periodReopen");
    const legalEntityId = requireEntityToken(obj.legalEntityId, "legalEntityId");
    const period = requirePeriod(obj.period);
    const approvals = requireUniqueApprovers(obj.approvals, actor.actorId, 2, "approvals");
    const reason = requirePrintableText(obj.reason, "reason", 8, 400);
    const ticketId = requireIdentifier(obj.ticketId, "ticketId", 120);

    const sys = subledgerSystemActor(actor.tenantId, actor.requestId);
    const req = { legalEntityId, period, approvals, reason, ticketId };
    return this.runIdempotentAction(sys, `reopen:${actor.actorId}`, idempotencyKey, req, async () => {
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

    let debitMinor = 0;
    let creditMinor = 0;
    if (throughPeriod === undefined) {
      const coreBal = await this.runtime.getAccountBalance(
        sys,
        ledgerAccountKey(legalEntityId, accountCode),
        currencyCode,
      );
      debitMinor = coreBal.debitMinor;
      creditMinor = coreBal.creditMinor;
    } else {
      const journals = await listAllCollectionRecords(this.runtime, sys, B87_JOURNALS_COLLECTION);
      for (const env of journals) {
        const j = env.data as unknown as B87JournalIndexRecord;
        if (j.legalEntityId !== legalEntityId || j.currency !== currencyCode || j.period > throughPeriod) continue;
        for (const line of j.lines) {
          if (line.accountCode !== accountCode) continue;
          if (line.direction === "debit") debitMinor += line.amountMinor;
          else creditMinor += line.amountMinor;
        }
      }
    }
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

    const totals = new Map<string, { debitMinor: number; creditMinor: number }>();
    if (throughPeriod === undefined) {
      const prefix = `${legalEntityId}.`;
      const coreRows = await this.runtime.getTrialBalance(sys);
      for (const row of coreRows) {
        if (row.currency !== currencyCode || !row.accountCode.startsWith(prefix)) continue;
        const code = row.accountCode.slice(prefix.length);
        totals.set(code, { debitMinor: row.debitMinor, creditMinor: row.creditMinor });
      }
    } else {
      const journals = await listAllCollectionRecords(this.runtime, sys, B87_JOURNALS_COLLECTION);
      for (const env of journals) {
        const j = env.data as unknown as B87JournalIndexRecord;
        if (j.legalEntityId !== legalEntityId || j.currency !== currencyCode || j.period > throughPeriod) continue;
        for (const line of j.lines) {
          const cur = totals.get(line.accountCode) ?? { debitMinor: 0, creditMinor: 0 };
          if (line.direction === "debit") cur.debitMinor += line.amountMinor;
          else cur.creditMinor += line.amountMinor;
          totals.set(line.accountCode, cur);
        }
      }
    }

    let totalDebitMinor = 0;
    let totalCreditMinor = 0;
    const accounts = [...totals.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([code, bal]) => {
        totalDebitMinor += bal.debitMinor;
        totalCreditMinor += bal.creditMinor;
        const meta = accountMap.get(code);
        const normalSide = meta?.normalSide ?? "debit";
        const normalBalanceMinor =
          normalSide === "debit" ? bal.debitMinor - bal.creditMinor : bal.creditMinor - bal.debitMinor;
        return Object.freeze({
          accountCode: code,
          accountName: meta?.name ?? code,
          accountClass: meta?.accountClass ?? "asset",
          normalSide,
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
    const allCallbacks = await listAllCollectionRecords(this.runtime, sys, B87_CALLBACKS_COLLECTION);
    const seenCallbackIds = new Set<string>();
    const callbacks: B87SealedPaymentCallback[] = [];
    for (const env of allCallbacks) {
      if (!env.id.startsWith("cb_")) continue;
      const cb = env.data as unknown as B87SealedPaymentCallback;
      if (cb.legalEntityId !== legalEntityId || seenCallbackIds.has(cb.callbackId)) continue;
      if (
        (orderId !== undefined && cb.orderId === orderId) ||
        (sourceReference !== undefined && cb.providerTransactionId === sourceReference) ||
        (paymentReference !== undefined &&
          (cb.providerTransactionId === paymentReference || cb.parentPaymentReference === paymentReference))
      ) {
        seenCallbackIds.add(cb.callbackId);
        callbacks.push(cb);
      }
    }

    const allJournals = await listAllCollectionRecords(this.runtime, sys, B87_JOURNALS_COLLECTION);
    const journals: B87JournalIndexRecord[] = [];
    for (const env of allJournals) {
      const j = env.data as unknown as B87JournalIndexRecord;
      if (j.legalEntityId !== legalEntityId) continue;
      if (
        (orderId !== undefined && j.orderId === orderId) ||
        (sourceReference !== undefined &&
          (j.sourceReference === sourceReference || j.sourceReference === `reversal:${sourceReference}`)) ||
        (paymentReference !== undefined && j.paymentReference === paymentReference)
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
        const compMinor =
          componentAmountsMinorRaw === undefined || componentAmountsMinorRaw === null
            ? {}
            : asPlainObject(componentAmountsMinorRaw, "componentAmountsMinor");
        const compDecimal =
          componentAmountsDecimalRaw === undefined || componentAmountsDecimalRaw === null
            ? {}
            : asPlainObject(componentAmountsDecimalRaw, "componentAmountsDecimal");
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

  private async assertRefundBackedBySettledPayment(
    sys: ActorContext,
    legalEntityId: string,
    currencyCode: string,
    parentPaymentReference: string,
    refundMinor: number,
    orderId: string | null,
    countPostedRefundJournals: boolean,
  ): Promise<void> {
    let settledPaymentMinor = 0;
    let settledOrderId: string | null = null;

    const cbEnv = await tryGetRecord(
      this.runtime,
      sys,
      B87_CALLBACKS_COLLECTION,
      callbackTxLookupId(legalEntityId, parentPaymentReference),
    );
    if (cbEnv !== undefined) {
      const cb = cbEnv.data as unknown as B87SealedPaymentCallback;
      if (cb.callbackKind === "payment_succeeded") {
        if (cb.currency !== currencyCode) {
          throw new DomainError(
            "LEDGER_UNBALANCED",
            `CROSS_CURRENCY_PROHIBITED: refund currency '${currencyCode}' differs from payment '${cb.currency}'`,
          );
        }
        settledPaymentMinor = Math.max(settledPaymentMinor, cb.amountMinor);
        settledOrderId = cb.orderId;
      }
    }

    const journals = await listAllCollectionRecords(this.runtime, sys, B87_JOURNALS_COLLECTION);
    let cumulativeRefundedMinor = 0;
    for (const env of journals) {
      const j = env.data as unknown as B87JournalIndexRecord;
      if (j.legalEntityId !== legalEntityId || j.status !== "posted") continue;
      if (
        (j.eventKind === "payment" || (j.eventKind === "adjustment" && j.sourceReference === parentPaymentReference)) &&
        (j.sourceReference === parentPaymentReference || j.paymentReference === parentPaymentReference)
      ) {
        if (j.currency !== currencyCode) {
          throw new DomainError("LEDGER_UNBALANCED", "Refund currency differs from posted payment journal currency");
        }
        settledPaymentMinor = Math.max(settledPaymentMinor, j.debitTotalMinor);
        if (settledOrderId === null && j.orderId !== null) settledOrderId = j.orderId;
      } else if (
        countPostedRefundJournals &&
        j.paymentReference === parentPaymentReference &&
        j.sourceReference !== parentPaymentReference &&
        j.eventKind !== "reversal"
      ) {
        cumulativeRefundedMinor += j.debitTotalMinor;
      }
    }

    if (settledPaymentMinor < 1) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `REFUND_BEFORE_PAYMENT_CALLBACK: refund cannot be recorded or posted before settled payment '${parentPaymentReference}'`,
      );
    }
    if (orderId !== null && settledOrderId !== null && orderId !== settledOrderId) {
      throw new DomainError(
        "VERSION_CONFLICT",
        `Refund orderId '${orderId}' conflicts with settled payment orderId '${settledOrderId}'`,
      );
    }
    if (countPostedRefundJournals && cumulativeRefundedMinor + refundMinor > settledPaymentMinor) {
      throw new DomainError(
        "PROCESSING_RESTRICTED",
        `OVER_REFUND_BLOCKED: cumulative refunds (${cumulativeRefundedMinor + refundMinor}) exceed settled payment (${settledPaymentMinor})`,
      );
    }
  }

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
    const existingJournal = await tryGetRecord(this.runtime, sys, B87_JOURNALS_COLLECTION, input.journalId);
    if (existingJournal !== undefined) {
      throw new DomainError("VERSION_CONFLICT", `Journal ID '${input.journalId}' already exists`);
    }
    const srcRefId = sourceRefDocId(input.legalEntityId, input.sourceType, input.sourceReference);
    const existingRef = await tryGetRecord(this.runtime, sys, B87_SOURCE_REFS_COLLECTION, srcRefId);
    if (existingRef !== undefined) {
      throw new DomainError(
        "IDEMPOTENCY_CONFLICT",
        `DUPLICATE_SOURCE_REFERENCE: (${input.legalEntityId}, ${input.sourceType}, ${input.sourceReference}) has already been posted`,
      );
    }

    const coreLines: LedgerLine[] = input.lineViews.map((l) => ({
      accountCode: l.ledgerAccountKey,
      direction: l.direction,
      amountMinor: l.amountMinor,
      currency: l.currency,
      ...(l.memo === undefined ? {} : { memo: l.memo }),
    }));

    const ledgerTxId = `b87tx_${b87Sha256(`${input.legalEntityId}\u0000${input.journalId}`).slice(0, 36)}`;
    const corePosted = await this.runtime.postLedgerTransaction(sys, {
      transactionId: ledgerTxId,
      sourceType: `${input.legalEntityId}.${input.sourceType}`,
      sourceId: input.sourceReference,
      description: input.description,
      occurredAt: input.occurredAt,
      reversedTransactionId: input.reversedLedgerTransactionId,
      lines: coreLines,
      idempotencyKey: `b87-core-ledger:${ledgerTxId}`,
    });

    const postedAt = this.clock().toISOString();
    const unsignedRecord = {
      journalId: input.journalId,
      ledgerTransactionId: corePosted.value.id,
      tenantId: sys.tenantId,
      legalEntityId: input.legalEntityId,
      currency: input.currency,
      period: input.period,
      sourcePeriod: input.sourcePeriod,
      adjustmentOfPeriod: input.adjustmentOfPeriod,
      occurredAt: input.occurredAt,
      eventKind: input.eventKind,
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
      reversedByJournalId: null,
      status: "posted" as const,
      postedByActorId: input.postedByActorId,
      postedAt,
    };
    const record: B87JournalIndexRecord = Object.freeze({
      ...unsignedRecord,
      journalSha256: b87Sha256(unsignedRecord),
    });

    await this.runtime.createRecord(sys, {
      collection: B87_SOURCE_REFS_COLLECTION,
      id: srcRefId,
      processingPurpose: "finance_operations",
      ownerActorId: null,
      participantIds: [],
      data: {
        journalId: input.journalId,
        ledgerTransactionId: corePosted.value.id,
        legalEntityId: input.legalEntityId,
        sourceType: input.sourceType,
        sourceReference: input.sourceReference,
      },
      idempotencyKey: `b87-srcref:${srcRefId}`,
    });
    await this.runtime.createRecord(sys, {
      collection: B87_JOURNALS_COLLECTION,
      id: input.journalId,
      processingPurpose: "finance_operations",
      ownerActorId: null,
      participantIds: [],
      data: record as unknown as JsonObject,
      idempotencyKey: `b87-jidx:${input.journalId}`,
    });
    return record;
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
