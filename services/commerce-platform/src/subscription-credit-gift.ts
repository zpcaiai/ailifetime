import { randomUUID } from "node:crypto";
import { CommerceError, assertMoney, sha256, stableJson, strictUtc } from "./common.js";
import type { CommerceFinanceRepository, CommerceFinanceState } from "./repository.js";

export const PROHIBITED_GIFT_FEATURES = [
  "unconsented_face_transform",
  "minor_without_guardian",
  "biometric_scoring",
  "predictive_health_longevity",
  "safety_bypass",
  "regulated_underwriting_signal",
] as const;

export interface SubscriptionPlan {
  readonly id: string;
  readonly version: number;
  readonly periodDays: number;
  readonly trialDays: number;
  readonly graceDays: number;
  readonly autoRenew: boolean;
  readonly entitlementEffective: "immediate" | "next_period";
  readonly cancellationEffective: "immediate" | "period_end";
  readonly tierRank?: number;
  readonly priceMinor?: number;
  readonly currency?: string;
  readonly creditAllowance?: number;
  /** Anti-dark-pattern enforcement: must never exceed 1 or require support calls. */
  readonly cancellationStepsRequired?: number;
  readonly requireSupportCallToCancel?: boolean;
}

export type SubscriptionState =
  | "trial"
  | "active"
  | "grace"
  | "paused"
  | "cancel_at_period_end"
  | "cancelled";

export interface Subscription {
  readonly id: string;
  readonly accountId: string;
  readonly planId: string;
  readonly planVersion: number;
  readonly state: SubscriptionState;
  readonly periodStart: string;
  readonly periodEnd: string;
  readonly pendingPlanId?: string;
  readonly renewalNoticeAt: string;
  readonly priceChangeNoticeRequired: boolean;
  readonly revision?: number;
  readonly entitlementEffectiveAt?: string;
  readonly graceEndsAt?: string;
  readonly cancelledAt?: string;
  readonly lastChangeDirection?: "upgrade" | "downgrade" | "lateral";
}

export type CreditEntryKind =
  | "grant"
  | "reserve"
  | "consume"
  | "release"
  | "expire"
  | "gift"
  | "refund"
  | "clawback";

export interface CreditEntry {
  readonly id: string;
  readonly accountId: string;
  readonly kind: CreditEntryKind;
  readonly amount: number;
  readonly reservationId?: string;
  readonly sourceId: string;
  readonly expiresAt?: string;
  readonly expiryRuleDisclosed?: boolean;
  readonly statutoryNonForfeiture?: boolean;
  readonly occurredAt: string;
  readonly priorEntrySha256: string;
  readonly entrySha256: string;
}

export interface GiftDefinition {
  readonly id: string;
  readonly tenantId: string;
  readonly type: "denomination" | "sku";
  readonly amountMinor?: number;
  readonly sku?: string;
  readonly creditAmount?: number;
  readonly unlockedFeature?: string;
  readonly regions: readonly string[];
  readonly expiresAt: string;
  readonly maximumRedemptions: number;
  readonly recipientAccountId?: string;
  readonly allowMultiplePerAccount?: boolean;
  readonly termsVersion: string;
  readonly codeHash: string;
}

export interface StoredGiftRecord extends GiftDefinition {
  redemptions: number;
  redeemedByAccounts: string[];
}

export interface SubscriptionNotification {
  readonly accountId: string;
  readonly subscriptionId?: string;
  readonly type: "renewal" | "price_change" | "payment_failed" | "cancelled";
  readonly actionPath: string;
  readonly summary?: string;
  readonly occurredAt?: string;
}

export interface SubscriptionOutboxEvent {
  readonly id: string;
  readonly aggregateType: "subscription" | "credit_ledger" | "gift_code" | "family_credits";
  readonly aggregateId: string;
  readonly type: string;
  readonly occurredAt: string;
  readonly payload: Readonly<Record<string, unknown>>;
}

export interface FamilyMemberAllowance {
  readonly holderAccountId: string;
  readonly memberAccountId: string;
  readonly limit: number;
  readonly used: number;
  readonly updatedAt: string;
}

export interface SubscriptionCreditGiftDurableState {
  readonly schemaVersion: 1;
  readonly plans: readonly SubscriptionPlan[];
  readonly subscriptions: readonly Subscription[];
  readonly creditsByAccount: Readonly<Record<string, readonly CreditEntry[]>>;
  readonly creditRequestHashes: Readonly<Record<string, string>>;
  readonly gifts: readonly StoredGiftRecord[];
  readonly giftRedemptions: Readonly<
    Record<string, Readonly<{ requestSha256: string; gift: GiftDefinition; creditEntryId?: string }>>
  >;
  readonly giftAttempts: Readonly<Record<string, readonly number[]>>;
  readonly familyAllowances: readonly FamilyMemberAllowance[];
  readonly notifications: readonly SubscriptionNotification[];
  readonly outboxEvents: readonly SubscriptionOutboxEvent[];
}

function assertAllowedGiftFeature(feature: string | undefined): void {
  if (feature === undefined) return;
  const normalized = feature.trim().toLowerCase();
  if (
    normalized === "" ||
    (PROHIBITED_GIFT_FEATURES as readonly string[]).includes(normalized) ||
    normalized.includes("unconsented") ||
    normalized.includes("bypass") ||
    normalized.includes("biometric") ||
    normalized.includes("underwriting")
  ) {
    throw new CommerceError(
      "AUTHORIZATION",
      `GIFT_POLICY_PROHIBITED: gift cannot unlock consent- or safety-prohibited feature '${feature}'`,
    );
  }
}

export class SubscriptionCreditGiftService {
  readonly #plans = new Map<string, SubscriptionPlan>();
  readonly #subscriptions = new Map<string, Subscription>();
  readonly #credits = new Map<string, CreditEntry[]>();
  readonly #creditEntriesById = new Map<string, CreditEntry>();
  readonly #creditRequestHashes = new Map<string, string>();
  readonly #gifts = new Map<string, StoredGiftRecord>();
  readonly #giftRedemptions = new Map<
    string,
    Readonly<{ requestSha256: string; gift: GiftDefinition; creditEntryId?: string }>
  >();
  readonly #giftAttempts = new Map<string, number[]>();
  readonly #familyAllowances = new Map<string, Map<string, FamilyMemberAllowance>>();
  readonly #notifications: SubscriptionNotification[] = [];
  readonly #outboxEvents: SubscriptionOutboxEvent[] = [];
  readonly #persistedDigests = new WeakMap<CommerceFinanceRepository, Map<string, string>>();

  constructor(
    readonly giftPepper: string,
    readonly now: () => Date = () => new Date(),
  ) {
    if (giftPepper.length < 32) {
      throw new CommerceError("VALIDATION", "gift-code pepper is too short");
    }
  }

  publishPlan(plan: SubscriptionPlan): SubscriptionPlan {
    if (
      plan.id.trim() === "" ||
      !Number.isSafeInteger(plan.version) ||
      plan.version < 1 ||
      !Number.isSafeInteger(plan.periodDays) ||
      plan.periodDays < 1 ||
      !Number.isSafeInteger(plan.trialDays) ||
      plan.trialDays < 0 ||
      !Number.isSafeInteger(plan.graceDays) ||
      plan.graceDays < 0 ||
      this.#plans.has(`${plan.id}:${plan.version}`)
    ) {
      throw new CommerceError("VALIDATION", "subscription plan is invalid or duplicated");
    }
    if (
      (plan.cancellationStepsRequired !== undefined && plan.cancellationStepsRequired > 1) ||
      plan.requireSupportCallToCancel === true
    ) {
      throw new CommerceError(
        "VALIDATION",
        "DARK_PATTERN_PROHIBITED: subscription cancellation path must be single-step and self-service",
      );
    }
    if (plan.priceMinor !== undefined) {
      assertMoney(plan.priceMinor, "subscription plan price");
    }
    if (plan.creditAllowance !== undefined && (!Number.isSafeInteger(plan.creditAllowance) || plan.creditAllowance < 0)) {
      throw new CommerceError("VALIDATION", "subscription plan creditAllowance must be a non-negative integer");
    }
    const frozen = Object.freeze(structuredClone(plan));
    this.#plans.set(`${plan.id}:${plan.version}`, frozen);
    this.#emitOutbox("subscription", `${plan.id}:${plan.version}`, "subscription.plan_published", {
      planId: plan.id,
      version: plan.version,
      periodDays: plan.periodDays,
      trialDays: plan.trialDays,
      graceDays: plan.graceDays,
      autoRenew: plan.autoRenew,
    });
    return frozen;
  }

  plans(): readonly SubscriptionPlan[] {
    return Object.freeze(structuredClone([...this.#plans.values()]));
  }

  subscription(id: string): Subscription {
    const found = this.#subscriptions.get(id);
    if (found === undefined) {
      throw new CommerceError("NOT_FOUND", "subscription does not exist");
    }
    return found;
  }

  subscriptionsForAccount(accountId: string): readonly Subscription[] {
    return Object.freeze(
      structuredClone([...this.#subscriptions.values()].filter((item) => item.accountId === accountId)),
    );
  }

  subscribe(input: {
    readonly id: string;
    readonly accountId: string;
    readonly planId: string;
    readonly planVersion: number;
    readonly startsAt: string;
  }): Subscription {
    if (this.#subscriptions.has(input.id)) {
      throw new CommerceError("CONFLICT", "subscription identity already exists");
    }
    const plan = this.#plans.get(`${input.planId}:${input.planVersion}`);
    if (plan === undefined || !strictUtc(input.startsAt) || input.accountId.trim() === "") {
      throw new CommerceError("NOT_FOUND", "subscription plan or start time is invalid");
    }
    const trial = plan.trialDays > 0;
    const periodStart = input.startsAt;
    const periodEnd = new Date(
      Date.parse(periodStart) + (trial ? plan.trialDays : plan.periodDays) * 86_400_000,
    ).toISOString();
    const value: Subscription = Object.freeze({
      id: input.id,
      accountId: input.accountId,
      planId: input.planId,
      planVersion: input.planVersion,
      state: trial ? "trial" : "active",
      periodStart,
      periodEnd,
      renewalNoticeAt: new Date(Date.parse(periodEnd) - 3 * 86_400_000).toISOString(),
      priceChangeNoticeRequired: false,
      revision: 1,
      entitlementEffectiveAt: periodStart,
    });
    this.#subscriptions.set(input.id, value);
    this.#emitOutbox("subscription", value.id, "subscription.created", {
      subscriptionId: value.id,
      accountId: value.accountId,
      planId: value.planId,
      planVersion: value.planVersion,
      state: value.state,
      entitlementEffectiveAt: value.entitlementEffectiveAt,
    });
    return value;
  }

  transition(
    id: string,
    action:
      | "trial_convert"
      | "payment_failed"
      | "payment_recovered"
      | "pause"
      | "resume"
      | "cancel"
      | "period_end"
      | "renew",
    pendingPlanId?: string,
  ): Subscription {
    const current = this.#subscriptions.get(id);
    if (current === undefined) {
      throw new CommerceError("NOT_FOUND", "subscription does not exist");
    }
    const currentPlan = this.#plans.get(`${current.planId}:${current.planVersion}`);
    const nextRevision = (current.revision ?? 1) + 1;
    const nowIso = this.now().toISOString();
    let next: Subscription;

    if (action === "trial_convert" && current.state === "trial") {
      const periodDays = currentPlan?.periodDays ?? 30;
      const periodStart = current.periodEnd;
      const periodEnd = new Date(Date.parse(periodStart) + periodDays * 86_400_000).toISOString();
      next = {
        ...current,
        state: "active",
        periodStart,
        periodEnd,
        renewalNoticeAt: new Date(Date.parse(periodEnd) - 3 * 86_400_000).toISOString(),
        revision: nextRevision,
        entitlementEffectiveAt: current.entitlementEffectiveAt ?? current.periodStart,
      };
    } else if (action === "payment_failed" && ["trial", "active"].includes(current.state)) {
      const graceDays = currentPlan?.graceDays ?? 3;
      const graceEndsAt = new Date(this.now().getTime() + graceDays * 86_400_000).toISOString();
      next = { ...current, state: "grace", graceEndsAt, revision: nextRevision };
      this.#notifications.push({
        accountId: current.accountId,
        subscriptionId: current.id,
        type: "payment_failed",
        actionPath: "/account/billing/recover",
        summary: `Payment failed; grace period remains active until ${graceEndsAt}`,
        occurredAt: nowIso,
      });
    } else if (action === "payment_recovered" && current.state === "grace") {
      const { graceEndsAt: _grace, ...withoutGrace } = current;
      void _grace;
      next = { ...withoutGrace, state: "active", revision: nextRevision };
    } else if (action === "pause" && current.state === "active") {
      next = { ...current, state: "paused", revision: nextRevision };
    } else if (action === "resume" && current.state === "paused") {
      next = { ...current, state: "active", revision: nextRevision };
    } else if (action === "cancel" && !["cancelled", "cancel_at_period_end"].includes(current.state)) {
      const immediate = currentPlan?.cancellationEffective === "immediate";
      next = {
        ...current,
        state: immediate ? "cancelled" : "cancel_at_period_end",
        cancelledAt: nowIso,
        revision: nextRevision,
      };
      this.#notifications.push({
        accountId: current.accountId,
        subscriptionId: current.id,
        type: "cancelled",
        actionPath: "/account/billing/cancellation-confirmation",
        summary: immediate
          ? "Subscription cancelled immediately in 1 step; purchased permanent works remain accessible."
          : `Subscription scheduled to end at ${current.periodEnd}; purchased permanent works remain accessible.`,
        occurredAt: nowIso,
      });
    } else if (action === "period_end" && ["cancel_at_period_end", "grace"].includes(current.state)) {
      next = { ...current, state: "cancelled", cancelledAt: current.cancelledAt ?? nowIso, revision: nextRevision };
    } else if (action === "renew" && ["trial", "active", "grace"].includes(current.state)) {
      const planKey = current.pendingPlanId ?? `${current.planId}:${current.planVersion}`;
      const plan = this.#plans.get(planKey);
      if (plan === undefined || !plan.autoRenew) {
        throw new CommerceError("CONFLICT", "subscription cannot renew under the current plan");
      }
      const periodStart = current.periodEnd;
      const periodEnd = new Date(Date.parse(periodStart) + plan.periodDays * 86_400_000).toISOString();
      const { pendingPlanId: _pending, graceEndsAt: _grace, ...rest } = current;
      void _pending;
      void _grace;
      next = {
        ...rest,
        planId: plan.id,
        planVersion: plan.version,
        state: "active",
        periodStart,
        periodEnd,
        renewalNoticeAt: new Date(Date.parse(periodEnd) - 3 * 86_400_000).toISOString(),
        priceChangeNoticeRequired: false,
        revision: nextRevision,
        entitlementEffectiveAt: periodStart,
      };
    } else {
      throw new CommerceError("CONFLICT", `illegal subscription transition ${current.state}:${action}`);
    }

    if (pendingPlanId !== undefined) {
      next = { ...next, pendingPlanId };
    }
    const frozen = Object.freeze(next);
    this.#subscriptions.set(id, frozen);
    this.#emitOutbox("subscription", id, `subscription.${action}`, {
      subscriptionId: id,
      accountId: frozen.accountId,
      state: frozen.state,
      revision: frozen.revision,
    });
    return frozen;
  }

  changePlan(
    id: string,
    targetPlanId: string,
    targetPlanVersion: number,
    effective?: "immediate" | "next_period",
    options?: { readonly expectedRevision?: number | undefined },
  ): Subscription {
    const current = this.#subscriptions.get(id);
    const targetKey = `${targetPlanId}:${targetPlanVersion}`;
    const target = this.#plans.get(targetKey);
    if (
      current === undefined ||
      target === undefined ||
      !["trial", "active", "grace", "paused"].includes(current.state)
    ) {
      throw new CommerceError("CONFLICT", "subscription plan change is unavailable");
    }
    const currentRevision = current.revision ?? 1;
    if (options?.expectedRevision !== undefined && options.expectedRevision !== currentRevision) {
      throw new CommerceError(
        "CONFLICT",
        `SUBSCRIPTION_CONCURRENT_PLAN_CHANGE: expected revision ${options.expectedRevision} but current revision is ${currentRevision}`,
      );
    }
    if (current.pendingPlanId !== undefined && current.pendingPlanId !== targetKey) {
      throw new CommerceError(
        "CONFLICT",
        "SUBSCRIPTION_CONCURRENT_PLAN_CHANGE: a different subscription plan change is already pending",
      );
    }
    const currentPlan = this.#plans.get(`${current.planId}:${current.planVersion}`);
    const currentRank = currentPlan?.tierRank ?? currentPlan?.priceMinor ?? 0;
    const targetRank = target.tierRank ?? target.priceMinor ?? 0;
    const direction: "upgrade" | "downgrade" | "lateral" =
      targetRank > currentRank ? "upgrade" : targetRank < currentRank ? "downgrade" : "lateral";
    const resolvedEffective = effective ?? target.entitlementEffective;

    if (resolvedEffective === "next_period" && current.pendingPlanId === targetKey) {
      return current;
    }
    if (
      resolvedEffective === "immediate" &&
      current.planId === targetPlanId &&
      current.planVersion === targetPlanVersion &&
      current.pendingPlanId === undefined
    ) {
      return current;
    }

    const nextRevision = currentRevision + 1;
    const { pendingPlanId: _pending, ...withoutPending } = current;
    void _pending;
    const next: Subscription =
      resolvedEffective === "immediate"
        ? Object.freeze({
            ...withoutPending,
            planId: targetPlanId,
            planVersion: targetPlanVersion,
            revision: nextRevision,
            entitlementEffectiveAt: this.now().toISOString(),
            lastChangeDirection: direction,
          })
        : Object.freeze({
            ...current,
            pendingPlanId: targetKey,
            revision: nextRevision,
            entitlementEffectiveAt: current.periodEnd,
            lastChangeDirection: direction,
          });
    this.#subscriptions.set(id, next);
    this.#emitOutbox("subscription", id, `subscription.plan_changed`, {
      subscriptionId: id,
      accountId: next.accountId,
      targetPlanId,
      targetPlanVersion,
      effective: resolvedEffective,
      direction,
      entitlementEffectiveAt: next.entitlementEffectiveAt,
      revision: next.revision,
    });
    return next;
  }

  /**
   * B27-R05 & Deterministic Constraint 1:
   * 1-step self-service cancellation without dark patterns, proving paid one-time permanent works
   * (`state.orders` & `state.deliveryAssets`) are 100% preserved and untouched.
   */
  cancelOneClick(
    input: {
      readonly subscriptionId: string;
      readonly accountId: string;
      readonly immediate?: boolean;
      readonly reason?: string;
    },
    commerceState?: Readonly<CommerceFinanceState>,
  ): Readonly<{
    subscription: Subscription;
    preservedOrderIds: readonly string[];
    preservedDeliveryAssetIds: readonly string[];
    oneStepExitConfirmed: true;
  }> {
    const current = this.#subscriptions.get(input.subscriptionId);
    if (current === undefined) {
      throw new CommerceError("NOT_FOUND", "subscription does not exist");
    }
    if (current.accountId !== input.accountId) {
      throw new CommerceError("AUTHORIZATION", "cannot cancel another account's subscription");
    }
    const beforeOrdersSnapshot = commerceState === undefined ? undefined : stableJson(commerceState.orders);
    const beforeAssetsSnapshot = commerceState === undefined ? undefined : stableJson(commerceState.deliveryAssets);

    let updated: Subscription;
    if (current.state === "cancelled") {
      updated = current;
    } else if (input.immediate === true) {
      const transitioned =
        current.state === "cancel_at_period_end" ? current : this.transition(input.subscriptionId, "cancel");
      updated =
        transitioned.state === "cancelled"
          ? transitioned
          : this.transition(input.subscriptionId, "period_end");
    } else if (current.state === "cancel_at_period_end") {
      updated = current;
    } else {
      updated = this.transition(input.subscriptionId, "cancel");
    }

    const preservedOrderIds =
      commerceState === undefined
        ? []
        : Object.values(commerceState.orders)
            .filter((order) => ["paid", "processing", "partial", "fulfilled"].includes(order.state))
            .map((order) => order.id)
            .sort();
    const preservedDeliveryAssetIds =
      commerceState === undefined
        ? []
        : Object.values(commerceState.deliveryAssets)
            .filter((asset) => preservedOrderIds.includes(asset.orderId))
            .map((asset) => asset.id)
            .sort();

    if (
      commerceState !== undefined &&
      (stableJson(commerceState.orders) !== beforeOrdersSnapshot ||
        stableJson(commerceState.deliveryAssets) !== beforeAssetsSnapshot)
    ) {
      throw new CommerceError("CONFLICT", "PERMANENT_WORKS_MUTATION_FORBIDDEN: subscription cancel mutated orders");
    }

    return Object.freeze({
      subscription: updated,
      preservedOrderIds: Object.freeze(preservedOrderIds),
      preservedDeliveryAssetIds: Object.freeze(preservedDeliveryAssetIds),
      oneStepExitConfirmed: true,
    });
  }

  renewalNotice(id: string): void {
    const current = this.#subscriptions.get(id);
    if (current === undefined || !["trial", "active", "grace"].includes(current.state)) {
      throw new CommerceError("CONFLICT", "renewal notice is not applicable");
    }
    this.#notifications.push({
      accountId: current.accountId,
      subscriptionId: current.id,
      type: "renewal",
      actionPath: "/account/billing/renew-or-cancel",
      summary: `Upcoming renewal on ${current.periodEnd}; cancel in 1 click anytime before renewal.`,
      occurredAt: this.now().toISOString(),
    });
  }

  notifyPriceChange(id: string, newPriceSummary?: string): Subscription {
    const current = this.#subscriptions.get(id);
    if (current === undefined) {
      throw new CommerceError("NOT_FOUND", "subscription does not exist");
    }
    const next = Object.freeze({
      ...current,
      priceChangeNoticeRequired: true,
      revision: (current.revision ?? 1) + 1,
    });
    this.#subscriptions.set(id, next);
    this.#notifications.push({
      accountId: current.accountId,
      subscriptionId: current.id,
      type: "price_change",
      actionPath: "/account/billing/compare-or-cancel",
      summary:
        newPriceSummary === undefined
          ? "Upcoming plan price change requires explicit review or 1-click cancellation."
          : `Price change notice (${newPriceSummary}); review or cancel in 1 click.`,
      occurredAt: this.now().toISOString(),
    });
    return next;
  }

  billingPortalView(accountId: string): Readonly<{
    accountId: string;
    subscriptions: readonly Subscription[];
    creditBalance: number;
    notifications: readonly SubscriptionNotification[];
    cancelFlow: Readonly<{
      maxStepsRequired: 1;
      darkPatternsProhibited: true;
      requiresSupportCall: false;
      requiresRetentionSurvey: false;
      directCancelPathTemplate: "/v1/commerce/subscriptions/:id/cancel";
    }>;
  }> {
    return Object.freeze({
      accountId,
      subscriptions: this.subscriptionsForAccount(accountId),
      creditBalance: this.balance(accountId),
      notifications: Object.freeze(
        structuredClone(this.#notifications.filter((item) => item.accountId === accountId)),
      ),
      cancelFlow: Object.freeze({
        maxStepsRequired: 1,
        darkPatternsProhibited: true,
        requiresSupportCall: false,
        requiresRetentionSurvey: false,
        directCancelPathTemplate: "/v1/commerce/subscriptions/:id/cancel",
      }),
    });
  }

  credit(input: {
    readonly id: string;
    readonly accountId: string;
    readonly kind: CreditEntryKind;
    readonly amount: number;
    readonly reservationId?: string;
    readonly sourceId: string;
    readonly expiresAt?: string;
    readonly expiryRuleDisclosed?: boolean;
    readonly statutoryNonForfeiture?: boolean;
  }): CreditEntry {
    if (
      input.id.trim() === "" ||
      input.accountId.trim() === "" ||
      input.sourceId.trim() === "" ||
      !Number.isSafeInteger(input.amount) ||
      input.amount <= 0 ||
      (input.expiresAt !== undefined && !strictUtc(input.expiresAt))
    ) {
      throw new CommerceError("VALIDATION", "credit ledger amount or expiry is invalid");
    }
    if (input.expiresAt !== undefined && input.expiryRuleDisclosed === false) {
      throw new CommerceError(
        "VALIDATION",
        "CREDIT_EXPIRY_UNDISCLOSED: credit expiry rules must be explicitly disclosed before purchase",
      );
    }

    const requestSha256 = sha256(stableJson(input));
    const entries = this.#credits.get(input.accountId) ?? [];
    const prior = this.#creditEntriesById.get(input.id);
    if (prior !== undefined) {
      if (this.#creditRequestHashes.get(input.id) !== requestSha256) {
        throw new CommerceError("CONFLICT", "credit entry id was reused");
      }
      return prior;
    }

    this.verifyLedgerIntegrity(input.accountId);

    if (["reserve", "consume", "release"].includes(input.kind) && input.reservationId === undefined) {
      throw new CommerceError("VALIDATION", "credit reservation identity is required");
    }
    if (input.kind === "expire") {
      if (input.statutoryNonForfeiture === true) {
        throw new CommerceError(
          "CONFLICT",
          "CREDIT_FORFEITURE_PROHIBITED: statutory consumer protection prohibits forfeiting these credits",
        );
      }
      const matchingSourceGrant = entries.find(
        (entry) =>
          (entry.kind === "grant" || entry.kind === "gift") &&
          (entry.id === input.sourceId || entry.sourceId === input.sourceId),
      );
      if (matchingSourceGrant?.statutoryNonForfeiture === true) {
        throw new CommerceError(
          "CONFLICT",
          "CREDIT_FORFEITURE_PROHIBITED: source grant is protected by statutory non-forfeiture",
        );
      }
      if (matchingSourceGrant !== undefined && matchingSourceGrant.expiryRuleDisclosed === false) {
        throw new CommerceError(
          "CONFLICT",
          "CREDIT_EXPIRY_UNDISCLOSED: cannot expire credits whose expiry terms were not disclosed before purchase",
        );
      }
    }
    if (["reserve", "expire", "clawback"].includes(input.kind) && this.balance(input.accountId) < input.amount) {
      throw new CommerceError("CONFLICT", "credit balance is insufficient");
    }
    if (["consume", "release"].includes(input.kind)) {
      const reserved = entries
        .filter((item) => item.reservationId === input.reservationId)
        .reduce(
          (sum, item) =>
            sum + (item.kind === "reserve" ? item.amount : ["consume", "release"].includes(item.kind) ? -item.amount : 0),
          0,
        );
      if (reserved < input.amount) {
        throw new CommerceError("CONFLICT", "credit consumption or release lacks sufficient matching reservation");
      }
    }

    const unsigned = {
      id: input.id,
      accountId: input.accountId,
      kind: input.kind,
      amount: input.amount,
      ...(input.reservationId === undefined ? {} : { reservationId: input.reservationId }),
      sourceId: input.sourceId,
      ...(input.expiresAt === undefined ? {} : { expiresAt: input.expiresAt }),
      ...(input.expiryRuleDisclosed === undefined ? {} : { expiryRuleDisclosed: input.expiryRuleDisclosed }),
      ...(input.statutoryNonForfeiture === undefined ? {} : { statutoryNonForfeiture: input.statutoryNonForfeiture }),
      occurredAt: this.now().toISOString(),
      priorEntrySha256: entries.at(-1)?.entrySha256 ?? "0".repeat(64),
    };
    const value: CreditEntry = Object.freeze({
      ...unsigned,
      entrySha256: sha256(stableJson(unsigned)),
    });
    entries.push(value);
    this.#credits.set(input.accountId, entries);
    this.#creditEntriesById.set(input.id, value);
    this.#creditRequestHashes.set(input.id, requestSha256);
    this.#emitOutbox("credit_ledger", value.id, `credits.${value.kind}`, {
      entryId: value.id,
      accountId: value.accountId,
      kind: value.kind,
      amount: value.amount,
      sourceId: value.sourceId,
      entrySha256: value.entrySha256,
    });
    return value;
  }

  /**
   * B27-R02 & Negative Case 3 (`支付失败但额度已发放`):
   * Purchased credit issuance is strictly gated on authoritative `payment.state === "paid"` in `CommerceFinanceState`.
   */
  grantCreditsFromPayment(
    commerceState: Readonly<CommerceFinanceState>,
    input: {
      readonly id: string;
      readonly tenantId: string;
      readonly accountId: string;
      readonly paymentId: string;
      readonly amount: number;
      readonly expiresAt?: string;
      readonly expiryRuleDisclosedBeforePurchase: boolean;
      readonly statutoryNonForfeiture?: boolean;
    },
  ): CreditEntry {
    if (!input.expiryRuleDisclosedBeforePurchase && input.expiresAt !== undefined) {
      throw new CommerceError(
        "VALIDATION",
        "CREDIT_EXPIRY_UNDISCLOSED: expiry rules must be disclosed before purchasing expiring credits",
      );
    }
    const payment = commerceState.payments[input.paymentId];
    if (payment === undefined || payment.tenantId !== input.tenantId) {
      throw new CommerceError("NOT_FOUND", `PAYMENT_NOT_FOUND: payment '${input.paymentId}' does not exist`);
    }
    if (payment.state !== "paid") {
      throw new CommerceError(
        "CONFLICT",
        `PAYMENT_NOT_CAPTURED: cannot grant credits for payment '${input.paymentId}' in state '${payment.state}'`,
      );
    }
    return this.credit({
      id: input.id,
      accountId: input.accountId,
      kind: "grant",
      amount: input.amount,
      sourceId: `payment:${input.paymentId}`,
      ...(input.expiresAt === undefined ? {} : { expiresAt: input.expiresAt }),
      expiryRuleDisclosed: input.expiryRuleDisclosedBeforePurchase,
      ...(input.statutoryNonForfeiture === undefined
        ? {}
        : { statutoryNonForfeiture: input.statutoryNonForfeiture }),
    });
  }

  /**
   * Negative Case 3 Reconciliation (`支付失败但额度已发放` anomaly clawback):
   * If credits were anomalously issued for a payment whose authoritative state is failed/cancelled/refunded/chargeback,
   * appends an immutable `clawback` debit entry to revoke unearned available credits and emits an anomaly event.
   */
  reconcilePaymentCreditGrant(
    commerceState: Readonly<CommerceFinanceState>,
    input: {
      readonly tenantId: string;
      readonly accountId: string;
      readonly paymentId: string;
      readonly reversalEntryId: string;
    },
  ): Readonly<{ anomalyDetected: boolean; clawbackEntry?: CreditEntry }> {
    const payment = commerceState.payments[input.paymentId];
    const sourceTag = `payment:${input.paymentId}`;
    const entries = this.#credits.get(input.accountId) ?? [];
    const granted = entries
      .filter((item) => item.kind === "grant" && (item.sourceId === sourceTag || item.sourceId === input.paymentId))
      .reduce((sum, item) => sum + item.amount, 0);
    const alreadyClawedBack = entries
      .filter((item) => item.kind === "clawback" && item.sourceId === sourceTag)
      .reduce((sum, item) => sum + item.amount, 0);
    const netUngrounded = granted - alreadyClawedBack;

    if (netUngrounded <= 0 || (payment !== undefined && payment.tenantId === input.tenantId && payment.state === "paid")) {
      return Object.freeze({ anomalyDetected: false });
    }

    const available = this.balance(input.accountId);
    const clawbackAmount = Math.min(available, netUngrounded);
    if (clawbackAmount <= 0) {
      this.#emitOutbox("credit_ledger", input.reversalEntryId, "credits.payment_anomaly_shortfall", {
        accountId: input.accountId,
        paymentId: input.paymentId,
        paymentState: payment?.state ?? "missing",
        unrecoveredCredits: netUngrounded,
      });
      return Object.freeze({ anomalyDetected: true });
    }

    const clawbackEntry = this.credit({
      id: input.reversalEntryId,
      accountId: input.accountId,
      kind: "clawback",
      amount: clawbackAmount,
      sourceId: sourceTag,
    });
    return Object.freeze({ anomalyDetected: true, clawbackEntry });
  }

  verifyLedgerIntegrity(accountId: string): Readonly<{ valid: true; entryCount: number; computedBalance: number }> {
    const entries = this.#credits.get(accountId) ?? [];
    let expectedPrior = "0".repeat(64);
    for (const entry of entries) {
      if (entry.priorEntrySha256 !== expectedPrior) {
        throw new CommerceError("CONFLICT", `CREDIT_LEDGER_TAMPERED: broken hash chain on entry '${entry.id}'`);
      }
      const { entrySha256, ...unsigned } = entry;
      if (sha256(stableJson(unsigned)) !== entrySha256) {
        throw new CommerceError("CONFLICT", `CREDIT_LEDGER_TAMPERED: entry digest mismatch on '${entry.id}'`);
      }
      expectedPrior = entrySha256;
    }
    return Object.freeze({
      valid: true,
      entryCount: entries.length,
      computedBalance: this.balance(accountId),
    });
  }

  balance(accountId: string): number {
    return (this.#credits.get(accountId) ?? []).reduce(
      (sum, item) =>
        sum +
        (["grant", "gift", "refund", "release"].includes(item.kind)
          ? item.amount
          : item.kind === "consume"
            ? 0
            : -item.amount),
      0,
    );
  }

  ledger(accountId: string): readonly CreditEntry[] {
    return Object.freeze(structuredClone(this.#credits.get(accountId) ?? []));
  }

  issueGift(
    input: Omit<GiftDefinition, "id" | "codeHash"> & { readonly code: string },
  ): GiftDefinition {
    if (
      input.tenantId.trim() === "" ||
      input.code.length < 12 ||
      !strictUtc(input.expiresAt) ||
      !Number.isSafeInteger(input.maximumRedemptions) ||
      input.maximumRedemptions < 1 ||
      input.regions.length === 0 ||
      input.termsVersion.trim() === "" ||
      (input.type === "denomination" ? input.amountMinor === undefined : input.sku === undefined)
    ) {
      throw new CommerceError("VALIDATION", "gift definition or terms are invalid");
    }
    if (input.amountMinor !== undefined) {
      assertMoney(input.amountMinor);
    }
    if (input.creditAmount !== undefined && (!Number.isSafeInteger(input.creditAmount) || input.creditAmount < 1)) {
      throw new CommerceError("VALIDATION", "gift creditAmount must be a positive integer");
    }
    assertAllowedGiftFeature(input.unlockedFeature);

    const codeHash = sha256(`${this.giftPepper}:${input.code}`);
    if (this.#gifts.has(codeHash)) {
      throw new CommerceError("CONFLICT", "gift code is already issued");
    }
    const id = sha256(`${input.tenantId}:${codeHash}`);
    const gift: GiftDefinition = Object.freeze({
      id,
      tenantId: input.tenantId,
      type: input.type,
      ...(input.amountMinor === undefined ? {} : { amountMinor: input.amountMinor }),
      ...(input.sku === undefined ? {} : { sku: input.sku }),
      ...(input.creditAmount === undefined ? {} : { creditAmount: input.creditAmount }),
      ...(input.unlockedFeature === undefined ? {} : { unlockedFeature: input.unlockedFeature }),
      regions: Object.freeze([...input.regions]),
      expiresAt: input.expiresAt,
      maximumRedemptions: input.maximumRedemptions,
      ...(input.recipientAccountId === undefined ? {} : { recipientAccountId: input.recipientAccountId }),
      ...(input.allowMultiplePerAccount === undefined
        ? {}
        : { allowMultiplePerAccount: input.allowMultiplePerAccount }),
      termsVersion: input.termsVersion,
      codeHash,
    });
    this.#gifts.set(codeHash, { ...gift, redemptions: 0, redeemedByAccounts: [] });
    this.#emitOutbox("gift_code", gift.id, "gift.issued", {
      giftId: gift.id,
      tenantId: gift.tenantId,
      type: gift.type,
      expiresAt: gift.expiresAt,
      maximumRedemptions: gift.maximumRedemptions,
      termsVersion: gift.termsVersion,
    });
    return gift;
  }

  giftTerms(input: {
    readonly code: string;
    readonly tenantId: string;
    readonly requesterFingerprint?: string;
  }): Readonly<{
    type: "denomination" | "sku";
    amountMinor?: number;
    sku?: string;
    creditAmount?: number;
    regions: readonly string[];
    expiresAt: string;
    maximumRedemptions: number;
    remainingRedemptions: number;
    termsVersion: string;
    fullTermsSummary: string;
    policyNotice: string;
  }> {
    if (input.requesterFingerprint !== undefined) {
      this.#recordGiftAttempt(input.requesterFingerprint);
    }
    const value = this.#gifts.get(sha256(`${this.giftPepper}:${input.code}`));
    if (value === undefined || value.tenantId !== input.tenantId) {
      throw new CommerceError("NOT_FOUND", "gift terms do not exist");
    }
    return Object.freeze({
      type: value.type,
      ...(value.amountMinor === undefined ? {} : { amountMinor: value.amountMinor }),
      ...(value.sku === undefined ? {} : { sku: value.sku }),
      ...(value.creditAmount === undefined ? {} : { creditAmount: value.creditAmount }),
      regions: Object.freeze([...value.regions]),
      expiresAt: value.expiresAt,
      maximumRedemptions: value.maximumRedemptions,
      remainingRedemptions: Math.max(0, value.maximumRedemptions - value.redemptions),
      termsVersion: value.termsVersion,
      fullTermsSummary: `Valid in [${value.regions.join(", ")}] until ${value.expiresAt}; max uses ${value.maximumRedemptions}; non-cash illustrative AI service entitlement under ${value.termsVersion}.`,
      policyNotice:
        "Gift redemption requires active participant consent and cannot unlock any consent- or safety-restricted feature.",
    });
  }

  redeemGift(input: {
    readonly code: string;
    readonly tenantId: string;
    readonly accountId: string;
    readonly region: string;
    readonly acceptedTermsVersion: string;
    readonly requesterFingerprint: string;
    readonly idempotencyKey: string;
    readonly requestedFeature?: string;
    readonly consentActive?: boolean;
    readonly safetyPolicyAllowed?: boolean;
  }): GiftDefinition {
    const requestSha256 = sha256(stableJson(input));
    const idempotencyScope = `${input.tenantId}:${input.accountId}:${input.idempotencyKey}`;
    const prior = this.#giftRedemptions.get(idempotencyScope);
    if (prior !== undefined) {
      if (prior.requestSha256 !== requestSha256) {
        throw new CommerceError("CONFLICT", "gift redemption idempotency key was reused");
      }
      return structuredClone(prior.gift);
    }
    if (input.idempotencyKey.length < 8 || input.accountId.trim() === "") {
      throw new CommerceError("VALIDATION", "gift redemption idempotency key is invalid");
    }

    // Deterministic Constraint 3: Gifts must never bypass consent or safety policies
    if (input.consentActive === false || input.safetyPolicyAllowed === false) {
      throw new CommerceError(
        "AUTHORIZATION",
        "GIFT_POLICY_PROHIBITED: gift code cannot be redeemed when consent or safety policy is unsatisfied",
      );
    }
    assertAllowedGiftFeature(input.requestedFeature);

    this.#recordGiftAttempt(input.requesterFingerprint);

    const value = this.#gifts.get(sha256(`${this.giftPepper}:${input.code}`));
    if (
      value === undefined ||
      value.tenantId !== input.tenantId ||
      value.expiresAt <= this.now().toISOString() ||
      !value.regions.includes(input.region) ||
      (value.recipientAccountId !== undefined && value.recipientAccountId !== input.accountId) ||
      value.termsVersion !== input.acceptedTermsVersion
    ) {
      throw new CommerceError("AUTHORIZATION", "gift code cannot be redeemed under current terms");
    }
    assertAllowedGiftFeature(value.unlockedFeature);

    // Negative Case 1 (`重复兑换礼品码`)
    if (
      value.redemptions >= value.maximumRedemptions ||
      (value.allowMultiplePerAccount !== true && value.redeemedByAccounts.includes(input.accountId))
    ) {
      throw new CommerceError(
        "CONFLICT",
        "GIFT_ALREADY_REDEEMED: gift code cannot be redeemed under current terms because redemption limit was reached",
      );
    }

    value.redemptions += 1;
    value.redeemedByAccounts.push(input.accountId);

    let creditEntryId: string | undefined;
    if (value.creditAmount !== undefined && value.creditAmount > 0) {
      creditEntryId = `gift-credit:${value.id}:${value.redemptions}`;
      this.credit({
        id: creditEntryId,
        accountId: input.accountId,
        kind: "gift",
        amount: value.creditAmount,
        sourceId: `gift:${value.id}`,
        expiresAt: value.expiresAt,
        expiryRuleDisclosed: true,
      });
    }

    const { redemptions: _r, redeemedByAccounts: _a, ...definitionOnly } = value;
    void _r;
    void _a;
    const redeemed: GiftDefinition = Object.freeze(structuredClone(definitionOnly));
    this.#giftRedemptions.set(
      idempotencyScope,
      Object.freeze({
        requestSha256,
        gift: redeemed,
        ...(creditEntryId === undefined ? {} : { creditEntryId }),
      }),
    );
    this.#emitOutbox("gift_code", value.id, "gift.redeemed", {
      giftId: value.id,
      tenantId: input.tenantId,
      accountId: input.accountId,
      redemptionNumber: value.redemptions,
      ...(creditEntryId === undefined ? {} : { creditEntryId }),
    });
    return redeemed;
  }

  setFamilyLimit(input: {
    readonly holderAccountId: string;
    readonly memberAccountId: string;
    readonly limit: number;
    readonly holderAuthorized: boolean;
  }): FamilyMemberAllowance {
    if (
      !input.holderAuthorized ||
      input.holderAccountId.trim() === "" ||
      input.memberAccountId.trim() === "" ||
      input.holderAccountId === input.memberAccountId ||
      input.limit < 0 ||
      !Number.isSafeInteger(input.limit)
    ) {
      throw new CommerceError("AUTHORIZATION", "family credit limit requires explicit holder authorization");
    }
    const holderMap = this.#familyAllowances.get(input.holderAccountId) ?? new Map<string, FamilyMemberAllowance>();
    const existing = holderMap.get(input.memberAccountId);
    const updated: FamilyMemberAllowance = Object.freeze({
      holderAccountId: input.holderAccountId,
      memberAccountId: input.memberAccountId,
      limit: input.limit,
      used: existing?.used ?? 0,
      updatedAt: this.now().toISOString(),
    });
    holderMap.set(input.memberAccountId, updated);
    this.#familyAllowances.set(input.holderAccountId, holderMap);
    this.#emitOutbox(
      "family_credits",
      `${input.holderAccountId}:${input.memberAccountId}`,
      "family_credits.limit_set",
      {
        holderAccountId: input.holderAccountId,
        memberAccountId: input.memberAccountId,
        limit: input.limit,
      },
    );
    return updated;
  }

  revokeFamilyMember(input: {
    readonly holderAccountId: string;
    readonly memberAccountId: string;
    readonly holderAuthorized: boolean;
  }): void {
    if (!input.holderAuthorized || input.holderAccountId === input.memberAccountId) {
      throw new CommerceError("AUTHORIZATION", "revoking family credit sharing requires explicit holder authorization");
    }
    const holderMap = this.#familyAllowances.get(input.holderAccountId);
    if (holderMap === undefined || !holderMap.delete(input.memberAccountId)) {
      throw new CommerceError("NOT_FOUND", "family member limit does not exist");
    }
  }

  consumeFamilyCredit(input: {
    readonly id: string;
    readonly holderAccountId: string;
    readonly memberAccountId: string;
    readonly amount: number;
    readonly sourceId: string;
  }): Readonly<{
    reserveEntry: CreditEntry;
    consumeEntry: CreditEntry;
    memberRemainingLimit: number;
  }> {
    if (!Number.isSafeInteger(input.amount) || input.amount <= 0) {
      throw new CommerceError("VALIDATION", "family credit consumption amount must be a positive integer");
    }
    const holderMap = this.#familyAllowances.get(input.holderAccountId);
    const allowance = holderMap?.get(input.memberAccountId);
    if (allowance === undefined || holderMap === undefined) {
      throw new CommerceError("AUTHORIZATION", "FAMILY_NOT_AUTHORIZED: member has no holder-authorized credit limit");
    }
    if (allowance.used + input.amount > allowance.limit) {
      throw new CommerceError(
        "AUTHORIZATION",
        `FAMILY_MEMBER_LIMIT_EXCEEDED: requested ${input.amount} exceeds remaining member limit ${allowance.limit - allowance.used}`,
      );
    }
    const reservationId = `fam-res:${input.id}`;
    const reserveEntry = this.credit({
      id: `${input.id}:reserve`,
      accountId: input.holderAccountId,
      kind: "reserve",
      amount: input.amount,
      reservationId,
      sourceId: `family:${input.memberAccountId}:${input.sourceId}`,
    });
    const consumeEntry = this.credit({
      id: `${input.id}:consume`,
      accountId: input.holderAccountId,
      kind: "consume",
      amount: input.amount,
      reservationId,
      sourceId: `family:${input.memberAccountId}:${input.sourceId}`,
    });
    const updatedAllowance: FamilyMemberAllowance = Object.freeze({
      ...allowance,
      used: allowance.used + input.amount,
      updatedAt: this.now().toISOString(),
    });
    holderMap.set(input.memberAccountId, updatedAllowance);
    return Object.freeze({
      reserveEntry,
      consumeEntry,
      memberRemainingLimit: updatedAllowance.limit - updatedAllowance.used,
    });
  }

  /**
   * B27-R04: Member view strictly omits all holder or other-member payment instruments,
   * tokens, invoices, or billing addresses (`paymentDetails: []`).
   */
  familyView(
    holderAccountId: string,
    memberAccountId: string,
  ): Readonly<{
    holderAccountId: string;
    memberAccountId: string;
    limit: number;
    used: number;
    remaining: number;
    paymentDetails: never[];
  }> {
    const allowance = this.#familyAllowances.get(holderAccountId)?.get(memberAccountId);
    if (allowance === undefined) {
      throw new CommerceError("NOT_FOUND", "family member limit does not exist");
    }
    return Object.freeze({
      holderAccountId,
      memberAccountId,
      limit: allowance.limit,
      used: allowance.used,
      remaining: Math.max(0, allowance.limit - allowance.used),
      paymentDetails: [],
    });
  }

  notifications(): readonly SubscriptionNotification[] {
    return Object.freeze(structuredClone(this.#notifications));
  }

  outboxEvents(): readonly SubscriptionOutboxEvent[] {
    return Object.freeze(structuredClone(this.#outboxEvents));
  }

  exportState(): SubscriptionCreditGiftDurableState {
    const creditsByAccount: Record<string, readonly CreditEntry[]> = {};
    for (const [accountId, entries] of this.#credits.entries()) {
      creditsByAccount[accountId] = Object.freeze(structuredClone(entries));
    }
    const creditRequestHashes: Record<string, string> = {};
    for (const [entryId, hash] of this.#creditRequestHashes.entries()) {
      creditRequestHashes[entryId] = hash;
    }
    const giftRedemptions: Record<
      string,
      Readonly<{ requestSha256: string; gift: GiftDefinition; creditEntryId?: string }>
    > = {};
    for (const [scope, value] of this.#giftRedemptions.entries()) {
      giftRedemptions[scope] = structuredClone(value);
    }
    const giftAttempts: Record<string, readonly number[]> = {};
    for (const [fingerprint, times] of this.#giftAttempts.entries()) {
      giftAttempts[fingerprint] = Object.freeze([...times]);
    }
    const familyAllowances: FamilyMemberAllowance[] = [];
    for (const holderMap of this.#familyAllowances.values()) {
      for (const allowance of holderMap.values()) {
        familyAllowances.push(structuredClone(allowance));
      }
    }
    return Object.freeze({
      schemaVersion: 1,
      plans: Object.freeze(structuredClone([...this.#plans.values()])),
      subscriptions: Object.freeze(structuredClone([...this.#subscriptions.values()])),
      creditsByAccount: Object.freeze(creditsByAccount),
      creditRequestHashes: Object.freeze(creditRequestHashes),
      gifts: Object.freeze(structuredClone([...this.#gifts.values()])),
      giftRedemptions: Object.freeze(giftRedemptions),
      giftAttempts: Object.freeze(giftAttempts),
      familyAllowances: Object.freeze(familyAllowances),
      notifications: Object.freeze(structuredClone(this.#notifications)),
      outboxEvents: Object.freeze(structuredClone(this.#outboxEvents)),
    });
  }

  hydrateState(snapshot: SubscriptionCreditGiftDurableState | undefined): void {
    this.#plans.clear();
    this.#subscriptions.clear();
    this.#credits.clear();
    this.#creditEntriesById.clear();
    this.#creditRequestHashes.clear();
    this.#gifts.clear();
    this.#giftRedemptions.clear();
    this.#giftAttempts.clear();
    this.#familyAllowances.clear();
    this.#notifications.length = 0;
    this.#outboxEvents.length = 0;
    if (snapshot === undefined) return;
    if (snapshot.schemaVersion !== 1) {
      throw new CommerceError("DEPENDENCY", "unsupported SubscriptionCreditGiftDurableState schemaVersion");
    }
    for (const plan of snapshot.plans) {
      this.#plans.set(`${plan.id}:${plan.version}`, Object.freeze(structuredClone(plan)));
    }
    for (const sub of snapshot.subscriptions) {
      this.#subscriptions.set(sub.id, Object.freeze(structuredClone(sub)));
    }
    for (const [accountId, entries] of Object.entries(snapshot.creditsByAccount)) {
      const cloned = entries.map((entry) => Object.freeze(structuredClone(entry)));
      this.#credits.set(accountId, cloned);
      for (const entry of cloned) {
        this.#creditEntriesById.set(entry.id, entry);
      }
      this.verifyLedgerIntegrity(accountId);
    }
    for (const [entryId, hash] of Object.entries(snapshot.creditRequestHashes)) {
      this.#creditRequestHashes.set(entryId, hash);
    }
    for (const gift of snapshot.gifts) {
      this.#gifts.set(gift.codeHash, structuredClone(gift));
    }
    for (const [scope, redemption] of Object.entries(snapshot.giftRedemptions)) {
      this.#giftRedemptions.set(scope, Object.freeze(structuredClone(redemption)));
    }
    for (const [fingerprint, times] of Object.entries(snapshot.giftAttempts)) {
      this.#giftAttempts.set(fingerprint, [...times]);
    }
    for (const allowance of snapshot.familyAllowances) {
      const holderMap =
        this.#familyAllowances.get(allowance.holderAccountId) ?? new Map<string, FamilyMemberAllowance>();
      holderMap.set(allowance.memberAccountId, Object.freeze(structuredClone(allowance)));
      this.#familyAllowances.set(allowance.holderAccountId, holderMap);
    }
    for (const notification of snapshot.notifications) {
      this.#notifications.push(Object.freeze(structuredClone(notification)));
    }
    for (const event of snapshot.outboxEvents) {
      this.#outboxEvents.push(Object.freeze(structuredClone(event)));
    }
  }

  async hydrateFromRepository(repository: CommerceFinanceRepository, tenantId: string): Promise<void> {
    const loaded = await repository.read(tenantId, (state) => state.subscriptionCreditGiftState);
    this.hydrateState(loaded);
    const digests = this.#repositoryDigests(repository);
    if (loaded === undefined) {
      digests.delete(tenantId);
    } else {
      digests.set(tenantId, sha256(stableJson(loaded)));
    }
  }

  async persistToRepository(repository: CommerceFinanceRepository, tenantId: string): Promise<void> {
    const exported = this.exportState();
    const digests = this.#repositoryDigests(repository);
    const expectedDigest = digests.get(tenantId);
    const nextDigest = sha256(stableJson(exported));
    await repository.transaction(tenantId, (state) => {
      const currentDigest =
        state.subscriptionCreditGiftState === undefined
          ? undefined
          : sha256(stableJson(state.subscriptionCreditGiftState));
      if (currentDigest !== expectedDigest && currentDigest !== nextDigest) {
        throw new CommerceError("CONFLICT", "subscription/credit/gift state changed concurrently");
      }
      state.subscriptionCreditGiftState = exported;
    });
    digests.set(tenantId, nextDigest);
  }

  async transactInRepository<T>(
    repository: CommerceFinanceRepository,
    tenantId: string,
    work: (service: SubscriptionCreditGiftService, commerceState: CommerceFinanceState) => T | Promise<T>,
  ): Promise<T> {
    return repository.transaction(tenantId, async (state) => {
      this.hydrateState(state.subscriptionCreditGiftState);
      const result = await work(this, state);
      state.subscriptionCreditGiftState = this.exportState();
      return result;
    });
  }

  #recordGiftAttempt(requesterFingerprint: string): void {
    if (requesterFingerprint.trim() === "") {
      throw new CommerceError("VALIDATION", "requesterFingerprint is required for gift anti-enumeration");
    }
    const nowMs = this.now().getTime();
    const attempts = (this.#giftAttempts.get(requesterFingerprint) ?? []).filter((time) => time > nowMs - 60_000);
    if (attempts.length >= 5) {
      throw new CommerceError("RATE_LIMIT", "gift redemption attempts are rate limited");
    }
    attempts.push(nowMs);
    this.#giftAttempts.set(requesterFingerprint, attempts);
  }

  #emitOutbox(
    aggregateType: SubscriptionOutboxEvent["aggregateType"],
    aggregateId: string,
    type: string,
    payload: Readonly<Record<string, unknown>>,
  ): void {
    this.#outboxEvents.push(
      Object.freeze({
        id: `b27-${sha256(`${aggregateType}:${aggregateId}:${type}:${this.#outboxEvents.length}:${randomUUID()}`).slice(0, 32)}`,
        aggregateType,
        aggregateId,
        type,
        occurredAt: this.now().toISOString(),
        payload,
      }),
    );
  }

  #repositoryDigests(repository: CommerceFinanceRepository): Map<string, string> {
    let map = this.#persistedDigests.get(repository);
    if (map === undefined) {
      map = new Map<string, string>();
      this.#persistedDigests.set(repository, map);
    }
    return map;
  }
}
