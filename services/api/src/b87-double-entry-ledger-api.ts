import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import { B87DoubleEntrySubledgerService } from "./b87-double-entry-subledger.js";

export interface B87DoubleEntryLedgerHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly now?: () => Date;
}

export type B87DoubleEntryLedgerHttpResult = Readonly<{
  status: number;
  data: unknown;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,119}";
const ENTITY_ID = "[A-Za-z0-9][A-Za-z0-9._-]{1,39}";
const CHART_GET_ROUTE = new RegExp(`^/v1/finance/b87/charts/(${ENTITY_ID})/([A-Za-z]{3})$`, "u");
const CALLBACK_ITEM_ROUTE = new RegExp(`^/v1/finance/b87/callbacks/(${ID})$`, "u");
const JOURNAL_ITEM_ROUTE = new RegExp(`^/v1/finance/b87/journals/(${ID})$`, "u");
const JOURNAL_REVERSAL_ROUTE = new RegExp(`^/v1/finance/b87/journals/(${ID})/reversals$`, "u");

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  for (const key of url.searchParams.keys()) {
    if (!allowed.includes(key)) {
      throw new DomainError("VALIDATION_FAILED", `Unexpected query parameter '${key}' on ${label}`);
    }
  }
}

function requireIdempotencyHeader(key: string | undefined): string {
  if (typeof key !== "string" || key.trim().length < 8 || key.trim().length > 200) {
    throw new DomainError(
      "IDEMPOTENCY_CONFLICT",
      "Idempotency-Key header (8..200 chars) is required for B87 finance mutations",
    );
  }
  return key.trim();
}

export async function handleB87DoubleEntryLedgerRequest(
  input: B87DoubleEntryLedgerHttpInput,
): Promise<B87DoubleEntryLedgerHttpResult | undefined> {
  const { method, path, url, context, runtime } = input;
  if (path !== "/v1/finance/b87" && !path.startsWith("/v1/finance/b87/")) {
    return undefined;
  }

  if (context.purpose !== "finance_operations") {
    throw new DomainError(
      "AUTH_FORBIDDEN",
      `PURPOSE_MISMATCH: B87 finance routes require purpose 'finance_operations', received '${context.purpose}'`,
    );
  }

  const service = new B87DoubleEntrySubledgerService(runtime, input.now);

  // ---- 1. Chart of accounts & versioned posting rules (B87-R01, B87-R02) --------------------------------
  if (method === "POST" && path === "/v1/finance/b87/charts") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const chart = await service.configureChartAndRules(context, body, key);
    return { status: 201, data: { chart } };
  }

  const chartGetMatch = CHART_GET_ROUTE.exec(path);
  if (method === "GET" && chartGetMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const chart = await service.getChart(context, chartGetMatch[1]!, chartGetMatch[2]!);
    return { status: 200, data: { chart } };
  }

  // ---- 2. Sealed raw payment/refund callbacks (B87-R04, Constraint 2, Negative Case 2) ------------------
  if (method === "POST" && path === "/v1/finance/b87/callbacks") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const callback = await service.ingestPaymentCallback(context, body, key);
    return { status: 201, data: { callback } };
  }

  const callbackItemMatch = CALLBACK_ITEM_ROUTE.exec(path);
  if (callbackItemMatch !== null && (method === "PATCH" || method === "PUT" || method === "DELETE")) {
    await service.rejectRawCallbackTamper(context, callbackItemMatch[1]!);
  }

  // ---- 3. Business-event & explicit balanced journals + immutable contra-reversals (B87-R02, B87-R03) ---
  if (method === "POST" && path === "/v1/finance/b87/journals/events") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const journal = await service.postBusinessEventJournal(context, body, key);
    return { status: 201, data: { journal } };
  }

  if (method === "POST" && path === "/v1/finance/b87/journals/explicit") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const journal = await service.postExplicitBalancedJournal(context, body, key);
    return { status: 201, data: { journal } };
  }

  const reversalMatch = JOURNAL_REVERSAL_ROUTE.exec(path);
  if (method === "POST" && reversalMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const reversal = await service.reversePostedJournal(context, reversalMatch[1]!, body, key);
    return { status: 201, data: { reversal } };
  }

  const journalItemMatch = JOURNAL_ITEM_ROUTE.exec(path);
  if (journalItemMatch !== null) {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    if (method === "GET") {
      const result = await service.getJournal(context, journalItemMatch[1]!);
      return { status: 200, data: result };
    }
    if (method === "PATCH" || method === "PUT" || method === "DELETE") {
      await service.rejectDirectJournalMutation(context, journalItemMatch[1]!, method);
    }
  }

  // ---- 4. Period locking & two-person reopen (B87-R05, Negative Case 3) ---------------------------------
  if (method === "POST" && path === "/v1/finance/b87/periods") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const period = await service.setAccountingPeriodState(context, body, key);
    return { status: 200, data: { period } };
  }

  if (method === "POST" && path === "/v1/finance/b87/periods/reopen") {
    assertAllowedQueryParams(url, [], `${method} ${path}`);
    const key = requireIdempotencyHeader(input.idempotencyKey);
    const body = await input.readBody();
    const period = await service.reopenAccountingPeriod(context, body, key);
    return { status: 200, data: { period } };
  }

  // ---- 5. Account balance, trial balance & decoupled order/source lineage (B87-R05, Constraint 1) -------
  if (method === "GET" && path === "/v1/finance/b87/balances") {
    assertAllowedQueryParams(
      url,
      ["legalEntityId", "currency", "accountCode", "throughPeriod"],
      `${method} ${path}`,
    );
    const legalEntityId = url.searchParams.get("legalEntityId") ?? "";
    const currency = url.searchParams.get("currency") ?? "";
    const accountCode = url.searchParams.get("accountCode") ?? "";
    const throughPeriod = url.searchParams.get("throughPeriod") ?? undefined;
    const balance = await service.getAccountBalanceReport(context, {
      legalEntityId,
      currency,
      accountCode,
      ...(throughPeriod === undefined ? {} : { throughPeriod }),
    });
    return { status: 200, data: { balance } };
  }

  if (method === "GET" && path === "/v1/finance/b87/trial-balance") {
    assertAllowedQueryParams(url, ["legalEntityId", "currency", "throughPeriod"], `${method} ${path}`);
    const legalEntityId = url.searchParams.get("legalEntityId") ?? "";
    const currency = url.searchParams.get("currency") ?? "";
    const throughPeriod = url.searchParams.get("throughPeriod") ?? undefined;
    const trialBalance = await service.getTrialBalanceReport(context, {
      legalEntityId,
      currency,
      ...(throughPeriod === undefined ? {} : { throughPeriod }),
    });
    return { status: 200, data: { trialBalance } };
  }

  if (method === "GET" && path === "/v1/finance/b87/lineage") {
    assertAllowedQueryParams(
      url,
      ["legalEntityId", "orderId", "sourceReference", "paymentReference"],
      `${method} ${path}`,
    );
    const legalEntityId = url.searchParams.get("legalEntityId") ?? "";
    const orderId = url.searchParams.get("orderId") ?? undefined;
    const sourceReference = url.searchParams.get("sourceReference") ?? undefined;
    const paymentReference = url.searchParams.get("paymentReference") ?? undefined;
    const lineage = await service.traceSourceLineage(context, {
      legalEntityId,
      ...(orderId === undefined ? {} : { orderId }),
      ...(sourceReference === undefined ? {} : { sourceReference }),
      ...(paymentReference === undefined ? {} : { paymentReference }),
    });
    return { status: 200, data: { lineage } };
  }

  throw new DomainError("RESOURCE_NOT_FOUND", "B87 finance subledger route was not found");
}
