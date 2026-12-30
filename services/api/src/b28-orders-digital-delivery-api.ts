import type {
  CommerceFinanceRepository,
  PaymentAdapter,
} from "@ltm/commerce-platform";
import {
  DomainError,
  type ActorContext,
  type LifeTimeMachineRuntimePort,
} from "@ltm/core";
import {
  assertB28ClosedObjectKeys,
  requireB28Identifier,
  requireB28IdempotencyKey,
} from "./b28-orders-digital-delivery-engine.js";
import {
  B28OrdersDigitalDeliveryService,
  assertAuthenticatedB28Actor,
  type B28ArtifactObjectFetcherPort,
} from "./b28-orders-digital-delivery-service.js";

export interface B28OrdersDigitalDeliveryHttpInput {
  readonly method: string;
  readonly path: string;
  readonly url: URL;
  readonly context: ActorContext;
  readonly idempotencyKey?: string;
  readonly readBody: () => Promise<unknown>;
  readonly runtime: LifeTimeMachineRuntimePort;
  readonly commerceRepository: CommerceFinanceRepository;
  readonly artifactFetcher?: B28ArtifactObjectFetcherPort;
  readonly paymentAdapter?: PaymentAdapter;
  readonly paymentWebhookSecret?: string;
  readonly giftPepperSecret?: string;
  readonly appEnvironment?: string;
  readonly now?: () => Date;
}

export type B28HttpResult = Readonly<{
  status: number;
  data: unknown;
  headers?: Readonly<Record<string, string>>;
}>;

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";

const ORDER_ITEM_ROUTE = new RegExp(`^/v1/commerce/b28/orders/(${ID})$`, "u");
const ORDER_VERIFY_CONSENT_ROUTE = new RegExp(
  `^/v1/commerce/b28/orders/(${ID})/verify-consent$`,
  "u",
);
const ORDER_SETTLE_ROUTE = new RegExp(`^/v1/commerce/b28/orders/(${ID})/settle$`, "u");
const ORDER_WORKFLOW_ROUTE = new RegExp(`^/v1/commerce/b28/orders/(${ID})/workflow$`, "u");
const ORDER_DELIVERABLES_ROUTE = new RegExp(
  `^/v1/commerce/b28/orders/(${ID})/deliverables$`,
  "u",
);
const ORDER_DOWNLOAD_TOKENS_ROUTE = new RegExp(
  `^/v1/commerce/b28/orders/(${ID})/deliverables/(${ID})/download-tokens$`,
  "u",
);
const ORDER_DOWNLOAD_EXEC_ROUTE = new RegExp(
  `^/v1/commerce/b28/orders/(${ID})/deliverables/(${ID})/download$`,
  "u",
);
const ORDER_STORAGE_FAULT_ROUTE = new RegExp(
  `^/v1/commerce/b28/orders/(${ID})/deliverables/(${ID})/simulate-storage-fault$`,
  "u",
);
const ORDER_REMEDIES_ROUTE = new RegExp(`^/v1/commerce/b28/orders/(${ID})/remedies$`, "u");
const ORDER_LIFECYCLE_ROUTE = new RegExp(`^/v1/commerce/b28/orders/(${ID})/lifecycle$`, "u");
const ORDER_RECEIPT_ROUTE = new RegExp(`^/v1/commerce/b28/orders/(${ID})/receipt$`, "u");

const B28_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "cache-control": "private, no-store, must-revalidate",
  "x-robots-tag": "noindex, nofollow, noarchive, nosnippet",
});

function assertAllowedQueryParams(url: URL, allowed: readonly string[], label: string): void {
  const allowedSet = new Set(allowed);
  for (const key of url.searchParams.keys()) {
    if (!allowedSet.has(key) || url.searchParams.getAll(key).length > 1) {
      throw new DomainError(
        "VALIDATION_FAILED",
        `Unsupported or duplicate query parameter '${key}' on ${label}`,
      );
    }
  }
}

function respond(status: number, data: unknown): B28HttpResult {
  return Object.freeze({
    status,
    data,
    headers: B28_SECURITY_HEADERS,
  });
}

export async function handleB28OrdersDigitalDeliveryRequest(
  input: B28OrdersDigitalDeliveryHttpInput,
): Promise<B28HttpResult | undefined> {
  const { method, path, url, context } = input;
  if (path !== "/v1/commerce/b28" && !path.startsWith("/v1/commerce/b28/")) {
    return undefined;
  }

  const clock = input.now ?? (() => input.runtime.currentTime());
  const nowMs = clock().getTime();
  const service = new B28OrdersDigitalDeliveryService(input.runtime, {
    commerceRepository: input.commerceRepository,
    ...(input.artifactFetcher === undefined ? {} : { artifactFetcher: input.artifactFetcher }),
    ...(input.paymentAdapter === undefined ? {} : { paymentAdapter: input.paymentAdapter }),
    ...(input.paymentWebhookSecret === undefined
      ? {}
      : { paymentWebhookSecret: input.paymentWebhookSecret }),
    ...(input.giftPepperSecret === undefined ? {} : { giftPepperSecret: input.giftPepperSecret }),
    ...(input.now === undefined ? {} : { now: input.now }),
  });

  // 1. GET /v1/commerce/b28/policy
  if (method === "GET" && path === "/v1/commerce/b28/policy") {
    assertAuthenticatedB28Actor(context, "read", nowMs);
    assertAllowedQueryParams(url, [], "GET /v1/commerce/b28/policy");
    return respond(200, service.getPolicyDescriptor(context));
  }

  // 2. POST /v1/commerce/b28/orders
  if (method === "POST" && path === "/v1/commerce/b28/orders") {
    assertAuthenticatedB28Actor(context, "buyer_or_partner_mutate", nowMs);
    assertAllowedQueryParams(url, [], "POST /v1/commerce/b28/orders");
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.createOrder(context, body, idem);
    return respond(res.replayed ? 200 : 201, {
      order: res.value,
      replayed: res.replayed,
    });
  }

  // 3. GET /v1/commerce/b28/orders/:orderId
  const orderItemMatch = ORDER_ITEM_ROUTE.exec(path);
  if (method === "GET" && orderItemMatch !== null) {
    assertAuthenticatedB28Actor(context, "read", nowMs);
    assertAllowedQueryParams(url, [], "GET /v1/commerce/b28/orders/:orderId");
    const order = await service.getOrder(context, orderItemMatch[1]!);
    return respond(200, { order });
  }

  // 4. POST /v1/commerce/b28/orders/:orderId/verify-consent
  const verifyConsentMatch = ORDER_VERIFY_CONSENT_ROUTE.exec(path);
  if (method === "POST" && verifyConsentMatch !== null) {
    assertAuthenticatedB28Actor(context, "buyer_or_partner_mutate", nowMs);
    assertAllowedQueryParams(url, [], "POST /v1/commerce/b28/orders/:orderId/verify-consent");
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.recordParticipantConsentVerification(
      context,
      verifyConsentMatch[1]!,
      body,
      idem,
    );
    return respond(200, {
      order: res.value,
      replayed: res.replayed,
    });
  }

  // 5. POST /v1/commerce/b28/orders/:orderId/settle
  const settleMatch = ORDER_SETTLE_ROUTE.exec(path);
  if (method === "POST" && settleMatch !== null) {
    assertAuthenticatedB28Actor(context, "buyer_or_partner_mutate", nowMs);
    assertAllowedQueryParams(url, [], "POST /v1/commerce/b28/orders/:orderId/settle");
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.settleOrderFromVerifiedPaymentOrCredits(
      context,
      settleMatch[1]!,
      body,
      idem,
    );
    return respond(200, {
      ...res.value,
      replayed: res.replayed,
    });
  }

  // 6. POST /v1/commerce/b28/orders/:orderId/workflow
  const workflowMatch = ORDER_WORKFLOW_ROUTE.exec(path);
  if (method === "POST" && workflowMatch !== null) {
    assertAuthenticatedB28Actor(context, "privileged_mutate", nowMs);
    assertAllowedQueryParams(url, [], "POST /v1/commerce/b28/orders/:orderId/workflow");
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.applyVerifiedWorkflowProgressAndDeliverables(
      context,
      workflowMatch[1]!,
      body,
      idem,
    );
    return respond(200, {
      ...res.value,
      replayed: res.replayed,
    });
  }

  // 7. GET /v1/commerce/b28/orders/:orderId/deliverables
  const deliverablesMatch = ORDER_DELIVERABLES_ROUTE.exec(path);
  if (method === "GET" && deliverablesMatch !== null) {
    assertAuthenticatedB28Actor(context, "read", nowMs);
    assertAllowedQueryParams(url, [], "GET /v1/commerce/b28/orders/:orderId/deliverables");
    const deliverables = await service.listOrderDeliverables(context, deliverablesMatch[1]!);
    return respond(200, { deliverables });
  }

  // 8. POST /v1/commerce/b28/orders/:orderId/deliverables/:assetId/download-tokens
  const dlTokenMatch = ORDER_DOWNLOAD_TOKENS_ROUTE.exec(path);
  if (method === "POST" && dlTokenMatch !== null) {
    assertAuthenticatedB28Actor(context, "buyer_or_partner_mutate", nowMs);
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/commerce/b28/orders/:orderId/deliverables/:assetId/download-tokens",
    );
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.issueShortLivedDownloadToken(
      context,
      dlTokenMatch[1]!,
      dlTokenMatch[2]!,
      body,
      idem,
    );
    return respond(res.replayed ? 200 : 201, {
      ...res.value,
      replayed: res.replayed,
    });
  }

  // 9. POST /v1/commerce/b28/orders/:orderId/deliverables/:assetId/download
  const dlExecMatch = ORDER_DOWNLOAD_EXEC_ROUTE.exec(path);
  if (method === "POST" && dlExecMatch !== null) {
    assertAuthenticatedB28Actor(context, "buyer_or_partner_mutate", nowMs);
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/commerce/b28/orders/:orderId/deliverables/:assetId/download",
    );
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.executeVerifiedDownload(
      context,
      dlExecMatch[1]!,
      dlExecMatch[2]!,
      body,
      idem,
    );
    return respond(200, {
      ...res.value,
      replayed: res.replayed,
    });
  }

  // 10. POST /v1/commerce/b28/orders/:orderId/deliverables/:assetId/simulate-storage-fault (sandbox/test only)
  const faultMatch = ORDER_STORAGE_FAULT_ROUTE.exec(path);
  if (method === "POST" && faultMatch !== null) {
    if ((input.appEnvironment ?? "").trim().toLowerCase() === "production") {
      throw new DomainError(
        "AUTH_FORBIDDEN",
        "Simulated delivery storage fault injection is forbidden in production",
        { details: { reasonCode: "TEST_FAULT_INJECTION_FORBIDDEN_IN_PRODUCTION" } },
      );
    }
    assertAuthenticatedB28Actor(context, "privileged_mutate", nowMs);
    assertAllowedQueryParams(
      url,
      [],
      "POST /v1/commerce/b28/orders/:orderId/deliverables/:assetId/simulate-storage-fault",
    );
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const orderId = requireB28Identifier(faultMatch[1]!, "orderId");
    const assetId = requireB28Identifier(faultMatch[2]!, "assetId");
    const deliverables = await service.listOrderDeliverables(context, orderId);
    if (!deliverables.some((d) => d.assetId === assetId)) {
      throw new DomainError(
        "RESOURCE_NOT_FOUND",
        `Delivery asset '${assetId}' does not belong to order '${orderId}'`,
      );
    }
    const body = assertB28ClosedObjectKeys(
      await input.readBody(),
      ["faultMode"],
      "simulate-storage-fault",
    );
    if (body.faultMode !== "corrupt_checksum_once" && body.faultMode !== "unavailable_once") {
      throw new DomainError(
        "VALIDATION_FAILED",
        "faultMode must be 'corrupt_checksum_once' or 'unavailable_once'",
      );
    }
    const res = await service.injectTransientDeliveryStorageFaultForTesting(
      context,
      assetId,
      body.faultMode,
      idem,
    );
    return respond(200, {
      ...res.value,
      replayed: res.replayed,
    });
  }

  // 11. POST /v1/commerce/b28/orders/:orderId/remedies
  const remediesMatch = ORDER_REMEDIES_ROUTE.exec(path);
  if (method === "POST" && remediesMatch !== null) {
    assertAuthenticatedB28Actor(context, "buyer_or_partner_mutate", nowMs);
    assertAllowedQueryParams(url, [], "POST /v1/commerce/b28/orders/:orderId/remedies");
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.executePartialFailureItemRemedy(
      context,
      remediesMatch[1]!,
      body,
      idem,
    );
    return respond(res.replayed ? 200 : 201, {
      ...res.value,
      replayed: res.replayed,
    });
  }

  // 12. POST /v1/commerce/b28/orders/:orderId/lifecycle
  const lifecycleMatch = ORDER_LIFECYCLE_ROUTE.exec(path);
  if (method === "POST" && lifecycleMatch !== null) {
    assertAuthenticatedB28Actor(context, "buyer_or_partner_mutate", nowMs);
    assertAllowedQueryParams(url, [], "POST /v1/commerce/b28/orders/:orderId/lifecycle");
    const idem = requireB28IdempotencyKey(input.idempotencyKey);
    const body = await input.readBody();
    const res = await service.applyLifecycleGovernanceTransition(
      context,
      lifecycleMatch[1]!,
      body,
      idem,
    );
    return respond(200, {
      ...res.value,
      replayed: res.replayed,
    });
  }

  // 13. GET /v1/commerce/b28/orders/:orderId/receipt
  const receiptMatch = ORDER_RECEIPT_ROUTE.exec(path);
  if (method === "GET" && receiptMatch !== null) {
    assertAuthenticatedB28Actor(context, "read", nowMs);
    assertAllowedQueryParams(url, [], "GET /v1/commerce/b28/orders/:orderId/receipt");
    const receipt = await service.getOrderReceiptAndLicenseDossier(context, receiptMatch[1]!);
    return respond(200, { receipt });
  }

  throw new DomainError(
    "RESOURCE_NOT_FOUND",
    `Unknown B28 orders & digital delivery endpoint: ${method} ${path}`,
  );
}
