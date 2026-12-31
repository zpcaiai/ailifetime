import assert from "node:assert/strict";
import test from "node:test";

import { B29DomainError } from "../dist/b29-physical-product-fulfillment-engine.js";
import { B29PhysicalProductFulfillmentService } from "../dist/b29-physical-product-fulfillment-service.js";

test("B29 service constructor rejects missing or identical address/media signing secrets", () => {
  const dummyPool = {};
  assert.throws(
    () =>
      new B29PhysicalProductFulfillmentService(dummyPool, {
        webhookSecret: "",
        addressSigningSecret: "a",
        mediaSigningSecret: "b",
        vendorReceiptSecret: "c",
      }),
    (err) => err instanceof B29DomainError && err.code === "B29_CONFIG_INVALID",
  );
  assert.throws(
    () =>
      new B29PhysicalProductFulfillmentService(dummyPool, {
        webhookSecret: "w",
        addressSigningSecret: "same",
        mediaSigningSecret: "same",
        vendorReceiptSecret: "c",
      }),
    (err) => err instanceof B29DomainError && err.code === "B29_SEPARATE_CREDENTIALS_REQUIRED",
  );
  const valid = new B29PhysicalProductFulfillmentService(dummyPool, {
    webhookSecret: "w-secret",
    addressSigningSecret: "addr-secret",
    mediaSigningSecret: "media-secret",
    vendorReceiptSecret: "rcpt-secret",
  });
  assert.ok(valid);
});
