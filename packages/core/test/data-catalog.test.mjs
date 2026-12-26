import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
  assertSafeEventPayload,
  classifyEventSchemaVersion,
  DATA_DICTIONARY,
  DOMAIN_AGGREGATE_CONTRACTS,
  DOMAIN_AGGREGATE_TYPES,
  DomainError,
  EVENT_CONTRACT_CATALOG,
  LifeTimeMachineRuntime,
  POSTGRES_DATA_TENANT_TABLES,
  SUPPORTED_EVENT_SCHEMA_VERSIONS,
  validateDataDictionary,
  validateDomainAggregateContracts,
} from "../dist/index.js";
import { createCapabilityRegistry } from "../../capabilities/dist/index.js";

test("B02 data dictionary covers the exact schema-v7 table surface", async () => {
  const result = validateDataDictionary();
  assert.equal(result.tableCount, POSTGRES_DATA_TENANT_TABLES.length + 1);
  assert.ok(result.fieldCount >= 60);
  const migrationRoot = new URL("../../../infra/postgres/migrations/", import.meta.url);
  const migrationFiles = (await readdir(migrationRoot)).filter((name) => name.endsWith(".sql")).sort();
  const migrations = (await Promise.all(migrationFiles.map((name) => readFile(new URL(name, migrationRoot), "utf8")))).join("\n");
  const createdTables = new Set([...migrations.matchAll(/CREATE TABLE IF NOT EXISTS ltm\.([a-z_]+)/g)].map((match) => match[1]));
  assert.deepEqual(createdTables, new Set(DATA_DICTIONARY.map((table) => table.table)));
  assert.deepEqual(
    new Set(DATA_DICTIONARY.filter((table) => table.tenantScoped).map((table) => table.table)),
    new Set(POSTGRES_DATA_TENANT_TABLES),
  );
});

test("every classified field declares retention, encryption, and access purposes", () => {
  for (const table of DATA_DICTIONARY) {
    for (const field of table.fields) {
      assert.ok(field.retentionPolicy.length > 0);
      assert.match(field.encryptionControl, /encryption|at_rest/);
      assert.ok(field.allowedPurposes.length > 0);
      assert.equal(new Set(field.allowedPurposes).size, field.allowedPurposes.length);
    }
  }
});

test("B02-R01 and B02-R02 canonical 14-aggregate boundaries and resource envelopes validate cleanly and fail closed on tampering", () => {
  assert.equal(DOMAIN_AGGREGATE_TYPES.length, 14);
  const result = validateDomainAggregateContracts();
  assert.equal(result.aggregateCount, 14);

  const requiredAggregates = [
    "user",
    "participant",
    "asset",
    "consent",
    "generation_job",
    "work",
    "share",
    "family",
    "order",
    "product",
    "partner",
    "settlement",
    "deletion_request",
    "audit_record",
  ];
  assert.deepEqual([...DOMAIN_AGGREGATE_TYPES].sort(), [...requiredAggregates].sort());

  for (const contract of DOMAIN_AGGREGATE_CONTRACTS) {
    assert.ok(contract.globalIdField.length > 0);
    assert.ok(contract.tenantScopeField === "tenant_id" || contract.tenantScopeField === "partner_id");
    assert.ok(contract.actorField.length > 0);
    assert.ok(contract.stateMachineVersionField.length > 0);
    assert.ok(contract.createdAtField.length > 0);
    assert.ok(contract.updatedAtField.length > 0);
    if (contract.deletionSemantics === "append_only_immutable") {
      assert.equal(contract.optimisticConcurrencyField, null);
    } else {
      assert.equal(contract.optimisticConcurrencyField, "version");
    }
  }

  assert.throws(
    () => validateDomainAggregateContracts(DOMAIN_AGGREGATE_CONTRACTS.slice(1)),
    /Missing domain aggregate contracts/,
  );
  assert.throws(
    () =>
      validateDomainAggregateContracts(
        DOMAIN_AGGREGATE_CONTRACTS.map((entry) =>
          entry.aggregateType === "order" ? { ...entry, optimisticConcurrencyField: null } : entry,
        ),
      ),
    /requires an optimisticConcurrencyField/,
  );
});

test("B02-R03 and B02-R04 event contracts enforce schema-version classification and reject raw face or payment credentials", () => {
  assert.ok(EVENT_CONTRACT_CATALOG.length >= 6);
  for (const contract of EVENT_CONTRACT_CATALOG) {
    assert.ok(SUPPORTED_EVENT_SCHEMA_VERSIONS.includes(contract.schemaVersion));
    assert.equal(contract.unknownVersionPolicy, "quarantine_rejected");
    assert.ok(contract.prohibitedPayloadClasses.includes("raw_face_media"));
    assert.ok(contract.prohibitedPayloadClasses.includes("payment_credentials"));
  }

  assertSafeEventPayload({
    projectId: "proj-1",
    amountMinor: 1200,
    currency: "CNY",
    artifactSha256: "a".repeat(64),
  });

  assert.throws(
    () => assertSafeEventPayload({ nested: { rawFaceImage: "bytes" } }),
    (error) => error instanceof DomainError && error.code === "VALIDATION_FAILED" && /prohibited sensitive field/.test(error.message),
  );
  assert.throws(
    () => assertSafeEventPayload({ payment: { cardNumber: "4111111111111111" } }),
    (error) => error instanceof DomainError && error.code === "VALIDATION_FAILED" && /cardNumber/.test(error.message),
  );
  assert.throws(
    () => assertSafeEventPayload({ preview: "data:image/jpeg;base64,/9j/4AAQSkZJRgABAQ==" }),
    (error) => error instanceof DomainError && error.code === "VALIDATION_FAILED" && /raw media data URIs/.test(error.message),
  );

  assert.deepEqual(classifyEventSchemaVersion(undefined, { projectId: "proj-1" }), {
    version: "ltm.event.v1",
    supported: true,
  });
  assert.deepEqual(classifyEventSchemaVersion(undefined, { schemaVersion: "v1" }), {
    version: "v1",
    supported: true,
  });
  assert.deepEqual(classifyEventSchemaVersion(undefined, { schemaVersion: "1.0.0" }), {
    version: "1.0.0",
    supported: true,
  });
  assert.deepEqual(classifyEventSchemaVersion(undefined, { schemaVersion: "ltm.mobile.telemetry.v1" }), {
    version: "ltm.mobile.telemetry.v1",
    supported: true,
  });
  assert.deepEqual(classifyEventSchemaVersion(undefined, { schemaVersion: "external.vendor.v1" }), {
    version: "external.vendor.v1",
    supported: false,
  });
  assert.deepEqual(classifyEventSchemaVersion(undefined, { schemaVersion: "ltm.event.v99" }), {
    version: "ltm.event.v99",
    supported: false,
  });
  assert.throws(
    () => classifyEventSchemaVersion("   ", {}),
    (error) => error instanceof DomainError && error.code === "VALIDATION_FAILED",
  );
});

test("B02 publishContracts capability enforces canonical aggregate boundaries and server-side catalog verification", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ltm-b02-cap-"));
  const runtime = new LifeTimeMachineRuntime({ databasePath: join(dir, "runtime.sqlite") });
  const registry = createCapabilityRegistry();
  const adminActor = {
    actorId: "platform-admin-1",
    tenantId: "tenant-b02",
    roles: ["platform_admin"],
    purpose: "platform_architecture",
    requestId: "req-b02-1",
  };
  try {
    const valid = await registry.execute(runtime, "B02", {
      actor: adminActor,
      idempotencyKey: "idem-b02-valid",
      input: {
        contractVersion: "2.0.0",
        schemaVersion: "7.0.0",
        aggregateTypes: ["participant", "consent", "order", "deletion_request"],
        compatibility: "backward",
        sensitiveFieldsClassified: true,
      },
    });
    assert.equal(valid.batchId, "B02");
    assert.equal(valid.recordId, "2.0.0");
    const persisted = runtime.getRecord(adminActor, "platform.contract-releases", valid.recordId);
    assert.equal(persisted.data.verifiedAggregateCount, 14);
    assert.equal(persisted.data.verifiedTableCount, POSTGRES_DATA_TENANT_TABLES.length + 1);

    await assert.rejects(
      () =>
        registry.execute(runtime, "B02", {
          actor: adminActor,
          idempotencyKey: "idem-b02-unknown-agg",
          input: {
            contractVersion: "2.0.1",
            schemaVersion: "7.0.0",
            aggregateTypes: ["participant", "invented_unregistered_aggregate"],
            compatibility: "backward",
            sensitiveFieldsClassified: true,
          },
        }),
      (error) =>
        error instanceof DomainError &&
        error.code === "VALIDATION_FAILED" &&
        /invented_unregistered_aggregate/.test(error.message),
    );
  } finally {
    runtime.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
