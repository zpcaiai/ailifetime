import assert from "node:assert/strict";
import { test } from "node:test";
import pg from "pg";
import { assertCallbackOutbox, observeCallbackOutbox } from "../elmpay-acceptance.mjs";

test("callback observation uses actual PostgreSQL bindings and one stable outbox per command", async t => {
  assert.ok(process.env.LTM_ACCEPTANCE_TEST_POSTGRES_URL, "An isolated PostgreSQL test database is required");
  const admin = new pg.Client({ connectionString: process.env.LTM_ACCEPTANCE_TEST_POSTGRES_URL });
  const readUrl = new URL(process.env.LTM_ACCEPTANCE_TEST_POSTGRES_URL);
  readUrl.username = "acceptance_reader";
  const reader = new pg.Client({ connectionString: readUrl.href });
  await admin.connect();
  await reader.connect();
  t.after(async () => { await reader.end(); await admin.end(); });
  const tenant = "acceptance-tenant", otherTenant = "other-tenant";
  const checkout = "photo-" + "a".repeat(64), ageCheckout = "photo-" + "b".repeat(64);
  const styles = Array.from({ length: 9 }, (_, i) => "style-" + i);
  async function record(tenantId, collection, id, data) {
    await admin.query("INSERT INTO ltm.records(tenant_id,collection,id,data) VALUES($1,$2,$3,$4::jsonb)",
      [tenantId, collection, id, JSON.stringify(data)]);
  }
  async function purchase(tenantId, id, styleIds) {
    await record(tenantId, "commerce.photo-purchases", id, {
      scope: { sku: styleIds ? "wardrobe-series" : "selected-age", amountMinor: styleIds ? 1990 : 590, currency: "CNY", styleIds },
    });
    const commands = styleIds ? styleIds.map(style => id + ":" + style) : [id + ":age"];
    for (const command of commands) {
      await record(tenantId, "commerce.photo-command-bindings", command, {
        kind: "photo_command_binding.v1", purchaseId: id, commandId: command,
      });
    }
    return commands;
  }
  async function event(tenantId, id, command) {
    await admin.query("INSERT INTO ltm.outbox(tenant_id,id,aggregate_type,aggregate_id,event_type,payload) VALUES($1,$2,'external_command',$3,'external_command.requested','{}')",
      [tenantId, id, command]);
  }
  const commands = await purchase(tenant, checkout, styles);
  await purchase(otherTenant, checkout, styles);
  await event(otherTenant, "foreign-event", commands[0]);
  const baseline = await observeCallbackOutbox(reader, tenant, checkout, 1990);
  await t.test("nine bound wardrobe commands exclude foreign tenant events", () => {
    assert.deepEqual(baseline.commandIds, commands);
    assert.deepEqual(baseline.outbox, []);
  });
  for (const [index, command] of commands.entries()) await event(tenant, "event-" + index, command);
  const first = await observeCallbackOutbox(reader, tenant, checkout, 1990);
  await t.test("one event per style survives an unchanged repeat observation", async () => {
    assertCallbackOutbox(first, baseline);
    assertCallbackOutbox(await observeCallbackOutbox(reader, tenant, checkout, 1990), first);
    assert.equal(first.outbox.length, 9);
  });
  await t.test("a duplicate for one style is rejected", async () => {
    await event(tenant, "duplicate-event", commands[0]);
    const duplicate = await observeCallbackOutbox(reader, tenant, checkout, 1990);
    assert.throws(() => assertCallbackOutbox(duplicate, first));
    await admin.query("DELETE FROM ltm.outbox WHERE tenant_id=$1 AND id='duplicate-event'", [tenant]);
  });
  await t.test("missing and replaced outbox records fail repeat verification", async () => {
    await admin.query("DELETE FROM ltm.outbox WHERE tenant_id=$1 AND id='event-8'", [tenant]);
    const missing = await observeCallbackOutbox(reader, tenant, checkout, 1990);
    assert.throws(() => assertCallbackOutbox(missing, first));
    await event(tenant, "replacement-event", commands[8]);
    const replaced = await observeCallbackOutbox(reader, tenant, checkout, 1990);
    assert.equal(replaced.outbox.length, 9);
    assert.throws(() => assertCallbackOutbox(replaced, first));
  });
  await t.test("wrong amount, unknown purchase and missing bindings fail closed", async () => {
    await assert.rejects(observeCallbackOutbox(reader, tenant, checkout, 990));
    await assert.rejects(observeCallbackOutbox(reader, "unknown-tenant", checkout, 1990));
    await admin.query("DELETE FROM ltm.records WHERE tenant_id=$1 AND collection='commerce.photo-command-bindings' AND id=$2",
      [tenant, commands[0]]);
    await assert.rejects(observeCallbackOutbox(reader, tenant, checkout, 1990));
    const state = await reader.query("SELECT current_setting('transaction_read_only') AS read_only, current_setting('app.tenant_id',true) AS tenant");
    assert.equal(state.rows[0].read_only, "off");
    assert.equal(state.rows[0].tenant, "");
  });
  await t.test("ordinary age orders keep a single bound command", async () => {
    const ageCommands = await purchase(tenant, ageCheckout);
    const before = await observeCallbackOutbox(reader, tenant, ageCheckout, 590);
    await event(tenant, "age-event", ageCommands[0]);
    const after = await observeCallbackOutbox(reader, tenant, ageCheckout, 590);
    assertCallbackOutbox(after, before);
    assert.deepEqual(after.commandIds, [ageCheckout + ":age"]);
  });
  await t.test("the observation identity has no write or RLS bypass privileges", async () => {
    const role = await reader.query("SELECT rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user");
    assert.deepEqual(role.rows, [{ rolsuper: false, rolbypassrls: false }]);
    await assert.rejects(reader.query("INSERT INTO ltm.records(tenant_id,collection,id,data) VALUES('invalid','test','unauthorized','{}')"),
      error => error.code === "42501");
  });
});
