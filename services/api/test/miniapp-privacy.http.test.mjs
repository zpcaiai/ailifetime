import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { once } from 'node:events';
import { createRequire } from 'node:module';
import { runInNewContext } from 'node:vm';
import { DatabaseSync } from 'node:sqlite';
import { createApiServer, StaticTokenAuthenticator } from '../dist/index.js';
import { timelineFixture } from './timeline-fixtures.mjs';
const require = createRequire(import.meta.url), ts = require('typescript');

test('mini-app privacy adapter executes durable self withdrawal, idempotent replay and query through real HTTP/SQL', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'mini-privacy-sql-'));
  const f = await timelineFixture(join(dir, 'runtime.sqlite'), { verifiedConsent: true });
  const server = createApiServer({ runtime: f.runtime, capabilityRegistry: f.registry, appEnvironment: 'test', staticDirectory: null,
    authenticator: new StaticTokenAuthenticator([
      { token: 'privacy-owner-fixture-token', actorId: 'user', tenantId: 'tenant', roles: ['consumer'], allowedPurposes: ['privacy_rights', 'age_transformation'] },
      { token: 'privacy-other-fixture-token', actorId: 'other', tenantId: 'tenant', roles: ['consumer'], allowedPurposes: ['privacy_rights'] },
    ]) });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;
  const headers = { authorization: 'Bearer privacy-owner-fixture-token', 'X-Purpose': 'privacy_rights', 'Content-Type': 'application/json' };
  const request = async (path, options = {}) => {
    const res = await fetch(base + path, { method: options.method ?? 'POST', headers: { ...headers, ...options.headers },
      body: options.body === undefined ? undefined : JSON.stringify(options.body) });
    const body = await res.json(); if (!res.ok) throw new Error('PRIVACY_HTTP_' + res.status); return body;
  };
  const source = readFileSync(new URL('../../../apps/xhs-mini/src/services/real-privacy-rights.ts', import.meta.url), 'utf8');
  const code = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const client = {}; runInNewContext(code, { exports: client });
  try {
    const legacy = await fetch(base + '/v1/data-rights/requests', { method: 'POST', headers,
      body: JSON.stringify({ type: 'withdraw-consent', scope: {}, verification_method: 'mp-xhs-session-bound' }) });
    assert.equal(legacy.status, 404);
    const attacker = await fetch(base + '/v1/commands', { method: 'POST', headers: {
      ...headers, authorization: 'Bearer privacy-other-fixture-token', 'Idempotency-Key': 'privacy-attacker-request-01',
    }, body: JSON.stringify({ command: 'rights-request.submit', input: {
      requestId: 'privacy-attacker-request-01', participantId: 'user', requestType: 'delete', requestedProcessingPurpose: 'all',
    } }) });
    assert.equal(attacker.status, 403);
    const timelineHeaders = { ...headers, 'X-Purpose': 'age_transformation' };
    assert.equal((await fetch(base + '/v1/timelines/root', { headers: timelineHeaders })).status, 200);
    const key = 'privacy-withdraw-request-0001';
    const first = await client.submitPrivacyForSelf(request, 'withdraw', key, () => true);
    assert.equal(first.requestId, key); assert.equal(first.requestType, 'withdraw');
    assert.equal(first.status, 'propagation_pending'); assert.ok(first.progress.pending > 0);
    assert.equal(first.progress.succeeded, 0); assert.equal(first.review.approvals, 0);
    assert.deepEqual({ ...await client.submitPrivacyForSelf(request, 'withdraw', key, () => true) }, { ...first });
    const cases = await client.listPrivacyRequests(request, () => true);
    assert.equal(cases.length, 1); assert.equal(cases[0].requestId, key);
    const denied = await fetch(base + '/v1/timelines/root', { headers: timelineHeaders });
    assert.equal(denied.status, 409); assert.equal((await denied.json()).error.code, 'CONSENT_WITHDRAWN');
    const observer = new DatabaseSync(join(dir, 'runtime.sqlite'), { readOnly: true });
    try {
      const rows = observer.prepare('SELECT id, data_json FROM records WHERE tenant_id=? AND collection=? AND deleted_at IS NULL').all('tenant', 'privacy.rights-requests');
      assert.equal(rows.length, 1); assert.equal(rows[0].id, key);
      assert.equal(JSON.parse(rows[0].data_json).requestType, 'withdraw');
    } finally { observer.close(); }
    console.log(JSON.stringify({ evidence: 'LOCAL_REAL_SQL_HTTP_PRIVACY', pid: process.pid, requestId: key, status: first.status, tasks: first.progress.total }));
  } finally {
    await new Promise(resolve => server.close(resolve)); f.runtime.close(); await rm(dir, { recursive: true, force: true });
  }
});
