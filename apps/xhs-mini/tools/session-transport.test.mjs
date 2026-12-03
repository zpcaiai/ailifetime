import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { runInNewContext } from 'node:vm';
const require = createRequire(new URL('../package.json', import.meta.url)), ts = require('typescript');
function transport(token = 'synthetic-xhs-owner-token') {
  const source = readFileSync(new URL('../src/services/api.ts', import.meta.url), 'utf8');
  const tree = ts.createSourceFile('api.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const names = ['validateProductionApiOrigin', 'requestLive', 'setAccessToken'];
  const selected = tree.statements.filter(n => names.includes(n.name?.text)).map(n => n.getText(tree)).join('\n');
  assert.equal(tree.statements.filter(n => names.includes(n.name?.text)).length, names.length);
  const code = ts.transpileModule(selected + '\nexport {requestLive};', { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const calls = [], exports = {}, context = { exports, currentAccessToken: token, DEFAULT_API_BASE_URL: 'https://api.fixture.product.cn', Error,
    uni: { request: input => calls.push(input) } };
  runInNewContext(code, context); return { api: exports, calls, context };
}
test('XHS shared transport rejects stale protected success,401 and failure while preserving the new token', async () => {
  for (const outcome of ['success', '401', 'network']) {
    const f = transport(), pending = f.api.requestLive({ path: 'https://api.fixture.product.cn/v1/orders/order_1', method: 'GET', headers: { Authorization: 'Bearer synthetic-xhs-owner-token' } });
    f.api.setAccessToken('synthetic-xhs-new-token');
    if (outcome === 'network') f.calls[0].fail(); else f.calls[0].success({ statusCode: outcome === '401' ? 401 : 200, data: { ownerOnly: true } });
    await assert.rejects(pending, /MINI_PROGRAM_SESSION_CHANGED/); assert.equal(f.context.currentAccessToken, 'synthetic-xhs-new-token');
  }
});
test('XHS session exchanges reject superseded identity responses while public templates stay available', async () => {
  const f = transport(null);
  const pending = f.api.requestLive({ path: 'https://identity.fixture.product.cn/v1/mini-program/sessions', method: 'POST', headers: {} }, 'https://identity.fixture.product.cn');
  f.api.setAccessToken('synthetic-new-session'); f.calls[0].success({ statusCode: 200, data: { access_token: 'late-session' } });
  await assert.rejects(pending, /MINI_PROGRAM_SESSION_CHANGED/);
  const publicRead = f.api.requestLive({ path: 'https://api.fixture.product.cn/v1/templates', method: 'GET', headers: {} });
  f.api.setAccessToken('another-session'); f.calls[1].success({ statusCode: 200, data: [] }); await publicRead;
  await assert.rejects(f.api.requestLive({ path: 'https://api.fixture.product.cn/v1/orders/one', method: 'GET', headers: { Authorization: 'Bearer old-token' } }), /MINI_PROGRAM_SESSION_CHANGED/);
  assert.equal(f.calls.length, 2);
});
