import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { runInNewContext } from 'node:vm';

const require = createRequire(new URL('../package.json', import.meta.url));
const ts = require('typescript');
const now = Date.parse('2030-04-30T12:00:00.000Z');
class Clock extends Date { static now() { return now; } }

function adapter(platform) {
  const source = readFileSync(new URL('../src/utils/xhs-platform.ts', import.meta.url), 'utf8');
  const tree = ts.createSourceFile('platform.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  // Select the compile-time platform assignment; session logic remains unmodified.
  const selected = ts.transform(tree, [context => {
    const visit = node => ts.isExpressionStatement(node) && ts.isBinaryExpression(node.expression) &&
      ts.isIdentifier(node.expression.left) && node.expression.left.text === 'platform' &&
      ts.isStringLiteral(node.expression.right) && node.expression.right.text !== platform
      ? ts.factory.createEmptyStatement() : ts.visitEachChild(node, visit, context);
    return root => ts.visitNode(root, visit);
  }]);
  const code = ts.transpileModule(ts.createPrinter().printFile(selected.transformed[0]), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  selected.dispose();
  const exports = {}, calls = [];
  runInNewContext(code, { exports, Date: Clock, uni: { login: handlers => calls.push(handlers) } });
  const valid = expires_at => ({ platform, access_token: 'synthetic-private-session-token', expires_at });
  return { exports, calls, valid };
}

for (const platform of ['mp-xhs', 'mp-weixin']) {
  for (const [label, expiry] of [
    ['numeric year', 2031],
    ['non-UTC offset', '2030-04-30T14:00:00.000+01:00'],
    ['missing milliseconds', '2030-04-30T13:00:00Z'],
    ['normalized impossible day', '2030-04-31T01:00:00.000Z'],
    ['lifetime over 24 hours', new Date(now + 86_400_001).toISOString()],
    ['expired', new Date(now).toISOString()],
    ['invalid text', 'not-a-date'],
  ]) test(`${platform} rejects session expiry: ${label}, then allows a fresh login`, async () => {
    const f = adapter(platform);
    const rejected = f.exports.exchangePlatformSession(async request => {
      assert.equal(request.platform, platform);
      return f.valid(expiry);
    });
    f.calls[0].success({ code: 'synthetic-native-login-code' });
    await assert.rejects(rejected, { message: 'MINI_PROGRAM_SESSION_INVALID' });
    const retry = f.exports.exchangePlatformSession(async () => f.valid(new Date(now + 60_000).toISOString()));
    assert.equal(f.calls.length, 2);
    f.calls[1].success({ code: 'synthetic-fresh-login-code' });
    assert.equal((await retry).platform, platform);
  });

  test(`${platform} accepts canonical live expiry at the 24 hour boundary with one native exchange`, async () => {
    const f = adapter(platform);
    let exchanged = 0;
    const first = f.exports.exchangePlatformSession(async () => {
      exchanged++;
      return f.valid(new Date(now + 86_400_000).toISOString());
    });
    const second = f.exports.exchangePlatformSession(() => assert.fail('concurrent exchange must be coalesced'));
    assert.equal(f.calls.length, 1);
    f.calls[0].success({ code: 'synthetic-native-login-code' });
    const [left, right] = await Promise.all([first, second]);
    assert.equal(left, right);
    assert.equal(exchanged, 1);
    assert.equal(left.expires_at, new Date(now + 86_400_000).toISOString());
  });
}
