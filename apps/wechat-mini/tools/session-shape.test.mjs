import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
const now = Date.parse('2030-04-30T12:00:00.000Z');
class Clock extends Date { static now() { return now; } }
function fixture() {
  const module = { exports: {} }, app = { globalData: { session: null } };
  runInNewContext(readFileSync(new URL('../miniprogram/services/session.js', import.meta.url), 'utf8'), {
    module, Date: Clock, getApp: () => app, wx: { removeStorageSync() {} },
  });
  const session = module.exports;
  const candidate = { accessToken: 'synthetic-private-session-token', expiresAt: new Date(now + 3_600_000).toISOString(),
    tenantId: 'synthetic-tenant', actorId: 'synthetic-actor', roles: ['consumer'], purpose: 'age_transformation' };
  const previous = session.set(candidate), continuity = session.captureContinuity();
  return { session, app, candidate, previous, continuity };
}
for (const [label, expiresAt] of [
  ['numeric year', 2031],
  ['non-UTC offset', '2030-04-30T14:00:00.000+01:00'],
  ['missing milliseconds', '2030-04-30T13:00:00Z'],
  ['normalized impossible day', '2030-04-31T01:00:00.000Z'],
  ['over 24 hours', new Date(now + 86_400_001).toISOString()],
  ['expired', new Date(now).toISOString()],
  ['invalid text', 'not-a-date'],
]) test(`WeChat rejects ${label} without replacing a live session or generation`, () => {
  const f = fixture();
  assert.throws(() => f.session.set({ ...f.candidate, expiresAt }), /INVALID_SESSION/);
  assert.equal(f.session.get(), f.previous);
  assert.equal(f.app.globalData.session, f.previous);
  assert.equal(f.continuity(), true);
});
for (const [label, accessToken] of [
  ['short bearer', 's'.repeat(19)],
  ['oversized bearer', 's'.repeat(4097)],
  ['bearer whitespace', 'synthetic private session token'],
  ['non-ASCII bearer', 'synthetic-private-session-登录'],
  ['DEL bearer', 'synthetic-private-session-\u007f'],
  ['CRLF bearer', 'synthetic-private-session-\r\n'],
]) test(`WeChat rejects ${label} without replacing a live session or generation`, () => {
  const f = fixture();
  assert.throws(() => f.session.set({ ...f.candidate, accessToken }), /INVALID_SESSION/);
  assert.equal(f.session.requireSession(), f.previous);
  assert.equal(f.app.globalData.session, f.previous);
  assert.equal(f.continuity(), true);
});
for (const length of [20, 4096]) test(`WeChat accepts canonical 24h expiry and ${length}-byte bearer boundary`, () => {
  const f = fixture(), value = f.session.set({ ...f.candidate, accessToken: 's'.repeat(length),
    expiresAt: new Date(now + 86_400_000).toISOString() });
  assert.equal(f.session.get(), value);
  assert.equal(f.app.globalData.session, value);
  assert.equal(f.continuity(), false);
  assert.equal(value.accessToken.length, length);
  assert.ok(Object.isFrozen(value));
  assert.ok(Object.isFrozen(value.roles));
});
test('WeChat rejected candidate permits an explicit later valid session replacement', () => {
  const f = fixture();
  assert.throws(() => f.session.set({ ...f.candidate, expiresAt: '2030-04-31T01:00:00.000Z' }), /INVALID_SESSION/);
  const next = f.session.set({ ...f.candidate, actorId: 'synthetic-next-actor' });
  assert.equal(f.session.requireSession(), next);
  assert.equal(f.continuity(), false);
});
