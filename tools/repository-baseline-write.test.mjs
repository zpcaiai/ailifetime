import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { collectRepositoryBaseline } from './repository-baseline.mjs';

const names = ['inventory.json', 'command-log.ndjson', 'dependency-plan.json', 'risk-register.json', 'baseline-report.json', 'baseline-report.md'];
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'baseline-owned-write-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, '.ai-life-time-machine/skill-package/manifests'), { recursive: true });
  writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'synthetic-write-boundary', scripts: {} }));
  writeFileSync(join(root, '.ai-life-time-machine/skill-package/manifests/batches.json'),
    readFileSync(new URL('../.ai-life-time-machine/skill-package/manifests/batches.json', import.meta.url)));
  const output = join(root, '.artifacts/output');
  mkdirSync(output, { recursive: true, mode: 0o700 });
  return { root, output };
}

for (const emitBundle of [false, true]) {
  for (const kind of ['regular', 'symlink']) {
    for (const name of names) {
      test(`${emitBundle ? 'bundle' : 'summary'} preserves existing ${kind} temporary entry for ${name}`, t => {
        const { root, output } = fixture(t);
        const temporary = join(output, `.${name}.${process.pid}.tmp`);
        const target = join(root, 'synthetic-existing-data');
        const original = Buffer.from('synthetic pre-existing evidence must survive a failed write');
        writeFileSync(target, original, { mode: 0o600 });
        if (kind === 'regular') writeFileSync(temporary, original, { mode: 0o600 });
        else symlinkSync(target, temporary);
        const before = lstatSync(temporary);
        assert.throws(() => collectRepositoryBaseline({ root, outputDirectory: output, emitBundle }), { code: 'EEXIST' });
        assert.equal(existsSync(temporary), true, 'failed exclusive creation must not delete a pre-existing entry');
        const after = lstatSync(temporary);
        assert.equal(after.dev, before.dev);
        assert.equal(after.ino, before.ino);
        assert.equal(after.mode, before.mode);
        assert.deepEqual(readFileSync(target), original);
        assert.deepEqual(readFileSync(temporary), original);
        if (kind === 'symlink') assert.equal(readlinkSync(temporary), target);
        for (const earlier of names.slice(0, names.indexOf(name))) {
          assert.ok(readFileSync(join(output, earlier)).length > 0, 'already written artifacts remain available after a later collision');
        }
        assert.equal(existsSync(join(output, name)), false, 'colliding artifact must not be reported as written');
      });
    }
  }
  test(`${emitBundle ? 'bundle' : 'summary'} successful writes keep exact bytes, private modes and no temporary entries`, t => {
    const { root, output } = fixture(t);
    const result = collectRepositoryBaseline({ root, outputDirectory: output, emitBundle });
    assert.equal(result.report.status, 'OBSERVED');
    assert.equal(result.report.commands.some(row => row.status === 'passed'), false);
    assert.deepEqual(readdirSync(output).sort(), [...names].sort());
    assert.equal(lstatSync(output).mode & 0o777, 0o700);
    for (const name of names) {
      const path = join(output, name), bytes = readFileSync(path);
      assert.equal(lstatSync(path).mode & 0o777, 0o600);
      assert.ok(bytes.length > 0);
      if (emitBundle) {
        const row = result.bundle.artifacts.find(row => row.path === name);
        assert.equal(row.bytes, bytes.length);
        assert.equal(row.sha256, sha(bytes));
        assert.deepEqual(Buffer.from(row.base64, 'base64'), bytes);
      }
    }
    assert.equal(result.bundle !== undefined, emitBundle);
  });
}
