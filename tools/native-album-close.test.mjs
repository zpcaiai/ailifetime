import assert from 'node:assert/strict';
import test from 'node:test';
import { createConnection, createServer } from 'node:net';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { spawn } from 'node:child_process';
import { createNativeAlbumService } from './native-album-api.mjs';

async function fixture() {
  const parent = mkdtempSync(join(tmpdir(), 'native-album-close-'));
  try {
    const service = await createNativeAlbumService({ directory: join(parent, 'service'), syntheticTestImages: true });
    return { parent, service };
  } catch (error) { rmSync(parent, { recursive: true, force: true }); throw error; }
}

function persistedDatabase(parent, t) {
  const path = join(parent, 'service/runtime.sqlite'), db = new DatabaseSync(path, { readOnly: true });
  try {
    assert.equal(db.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 256").all();
    assert.ok(tables.length > 0 && tables.length < 256);
    const rows = tables.map(({ name }) => {
      const quoted = '"' + name.replaceAll('"', '""') + '"';
      return { table: name, count: db.prepare('SELECT count(*) AS n FROM ' + quoted).get().n,
        first: db.prepare('SELECT * FROM ' + quoted + ' LIMIT 1').get() ?? null };
    });
    assert.ok(rows.some(row => row.count > 0));
    t.diagnostic(JSON.stringify({ pid: process.pid, dbBytes: readFileSync(path).length,
      dbPostImageSha256: createHash('sha256').update(readFileSync(path)).digest('hex'),
      relationalRowsSha256: createHash('sha256').update(JSON.stringify(rows)).digest('hex'), tables: tables.length }));
  } finally { db.close(); }
}

test('native album close terminates an unfinished real HTTP connection and preserves its SQLite post-image', async t => {
  const { parent, service } = await fixture(); let client, closing, timer;
  try {
    const address = await service.listen(0);
    client = createConnection({ host: '127.0.0.1', port: address.port }); await once(client, 'connect');
    client.write('GET /native-album/config HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Synthetic: unfinished');
    await new Promise(resolve => setTimeout(resolve, 50));
    const closed = once(client, 'close');
    closing = service.close();
    const completed = await Promise.race([closing.then(() => true), new Promise(resolve => { timer = setTimeout(() => resolve(false), 2000); })]);
    assert.equal(completed, true, 'owned partial-header socket must not keep shutdown pending');
    await closed; assert.equal(client.destroyed, true);
    await assert.rejects(service.listen(0), /NATIVE_ALBUM_CLOSED/);
    persistedDatabase(parent, t);
  } finally {
    clearTimeout(timer); client?.destroy();
    if (closing) await closing; else await service.close();
    rmSync(parent, { recursive: true, force: true });
  }
});

test('concurrent and repeated native album close calls share one completed shutdown', async t => {
  const { parent, service } = await fixture(); let closes;
  try {
    const address = await service.listen(0);
    await assert.rejects(service.listen(0), /NATIVE_ALBUM_ALREADY_LISTENING/);
    const response = await fetch('http://127.0.0.1:' + address.port + '/native-album/config', {
      headers: { authorization: 'Bearer ' + service.identity.accessToken, 'x-purpose': 'age_transformation' } });
    assert.equal(response.status, 200); assert.equal((await response.json()).fixtureKind, 'synthetic-album-transport-only');
    closes = [service.close(), service.close()];
    await Promise.all(closes); assert.equal(closes[0], closes[1]);
    assert.equal(service.close(), closes[0]); await service.close();
    await assert.rejects(service.listen(0), /NATIVE_ALBUM_CLOSED/);
    persistedDatabase(parent, t);
  } finally {
    if (closes) await Promise.allSettled(closes); else await service.close();
    rmSync(parent, { recursive: true, force: true });
  }
});

test('closing an unstarted native album service is terminal and idempotent', async t => {
  const { parent, service } = await fixture();
  try {
    for (const port of [-1, 65536, 0.5, '0']) await assert.rejects(service.listen(port), /PORT_INVALID/);
    const closing = service.close(); await closing;
    assert.equal(service.close(), closing); await service.close();
    await assert.rejects(service.listen(0), /NATIVE_ALBUM_CLOSED/);
    persistedDatabase(parent, t);
  } finally {
    try { await service.close(); } finally { rmSync(parent, { recursive: true, force: true }); }
  }
});

function childPhase(child, phase, timeoutMs) {
  return new Promise((resolve, reject) => {
    const finish = (error, message) => {
      clearTimeout(timer); child.off('message', messageReceived); child.off('exit', exited); child.off('error', failed);
      if (error) reject(error); else resolve(message);
    };
    const failed = error => finish(error);
    const exited = (code, signal) => finish(new Error(`native close child exited before ${phase}: ${code}/${signal}`));
    const messageReceived = message => {
      if (!message || message.pid !== child.pid) { finish(new Error('NATIVE_CLOSE_CHILD_MESSAGE_INVALID')); return; }
      if (message.phase === 'failed') { finish(new Error(message.error)); return; }
      if (message.phase === phase) finish(null, message);
    };
    const timer = setTimeout(() => finish(new Error(`native close child ${phase} timed out after ${timeoutMs}ms`)), timeoutMs);
    child.on('message', messageReceived); child.on('exit', exited); child.on('error', failed);
  });
}

function childExit(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve([child.exitCode, child.signalCode]);
  return new Promise((resolve, reject) => {
    const ended = (code, signal) => { clearTimeout(timer); resolve([code, signal]); };
    const timer = setTimeout(() => { child.off('exit', ended); reject(new Error('NATIVE_CLOSE_CHILD_EXIT_TIMEOUT')); }, timeoutMs);
    child.once('exit', ended);
  });
}

test('native album close owns a pending listen and leaves its real port unavailable', async t => {
  const parent = mkdtempSync(join(tmpdir(), 'native-album-close-child-')); let client, child;
  const program = `import assert from 'node:assert/strict';
import { createNativeAlbumService } from ${JSON.stringify(new URL('./native-album-api.mjs', import.meta.url).href)};
const service = await createNativeAlbumService({ directory: ${JSON.stringify(join(parent, 'service'))}, syntheticTestImages: true });
process.once('message', async message => {
  if (message?.command !== 'start-and-close') throw Error('NATIVE_CLOSE_CHILD_COMMAND_INVALID');
  let report;
  try { const starting = service.listen(0), closing = service.close(); const address = await starting; await closing;
    await assert.rejects(service.listen(0), /NATIVE_ALBUM_CLOSED/);
    report = { phase: 'closed', pid: process.pid, address }; }
  catch (error) { report = { phase: 'failed', pid: process.pid, error: error.message }; }
  await new Promise((resolve, reject) => process.send(report, error => error ? reject(error) : resolve()));
  process.disconnect();
});
process.send({ phase: 'ready', pid: process.pid });`;
  const output = []; let outputBytes = 0, forced = false, escalated = false;
  try {
    child = spawn(process.execPath, ['--input-type=module', '--eval', program], { stdio: ['ignore', 'pipe', 'pipe', 'ipc'] });
    assert.ok(child.pid > 0);
    const capture = bytes => { outputBytes += bytes.length; if (outputBytes <= 1000000) output.push(bytes); else child.kill('SIGTERM'); };
    child.stdout.on('data', capture); child.stderr.on('data', capture);
    await childPhase(child, 'ready', 8000);
    const closing = childPhase(child, 'closed', 2000); child.send({ command: 'start-and-close' });
    const report = await closing; assert.ok(report.address && Number.isInteger(report.address.port));
    assert.deepEqual(await childExit(child, 2000), [0, null]); assert.ok(outputBytes <= 1000000);
    client = createConnection({ host: '127.0.0.1', port: report.address.port });
    const [error] = await once(client, 'error'); assert.equal(error.code, 'ECONNREFUSED');
    persistedDatabase(parent, t);
  } finally {
    client?.destroy();
    if (child && child.pid > 0) {
      if (child.exitCode === null && child.signalCode === null) {
        forced = true; child.kill('SIGTERM');
        try { await childExit(child, 2000); }
        catch (error) { escalated = true; child.kill('SIGKILL'); await childExit(child, 2000); }
      }
      assert.throws(() => process.kill(child.pid, 0), { code: 'ESRCH' });
      t.diagnostic(JSON.stringify({ childPid: child.pid, exitCode: child.exitCode, signal: child.signalCode, forced, escalated,
        workerSha256: createHash('sha256').update(program).digest('hex'), logBytes: outputBytes,
        logSha256: createHash('sha256').update(Buffer.concat(output)).digest('hex'), inheritedProcessGroup: true }));
    }
    rmSync(parent, { recursive: true, force: true });
  }
});

async function occupiedPort(t) {
  const server = createServer(); server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  return server.address().port;
}

test('a definite native bind failure releases startup ownership for an explicit retry', async t => {
  const { parent, service } = await fixture(), port = await occupiedPort(t);
  try {
    await assert.rejects(service.listen(port), { code: 'EADDRINUSE' });
    const address = await service.listen(0); assert.notEqual(address.port, port);
    const response = await fetch('http://127.0.0.1:' + address.port + '/native-album/config', {
      headers: { authorization: 'Bearer ' + service.identity.accessToken, 'x-purpose': 'age_transformation' } });
    assert.equal(response.status, 200); await response.arrayBuffer();
    await service.close(); persistedDatabase(parent, t);
  } finally {
    try { await service.close(); } finally { rmSync(parent, { recursive: true, force: true }); }
  }
});

test('an acknowledged bind failure cannot poison a later explicit shutdown', async t => {
  const { parent, service } = await fixture(), port = await occupiedPort(t); let closing;
  try {
    await assert.rejects(service.listen(port), { code: 'EADDRINUSE' });
    closing = service.close(); await closing;
    assert.equal(service.close(), closing); await assert.rejects(service.listen(0), /NATIVE_ALBUM_CLOSED/);
    persistedDatabase(parent, t);
  } finally {
    if (closing) await Promise.allSettled([closing]); else await service.close();
    rmSync(parent, { recursive: true, force: true });
  }
});

test('shutdown waiting on a failing native startup preserves the actual OS error', async t => {
  const { parent, service } = await fixture(), port = await occupiedPort(t); let closing;
  try {
    const starting = service.listen(port); closing = service.close();
    const results = await Promise.allSettled([starting, closing]);
    assert.deepEqual(results.map(result => result.status), ['rejected', 'rejected']);
    assert.equal(results[0].reason.code, 'EADDRINUSE'); assert.equal(results[1].reason, results[0].reason);
    assert.equal(service.close(), closing); await assert.rejects(service.listen(0), /NATIVE_ALBUM_CLOSED/);
    persistedDatabase(parent, t);
  } finally {
    if (closing) await Promise.allSettled([closing]); else await service.close();
    rmSync(parent, { recursive: true, force: true });
  }
});
