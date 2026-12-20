#!/usr/bin/env node
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

function run(command, args, input) {
  const child = spawnSync(command, args, { input, encoding: "utf8", timeout: 120_000, maxBuffer: 4 * 1024 * 1024 });
  assert.ok(child.pid > 0, `${command} must start a real child`);
  if (child.error || child.status !== 0) throw new Error(`${command} failed (${child.status}): ${child.error?.message ?? ""}\n${child.stdout ?? ""}\n${child.stderr ?? ""}`);
  return { output: child.stdout, pid: child.pid };
}

// This function executes inside each real, read-only, unprivileged OCI image.
async function probe({ key, cert, script }) {
  const { default: test } = await import("node:test");
  const { default: a } = await import("node:assert/strict");
  const fs = await import("node:fs");
  const crypto = await import("node:crypto");
  await test("native runtime retains patched crypto, nonroot identity and truthful package metadata", () => {
    a.equal(process.versions.node, "26.15.1"); a.equal(process.versions.openssl, "4.0.4");
    a.equal(process.getuid(), 10001); a.equal(process.getgid(), 10001); a.ok(process.pid > 0);
    for (const path of ["/bin/sh", "/bin/bash", "/usr/bin/busybox", "/usr/bin/npm", "/usr/bin/npx", "/usr/bin/pnpm", "/usr/bin/corepack", "/usr/bin/apk", "/sbin/apk", "/usr/bin/apt", "/usr/bin/dpkg"]) a.equal(fs.existsSync(path), false, path);
    a.throws(() => fs.writeFileSync("/rootfs-write-check", "forbidden"));
    a.ok(fs.readFileSync("/etc/ssl/certs/ca-certificates.crt", "utf8").includes("BEGIN CERTIFICATE"));
    const packages = `\n${fs.readFileSync("/lib/apk/db/installed", "utf8")}`;
    a.match(packages, /\nP:nodejs-26\nV:26\.15\.1-r0\n/);
    a.match(packages, /\nP:openssl-4\.0-libssl\nV:4\.0\.4-r6\n/);
    a.match(packages, /\nP:glibc-2\.44\nV:2\.44-r38\n/);
    a.doesNotMatch(packages, /\nP:(?:busybox|npm-12|node-gyp|apk-tools)\n/);
    if (script) a.ok(fs.statSync(script).isFile(), script);
    console.log(JSON.stringify({ containerPid: process.pid, versions: process.versions, packageDbSha256: crypto.createHash("sha256").update(packages).digest("hex") }));
  });
  await test("native signatures and authenticated encryption reject tampering", () => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
    const payload = crypto.randomBytes(128), signature = crypto.sign(null, payload, privateKey);
    a.equal(crypto.verify(null, payload, publicKey, signature), true);
    const changed = Buffer.from(payload); changed[0] ^= 1;
    a.equal(crypto.verify(null, changed, publicKey, signature), false);
    const secret = crypto.randomBytes(32), iv = crypto.randomBytes(12), cipher = crypto.createCipheriv("aes-256-gcm", secret, iv);
    const encrypted = Buffer.concat([cipher.update(payload), cipher.final()]), tag = cipher.getAuthTag();
    const decrypt = input => { const d = crypto.createDecipheriv("aes-256-gcm", secret, iv); d.setAuthTag(tag); return Buffer.concat([d.update(input), d.final()]); };
    a.deepEqual(decrypt(encrypted), payload); const corrupt = Buffer.from(encrypted); corrupt[0] ^= 1; a.throws(() => decrypt(corrupt));
  });
  await test("native SQLite commits, rolls back and reopens a physical database", async () => {
    const { DatabaseSync } = await import("node:sqlite");
    const path = "/tmp/runtime-native.sqlite", db = new DatabaseSync(path);
    db.exec("CREATE TABLE ledger(id INTEGER PRIMARY KEY, amount INTEGER NOT NULL CHECK(amount > 0)); BEGIN IMMEDIATE;");
    const id = crypto.randomInt(1, 1_000_000); db.prepare("INSERT INTO ledger VALUES (?, ?)").run(id, 37); db.exec("COMMIT; BEGIN IMMEDIATE;");
    db.prepare("INSERT INTO ledger VALUES (?, ?)").run(id + 1, 41);
    a.throws(() => db.prepare("INSERT INTO ledger VALUES (?, ?)").run(id, 53)); db.exec("ROLLBACK;"); db.close();
    const reopened = new DatabaseSync(path); a.equal(reopened.prepare("SELECT COUNT(*) AS n FROM ledger").get().n, 1);
    a.equal(reopened.prepare("SELECT amount FROM ledger WHERE id = ?").get(id).amount, 37); reopened.close();
    a.ok(fs.statSync(path).size > 0); console.log(JSON.stringify({ sqliteRowId: id, databaseSha256: crypto.createHash("sha256").update(fs.readFileSync(path)).digest("hex") }));
  });
  await test("native TLS authenticates its peer and rejects an untrusted certificate", async () => {
    const https = await import("node:https");
    const server = https.createServer({ key, cert }, (_request, response) => response.end("authenticated-runtime"));
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const request = ca => new Promise((resolve, reject) => {
      const client = https.get({ hostname: "127.0.0.1", port: server.address().port, servername: "localhost", ...(ca ? { ca } : {}), rejectUnauthorized: true }, response => {
        const data = []; response.on("data", part => data.push(part)); response.on("end", () => resolve(Buffer.concat(data).toString()));
      }); client.setTimeout(5000, () => client.destroy(new Error("TLS timeout"))); client.on("error", reject);
    });
    try { a.equal(await request(cert), "authenticated-runtime"); await a.rejects(request(), error => /SELF_SIGNED_CERT|UNABLE_TO_VERIFY|CERT_AUTHORITY/.test(error.code)); }
    finally { await new Promise(resolve => server.close(resolve)); }
  });
}

const inputs = process.argv.slice(2);
assert.ok(inputs.length > 0, "supply --image=role=reference for each actual built OCI image");
const folder = mkdtempSync(join(tmpdir(), "ltm-runtime-image-"));
try {
  run("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", join(folder, "key.pem"), "-out", join(folder, "cert.pem")]);
  const key = readFileSync(join(folder, "key.pem"), "utf8"), cert = readFileSync(join(folder, "cert.pem"), "utf8");
  for (const input of inputs) {
    assert.ok(input.startsWith("--image=")); const value = input.slice(8), split = value.indexOf("="); assert.ok(split > 0);
    const role = value.slice(0, split), image = value.slice(split + 1); assert.ok(image && !image.startsWith("-"));
    const inspection = run("docker", ["image", "inspect", image]); const metadata = JSON.parse(inspection.output)[0];
    assert.equal(metadata.Config.User, "10001:10001"); assert.equal(metadata.Config.Entrypoint[0], "/usr/bin/node");
    const script = [...metadata.Config.Entrypoint.slice(1), ...(metadata.Config.Cmd ?? [])].find(argument => /\.(?:mjs|js)$/.test(argument));
    if (role !== "base") { assert.ok(script, `${role} needs its real service entrypoint`); assert.equal(metadata.Config.WorkingDir, "/workspace"); }
    const payload = `(${probe.toString()})(${JSON.stringify({ key, cert, script })}).catch(error=>{console.error(error);process.exitCode=1;});`;
    const result = run("docker", ["run", "--rm", "-i", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--user=10001:10001", "--network=none", "--tmpfs=/tmp:rw,noexec,nosuid,size=16m", "--entrypoint=/usr/bin/node", image, "--test-reporter=tap", "-"], payload);
    process.stdout.write(result.output);
    console.log(JSON.stringify({ role, imageId: metadata.Id, dockerClientPid: result.pid, status: "PASS" }));
  }
} finally { rmSync(folder, { recursive: true, force: true }); }
