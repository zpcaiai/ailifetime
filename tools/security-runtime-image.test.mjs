import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

test("pinned minimal Distroless runtime executes real crypto, TLS and SQLite with original package inventories", { timeout: 240_000 }, t => {
  const directory = mkdtempSync(join(tmpdir(), "ltm-runtime-"));
  const image = "ltm-runtime-contract:" + randomUUID();
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
    "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1", "-out", join(directory, "cert.pem"), "-keyout", join(directory, "key.pem")], { stdio: "ignore" });
  writeFileSync(join(directory, "runtime.mjs"), `
    import assert from "node:assert/strict";
    import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
    import { existsSync, readFileSync } from "node:fs";
    import { createServer, get } from "node:https";
    import { DatabaseSync } from "node:sqlite";
    const provenance = JSON.parse(readFileSync("/usr/share/ltm/runtime-components.json", "utf8"));
    assert.equal(process.getuid(), 10001);
    assert.match(process.version, /^v26\\./);
    assert.equal(provenance.nodeVersion, process.version);
    assert.equal(provenance.nodeSha256, createHash("sha256").update(readFileSync(process.execPath)).digest("hex"));
    assert.equal(process.config.variables.node_shared_openssl, false);
    assert.equal(process.features.quic, false);
    for (const path of ["/bin/sh", "/bin/bash", "/usr/bin/apt", "/usr/bin/dpkg", "/usr/bin/npm", "/nodejs/bin/npm"]) assert.equal(existsSync(path), false, path);
    for (const pkg of [...provenance.copiedPackages, "libc6"]) assert.ok(readFileSync("/var/lib/dpkg/status.d/" + pkg, "utf8").includes("Version:"));
    for (const pkg of ["libssl3t64", "libzstd1"]) assert.equal(existsSync("/var/lib/dpkg/status.d/" + pkg), false);
    for (const path of process.report.getReport().sharedObjects) assert.ok(!/lib(?:ssl|crypto|zstd)/.test(path));
    const pair = generateKeyPairSync("ed25519"), message = Buffer.from("runtime-bound-signature");
    assert.ok(verify(null, message, pair.publicKey, sign(null, message, pair.privateKey)));
    const db = new DatabaseSync(":memory:");
    db.exec("CREATE TABLE proofs (id INTEGER PRIMARY KEY, value TEXT); BEGIN");
    db.prepare("INSERT INTO proofs VALUES (?,?)").run(1, "committed");
    db.exec("COMMIT");
    assert.equal(db.prepare("SELECT value FROM proofs WHERE id=?").get(1).value, "committed");
    db.close();
    assert.ok(readFileSync("/etc/ssl/certs/ca-certificates.crt").length > 1000);
    const cert = readFileSync("/fixtures/cert.pem"), key = readFileSync("/fixtures/key.pem");
    const server = createServer({ cert, key }, (request, response) => response.end("verified"));
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const url = "https://127.0.0.1:" + server.address().port;
    const request = options => new Promise((resolve, reject) => {
      const req = get(url, options, response => { let body = ""; response.on("data", data => body += data); response.on("end", () => resolve(body)); });
      req.on("error", reject);
    });
    try {
      assert.equal(await request({ ca: cert, minVersion: "TLSv1.3", rejectUnauthorized: true }), "verified");
      await assert.rejects(request({ rejectUnauthorized: true }), error => /CERT|SELF_SIGNED/.test(error.code));
    } finally { await new Promise(resolve => server.close(resolve)); }
    console.log(JSON.stringify({ node: process.version, builtinVersions: process.versions, crypto: "PASS", tls: "PASS", sqlite: "PASS", osPackages: provenance.copiedPackages }));
  `);
  // These disposable, self-signed fixtures must be readable by UID 10001 on Linux.
  chmodSync(directory, 0o755);
  for (const file of ["cert.pem", "key.pem", "runtime.mjs"]) chmodSync(join(directory, file), 0o644);
  execFileSync("docker", ["build", "--progress=plain", "-f", "deploy/runtime/Dockerfile", "-t", image, "."],
    { encoding: "utf8", timeout: 180_000, maxBuffer: 8 * 1024 * 1024 });
  t.after(() => execFileSync("docker", ["image", "rm", image], { stdio: "ignore" }));
  const output = execFileSync("docker", ["run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges", "--memory", "192m", "--cpus", "1", "-v", directory + ":/fixtures:ro", image, "/fixtures/runtime.mjs"],
  { encoding: "utf8", timeout: 30_000 });
  const report = JSON.parse(output.trim());
  assert.equal(report.tls, "PASS");
  assert.equal(report.crypto, "PASS");
  assert.equal(report.sqlite, "PASS");
});
