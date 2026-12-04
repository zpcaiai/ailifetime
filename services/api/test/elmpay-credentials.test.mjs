import assert from "node:assert/strict";
import { createHash, createPrivateKey, X509Certificate } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { SignJWT } from "jose";
import { readManagedElmPayCredentials } from "../dist/elmpay-credentials.js";
import { configureVercelElmPayCredentials } from "../dist/vercel-elmpay-credentials.js";
import { ElmPayPhotoPayments } from "../dist/elmpay-photo-payments.js";
import { configureElmPayTokenIssuer } from "../dist/elmpay-token-issuer.js";

test("managed mTLS snapshots rotate as a unit and reject mismatched, stale or unbound credentials", async t => {
  const directory = await mkdtemp(join(tmpdir(), "elm-credential-test-"));
  async function snapshot(label, exp = Math.floor(Date.now() / 1000) + 120) {
    execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=" + label,
      "-keyout", label + ".key", "-out", label + ".pem"], { cwd: directory, stdio: "ignore" });
    const cert = await readFile(join(directory, label + ".pem"), "utf8");
    const key = await readFile(join(directory, label + ".key"), "utf8");
    const fingerprint = createHash("sha256").update(new X509Certificate(cert).raw).digest("base64url");
    const token = await new SignJWT({ cnf: { "x5t#S256": fingerprint } }).setProtectedHeader({ alg: "HS256" })
      .setExpirationTime(exp).sign(Buffer.alloc(32, 7));
    return { cert, key, token };
  }
  try {
    const first = await snapshot("first");
    const second = await snapshot("second");
    const stale = await snapshot("stale", 1);
    const results = await Promise.all([first, second].map(bundle => readManagedElmPayCredentials(JSON.stringify(bundle))));
    assert.deepEqual(results.map(result => [result.cert.toString(), result.key.toString(), result.token]),
      [first, second].map(result => [result.cert, result.key, result.token]));
    for (const bad of [{ ...second, token: first.token }, { ...second, key: first.key }, stale, { ...first, extra: true }]) {
      await assert.rejects(readManagedElmPayCredentials(JSON.stringify(bad)), { code: "DEPENDENCY_UNAVAILABLE" });
    }
    await t.test("issuer uses mutual TLS, coalesces requests and renews on expiry or certificate rotation", async t => {
      const server = await snapshot("localhost");
      const project = "11111111-1111-4111-8111-111111111111";
      const clientId = "ltm-production-client", audience = "elmpay-api";
      const requested = [];
      let wrongBinding = false, redirect = false;
      const signer = createPrivateKey(server.key);
      const issuerServer = createTlsServer({ cert: server.cert, key: server.key, ca: [first.cert, second.cert],
        requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3" }, async (req, res) => {
        if (redirect) { res.writeHead(302, { location: "/elsewhere" }); res.end(); return; }
        const peer = req.socket.getPeerCertificate();
        requested.push(peer.subject.CN);
        let body = "";
        for await (const chunk of req) body += chunk;
        assert.equal(req.url, "/token");
        assert.equal(req.method, "POST");
        assert.equal(req.headers.authorization, undefined);
        assert.deepEqual(Object.fromEntries(new URLSearchParams(body)), {
          grant_type: "client_credentials", client_id: clientId, scope: "payments.read payments.write",
        });
        const thumbprint = wrongBinding ? "wrong" : createHash("sha256").update(peer.raw).digest("base64url");
        const token = await new SignJWT({ cnf: { "x5t#S256": thumbprint }, project_id: project,
          scope: "payments.read payments.write", client_id: clientId, token_use: "access" })
          .setProtectedHeader({ alg: "RS256", typ: "at+jwt", kid: "test" }).setIssuedAt()
          .setExpirationTime("16s").setIssuer(origin).setAudience(audience).setSubject(clientId)
          .setJti(String(requested.length)).sign(signer);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ access_token: token, token_type: "Bearer", expires_in: 16 }));
      });
      await new Promise(resolve => issuerServer.listen(0, resolve));
      t.after(() => new Promise(resolve => issuerServer.close(resolve)));
      const origin = "https://localhost:" + issuerServer.address().port;
      const issue = configureElmPayTokenIssuer({ LTM_ELMPAY_TOKEN_ENDPOINT: origin + "/token",
        LTM_ELMPAY_TOKEN_ISSUER: origin, LTM_ELMPAY_TOKEN_CLIENT_ID: clientId,
        LTM_ELMPAY_TOKEN_AUDIENCE: audience, LTM_ELMPAY_PROJECT_ID: project });
      const read = (version, { cert, key }) => readManagedElmPayCredentials(JSON.stringify({ cert, key, ca: server.cert }),
        (tls, thumbprint) => issue(version, tls, thumbprint));
      t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
      const [a, b] = await Promise.all([read("one", first), read("one", first)]);
      assert.equal(a.token, b.token);
      assert.deepEqual(requested, ["first"]);
      t.mock.timers.tick(2000);
      assert.notEqual((await read("one", first)).token, a.token);
      const rotated = await read("two", second);
      assert.equal(rotated.cert.toString(), second.cert);
      assert.deepEqual(requested, ["first", "first", "second"]);
      wrongBinding = true;
      await assert.rejects(read("three", second), { code: "DEPENDENCY_UNAVAILABLE" });
      redirect = true;
      await assert.rejects(read("three", second), { code: "DEPENDENCY_UNAVAILABLE" });
      assert.deepEqual(requested, ["first", "first", "second", "second"]);
      await assert.rejects(readManagedElmPayCredentials(JSON.stringify(first), () => issue("one", {}, "")),
        { code: "DEPENDENCY_UNAVAILABLE" });
    });
    await t.test("AWS SDK exchanges OIDC, reads AWSCURRENT and rotates live mTLS without a process restart", async t => {
      const server = await snapshot("localhost");
      const account = "123456789012";
      const secretArn = `arn:aws:secretsmanager:us-east-1:${account}:secret:ltm/elmpay-AbCd12`;
      const roleArn = `arn:aws:iam::${account}:role/ltm-elmpay`;
      const project = "11111111-1111-4111-8111-111111111111";
      const intent = "22222222-2222-4222-8222-222222222222";
      let bundle = first, oidcToken, reads = 0, exchanges = 0, version = "a".repeat(32), minted = 0;
      const received = [];
      const aws = createServer(async (req, res) => {
        let body = "";
        for await (const chunk of req) body += chunk;
        if (req.headers["x-amz-target"] === "secretsmanager.GetSecretValue") {
          assert.match(req.headers.authorization, /^AWS4-HMAC-SHA256 Credential=TESTACCESSKEY\//);
          assert.deepEqual(JSON.parse(body), { SecretId: secretArn, VersionStage: "AWSCURRENT" });
          reads++;
          res.writeHead(200, { "content-type": "application/x-amz-json-1.1" });
          res.end(JSON.stringify({ ARN: secretArn, VersionStages: ["AWSCURRENT"], VersionId: version, SecretString: JSON.stringify(bundle) }));
        } else {
          const form = new URLSearchParams(body);
          assert.equal(form.get("Action"), "AssumeRoleWithWebIdentity");
          assert.equal(form.get("RoleArn"), roleArn);
          assert.equal(form.get("WebIdentityToken"), oidcToken);
          exchanges++;
          res.writeHead(200, { "content-type": "text/xml" });
          res.end(`<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>
            <AccessKeyId>TESTACCESSKEY</AccessKeyId><SecretAccessKey>test-secret</SecretAccessKey>
            <SessionToken>test-session</SessionToken><Expiration>${new Date(Date.now() + 3600_000).toISOString()}</Expiration>
          </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>`);
        }
      });
      const gateway = createTlsServer({ cert: server.cert, key: server.key, ca: [first.cert, second.cert],
        requestCert: true, rejectUnauthorized: true }, async (req, res) => {
        if (req.url === "/token") {
          req.resume();
          minted++;
          const peer = req.socket.getPeerCertificate();
          const token = await new SignJWT({ cnf: { "x5t#S256": createHash("sha256").update(peer.raw).digest("base64url") },
            project_id: project, scope: "payments.read payments.write", client_id: "ltm-client", token_use: "access" })
            .setProtectedHeader({ alg: "RS256", typ: "at+jwt", kid: "test" }).setIssuedAt()
            .setExpirationTime("2m").setIssuer("https://issuer.example").setAudience("elmpay").setSubject("ltm-client")
            .sign(createPrivateKey(server.key));
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ access_token: token, token_type: "Bearer" }));
          return;
        }
        received.push([req.socket.getPeerCertificate().subject.CN, req.headers.authorization]);
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ id: intent, project_id: project, business_order_no: "photo-test",
          amount: 1990, currency: "CNY", amount_captured: 1990, amount_refunded: 0, version: 1,
          state: "CAPTURED", status: "succeeded", updated_at: new Date().toISOString() }));
      });
      await Promise.all([aws, gateway].map(listener => new Promise(resolve => listener.listen(0, "127.0.0.1", resolve))));
      t.after(() => Promise.all([aws, gateway].map(listener => new Promise(resolve => listener.close(resolve)))));
      const awsOrigin = "http://127.0.0.1:" + aws.address().port;
      const endpoints = ["AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL_SECRETS_MANAGER"];
      const saved = endpoints.map(name => process.env[name]);
      for (const name of endpoints) process.env[name] = awsOrigin;
      t.after(() => endpoints.forEach((name, index) => {
        if (saved[index] === undefined) delete process.env[name];
        else process.env[name] = saved[index];
      }));
      const managed = configureVercelElmPayCredentials({ LTM_ELMPAY_CREDENTIALS_SECRET_ARN: secretArn,
        LTM_ELMPAY_CREDENTIALS_ROLE_ARN: roleArn }, () => oidcToken);
      t.after(() => managed.close());
      await assert.rejects(managed.load(), { code: "DEPENDENCY_UNAVAILABLE" });
      assert.equal(exchanges + reads, 0);
      oidcToken = "test.oidc.signature";
      const adapter = new ElmPayPhotoPayments({ apiOrigin: "https://localhost:" + gateway.address().port,
        checkoutOrigin: "https://checkout.example", projectId: project, returnRouteId: "ltm-photo",
        loadCredentials: managed.load });
      const getPayment = () => adapter.getPayment({}, { orderId: intent, checkoutId: "photo-test", amountMinor: 1990 });
      bundle = { ...first, ca: server.cert };
      assert.equal((await getPayment()).state, "paid");
      bundle = { ...second, ca: server.cert };
      assert.equal((await getPayment()).state, "paid");
      bundle = { ...second, token: first.token, ca: server.cert };
      await assert.rejects(getPayment(), { code: "DEPENDENCY_UNAVAILABLE" });
      assert.equal(reads, 3);
      assert.equal(exchanges, 1);
      assert.deepEqual(received, [["first", "Bearer " + first.token], ["second", "Bearer " + second.token]]);

      const apiOrigin = "https://localhost:" + gateway.address().port;
      const tokenEnvironment = { LTM_ELMPAY_TOKEN_ENDPOINT: apiOrigin + "/token", LTM_ELMPAY_TOKEN_CLIENT_ID: "ltm-client",
        LTM_ELMPAY_TOKEN_ISSUER: "https://issuer.example", LTM_ELMPAY_TOKEN_AUDIENCE: "elmpay", LTM_ELMPAY_PROJECT_ID: project };
      assert.throws(() => configureVercelElmPayCredentials(tokenEnvironment, () => oidcToken),
        { code: "CONFIGURATION_INVALID" });
      const rotating = configureVercelElmPayCredentials({ ...tokenEnvironment,
        LTM_ELMPAY_CREDENTIALS_SECRET_ARN: secretArn, LTM_ELMPAY_CREDENTIALS_ROLE_ARN: roleArn }, () => oidcToken);
      t.after(() => rotating.close());
      const dynamic = new ElmPayPhotoPayments({ apiOrigin, checkoutOrigin: "https://checkout.example", projectId: project,
        returnRouteId: "ltm-photo", loadCredentials: rotating.load });
      const query = () => dynamic.getPayment({}, { orderId: intent, checkoutId: "photo-test", amountMinor: 1990 });
      bundle = { cert: first.cert, key: first.key, ca: server.cert };
      await Promise.all([query(), query()]);
      assert.equal(minted, 1);
      bundle = { cert: second.cert, key: second.key, ca: server.cert };
      version = "b".repeat(32);
      assert.equal((await query()).state, "paid");
      assert.equal(minted, 2);
      assert.deepEqual(received.slice(2).map(([cn]) => cn), ["first", "first", "second"]);
    });
  } finally { await rm(directory, { recursive: true, force: true }); }
});
