import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import test from "node:test";
import { Pool } from "pg";
import { createServer as createTcpServer } from "node:net";
import { signConsentPolicyCatalog } from "@ltm/core";
import { createVercelHandler, loadVercelStartupConfiguration,
  materializeVercelConfiguration, vercelRuntimeEnvironment } from "../dist/vercel-handler.js";

const previewDb = "postgresql://preview:fixture@preview-db.example.test/preview?sslmode=verify-full";
const keyPair = generateKeyPairSync("ed25519");
const publicKeyPem = keyPair.publicKey.export({ type: "spki", format: "pem" }).toString();
const privateKeyPem = keyPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const issuedAt = new Date(Date.now() - 60_000).toISOString();
const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();

function fixture(policyEnvironment = "staging", vercelEnvironment = "preview") {
  const catalog = signConsentPolicyCatalog({
    schemaVersion: "ltm.consent-policy-catalog.v1", catalogId: "staging-crypto-test",
    issuer: "privacy-test-authority", environment: policyEnvironment, algorithm: "Ed25519",
    keyId: "consent-test-key", issuedAt, expiresAt,
    policies: [{ policyVersion: "age-transform-cn-test-v1", purpose: "age_transformation",
      locale: "zh-CN", jurisdictions: ["CN"], resourceKinds: ["media.asset"],
      allowedActions: ["ingest"], grantorCapacities: ["self"], minorApplicability: "all",
      disclosureSha256: "a".repeat(64), effectiveFrom: issuedAt, effectiveUntil: expiresAt,
      maxConsentLifetimeSeconds: 3600 }],
  }, privateKeyPem);
  return {
    VERCEL_ENV: vercelEnvironment, LTM_VERCEL_PREVIEW_PROFILE: "staging",
    DATABASE_URL: "postgresql://production:fixture@database.example.test/neondb?sslmode=verify-full",
    LTM_MINIAPP_PREVIEW_DATABASE_URL: previewDb,
    LTM_AUTH_MODE: "oidc", LTM_OIDC_ISSUER: "https://identity.example.test",
    LTM_OIDC_AUDIENCE: "ailifetime-miniapp-preview",
    LTM_OIDC_JWKS_URL: "https://identity.example.test/.well-known/jwks.json",
    LTM_EVIDENCE_TRUST_KEYS_JSON: JSON.stringify([{
      issuer: "evidence-test-authority", provider: "scanner-fixture", keyId: "evidence-test-key",
      algorithm: "Ed25519", publicKeyPem, allowedScopes: ["ltm-evidence:v1:" + "b".repeat(64)],
      allowedEnvironments: [policyEnvironment],
    }]),
    LTM_CONSENT_POLICY_CATALOG_JSON: JSON.stringify(catalog),
    LTM_CONSENT_POLICY_TRUST_KEYS_JSON: JSON.stringify([{
      issuer: "privacy-test-authority", keyId: "consent-test-key", algorithm: "Ed25519",
      publicKeyPem, allowedEnvironments: [policyEnvironment], notBefore: issuedAt, notAfter: expiresAt,
    }]),
    LTM_CONSENT_POLICY_JURISDICTION: "CN", LTM_CONSENT_POLICY_LOCALE: "zh-CN",
    LTM_METRICS_TOKEN_SHA256: "c".repeat(64),
    LTM_WECHAT_IDENTITY_BROKER_URL: "https://identity.example.test",
    LTM_WECHAT_IDENTITY_TOKEN: "fixture-wechat-identity-token",
    LTM_WECHAT_PLATFORM_BROKER_URL: "https://platform.example.test",
    LTM_WECHAT_PLATFORM_BROKER_TOKEN: "fixture-wechat-platform-token",
    LTM_WECHAT_CUSTOMER_SERVICE_ALLOWED_ORIGINS: "https://service.example.test",
    LTM_UPLOAD_BROKER_URL: "https://upload.example.test",
    LTM_UPLOAD_BROKER_TOKEN: "fixture-upload-token",
    LTM_PHOTO_S3_ENDPOINT: "https://production-objects.example.test",
    LTM_PHOTO_S3_BUCKET: "production-photos",
    LTM_MINIAPP_PREVIEW_PHOTO_S3_ENDPOINT: "https://preview-objects.example.test",
    LTM_MINIAPP_PREVIEW_PHOTO_S3_REGION: "ap-southeast-1",
    LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET: "miniapp-preview-photos",
    LTM_MINIAPP_PREVIEW_PHOTO_S3_ACCESS_KEY_ID: "fixture-preview-key",
    LTM_MINIAPP_PREVIEW_PHOTO_S3_SECRET_ACCESS_KEY: "fixture-preview-secret",
  };
}

async function load(environment) {
  const materialized = await materializeVercelConfiguration(vercelRuntimeEnvironment(environment));
  try { return loadVercelStartupConfiguration(materialized.environment, process.cwd(), environment); }
  finally { await materialized.close(); }
}

test("explicit Preview staging uses the isolated DB and real staging signature verification", async () => {
  const config = await load(fixture());
  assert.equal(config.appEnvironment, "staging");
  assert.equal(config.postgresRuntimeOptions.connectionString, previewDb);
  assert.equal(config.postgresRuntimeOptions.evidenceEnvironment, "staging");
  assert.equal(config.postgresRuntimeOptions.consentPolicyCatalog.environment, "staging");
  assert.ok(config.clientIntegrations.wechatPlatform && config.clientIntegrations.resumableUploads);
});

test("staging rejects a production-signed catalog and a tampered staging catalog", async () => {
  await assert.rejects(load(fixture("production")), /catalog environment does not match/);
  const env = fixture();
  const catalog = JSON.parse(env.LTM_CONSENT_POLICY_CATALOG_JSON);
  catalog.policies[0].disclosureSha256 = "e".repeat(64);
  env.LTM_CONSENT_POLICY_CATALOG_JSON = JSON.stringify(catalog);
  await assert.rejects(load(env), /signature/);
});

test("Preview without opt-in and production deployments retain production verification", async () => {
  const env = fixture();
  delete env.LTM_VERCEL_PREVIEW_PROFILE;
  assert.equal(vercelRuntimeEnvironment(env).DATABASE_URL, env.DATABASE_URL);
  await assert.rejects(load(env), /catalog environment does not match/);
  const production = await load(fixture("production", "production"));
  assert.equal(production.appEnvironment, "production");
  assert.equal(production.postgresRuntimeOptions.evidenceEnvironment, "production");
  assert.equal(production.postgresRuntimeOptions.consentPolicyCatalog.environment, "production");
});

test("staging refuses wrong database, missing broker, or cross-environment trust", async () => {
  const wrongDb = fixture();
  wrongDb.LTM_MINIAPP_PREVIEW_DATABASE_URL = wrongDb.DATABASE_URL;
  await assert.rejects(load(wrongDb), /STAGING_PREVIEW_CONFIGURATION_INVALID/);
  const wrongBucket = fixture();
  wrongBucket.LTM_MINIAPP_PREVIEW_PHOTO_S3_ENDPOINT = wrongBucket.LTM_PHOTO_S3_ENDPOINT + "/";
  wrongBucket.LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET = wrongBucket.LTM_PHOTO_S3_BUCKET;
  await assert.rejects(load(wrongBucket), /STAGING_PREVIEW_CONFIGURATION_INVALID/);
  const missingSecret = fixture();
  delete missingSecret.LTM_MINIAPP_PREVIEW_PHOTO_S3_SECRET_ACCESS_KEY;
  missingSecret.LTM_PHOTO_S3_SECRET_ACCESS_KEY = "fixture-production-secret";
  assert.equal(vercelRuntimeEnvironment(missingSecret).LTM_PHOTO_S3_SECRET_ACCESS_KEY, undefined);
  await assert.rejects(load(missingSecret), /CONFIGURATION_INVALID/);
  const missingBroker = fixture();
  delete missingBroker.LTM_UPLOAD_BROKER_URL;
  await assert.rejects(load(missingBroker), /CONFIGURATION_INVALID/);
  const wrongTrust = fixture();
  const keys = JSON.parse(wrongTrust.LTM_EVIDENCE_TRUST_KEYS_JSON);
  keys[0].allowedEnvironments.push("production");
  wrongTrust.LTM_EVIDENCE_TRUST_KEYS_JSON = JSON.stringify(keys);
  await assert.rejects(load(wrongTrust), /STAGING_PREVIEW_TRUST_SCOPE_INVALID/);
});

test("missing staging consent keeps the actual readiness route at 503", async () => {
  const env = fixture();
  for (const name of ["LTM_CONSENT_POLICY_CATALOG_JSON", "LTM_CONSENT_POLICY_TRUST_KEYS_JSON",
    "LTM_CONSENT_POLICY_JURISDICTION", "LTM_CONSENT_POLICY_LOCALE"]) delete env[name];
  const app = createVercelHandler(env, process.cwd());
  const server = createServer(app.handler);
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const response = await fetch("http://127.0.0.1:" + server.address().port + "/health/ready");
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error.code, "BACKEND_NOT_CONFIGURED");
  } finally {
    server.close();
    await app.close();
  }
});

test("Preview rejects production database aliases after the PostgreSQL driver's URI decoding", async () => {
  for (const [productionName, previewName] of [
    ["neondb", "%6eeondb"], ["%6eeondb", "neondb"],
    ["%E7%94%9F%E4%BA%A7", "生产"], ["name%2Fpart", "name%2fpart"],
  ]) {
    const env = fixture();
    env.DATABASE_URL = `postgresql://production:fixture@database.example.test/${productionName}?sslmode=verify-full`;
    env.LTM_MINIAPP_PREVIEW_DATABASE_URL = `postgresql://preview:fixture@database.example.test/${previewName}?sslmode=verify-full`;
    const original = new Pool({ connectionString: env.DATABASE_URL });
    const preview = new Pool({ connectionString: env.LTM_MINIAPP_PREVIEW_DATABASE_URL });
    try {
      assert.equal(original.options.database, preview.options.database);
      await assert.rejects(load(env), /STAGING_PREVIEW_CONFIGURATION_INVALID/);
    } finally { await original.end(); await preview.end(); }
  }
});

test("Preview accepts a genuinely different encoded database and rejects malformed names", async () => {
  const env = fixture();
  env.LTM_MINIAPP_PREVIEW_DATABASE_URL = "postgresql://preview:fixture@database.example.test/miniapp%2Dstaging?sslmode=verify-full";
  const config = await load(env);
  assert.equal(config.postgresRuntimeOptions.connectionString, env.LTM_MINIAPP_PREVIEW_DATABASE_URL);
  for (const path of ["%", "%GG", "%ff"]) {
    const invalid = fixture();
    invalid.LTM_MINIAPP_PREVIEW_DATABASE_URL = `postgresql://preview:fixture@preview-db.example.test/${path}?sslmode=verify-full`;
    await assert.rejects(load(invalid), /STAGING_PREVIEW_CONFIGURATION_INVALID/);
  }
});

const neonDirectFixture = "ep-example-fixture.us-east-2.aws.neon.tech";
const neonPooledFixture = "ep-example-fixture-pooler.us-east-2.aws.neon.tech";

function neonPreviewFixture(productionHost, previewHost) {
  return {
    ...fixture(),
    DATABASE_URL: `postgresql://production:fixture@${productionHost}/fixture?sslmode=verify-full`,
    LTM_MINIAPP_PREVIEW_DATABASE_URL: `postgresql://preview:fixture@${previewHost}/fixture?sslmode=verify-full`,
  };
}

for (const [label, productionHost, previewHost] of [
  ["pooled Preview", neonDirectFixture, neonPooledFixture],
  ["direct Preview", neonPooledFixture, neonDirectFixture],
  ["DNS spelling variation", neonDirectFixture, neonPooledFixture.toUpperCase() + "."],
]) {
  test(`Preview rejects an equivalent Neon production database: ${label}`, async () => {
    const env = neonPreviewFixture(productionHost, previewHost);
    await assert.rejects(load(env), { message: "STAGING_PREVIEW_CONFIGURATION_INVALID" });
  });
}

test("Preview retains a distinct Neon database configuration and staging trust", async () => {
  const env = neonPreviewFixture(neonDirectFixture, "ep-other-fixture-pooler.us-east-2.aws.neon.tech");
  const configuration = await load(env);
  assert.equal(configuration.appEnvironment, "staging");
  assert.equal(configuration.postgresRuntimeOptions.connectionString, env.LTM_MINIAPP_PREVIEW_DATABASE_URL);
  assert.equal(configuration.postgresRuntimeOptions.evidenceEnvironment, "staging");
});

const tosPreview = {
  LTM_MINIAPP_PREVIEW_PHOTO_S3_ENDPOINT: "https://tos-s3-cn-beijing.volces.com",
  LTM_MINIAPP_PREVIEW_PHOTO_S3_REGION: "cn-beijing",
};

for (const [label, values] of [
  ["invalid private bucket name", { LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET: "Invalid Bucket" }],
  ["TOS endpoint and region mismatch", { ...tosPreview, LTM_MINIAPP_PREVIEW_PHOTO_S3_REGION: "cn-shanghai" }],
  ["dotted TOS bucket", { ...tosPreview, LTM_MINIAPP_PREVIEW_PHOTO_S3_BUCKET: "miniapp.preview.photos" }],
]) {
  test(`staging configuration rejects ${label} before runtime initialization`, async () => {
    await assert.rejects(load({ ...fixture(), ...values }), { code: "CONFIGURATION_INVALID" });
  });
}

test("staging configuration accepts matching TOS endpoint, region and bucket", async () => {
  const env = { ...fixture(), ...tosPreview };
  const config = await load(env);
  assert.equal(config.appEnvironment, "staging");
  assert.equal(config.postgresRuntimeOptions.connectionString, previewDb);
  assert.equal(config.postgresRuntimeOptions.consentPolicyCatalog.environment, "staging");
});

for (const profile of [undefined, "production", "stagng"]) {
  for (const route of ["/health/ready", "/internal/media-cleanup"]) {
    test(`Preview execution refuses production defaults before SQL connections: ${profile} ${route}`, async () => {
      let connections = 0;
      const observer = createTcpServer(socket => { connections++; socket.destroy(); });
      observer.listen(0, "127.0.0.1");
      await once(observer, "listening");
      const env = fixture("production");
      if (profile === undefined) delete env.LTM_VERCEL_PREVIEW_PROFILE;
      else env.LTM_VERCEL_PREVIEW_PROFILE = profile;
      Object.assign(env, {
        DATABASE_URL: `postgresql://synthetic:fixture@127.0.0.1:${observer.address().port}/neondb?sslmode=verify-full`,
        LTM_POSTGRES_CONNECTION_TIMEOUT_MS: "100", CRON_SECRET: "synthetic-cron-secret-".repeat(3),
        LTM_PHOTO_S3_REGION: "ap-southeast-1", LTM_PHOTO_S3_ACCESS_KEY_ID: "synthetic-key",
        LTM_PHOTO_S3_SECRET_ACCESS_KEY: "synthetic-secret",
      });
      const app = createVercelHandler(env, process.cwd());
      const server = createServer(app.handler);
      try {
        server.listen(0, "127.0.0.1");
        await once(server, "listening");
        const response = await fetch(`http://127.0.0.1:${server.address().port}${route}`, {
          headers: { authorization: `Bearer ${env.CRON_SECRET}` },
        });
        assert.equal(response.status, 503);
        assert.equal((await response.json()).error.code,
          route === "/health/ready" ? "BACKEND_NOT_CONFIGURED" : "MEDIA_CLEANUP_UNAVAILABLE");
        assert.equal(connections, 0, "an invalid Preview profile must not start a SQL connection");
      } finally {
        await new Promise(resolve => server.close(resolve));
        await app.close();
        await new Promise(resolve => observer.close(resolve));
      }
    });
  }
}
