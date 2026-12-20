import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { loadBrokerConfiguration } from "./config.js";
import { BrokerError } from "./contracts.js";

const marker = "synthetic-idp-private-marker";
const message = "LTM_ENTERPRISE_IDP_URL must be a credential-free HTTPS origin";
const invalidOrigins = [
  `https://${marker}@identity.example.test`,
  `https://fixture:${marker}@identity.example.test`,
  `https://:${marker}@identity.example.test`,
  "https://identity.example.test/tenant",
  `https://identity.example.test?token=${marker}`,
  `https://identity.example.test#${marker}`,
  "http://identity.example.test",
];

function environment(appEnvironment: string, idp: string): NodeJS.ProcessEnv {
  const redis = new URL("rediss://redis.example.test/0");
  redis.username = "fixture";
  redis.password = marker;
  return {
    APP_ENV: appEnvironment,
    LTM_BROKER_TLS_CERT_FILE: "/var/run/secrets/ltm-unmounted-test/tls.crt",
    LTM_BROKER_TLS_KEY_FILE: "/var/run/secrets/ltm-unmounted-test/tls.key",
    LTM_BROKER_TLS_CA_FILE: "/var/run/secrets/ltm-unmounted-test/ca.crt",
    LTM_BROKER_WORKLOAD_TOKEN_SHA256S: "a".repeat(64),
    LTM_BROKER_REDIS_URL: redis.toString(),
    LTM_ENTERPRISE_IDP_URL: idp,
    LTM_ENTERPRISE_IDP_TOKEN_FILE: "/var/run/secrets/ltm-unmounted-test/idp-token",
    LTM_WECHAT_APP_ID: "wx0123456789abcdef",
    LTM_WECHAT_APP_SECRET_FILE: "/var/run/secrets/ltm-unmounted-test/wechat-secret",
    LTM_MEDIA_S3_BUCKET: "synthetic-staging-media",
    LTM_MEDIA_S3_REGION: "ap-southeast-1",
    LTM_MEDIA_S3_KMS_KEY_ID: "synthetic-key-reference",
    LTM_MEDIA_SAFETY_SCANNER_URL: "https://scanner.example.test",
    LTM_MEDIA_SAFETY_SCANNER_TOKEN_FILE: "/var/run/secrets/ltm-unmounted-test/scanner-token",
    LTM_MEDIA_SAFETY_RECEIPT_PUBLIC_KEY_FILE: "/var/run/secrets/ltm-unmounted-test/scanner.pub",
    LTM_MEDIA_SAFETY_EXPECTED_PROVIDER: "synthetic-scanner",
    LTM_MEDIA_SAFETY_EXPECTED_POLICY_ID: "synthetic-policy",
    LTM_MEDIA_SAFETY_POLICY_SHA256: "b".repeat(64),
    LTM_MEDIA_SAFETY_EXPECTED_MODEL_VERSION: "synthetic-model",
    LTM_MEDIA_SAFETY_EXPECTED_KEY_ID: "synthetic-key",
    LTM_MEDIA_SAFETY_EXPECTED_ENVIRONMENT: appEnvironment,
    LTM_MEDIA_LIFECYCLE_CATALOG_FILE: "/var/run/secrets/ltm-unmounted-test/catalog.json",
    LTM_MEDIA_LIFECYCLE_TRUST_PUBLIC_KEY_FILE: "/var/run/secrets/ltm-unmounted-test/catalog.pub",
    LTM_MEDIA_LIFECYCLE_EXPECTED_KEY_ID: "synthetic-catalog-key",
    LTM_MEDIA_LIFECYCLE_EXPECTED_ISSUER: "synthetic-policy-authority",
    LTM_MEDIA_LIFECYCLE_EXPECTED_ENVIRONMENT: appEnvironment,
    LTM_MEDIA_LIFECYCLE_TARGET_SECRET_ROOT: "/var/run/secrets/ltm-unmounted-test/targets",
    LTM_MEDIA_DOWNLOAD_PRIVATE_KEY_FILE: "/var/run/secrets/ltm-unmounted-test/download.key",
    LTM_MEDIA_DOWNLOAD_PUBLIC_KEY_FILE: "/var/run/secrets/ltm-unmounted-test/download.pub",
    LTM_MEDIA_DOWNLOAD_BASE_URL: "https://download.example.test",
    LTM_MEDIA_DOWNLOAD_ISSUER: "synthetic-download",
    LTM_MEDIA_LIFECYCLE_MAINTENANCE_TENANT_IDS: "synthetic-tenant",
  };
}

for (const mode of ["staging", "production"]) {
  for (const [index, url] of invalidOrigins.entries()) {
    test(`${mode} rejects invalid enterprise IdP origin ${index} in the configuration loader`, () => {
      assert.throws(() => loadBrokerConfiguration(environment(mode, url)), (error: unknown) => {
        assert.ok(error instanceof BrokerError);
        assert.equal(error.code, "CONFIGURATION_INVALID");
        assert.equal(error.message, message);
        assert.equal(JSON.stringify(error).includes(marker), false);
        return true;
      });
    });
  }
  for (const url of ["https://identity.example.test", "https://identity.example.test/", "https://identity.example.test:8443/"]) {
    test(`${mode} preserves valid enterprise IdP origin ${url}`, () => {
      assert.equal(loadBrokerConfiguration(environment(mode, url)).identityProviderUrl, url);
    });
  }
  test(`${mode} main rejects bad IdP configuration before accessing unavailable mounted TLS files`, () => {
    const result = spawnSync(process.execPath, [fileURLToPath(new URL("./main.js", import.meta.url))], {
      env: environment(mode, invalidOrigins[1]!), encoding: "utf8", timeout: 5_000, maxBuffer: 64 * 1024,
    });
    assert.ok(result.pid > 0);
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.deepEqual({ ...JSON.parse(result.stderr), timestamp: "[time]" }, {
      timestamp: "[time]", level: "error", event: "client_integration_broker.start_failed", error: "BrokerError",
    });
    assert.equal((result.stdout + result.stderr).includes(marker), false);
    console.log(JSON.stringify({ event: "idp_origin_startup_rejected", child_pid: result.pid, exit_code: result.status, environment: mode }));
  });
}
