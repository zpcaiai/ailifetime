import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { loadBrokerConfiguration } from "./config.js";
import { BrokerError } from "./contracts.js";

const marker = "synthetic-redis-private-marker";
const missingCredentials = [
  "rediss://redis.example.test/0",
  "rediss://fixture@redis.example.test/0",
  "rediss://fixture:@redis.example.test/0",
  `rediss://redis.example.test/0?password=${marker}`,
];

function authenticatedRedis(username: string): string {
  const url = new URL("rediss://redis.example.test/0");
  url.username = username;
  url.password = marker;
  return url.toString();
}

function environment(mode: string, redis: string): NodeJS.ProcessEnv {
  return {
    APP_ENV: mode,
    LTM_BROKER_TLS_CERT_FILE: "/var/run/secrets/ltm-unmounted-redis-test/tls.crt",
    LTM_BROKER_TLS_KEY_FILE: "/var/run/secrets/ltm-unmounted-redis-test/tls.key",
    LTM_BROKER_TLS_CA_FILE: "/var/run/secrets/ltm-unmounted-redis-test/ca.crt",
    LTM_BROKER_WORKLOAD_TOKEN_SHA256S: "a".repeat(64),
    LTM_BROKER_REDIS_URL: redis,
    LTM_ENTERPRISE_IDP_URL: "https://identity.example.test",
    LTM_ENTERPRISE_IDP_TOKEN_FILE: "/var/run/secrets/ltm-unmounted-redis-test/idp-token",
    LTM_WECHAT_APP_ID: "wx0123456789abcdef",
    LTM_WECHAT_APP_SECRET_FILE: "/var/run/secrets/ltm-unmounted-redis-test/wechat-secret",
    LTM_MEDIA_S3_BUCKET: "synthetic-staging-media",
    LTM_MEDIA_S3_REGION: "ap-southeast-1",
    LTM_MEDIA_S3_KMS_KEY_ID: "synthetic-key-reference",
    LTM_MEDIA_SAFETY_SCANNER_URL: "https://scanner.example.test",
    LTM_MEDIA_SAFETY_SCANNER_TOKEN_FILE: "/var/run/secrets/ltm-unmounted-redis-test/scanner-token",
    LTM_MEDIA_SAFETY_RECEIPT_PUBLIC_KEY_FILE: "/var/run/secrets/ltm-unmounted-redis-test/scanner.pub",
    LTM_MEDIA_SAFETY_EXPECTED_PROVIDER: "synthetic-scanner",
    LTM_MEDIA_SAFETY_EXPECTED_POLICY_ID: "synthetic-policy",
    LTM_MEDIA_SAFETY_POLICY_SHA256: "b".repeat(64),
    LTM_MEDIA_SAFETY_EXPECTED_MODEL_VERSION: "synthetic-model",
    LTM_MEDIA_SAFETY_EXPECTED_KEY_ID: "synthetic-key",
    LTM_MEDIA_SAFETY_EXPECTED_ENVIRONMENT: mode,
    LTM_MEDIA_LIFECYCLE_CATALOG_FILE: "/var/run/secrets/ltm-unmounted-redis-test/catalog.json",
    LTM_MEDIA_LIFECYCLE_TRUST_PUBLIC_KEY_FILE: "/var/run/secrets/ltm-unmounted-redis-test/catalog.pub",
    LTM_MEDIA_LIFECYCLE_EXPECTED_KEY_ID: "synthetic-catalog-key",
    LTM_MEDIA_LIFECYCLE_EXPECTED_ISSUER: "synthetic-policy-authority",
    LTM_MEDIA_LIFECYCLE_EXPECTED_ENVIRONMENT: mode,
    LTM_MEDIA_LIFECYCLE_TARGET_SECRET_ROOT: "/var/run/secrets/ltm-unmounted-redis-test/targets",
    LTM_MEDIA_DOWNLOAD_PRIVATE_KEY_FILE: "/var/run/secrets/ltm-unmounted-redis-test/download.key",
    LTM_MEDIA_DOWNLOAD_PUBLIC_KEY_FILE: "/var/run/secrets/ltm-unmounted-redis-test/download.pub",
    LTM_MEDIA_DOWNLOAD_BASE_URL: "https://download.example.test",
    LTM_MEDIA_DOWNLOAD_ISSUER: "synthetic-download",
    LTM_MEDIA_LIFECYCLE_MAINTENANCE_TENANT_IDS: "synthetic-tenant",
  };
}

for (const mode of ["staging", "production"]) {
  for (const [index, url] of missingCredentials.entries()) {
    test(`${mode} rejects Redis endpoint without password credentials ${index} before dependency setup`, () => {
      assert.throws(() => loadBrokerConfiguration(environment(mode, url)), (error: unknown) => {
        assert.ok(error instanceof BrokerError);
        assert.equal(error.code, "CONFIGURATION_INVALID");
        assert.equal(error.message, `${mode} Redis requires an authenticated endpoint`);
        assert.equal(JSON.stringify(error).includes(marker), false);
        assert.equal(error.message.includes("redis.example.test"), false);
        return true;
      });
    });
  }
  for (const username of ["", "fixture"]) {
    test(`${mode} preserves authenticated Redis ${username ? "ACL" : "default-user"} configuration`, () => {
      const url = authenticatedRedis(username);
      assert.equal(loadBrokerConfiguration(environment(mode, url)).redisUrl, url);
    });
  }
  test(`${mode} still rejects plaintext Redis even with credentials`, () => {
    const url = new URL(authenticatedRedis("fixture"));
    url.protocol = "redis:";
    assert.throws(() => loadBrokerConfiguration(environment(mode, url.toString())), (error: unknown) => {
      assert.ok(error instanceof BrokerError);
      assert.equal(error.message, `${mode} Redis must use TLS`);
      return true;
    });
  });
  test(`${mode} main rejects missing Redis credentials before unavailable mounted TLS files`, () => {
    const result = spawnSync(process.execPath, [fileURLToPath(new URL("./main.js", import.meta.url))], {
      env: environment(mode, missingCredentials[0]!), encoding: "utf8", timeout: 5_000, maxBuffer: 64 * 1024,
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
    console.log(JSON.stringify({ event: "redis_auth_startup_rejected", child_pid: result.pid, exit_code: result.status, environment: mode }));
  });
}

test("development configuration retains its existing plaintext loopback support", () => {
  const url = new URL("redis://localhost/0");
  url.password = marker;
  assert.equal(loadBrokerConfiguration(environment("development", url.toString())).redisUrl, url.toString());
});
