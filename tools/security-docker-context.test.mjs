import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const PRODUCTION_DOCKERFILES = [
  "services/api/Dockerfile",
  "services/workers/Dockerfile",
  "services/integration-gateway/Dockerfile",
  "services/client-integration-broker/Dockerfile",
  "services/migrator/Dockerfile",
];

const REQUIRED_EXCLUSIONS = [
  ".artifacts",
  "**/.artifacts",
  ".env",
  ".env.*",
  "**/.env",
  "**/.env.*",
  ".npmrc",
  "**/.npmrc",
  ".pnpmrc",
  "**/.pnpmrc",
  ".yarnrc",
  ".yarnrc.*",
  "**/.yarnrc",
  "**/.yarnrc.*",
  ".netrc",
  "**/.netrc",
  "**/.docker/config.json",
  "**/*.db",
  "**/*.db-*",
  "**/*.sqlite",
  "**/*.sqlite-*",
  "**/*.sqlite3",
  "**/*.sqlite3-*",
  "apps/wechat-mini/project.private.config.json",
  "apps/wechat-mini/miniprogram/ext.json",
  "evidence/**/runtime/private",
  "**/*.pem",
  "**/*.key",
  "**/*.p12",
  "**/*.pfx",
  "**/*.p8",
  "**/*.pk8",
  "**/*.pkcs8",
  "**/*.ppk",
  "**/*.jks",
  "**/*.jceks",
  "**/*.keystore",
  "**/*.crt",
  "**/*.cer",
  "**/*.cert",
  "**/*.der",
  "**/id_rsa",
  "**/id_dsa",
  "**/id_ecdsa",
  "**/id_ed25519",
];

const ALLOWED_NEGATIONS = new Set([
  "!.env.example",
  "!.env.*.example",
  "!**/.env.example",
  "!**/.env.*.example",
]);

function dockerIgnoreRules() {
  return readFileSync(".dockerignore", "utf8")
    .split(/\r?\n/u)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
}

test("root Docker build context excludes local credentials and private runtime evidence", () => {
  const rules = dockerIgnoreRules();
  for (const pattern of REQUIRED_EXCLUSIONS) {
    assert.ok(rules.includes(pattern), `.dockerignore must exclude ${pattern}`);
  }

  const negations = rules.filter((line) => line.startsWith("!"));
  assert.deepEqual(new Set(negations), ALLOWED_NEGATIONS);
  for (const [exclusion, example] of [
    [".env.*", "!.env.example"],
    [".env.*", "!.env.*.example"],
    ["**/.env.*", "!**/.env.example"],
    ["**/.env.*", "!**/.env.*.example"],
  ]) {
    assert.ok(rules.indexOf(example) > rules.indexOf(exclusion), `${example} must follow ${exclusion}`);
  }
});

test("every production Dockerfile copies the repository only behind the shared context policy", () => {
  const rules = dockerIgnoreRules();
  assert.ok(rules.includes(".git"));

  for (const file of PRODUCTION_DOCKERFILES) {
    const dockerfile = readFileSync(file, "utf8");
    assert.equal(
      [...dockerfile.matchAll(/^COPY \. \.$/gmu)].length,
      1,
      `${file} must have exactly one root-context COPY governed by .dockerignore`,
    );
  }
});

test("every production runtime uses exact pinned inputs, no tooling and a nonroot user", () => {
  const base = "cgr.dev/chainguard/node:latest@sha256:a449e368255849f02b2c526bfdcbd3c144696e580f3ca2cdc77d43766f9d7db2";
  const preparer = "cgr.dev/chainguard/node:latest-dev@sha256:d8d07c3a2f262b5fd411f326c4e00addc63a0a347ad2fcb51cac85ba975600de";
  const patchedFiles = new Set([
    "services/api/Dockerfile",
    "services/client-integration-broker/Dockerfile",
    "services/integration-gateway/Dockerfile",
    "services/migrator/Dockerfile",
  ]);
  for (const file of PRODUCTION_DOCKERFILES) {
    const runtimeInput = patchedFiles.has(file)
      ? "cgr.dev/chainguard/node:latest@sha256:9be8f1228797c783f2f6ea80692b3bb9897eb6872cedda432fa2fc3af5c9c962"
      : base;
    const buildInput = patchedFiles.has(file)
      ? "cgr.dev/chainguard/node:latest-dev@sha256:6d1871318cfdb895583da8a0dd64d3453719f3d102d665f9d7928f61c0b5b735"
      : preparer;
    const dockerfile = readFileSync(file, "utf8");
    assert.ok(dockerfile.split("\n").includes(`FROM ${runtimeInput} AS runtime-base`), file);
    assert.ok(dockerfile.split("\n").includes(`FROM ${buildInput} AS build`), file);
    assert.ok(dockerfile.split("\n").includes(`FROM ${buildInput} AS runtime-root`), file);
    assert.match(dockerfile, /^RUN apk --root \/runtime-root --no-network --no-scripts del npm-12 node-gyp busybox/mu);
    assert.match(dockerfile, /^FROM scratch AS runtime$/mu);
    assert.match(dockerfile, /^COPY --from=runtime-root \/runtime-root\/ \/$/mu);
    assert.match(dockerfile, /^ENTRYPOINT \["\/usr\/bin\/node"/mu);
    assert.match(dockerfile, /^USER 10001:10001$/mu);
    assert.doesNotMatch(dockerfile.split(/^FROM .* AS runtime$/mu)[1] ?? "", /\b(?:npm|pnpm|corepack)\b/u);
  }
});
