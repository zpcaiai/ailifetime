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

test("every production runtime uses the pinned package-manager-free Distroless Node dependency closure", () => {
  const nodeImage = "gcr.io/distroless/nodejs26-debian13:nonroot@sha256:077050cf9333a4f9e51239fa2d51edb4cb1d31047eb23bfc428a2b33218ddb98";
  const runtimeImage = "gcr.io/distroless/base-nossl-debian13:nonroot@sha256:4006ac92504be607b70de01d1f64f38288c69fcd8faa820f6d3aed266ea32ac5";
  for (const file of PRODUCTION_DOCKERFILES) {
    const dockerfile = readFileSync(file, "utf8");
    assert.ok(dockerfile.startsWith(`FROM ${nodeImage} AS runtime-dependencies\n`), file);
    const preparation = dockerfile.split(/^FROM .* AS build$/mu)[0];
    assert.match(preparation, /^COPY deploy\/runtime\/prepare\.mjs \/prepare-runtime\.mjs$/mu);
    assert.match(preparation, /^RUN \["\/nodejs\/bin\/node", "\/prepare-runtime\.mjs"\]$/mu);
    assert.ok(dockerfile.split("\n").includes(`FROM ${runtimeImage} AS runtime`), file);
    const runtime = dockerfile.split(/^FROM .* AS runtime$/mu)[1] ?? "";
    assert.match(runtime, /^COPY --from=runtime-dependencies \/runtime-root\/ \/$/mu);
    assert.match(runtime, /^USER 10001:10001$/mu);
    assert.doesNotMatch(runtime, /\b(?:npm|pnpm|corepack)\b/u);
    const entrypoint = file === "services/migrator/Dockerfile"
      ? 'ENTRYPOINT ["/nodejs/bin/node", "services/migrator/src/main.mjs"]'
      : 'ENTRYPOINT ["/nodejs/bin/node"]';
    assert.ok(runtime.split("\n").includes(entrypoint), file);
    assert.equal([...runtime.matchAll(/^ENTRYPOINT /gmu)].length, 1, file);
  }
});
