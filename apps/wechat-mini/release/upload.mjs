import { closeSync, constants, fstatSync, lstatSync, mkdtempSync, openSync, readSync, realpathSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { execFileSync, fork } from "node:child_process";
import { probeApiReadiness, readVerifiedApiConfiguration } from "../tools/configure-api.mjs";

const RELEASE_ROOT = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(RELEASE_ROOT, "..");
const RELEASE_IGNORED_DIRECTORIES = ["node_modules", "dist", "release", "tools"];
const PREVIEW_WORKER = "--preview-worker";
const PREVIEW_MAX_BYTES = 2 * 1024 * 1024;
const PNG_SIGNATURE = Buffer.from("89504e470d0a1a0a", "hex");
const PNG_END = Buffer.from("0000000049454e44ae426082", "hex");

export function validateReleaseEnvironment(environment = process.env, options = {}) {
  let projectRoot;
  try {
    projectRoot = realpathSync(options.projectRoot ?? PROJECT_ROOT);
    if (!lstatSync(projectRoot).isDirectory()) throw new Error("RELEASE_PROJECT_ROOT_UNSAFE");
  } catch {
    throw new Error("RELEASE_PROJECT_ROOT_UNSAFE");
  }
  const appid = environment.LTM_WECHAT_APP_ID;
  if (typeof appid !== "string" || !/^wx[0-9a-f]{16}$/.test(appid) || appid === "wx0000000000000000") throw new Error("PRODUCTION_APP_ID_REQUIRED");
  const keyInput = environment.LTM_WECHAT_PRIVATE_KEY_PATH;
  if (typeof keyInput !== "string" || keyInput !== keyInput.trim() || !isAbsolute(keyInput)) throw new Error("PRIVATE_KEY_ABSOLUTE_PATH_REQUIRED");
  let stat, privateKeyPath;
  try {
    stat = lstatSync(keyInput);
    privateKeyPath = realpathSync(keyInput);
  } catch {
    throw new Error("PRIVATE_KEY_FILE_UNSAFE");
  }
  const keyRelativePath = relative(projectRoot, privateKeyPath);
  const outsideProject = keyRelativePath === ".." || keyRelativePath.startsWith(`..${sep}`);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 128 || stat.size > 32_768 || (stat.mode & 0o077) !== 0 || !outsideProject) {
    throw new Error("PRIVATE_KEY_FILE_UNSAFE");
  }
  const version = environment.LTM_WECHAT_VERSION;
  if (typeof version !== "string" || !/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/.test(version)) throw new Error("RELEASE_VERSION_REQUIRED");
  const description = environment.LTM_WECHAT_RELEASE_DESCRIPTION;
  if (typeof description !== "string" || description !== description.trim() || description.length < 8 || description.length > 120 || /[\u0000-\u001f\u007f]/.test(description)) {
    throw new Error("RELEASE_DESCRIPTION_REQUIRED");
  }
  return Object.freeze({ appid, privateKeyPath, version, description, projectRoot });
}

export async function runRelease(mode, environment = process.env, dependencies = {}) {
  if (mode !== "preview" && mode !== "upload") throw new Error("RELEASE_MODE_INVALID");
  const config = validateReleaseEnvironment(environment, dependencies);
  const privateKeyIdentity = readSigningKeyIdentity(config.privateKeyPath);
  const git = dependencies.git ?? ((args) => execFileSync("git", ["-C", config.projectRoot, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim());
  const commit = readReleaseGit(git, ["rev-parse", "HEAD"]);
  if (!/^[0-9a-f]{40}$/.test(commit) || readReleaseGit(git, ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"]) !== "") throw new Error("RELEASE_CHECKOUT_NOT_CLEAN");
  const { apiOrigin, sha256: apiConfigurationSha256 } = readVerifiedApiConfiguration(config.projectRoot, config.appid);
  assertReleaseIndexVisibility(git);
  assertNoIgnoredReleaseArtifacts(git);
  const apiReadiness = mode === "preview" ? await probeApiReadiness(apiOrigin, dependencies.fetch) : undefined;
  const attempt = { mode, appid: config.appid, version: config.version, commit, apiConfigurationSha256,
    ...(apiReadiness ? { apiReadiness } : {}) };
  assertReleaseSource(config, git, commit, apiConfigurationSha256, privateKeyIdentity);
  let ci;
  try {
    ci = dependencies.ci ?? (await import("miniprogram-ci")).default;
  } catch {
    throw new Error("RELEASE_PROVIDER_INITIALIZATION_FAILED");
  }
  assertReleaseSource(config, git, commit, apiConfigurationSha256, privateKeyIdentity);
  let project;
  try {
    project = new ci.Project({ appid: config.appid, type: "miniProgram", projectPath: config.projectRoot, privateKeyPath: config.privateKeyPath, ignores: RELEASE_IGNORED_DIRECTORIES.map(directory => `${directory}/**/*`) });
  } catch {
    throw new Error("RELEASE_PROVIDER_INITIALIZATION_FAILED");
  }
  assertReleaseSource(config, git, commit, apiConfigurationSha256, privateKeyIdentity);
  if (mode === "preview" && dependencies.onPreviewDispatch) {
    await dependencies.onPreviewDispatch(attempt);
    assertReleaseSource(config, git, commit, apiConfigurationSha256, privateKeyIdentity);
  }
  try {
    if (mode === "preview") {
      const qrcode = dependencies.previewImagePath === undefined
        ? { qrcodeFormat: "terminal" }
        : { qrcodeFormat: "image", qrcodeOutputDest: dependencies.previewImagePath };
      await ci.preview({ project, desc: config.description, setting: secureSetting(), ...qrcode, pagePath: "pages/home/index", searchQuery: "releaseCandidate=1" });
    } else {
      await ci.upload({ project, version: config.version, desc: config.description, setting: secureSetting(), robot: 1 });
    }
  } catch {
    throw releaseReconciliationError(attempt, "failed");
  }
  try {
    assertReleaseSource(config, git, commit, apiConfigurationSha256, privateKeyIdentity);
  } catch {
    throw releaseReconciliationError(attempt, "returned");
  }
  return Object.freeze({ schemaVersion: "ltm.wechat.provider-operation.v1", ...attempt, providerOperation: `${mode}_completed`, merchantEvidence: "EVIDENCE_PENDING", deviceEvidence: "EVIDENCE_PENDING", externalCertification: "NOT_CERTIFIED" });
}

function releaseReconciliationError(attempt, outcome) {
  const error = new Error("RELEASE_CONTEXT_REQUIRES_RECONCILIATION");
  Object.assign(error, { code: error.message, requiresReconciliation: true, ...attempt,
    providerOperation: `${attempt.mode}_${outcome}_unverified` });
  return error;
}

function readReleaseGit(git, args) {
  try {
    return git(args);
  } catch {
    throw new Error("RELEASE_CHECKOUT_UNAVAILABLE");
  }
}

function assertReleaseIndexVisibility(git) {
  const entries = readReleaseGit(git, ["ls-files", "-v", "--stage", "-z"]);
  const visibleRegularEntry = /^H 100(?:644|755) [a-f0-9]{40} 0\t[\s\S]+$/;
  if (typeof entries !== "string" || entries.split("\0").some(entry => entry !== "" && !visibleRegularEntry.test(entry))) {
    throw new Error("RELEASE_CHECKOUT_INDEX_UNSAFE");
  }
}

function assertNoIgnoredReleaseArtifacts(git) {
  const ignored = readReleaseGit(git, ["ls-files", "--others", "--ignored", "--exclude-standard", "-z", "--", ".",
    ...RELEASE_IGNORED_DIRECTORIES.map(directory => `:!${directory}/**`)]);
  if (ignored !== "") throw new Error("RELEASE_IGNORED_ARTIFACT_UNSAFE");
}

function assertReleaseSource(config, git, commit, apiConfigurationSha256, privateKeyIdentity) {
  if (readVerifiedApiConfiguration(config.projectRoot, config.appid).sha256 !== apiConfigurationSha256) {
    throw new Error("RELEASE_API_CONFIGURATION_CHANGED");
  }
  if (readReleaseGit(git, ["rev-parse", "HEAD"]) !== commit || readReleaseGit(git, ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"]) !== "") {
    throw new Error("RELEASE_CHECKOUT_CHANGED");
  }
  assertReleaseIndexVisibility(git);
  assertNoIgnoredReleaseArtifacts(git);
  try {
    if (readSigningKeyIdentity(config.privateKeyPath) !== privateKeyIdentity) {
      throw new Error("RELEASE_PRIVATE_KEY_CHANGED");
    }
  } catch {
    throw new Error("RELEASE_PRIVATE_KEY_CHANGED");
  }
}

function readSigningKeyIdentity(path) {
  try {
    if (!Number.isInteger(constants.O_NOFOLLOW) || !Number.isInteger(constants.O_NONBLOCK)) {
      throw new Error("PRIVATE_KEY_FILE_UNSAFE");
    }
    const descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const before = fstatSync(descriptor, { bigint: true });
      if (!before.isFile() || before.size < 128n || before.size > 32_768n || (before.mode & 0o077n) !== 0n) {
        throw new Error("PRIVATE_KEY_FILE_UNSAFE");
      }
      const bytes = Buffer.alloc(32_769);
      let length = 0;
      while (length < bytes.length) {
        const count = readSync(descriptor, bytes, length, bytes.length - length, length);
        if (count === 0) break;
        length += count;
      }
      const after = fstatSync(descriptor, { bigint: true });
      const current = lstatSync(path, { bigint: true });
      const identity = stat => [stat.dev, stat.ino, stat.mode, stat.size, stat.mtimeNs, stat.ctimeNs].join(":");
      if (current.isSymbolicLink() || identity(before) !== identity(after) || identity(after) !== identity(current) || BigInt(length) !== after.size) {
        throw new Error("PRIVATE_KEY_FILE_UNSAFE");
      }
      return `${identity(after)}:${createHash("sha256").update(bytes.subarray(0, length)).digest("hex")}`;
    } finally {
      closeSync(descriptor);
    }
  } catch {
    throw new Error("PRIVATE_KEY_FILE_UNSAFE");
  }
}

function secureSetting() { return { es6: true, es7: true, minify: true, codeProtect: true, autoPrefixWXSS: true, minifyWXML: true, minifyWXSS: true, minifyJS: true }; }

function cliError(error) {
  if (error?.code === "RELEASE_CONTEXT_REQUIRES_RECONCILIATION" && error.requiresReconciliation === true) {
    const { code, requiresReconciliation, mode, appid, version, commit, apiConfigurationSha256, apiReadiness, providerOperation } = error;
    return JSON.stringify({ code, requiresReconciliation, mode, appid, version, commit, apiConfigurationSha256, apiReadiness, providerOperation });
  }
  return error instanceof Error ? error.message : "WECHAT_RELEASE_FAILED";
}

async function runPreviewWorker(previewImagePath) {
  if (!process.send || typeof previewImagePath !== "string" || !isAbsolute(previewImagePath)) {
    throw new Error("RELEASE_PREVIEW_WORKER_UNAVAILABLE");
  }
  const send = message => new Promise((resolve, reject) => {
    process.send(message, error => error ? reject(error) : resolve());
  });
  try {
    const receipt = await runRelease("preview", process.env, {
      previewImagePath,
      onPreviewDispatch: attempt => send({ type: "attempt", attempt }),
    });
    await send({ type: "result", receipt });
  } catch (error) {
    process.exitCode = 1;
    await send({ type: "failure", error: cliError(error) });
  } finally {
    process.disconnect();
  }
}

function receivePreview(stagedPath) {
  return new Promise((resolve, reject) => {
    const child = fork(fileURLToPath(import.meta.url), [PREVIEW_WORKER, stagedPath], {
      stdio: ["ignore", "ignore", "ignore", "ipc"],
    });
    let attempt;
    let outcome;
    child.on("message", message => {
      if (message?.type === "attempt") attempt = message.attempt;
      else outcome = message;
    });
    const interrupted = () => reject(attempt
      ? releaseReconciliationError(attempt, "interrupted")
      : new Error("RELEASE_PREVIEW_WORKER_UNAVAILABLE"));
    child.once("error", interrupted);
    child.once("close", code => {
      if (code === 0 && attempt && outcome?.type === "result" &&
          outcome.receipt?.providerOperation === "preview_completed" &&
          outcome.receipt.commit === attempt.commit &&
          outcome.receipt.apiReadiness?.requestId === attempt.apiReadiness?.requestId) {
        resolve({ attempt, receipt: outcome.receipt });
      } else if (code === 1 && outcome?.type === "failure" && typeof outcome.error === "string") {
        reject(new Error(outcome.error));
      } else {
        interrupted();
      }
    });
  });
}

function readPreviewImage(stagedPath) {
  const descriptor = openSync(stagedPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const before = fstatSync(descriptor, { bigint: true });
    if (!before.isFile() || before.size < 5n || before.size > BigInt(PREVIEW_MAX_BYTES)) {
      throw new Error("RELEASE_PREVIEW_IMAGE_INVALID");
    }
    const buffer = Buffer.alloc(Number(before.size) + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const count = readSync(descriptor, buffer, offset, buffer.length - offset, offset);
      if (count === 0) break;
      offset += count;
    }
    const after = fstatSync(descriptor, { bigint: true });
    const current = lstatSync(stagedPath, { bigint: true });
    const same = state => ["dev", "ino", "mode", "size", "mtimeNs", "ctimeNs"].every(field => state[field] === before[field]);
    if (BigInt(offset) !== before.size || !same(after) || !same(current)) {
      throw new Error("RELEASE_PREVIEW_IMAGE_INVALID");
    }
    const bytes = buffer.subarray(0, offset);
    if (bytes.length > PNG_SIGNATURE.length + PNG_END.length &&
        bytes.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE) && bytes.subarray(-PNG_END.length).equals(PNG_END)) {
      return { bytes, filename: "preview.png", mediaType: "image/png" };
    }
    if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff && bytes.at(-2) === 0xff && bytes.at(-1) === 0xd9) {
      return { bytes, filename: "preview.jpg", mediaType: "image/jpeg" };
    }
    throw new Error("RELEASE_PREVIEW_IMAGE_INVALID");
  } finally {
    closeSync(descriptor);
  }
}

async function deliverCliPreview() {
  const directory = mkdtempSync(join(tmpdir(), "ltm-wechat-preview-"));
  const stagedPath = join(directory, "pending-image");
  let published = false;
  try {
    const { attempt, receipt } = await receivePreview(stagedPath);
    try {
      const { bytes, filename, mediaType } = readPreviewImage(stagedPath);
      const path = join(directory, filename);
      unlinkSync(stagedPath);
      writeFileSync(path, bytes, { flag: "wx", mode: 0o600 });
      published = true;
      return { ...receipt, previewImage: { path, mediaType, byteLength: bytes.length,
        sha256: createHash("sha256").update(bytes).digest("hex") } };
    } catch {
      throw releaseReconciliationError(attempt, "returned");
    }
  } finally {
    if (!published) rmSync(directory, { recursive: true, force: true });
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))) {
  const mode = process.argv[2];
  const operation = mode === PREVIEW_WORKER ? runPreviewWorker(process.argv[3])
    : mode === "preview" ? deliverCliPreview() : runRelease(mode);
  operation.then(result => {
    if (result) process.stdout.write(JSON.stringify(result) + "\n");
  }).catch(error => {
    process.stderr.write(cliError(error) + "\n");
    process.exitCode = 1;
  });
}
