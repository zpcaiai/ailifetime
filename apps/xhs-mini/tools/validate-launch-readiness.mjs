import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, opendirSync, readSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { validateMiniProgram } from "../../wechat-mini/tools/validate-miniprogram.mjs";
import { probeApiReadiness } from "../../wechat-mini/tools/configure-api.mjs";

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const XHS_MINI_ROOT = resolve(CURRENT_DIR, "..");
const WECHAT_MINI_ROOT = resolve(XHS_MINI_ROOT, "../wechat-mini");
const MAX_MAIN_PACKAGE_BYTES = 2 * 1024 * 1024; // 2 MiB
const CAPTURED_BUILD_FILES = new Set([
  "app.json", "project.config.json", "release-build.json", "services/api.js", "utils/xhs-platform.js", "pages/studio/index.js",
]);

export class LaunchReadinessError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "LaunchReadinessError";
    this.code = code;
  }
}

function fail(code, message) {
  throw new LaunchReadinessError(code, message);
}

function readJson(filePath) {
  if (!existsSync(filePath)) {
    fail("FILE_MISSING", filePath);
  }
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch (err) {
    fail("JSON_INVALID", `${filePath}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

function isPublicHttpsOrigin(value) {
  if (typeof value !== "string" || value !== value.trim()) return false;
  try {
    const parsed = new URL(value);
    return value === parsed.origin && parsed.protocol === "https:" && !parsed.port &&
      /^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/.test(parsed.hostname) &&
      !/\.(?:localhost|local|test|example|invalid)$/.test(parsed.hostname);
  } catch {
    return false;
  }
}

function capturedFile(snapshot, name) {
  const bytes = snapshot.files.get(name);
  if (bytes === undefined) fail("FILE_MISSING", name);
  return bytes;
}

function capturedJson(snapshot, name) {
  const bytes = capturedFile(snapshot, name);
  try {
    return JSON.parse(bytes);
  } catch {
    fail("JSON_INVALID", `${name} is not valid JSON`);
  }
}

function validateArtifactBinding(snapshot, appId, expectedOrigin, expectedIdentityOrigin) {
  const binding = capturedJson(snapshot, "release-build.json");
  const api = capturedFile(snapshot, "services/api.js");
  if (binding.version !== 1 || binding.platform !== "mp-xhs" || binding.appId !== appId ||
      !isPublicHttpsOrigin(binding.apiOrigin) || (expectedOrigin && binding.apiOrigin !== expectedOrigin) ||
      !api.includes(JSON.stringify(binding.apiOrigin)) || api.includes("st_sandbox_") ||
      !isPublicHttpsOrigin(binding.identityOrigin) || binding.identityOrigin !== expectedIdentityOrigin ||
      !api.includes(JSON.stringify(binding.identityOrigin)) ||
      binding.apiSha256 !== createHash("sha256").update(api).digest("hex")) {
    fail("PRODUCTION_XHS_ARTIFACT_CONFIG_MISMATCH", "mp-xhs build configuration does not match the artifact");
  }
  return binding.apiSha256;
}

function validateXhsReleaseArtifact(project, options, snapshot) {
  const appId = options.xhsAppId ?? process.env.LTM_XHS_APP_ID;
  if (typeof appId !== "string" || !/^[A-Za-z0-9_-]{8,128}$/.test(appId) ||
      /placeholder|^your_|^tourist/i.test(appId)) {
    fail("PRODUCTION_XHS_APP_ID_REQUIRED", "set LTM_XHS_APP_ID to the enrolled Xiaohongshu mini-program app id");
  }
  const apiOrigin = options.productionApiOrigin ?? process.env.LTM_PRODUCTION_API_ORIGIN;
  if (!isPublicHttpsOrigin(apiOrigin)) {
    fail("PRODUCTION_API_ORIGIN_REQUIRED", "provide a canonical public HTTPS origin");
  }
  if (project.appid !== appId) {
    fail("PRODUCTION_XHS_ARTIFACT_APP_ID_MISMATCH", "the built Xiaohongshu project must embed the enrolled AppID");
  }
  if (project.setting?.urlCheck !== true || project.setting?.minified !== true) {
    fail("MP_XHS_BUILD_SETTINGS_INVALID", "URL checking and minification are required");
  }
  const identityOrigin = options.xhsIdentityOrigin ?? process.env.LTM_XHS_IDENTITY_ORIGIN;
  if (!isPublicHttpsOrigin(identityOrigin)) {
    fail("PRODUCTION_XHS_IDENTITY_ORIGIN_REQUIRED", "provide the enrolled identity broker HTTPS origin");
  }
  const apiSha256 = validateArtifactBinding(snapshot, appId, apiOrigin, identityOrigin);
  return { appId, apiOrigin, identityOrigin, apiSha256 };
}

function directoryIdentity(state) {
  if (!state.isDirectory()) throw new Error("Unsafe artifact directory");
  return `${state.dev}:${state.ino}:${state.mode}`;
}

function compiledArtifactSnapshot(projectRoot, platform, { experience = false, retainAll = false } = {}) {
  try {
    if (!Number.isInteger(constants.O_NOFOLLOW) || !Number.isInteger(constants.O_NONBLOCK)) {
      throw new Error("Artifact descriptor flags unavailable");
    }
    const same = (left, right) => ["dev", "ino", "mode", "size", "mtimeNs", "ctimeNs"].every(key => left[key] === right[key]);
    const project = realpathSync(projectRoot);
    const root = join(project, "dist", "build", platform);
    const layout = [project, join(project, "dist"), join(project, "dist", "build"), root].map(path => {
      const state = lstatSync(path, { bigint: true });
      return { path, state, identity: directoryIdentity(state) };
    });
    const rootState = layout.at(-1).state;
    const hash = createHash("sha256");
    const files = new Map();
    const fileNames = new Set();
    const stack = [{ path: root, name: "", depth: 0 }];
    const directories = [{ path: root, state: rootState }];
    let totalBytes = 0;
    let entries = 0;
    while (stack.length) {
      const current = stack.pop();
      if (current.depth > 32) throw new Error("Artifact depth exceeded");
      const children = [];
      const directory = opendirSync(current.path, { encoding: "buffer" });
      try {
        for (let child = directory.readSync(); child; child = directory.readSync()) {
          if (++entries > 4096) throw new Error("Artifact entry limit exceeded");
          const name = child.name.toString("utf8");
          if (!Buffer.from(name, "utf8").equals(child.name)) throw new Error("Artifact filename is not UTF-8");
          children.push(name);
        }
      } finally {
        directory.closeSync();
      }
      children.sort();
      for (const child of children) {
        const path = join(current.path, child);
        const name = current.name ? `${current.name}/${child}` : child;
        const state = lstatSync(path, { bigint: true });
        if (state.isSymbolicLink() || (!state.isFile() && !state.isDirectory())) throw new Error("Unsafe artifact entry");
        const encoded = Buffer.from(name, "utf8");
        hash.update(state.isDirectory() ? "D" : "F").update(`${encoded.length}:`).update(encoded);
        if (state.isDirectory()) {
          directories.push({ path, state, name });
          stack.push({ path, name, depth: current.depth + 1 });
          continue;
        }
        if (state.size > BigInt(MAX_MAIN_PACKAGE_BYTES - totalBytes)) {
          const code = platform === "mp-xhs" ? "MP_XHS_PACKAGE_TOO_LARGE" : "MP_WEIXIN_PACKAGE_TOO_LARGE";
          fail(code, `${BigInt(totalBytes) + state.size} > ${MAX_MAIN_PACKAGE_BYTES}`);
        }
        const descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
        try {
          const before = fstatSync(descriptor, { bigint: true });
          if (!before.isFile() || !same(state, before)) throw new Error("Artifact entry replaced");
          const bytes = Buffer.alloc(Number(before.size) + 1);
          let offset = 0;
          while (offset < bytes.length) {
            const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
            if (count === 0) break;
            offset += count;
          }
          const after = fstatSync(descriptor, { bigint: true });
          if (BigInt(offset) !== before.size || !same(before, after) || !same(after, lstatSync(path, { bigint: true }))) {
            throw new Error("Artifact bytes changed during read");
          }
          totalBytes += offset;
          const content = bytes.subarray(0, offset);
          hash.update(`${offset}:`).update(content);
          fileNames.add(name);
          if (retainAll || CAPTURED_BUILD_FILES.has(name)) files.set(name, content);
        } finally {
          closeSync(descriptor);
        }
      }
    }
    for (const directory of directories) {
      if (!same(directory.state, lstatSync(directory.path, { bigint: true }))) throw new Error("Artifact directory changed");
    }
    for (const directory of layout) {
      if (directoryIdentity(lstatSync(directory.path, { bigint: true })) !== directory.identity) {
        throw new Error("Artifact directory ancestry changed");
      }
    }
    return { root, directoryBinding: layout.map(directory => directory.identity).join("/"),
      sha256: hash.digest("hex"), files, fileNames, totalBytes,
      ...(retainAll ? { directoryNames: directories.slice(1).map(directory => directory.name) } : {}) };
  } catch (error) {
    if (!experience && error instanceof LaunchReadinessError) throw error;
    fail(experience ? "EXPERIENCE_ARTIFACT_UNSAFE" : "COMPILED_ARTIFACT_UNSAFE",
      "the compiled artifact must be a stable bounded regular-file tree");
  }
}

function sameExperienceArtifact(before, after) {
  return before.root === after.root && before.directoryBinding === after.directoryBinding && before.sha256 === after.sha256;
}

function exportExperienceArtifact(snapshot) {
  let temporaryRoot;
  try {
    temporaryRoot = mkdtempSync(join(tmpdir(), "ltm-xhs-experience-"));
    const importRoot = join(temporaryRoot, "dist", "build", "mp-xhs");
    mkdirSync(importRoot, { recursive: true, mode: 0o700 });
    for (const name of snapshot.directoryNames) {
      mkdirSync(join(importRoot, name), { mode: 0o700 });
    }
    for (const [name, content] of snapshot.files) {
      writeFileSync(join(importRoot, name), content, { flag: "wx", mode: 0o600 });
    }
    const verifiedCopy = compiledArtifactSnapshot(temporaryRoot, "mp-xhs", { experience: true });
    if (verifiedCopy.sha256 !== snapshot.sha256) throw new Error("Import copy digest mismatch");
    return Object.freeze({
      path: verifiedCopy.root,
      sha256: verifiedCopy.sha256,
      files: verifiedCopy.fileNames.size,
      totalBytes: verifiedCopy.totalBytes,
    });
  } catch {
    if (temporaryRoot) rmSync(temporaryRoot, { recursive: true, force: true });
    fail("EXPERIENCE_ARTIFACT_EXPORT_FAILED", "the verified import copy could not be created");
  }
}

function validateCompiledXhsPages(snapshot) {
  const app = capturedJson(snapshot, "app.json");
  if (!Array.isArray(app?.pages) || app.pages.length === 0 ||
      app.pages.some(page => typeof page !== "string" || page.length === 0)) {
    fail("COMPILED_XHS_PAGES_INVALID", "dist/build/mp-xhs/app.json must declare a nonempty page list");
  }
  for (const page of app.pages) {
    for (const ext of [".js", ".json", ".xhsml", ".css"]) {
      if (!snapshot.fileNames.has(`${page}${ext}`)) {
        fail("COMPILED_XHS_PAGE_MISSING", `${page}${ext}`);
      }
    }
  }
  return app;
}

function validateCompiledBundleContract(bundleLabel, snapshot) {
  const combined = ["services/api.js", "utils/xhs-platform.js", "pages/studio/index.js"]
    .map(name => capturedFile(snapshot, name).toString("utf8")).join("\n");
  for (const requiredToken of [
    "life_0_100",
    "personal_intro",
    "PRODUCTION_API_ORIGIN_INVALID",
    "/v1/timecapsule/cards/render-export",
  ]) {
    if (!combined.includes(requiredToken)) {
      fail("BUNDLE_CONTRACT_TOKEN_MISSING", `${bundleLabel} missing required token: ${requiredToken}`);
    }
  }
  if (combined.includes("native_payment_accepted_pending_server_verification")) {
    fail("UNVERIFIED_NATIVE_PAYMENT_CLAIM", `${bundleLabel} contains a local cashier acceptance receipt`);
  }
}

export async function preflightXhsExperience(options = {}, fetcher = globalThis.fetch) {
  const root = options.xhsRoot ?? XHS_MINI_ROOT;
  const exportArtifact = options.exportArtifact === true;
  const capture = (retainAll = false) => compiledArtifactSnapshot(root, "mp-xhs", { experience: true, retainAll });
  const before = capture();
  const candidate = validateXhsReleaseArtifact(capturedJson(before, "project.config.json"), options, before);
  validateCompiledXhsPages(before);
  validateCompiledBundleContract("mp-xhs", before);
  if (!sameExperienceArtifact(before, capture())) {
    fail("EXPERIENCE_ARTIFACT_CHANGED", "the compiled artifact changed during configuration validation");
  }
  const readiness = await probeApiReadiness(candidate.apiOrigin, fetcher);
  const after = capture(exportArtifact);
  if (!sameExperienceArtifact(before, after)) {
    fail("EXPERIENCE_ARTIFACT_CHANGED", "the compiled artifact changed during the readiness check");
  }
  validateXhsReleaseArtifact(capturedJson(after, "project.config.json"), options, after);
  const artifact = exportArtifact ? exportExperienceArtifact(after) : undefined;
  return Object.freeze({
    status: "EXPERIENCE_API_READY",
    platformRelease: "NOT_CERTIFIED",
    appId: candidate.appId,
    identityOrigin: candidate.identityOrigin,
    identityReadiness: "NOT_RUN",
    apiSha256: candidate.apiSha256,
    artifactSha256: before.sha256,
    readiness,
    ...(artifact ? { artifact } : {}),
  });
}

export function validateDualMiniProgramLaunchReadiness(options = {}) {
  const xhsRoot = options.xhsRoot ?? XHS_MINI_ROOT;
  const wechatRoot = options.wechatRoot ?? WECHAT_MINI_ROOT;
  const release = options.release === true || process.env.LTM_MINIPROGRAM_RELEASE === "1";

  // 1. Validate Native WeChat Mini-Program (apps/wechat-mini)
  const nativeWechatReport = validateMiniProgram(wechatRoot, {
    release,
    appId: options.wechatAppId ?? process.env.LTM_WECHAT_APP_ID,
  });

  // 2. Validate uni-app source manifest.json & .env.production.example
  const manifestPath = join(xhsRoot, "src/manifest.json");
  const manifest = readJson(manifestPath);
  if (manifest["mp-weixin"]?.__usePrivacyCheck__ !== true) {
    fail("MP_WEIXIN_PRIVACY_CHECK_MISSING", "src/manifest.json mp-weixin.__usePrivacyCheck__ must be true");
  }
  if (manifest["mp-weixin"]?.lazyCodeLoading !== "requiredComponents") {
    fail("MP_WEIXIN_LAZY_LOADING_MISSING", "src/manifest.json mp-weixin.lazyCodeLoading must be requiredComponents");
  }
  if (!manifest["mp-weixin"]?.permission?.["scope.writePhotosAlbum"]?.desc) {
    fail("MP_WEIXIN_ALBUM_PERMISSION_DESC_MISSING", "mp-weixin must declare scope.writePhotosAlbum desc");
  }
  if (!manifest["mp-xhs"]?.permission?.["scope.writePhotosAlbum"]?.desc) {
    fail("MP_XHS_ALBUM_PERMISSION_DESC_MISSING", "mp-xhs must declare scope.writePhotosAlbum desc");
  }
  if (!existsSync(join(xhsRoot, ".env.production.example"))) {
    fail("ENV_PRODUCTION_TEMPLATE_MISSING", "apps/xhs-mini/.env.production.example is required");
  }

  // 3. Validate compiled mp-weixin bundle (dist/build/mp-weixin)
  const mpWeixin = compiledArtifactSnapshot(xhsRoot, "mp-weixin");
  const mpWeixinApp = capturedJson(mpWeixin, "app.json");
  const mpWeixinProject = capturedJson(mpWeixin, "project.config.json");
  if (mpWeixinApp.__usePrivacyCheck__ !== true) {
    fail("COMPILED_WEIXIN_PRIVACY_CHECK_MISSING", "dist/build/mp-weixin/app.json must include __usePrivacyCheck__: true");
  }
  if (mpWeixinProject.setting?.urlCheck !== true || mpWeixinProject.setting?.minified !== true) {
    fail("COMPILED_WEIXIN_SETTING_INVALID", "dist/build/mp-weixin/project.config.json must enforce urlCheck and minified");
  }
  for (const page of mpWeixinApp.pages || []) {
    for (const ext of [".js", ".json", ".wxml", ".wxss"]) {
      if (!mpWeixin.fileNames.has(`${page}${ext}`)) {
        fail("COMPILED_WEIXIN_PAGE_MISSING", `${page}${ext}`);
      }
    }
  }
  // 4. Validate compiled mp-xhs bundle (dist/build/mp-xhs)
  const mpXhs = compiledArtifactSnapshot(xhsRoot, "mp-xhs");
  const mpXhsApp = validateCompiledXhsPages(mpXhs);
  const mpXhsProject = capturedJson(mpXhs, "project.config.json");
  if (mpXhsProject.setting?.urlCheck !== true || mpXhsProject.setting?.minified !== true) {
    fail("COMPILED_XHS_SETTING_INVALID", "dist/build/mp-xhs/project.config.json must enforce urlCheck and minified");
  }
  // 5. Verify required integration references in the compiled bundles.
  validateCompiledBundleContract("mp-weixin", mpWeixin);
  validateCompiledBundleContract("mp-xhs", mpXhs);

  // 6. Release admission is stricter than local artifact validation.
  if (release) {
    validateXhsReleaseArtifact(mpXhsProject, options, mpXhs);
    const wechatAppId = options.wechatAppId ?? process.env.LTM_WECHAT_APP_ID;
    if (!wechatAppId || readJson(join(wechatRoot, "project.config.json")).appid !== wechatAppId) {
      fail("PRODUCTION_WECHAT_ARTIFACT_APP_ID_MISMATCH", "the native WeChat project must embed the enrolled AppID");
    }
    fail("PLATFORM_RELEASE_EVIDENCE_REQUIRED",
      "release admission requires verified live API binding, merchant capability, device evidence and platform review");
  }

  return Object.freeze({
    status: "LOCAL_ARTIFACTS_VALIDATED",
    mode: "local",
    platformRelease: "NOT_CERTIFIED",
    nativeWechatMini: nativeWechatReport,
    uniWeixinMini: {
      pages: mpWeixinApp.pages.length,
      files: mpWeixin.fileNames.size,
      totalBytes: mpWeixin.totalBytes,
      privacyCheckEnabled: mpWeixinApp.__usePrivacyCheck__ === true,
    },
    uniXhsMini: {
      pages: mpXhsApp.pages.length,
      files: mpXhs.fileNames.size,
      totalBytes: mpXhs.totalBytes,
      albumPermissionDeclared: Boolean(mpXhsApp.permission?.["scope.writePhotosAlbum"]?.desc),
    },
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const releaseFlag = process.argv.includes("--release");
    const experienceFlag = process.argv.includes("--experience");
    if (releaseFlag && experienceFlag) fail("VALIDATION_MODE_INVALID", "select one validation mode");
    const report = experienceFlag
      ? await preflightXhsExperience({ exportArtifact: true })
      : validateDualMiniProgramLaunchReadiness({ release: releaseFlag });
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
