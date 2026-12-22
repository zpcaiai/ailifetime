import test from "node:test";
import './real-privacy-rights.test.mjs';
import './session-transport.test.mjs';
import './profile-continuity.test.mjs';
import './home-login-continuity.test.mjs';
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { createServer } from "node:http";
import { once } from "node:events";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";
import {
  LaunchReadinessError,
  preflightXhsExperience,
  validateDualMiniProgramLaunchReadiness,
} from "./validate-launch-readiness.mjs";

test("local validation covers the native WeChat source and both uni-app artifacts", () => {
  const report = validateDualMiniProgramLaunchReadiness({ release: false });
  assert.equal(report.status, "LOCAL_ARTIFACTS_VALIDATED");
  assert.equal(report.mode, "local");
  assert.equal(report.platformRelease, "NOT_CERTIFIED");
  assert.equal(report.nativeWechatMini.pages, 12);
  assert.equal(report.uniWeixinMini.pages, 4);
  assert.equal(report.uniWeixinMini.privacyCheckEnabled, true);
  assert.ok(report.uniWeixinMini.totalBytes > 10_000 && report.uniWeixinMini.totalBytes < 2 * 1024 * 1024);
  assert.equal(report.uniXhsMini.pages, 4);
  assert.equal(report.uniXhsMini.albumPermissionDeclared, true);
  assert.ok(report.uniXhsMini.totalBytes > 10_000 && report.uniXhsMini.totalBytes < 2 * 1024 * 1024);
});

function copiedBuilds(t) {
  const appRoot = fileURLToPath(new URL("..", import.meta.url));
  const root = mkdtempSync(join(tmpdir(), "ltm-compiled-validation-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "src"));
  copyFileSync(join(appRoot, "src/manifest.json"), join(root, "src/manifest.json"));
  copyFileSync(join(appRoot, ".env.production.example"), join(root, ".env.production.example"));
  cpSync(join(appRoot, "dist"), join(root, "dist"), { recursive: true });
  return root;
}

for (const platform of ["mp-weixin", "mp-xhs"]) {
  test(`compiled validation rejects an extra symbolic link in ${platform}`, t => {
    const root = copiedBuilds(t);
    const externalFile = join(root, "private-fixture.txt");
    writeFileSync(externalFile, "synthetic bytes outside the compiled package");
    symlinkSync(externalFile, join(root, "dist/build", platform, "extra-link.txt"));
    assert.throws(() => validateDualMiniProgramLaunchReadiness({ xhsRoot: root, release: false }),
      { code: "COMPILED_ARTIFACT_UNSAFE" });
  });
}

test("compiled validation requires page artifacts to be regular files", t => {
  const root = copiedBuilds(t);
  const bundle = join(root, "dist/build/mp-xhs");
  const { pages } = JSON.parse(readFileSync(join(bundle, "app.json"), "utf8"));
  const pageJson = join(bundle, `${pages[0]}.json`);
  rmSync(pageJson);
  mkdirSync(pageJson);
  assert.throws(() => validateDualMiniProgramLaunchReadiness({ xhsRoot: root, release: false }),
    { code: "COMPILED_XHS_PAGE_MISSING" });
});

test("compiled validation keeps the platform package-size error when a bundle exceeds its limit", t => {
  const root = copiedBuilds(t);
  writeFileSync(join(root, "dist/build/mp-weixin", "oversized.bin"), Buffer.alloc(2 * 1024 * 1024 + 1));
  assert.throws(() => validateDualMiniProgramLaunchReadiness({ xhsRoot: root, release: false }),
    { code: "MP_WEIXIN_PACKAGE_TOO_LARGE" });
});

test("release submission gate fails closed when production AppIDs or HTTPS API origins are missing", () => {
  assert.throws(
    () =>
      validateDualMiniProgramLaunchReadiness({
        release: true,
        wechatAppId: "wx1234567890abcdef",
        xhsAppId: "YOUR_XHS_MINI_APPID",
        productionApiOrigin: "https://api.ailifetime.cn",
      }),
    (err) => err instanceof LaunchReadinessError && err.code === "PRODUCTION_XHS_APP_ID_REQUIRED"
  );

  assert.throws(
    () =>
      validateDualMiniProgramLaunchReadiness({
        release: true,
        wechatAppId: "wx1234567890abcdef",
        xhsAppId: "xhs_live_987654321",
        productionApiOrigin: "https://api.sandbox.ailifetime.local",
      }),
    (err) => err instanceof LaunchReadinessError && err.code === "PRODUCTION_API_ORIGIN_REQUIRED"
  );
});

test("valid-looking release parameters cannot promote an artifact built with a different AppID", () => {
  assert.throws(() => validateDualMiniProgramLaunchReadiness({
    release: true,
    wechatAppId: "wx1234567890abcdef",
    xhsAppId: "xhs_live_987654321",
    productionApiOrigin: "https://api.ailifetime.cn",
  }), { code: "PRODUCTION_XHS_ARTIFACT_APP_ID_MISMATCH" });
});

test("credential-bearing, path-bearing and reserved URLs cannot satisfy release configuration", () => {
  for (const origin of ["https://token@api.product.cn", "https://api.product.cn/v1",
    "https://api.product.cn?key=secret", "https://api.product.cn#x", "https://api.product.cn:444",
    "https://api.product.test", "https://127.0.0.1"]) {
    assert.throws(() => validateDualMiniProgramLaunchReadiness({
      release: true,
      wechatAppId: "wx1234567890abcdef",
      xhsAppId: "xhs_live_987654321",
      productionApiOrigin: origin,
    }), { code: "PRODUCTION_API_ORIGIN_REQUIRED" });
  }
});

for (const platform of ["mp-xhs", "mp-weixin"]) {
  test(`${platform} built adapter rejects native login failure and preserves only real platform codes`, async () => {
    const exports = {};
    let nativeLogin;
    const vendor = { index: { login: handlers => nativeLogin(handlers) } };
    const source = readFileSync(new URL(`../dist/build/${platform}/utils/xhs-platform.js`, import.meta.url), "utf8");
    runInNewContext(source, {
      exports,
      require: path => {
        assert.equal(path, "../common/vendor.js");
        return vendor;
      },
    });
    const rejectExchange = () => assert.fail("invalid code must not be exchanged");
    nativeLogin = ({ fail }) => fail({ errMsg: "platform unavailable" });
    await assert.rejects(exports.exchangePlatformSession(rejectExchange), { message: "PLATFORM_LOGIN_FAILED" });
    for (const code of [undefined, "", "contains spaces"]) {
      nativeLogin = ({ success }) => success({ code });
      await assert.rejects(exports.exchangePlatformSession(rejectExchange), { message: "PLATFORM_LOGIN_CODE_INVALID" });
    }
    nativeLogin = ({ success }) => success({ code: "opaque-login-code" });
    const session = await exports.exchangePlatformSession(async request => {
      assert.deepEqual({ ...request }, { platform, js_code: "opaque-login-code" });
      return { platform, access_token: "fixture-test-session-token", expires_at: new Date(Date.now() + 60_000).toISOString() };
    });
    assert.equal(session.platform, platform);
    assert.equal(exports.requestNativeMiniProgramPayment, undefined);
    const share = exports.buildCompliantShareConfig({
      title: "我的 AI 人生胶片", path: "/pages/index/index", shareUrl: "https://share.product.cn/s/123",
      provenanceId: "prov-123",
    });
    assert.equal(share.title, "【AI艺术示意】我的 AI 人生胶片");
    if (platform === "mp-weixin") {
      assert.equal((await exports.ensurePlatformPrivacyAuthorized()).authorized, false);
    }
  });
}

test("the XHS cashier invokes the platform only for a bound, live checkout and never reports payment", async () => {
  const require = createRequire(new URL("../package.json", import.meta.url));
  const ts = require("typescript");
  const source = readFileSync(new URL("../src/utils/xhs-platform.ts", import.meta.url), "utf8");
  const program = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  let call;
  const xhs = { requestOrderPayment(options) { assert.equal(this, xhs); call = options; } };
  runInNewContext(program, { exports, xhs, setTimeout, clearTimeout });
  const order = {
    id: "order_1", state: "awaiting-payment", amount_minor: 9900, currency: "CNY",
    xhs_custom_checkout: {
      order_id: "order_1", provider_order_id: "xhs_order_1", pay_token: "test_token",
      amount_minor: 9900, currency: "CNY", expires_at_unix: Math.floor(Date.now() / 1000) + 60,
      zfb_url: "https://cashier.example.cn/checkout?key=synthetic",
    },
  };
  const request = exports.requestXhsCustomPayment;
  for (const invalid of [
    { order_id: "different" }, { amount_minor: 1 }, { expires_at_unix: 1 },
    { zfb_url: "https://cashier.example.cn@unsafe.cn/" }, { zfb_url: "http://cashier.example.cn" },
    { zfb_url: undefined },
  ]) {
    await assert.rejects(request({ ...order, xhs_custom_checkout: { ...order.xhs_custom_checkout, ...invalid } }),
      { message: "XHS_CHECKOUT_INVALID" });
  }
  await assert.rejects(request({ ...order, state: "paid" }), { message: "XHS_CHECKOUT_INVALID" });
  assert.equal(call, undefined);
  const returned = request(order);
  assert.deepEqual({ ...call.orderInfo }, {
    orderId: "xhs_order_1", payToken: "test_token", payMethod: "third",
    zfbUrl: "https://cashier.example.cn/checkout?key=synthetic",
  });
  await assert.rejects(request(order), { message: "XHS_CASHIER_BUSY" });
  call.success({ success: true });
  assert.equal(await returned, "returned");
  const cancelled = request(order);
  call.fail({ errMsg: "requestOrderPayment:fail cancel" });
  assert.equal(await cancelled, "cancelled");
  const unknown = request(order);
  call.success({ success: false });
  assert.equal(await unknown, "unknown");
  xhs.requestOrderPayment = () => { throw new Error("internal provider details"); };
  assert.equal(await request(order), "unknown");
  delete xhs.requestOrderPayment;
  await assert.rejects(request(order), { message: "XHS_CASHIER_UNAVAILABLE" });
});

test("configured builds embed the target AppID and HTTPS origin without simulated sessions", { timeout: 150_000 }, async t => {
  const appRoot = fileURLToPath(new URL("..", import.meta.url));
  const root = mkdtempSync(join(tmpdir(), "ltm-mini-production-fixture-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, "src"));
  copyFileSync(join(appRoot, "src", "manifest.json"), join(root, "src", "manifest.json"));
  copyFileSync(join(appRoot, ".env.production.example"), join(root, ".env.production.example"));

  const origin = "https://api.fixture.product.cn";
  const identityOrigin = "https://identity.fixture.product.cn";
  const xhsId = "1234567890abcdef12345678";
  const weixinId = "wx1234567890abcdef";
  const readJson = path => JSON.parse(readFileSync(path, "utf8"));
  for (const [platform, appId] of [["mp-xhs", xhsId], ["mp-weixin", weixinId]]) {
    const dir = join(root, "dist", "build", platform);
    execFileSync("pnpm", ["run", `build:${platform}`], {
      cwd: appRoot,
      timeout: 60_000,
      env: {
        ...process.env,
        UNI_OUTPUT_DIR: dir,
        VITE_SANDBOX_MODE: "false",
        VITE_API_BASE_URL: origin,
        VITE_XHS_IDENTITY_ORIGIN: identityOrigin,
        VITE_XHS_MINI_APPID: xhsId,
        VITE_WECHAT_MINI_APPID: weixinId,
      },
    });
    const api = readFileSync(join(dir, "services", "api.js"));
    assert.equal(readJson(join(dir, "project.config.json")).appid, appId);
    assert.deepEqual(readJson(join(dir, "release-build.json")), {
      version: 1, platform, appId, apiOrigin: origin,
      ...(platform === "mp-xhs" ? { identityOrigin } : {}),
      apiSha256: createHash("sha256").update(api).digest("hex"),
    });
    assert.ok(api.includes(JSON.stringify(origin)));
    assert.ok(!api.includes("st_sandbox_"));
    const extension = platform === "mp-xhs" ? "xhsml" : "wxml";
    const studio = readFileSync(join(dir, "pages", "studio", `index.${extension}`), "utf8");
    assert.ok(studio.includes("照片工坊暂未开放"));
    assert.ok(studio.includes("工坊演示使用模拟数据"));
  }

  const wechatId = readJson(join(appRoot, "..", "wechat-mini", "project.config.json")).appid;
  const options = { release: true, xhsRoot: root, wechatAppId: wechatId, xhsAppId: xhsId,
    productionApiOrigin: origin, xhsIdentityOrigin: identityOrigin };
  assert.throws(() => validateDualMiniProgramLaunchReadiness(options), { code: "PLATFORM_RELEASE_EVIDENCE_REQUIRED" });
  assert.throws(() => validateDualMiniProgramLaunchReadiness({ ...options, xhsIdentityOrigin: "https://other.fixture.product.cn" }),
    { code: "PRODUCTION_XHS_ARTIFACT_CONFIG_MISMATCH" });
  assert.throws(() => validateDualMiniProgramLaunchReadiness({ ...options, productionApiOrigin: "https://other.fixture.product.cn" }),
    { code: "PRODUCTION_XHS_ARTIFACT_CONFIG_MISMATCH" });
  await verifyExperienceReadiness(options, origin, t);
  const apiPath = join(root, "dist", "build", "mp-xhs", "services", "api.js");
  const pristine = readFileSync(apiPath);
  await verifyCompiledIdentityRequest(join(root, "dist", "build", "mp-xhs"), identityOrigin);
  writeFileSync(apiPath, Buffer.concat([pristine, Buffer.from("\n// fixture tamper\n")]));
  assert.throws(() => validateDualMiniProgramLaunchReadiness(options), { code: "PRODUCTION_XHS_ARTIFACT_CONFIG_MISMATCH" });
  await assert.rejects(preflightXhsExperience(options, () => assert.fail("tampered artifact must not reach the network")),
    { code: "PRODUCTION_XHS_ARTIFACT_CONFIG_MISMATCH" });
  await verifyCompiledOrderPage(join(root, "dist", "build", "mp-xhs"), t);
  await verifyCompiledPhotoStudio(join(root, "dist", "build", "mp-xhs"));
  await verifyCompiledPhotoHistory(join(root, "dist", "build", "mp-xhs"));
});

async function verifyCompiledPhotoStudio(dir) {
  const template = readFileSync(join(dir, 'components/LivePhotoStudio.xhsml'), 'utf8');
  const binding = label => {
    const match = new RegExp('bindtap="\\{\\{(\\w+)\\}\\}"[^>]*>' + label + '</button>').exec(template);
    assert.ok(match, label + ' entrypoint missing');
    return match[1];
  };
  for (const dispose of [false, true]) {
    let component, watcher, unmount, mount, completeSave, saveIsCurrent, refreshes = 0, saves = 0, reconciles = 0;
    const refs = [];
    const order = { purchaseId: 'photo-' + '4'.repeat(64), amountMinor: 590, paymentState: 'paid', readyCount: 1,
      result: { downloadPath: '/bound-result' } };
    const request = () => {};
    const props = { active: true };
    const vendor = {
      defineComponent: value => value, _export_sfc: value => value,
      ref(value) { const ref = { value }; refs.push(ref); return ref; },
      watch: (_, handler) => { watcher = handler; }, onBeforeUnmount: handler => { unmount = handler; },
      onMounted: handler => { mount = handler; },
      e: (...objects) => Object.assign({}, ...objects), o: handler => handler, t: value => value, unref: value => value,
      f: (items, render) => items.map(render),
    };
    const services = {
      '../common/vendor.js': vendor,
      '../services/api.js': { photoRequestForCurrentSession: () => request },
      '../sdk/index.js': { createIdempotencyKey: prefix => prefix + '-fixture-key' },
      '../services/real-photo-upload.js': { chooseAndUploadXhsPhoto: async () => ({ assetId: 'fixture-asset' }) },
      '../services/real-photo-generation.js': {
        PHOTO_CONSENT_TEXT: 'consent', verifiedPhotoActor: async () => 'fixture-actor',
        createXhsPhotoPurchase: async () => order,
        refreshXhsPhotoPurchase: async () => { refreshes++; return order; },
      },
      '../services/real-photo-export.js': { reconcileXhsPhotoExports() { reconciles++; },
        saveXhsPhotoResult(received, quote, key, isCurrent) {
        assert.equal(received, request);
        assert.equal(quote.purchaseId, order.purchaseId);
        assert.ok(key.startsWith('xhs-export-'));
        saves++; saveIsCurrent = isCurrent;
        return new Promise(resolve => { completeSave = resolve; });
      } },
      '../utils/xhs-platform.js': {},
    };
    runInNewContext(readFileSync(join(dir, 'components/LivePhotoStudio.js'), 'utf8'), {
      xhs: { createComponent(value) { component = value; } },
      require(path) { assert.ok(services[path], path); return services[path]; },
    });
    const render = component.setup(props);
    assert.equal(typeof mount, 'function');
    mount();
    assert.equal(reconciles, 1);
    refs[0].value = true;
    // The upload button label is a dynamic text binding in compiled XHSML.
    const uploadBinding = /bindtap="\{\{(\w+)\}\}"[^>]*>\{\{\w+\}\}<\/button>/.exec(template)[1];
    await render()[uploadBinding]();
    refs[1].value = '34'; refs[2].value = '62';
    await render()[binding('获取服务端报价')]();
    assert.equal(saves, 0);
    const saving = render()[binding('保存 AI 照片到相册')]();
    await setImmediate();
    assert.equal(saves, 1);
    assert.equal(saveIsCurrent(), true);
    props.active = false; watcher(false);
    assert.equal(saveIsCurrent(), false);
    if (dispose) unmount();
    props.active = true; watcher(true);
    completeSave();
    await saving; await setImmediate();
    assert.equal(refreshes, dispose ? 0 : 1);
    if (!dispose) assert.ok(Object.values(render()).includes(order.purchaseId));
  }
}

async function verifyCompiledPhotoHistory(dir) {
  const template = readFileSync(join(dir, 'components/LivePhotoStudio.xhsml'), 'utf8');
  const button = label => {
    const match = new RegExp('bindtap="\\{\\{(\\w+)\\}\\}"[^>]*>' + label + '</button>').exec(template);
    assert.ok(match, label + ' missing'); return match[1];
  };
  const restoreBinding = /bindtap="\{\{\w+\.(\w+)\}\}"[^>]*>查看照片订单<\/button>/.exec(template);
  assert.ok(restoreBinding, 'history row restore entrypoint missing');
  const id = 'photo-' + '8'.repeat(64), unsupportedId = 'photo-' + '9'.repeat(64);
  const row = { purchaseId: id, title: '合成照片订单', sku: 'selected-age', priceVersion: 'photo-retail-cny.v3',
    amountMinor: 590, currency: 'CNY', expectedCount: 1, paymentState: 'pending', createdAt: '2026-12-04T00:00:00.000Z' };
  const detail = { ...row, schemaVersion: 'ltm.photo-purchase.v1', scopeSha256: 'b'.repeat(64),
    state: 'awaiting_payment', readyCount: 0, items: [{ itemId: 'age-62', targetAge: 62, status: 'awaiting_payment' }] };
  const calls = [];
  const request = async (path, options) => {
    assert.equal(options.method, 'GET'); calls.push(path);
    if (path === '/v1/session') return { session: { authenticationState: 'server_verified', purpose: 'age_transformation',
      actorId: 'fixture-consumer', roles: ['consumer'] } };
    if (path === '/v1/photo-purchases') return { data: { items: [row, { ...row, purchaseId: unsupportedId,
      sku: 'lifespan-21', amountMinor: 4990, expectedCount: 21 }], nextCursor: null } };
    assert.equal(path, '/v1/photo-purchases/' + id); return { data: detail };
  };
  const generation = {};
  runInNewContext(readFileSync(join(dir, 'services/real-photo-generation.js'), 'utf8'), { exports: generation });
  for (let boot = 0; boot < 2; boot++) {
    let component, mount, hidden;
    const props = { active: true };
    const vendor = { defineComponent: c => c, _export_sfc: c => c, ref: value => ({ value }),
      watch: (_, fn) => { hidden = fn; }, onBeforeUnmount() {}, onMounted: fn => { mount = fn; },
      e: (...objects) => Object.assign({}, ...objects), o: fn => fn, t: value => value, unref: value => value,
      f: (items, render) => items.map(render) };
    const ports = { '../common/vendor.js': vendor, '../services/api.js': { photoRequestForCurrentSession: () => request },
      '../services/real-photo-upload.js': {}, '../services/real-photo-generation.js': generation,
      '../utils/xhs-platform.js': {}, '../services/real-photo-export.js': { reconcileXhsPhotoExports() {} },
      '../sdk/index.js': {} };
    runInNewContext(readFileSync(join(dir, 'components/LivePhotoStudio.js'), 'utf8'), {
      xhs: { createComponent(value) { component = value; } },
      require(path) { assert.ok(ports[path], path); return ports[path]; },
    });
    const render = component.setup(props); mount();
    await render()[button('查询我的照片订单')]();
    const rows = Object.values(render()).find(Array.isArray);
    assert.equal(rows.length, 2);
    const selected = rows.find(row => Object.values(row).includes(id));
    assert.equal(typeof selected[restoreBinding[1]], 'function');
    await selected[restoreBinding[1]]();
    assert.ok(Object.values(render()).includes(id));
    await render()[button('开始新照片')]();
    assert.ok(!Object.values(render()).includes(id));
    props.active = false; hidden(false);
    assert.ok(!Object.values(render()).some(value => Array.isArray(value) && value.length));
  }
  assert.equal(calls.filter(path => path === '/v1/photo-purchases/' + id).length, 2);
  assert.ok(!calls.some(path => /fulfill|confirm|checkout/.test(path)));
}

async function verifyExperienceReadiness(options, origin, t) {
  let ready = false;
  const requests = [];
  let observedResponse;
  const server = createServer((request, response) => {
    requests.push(request.url);
    const requestId = request.headers["x-request-id"] ?? "fixture-ready";
    response.writeHead(ready ? 200 : 503, {
      "content-type": "application/json", "cache-control": "no-store", "x-request-id": requestId,
    });
    const bytes = Buffer.from(JSON.stringify({ ready, requestId }, null, 2) + "\n");
    observedResponse = { requestId, bytes };
    response.end(bytes);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise(resolve => server.close(resolve)));
  const fetcher = (url, settings) => {
    assert.equal(url.origin, origin);
    return fetch(`http://127.0.0.1:${server.address().port}${url.pathname}`, settings);
  };
  await assert.rejects(preflightXhsExperience(options, fetcher), { message: "EXPERIENCE_API_NOT_READY" });
  ready = true;
  const report = await preflightXhsExperience(options, fetcher);
  assert.equal(report.status, "EXPERIENCE_API_READY");
  assert.equal(report.platformRelease, "NOT_CERTIFIED");
  assert.equal(report.appId, options.xhsAppId);
  assert.match(report.apiSha256, /^[a-f0-9]{64}$/);
  assert.equal(report.readiness.apiOrigin, origin);
  assert.equal(report.readiness.httpStatus, 200);
  assert.equal(report.readiness.requestId, observedResponse.requestId);
  assert.equal(report.readiness.responseSha256, createHash("sha256").update(observedResponse.bytes).digest("hex"));
  assert.equal(Object.hasOwn(report.readiness, "body"), false);
  assert.deepEqual(requests, ["/health/ready", "/health/ready"]);

  const page = join(options.xhsRoot, "dist/build/mp-xhs/pages/studio/index.xhsml");
  const template = readFileSync(page);
  rmSync(page);
  try {
    await assert.rejects(preflightXhsExperience(options, fetcher), { code: "COMPILED_XHS_PAGE_MISSING" });
    assert.deepEqual(requests, ["/health/ready", "/health/ready"]);
  } finally {
    writeFileSync(page, template);
  }
}

async function verifyCompiledIdentityRequest(dir, identityOrigin) {
  const sdk = {};
  const api = {};
  const requests = [];
  const vendor = { index: { request(options) {
    requests.push(options);
    options.success({ statusCode: 200, data: { platform: "mp-xhs" } });
  } } };
  runInNewContext(readFileSync(join(dir, "sdk/index.js"), "utf8"), { exports: sdk });
  runInNewContext(readFileSync(join(dir, "services/api.js"), "utf8"), {
    exports: api, require: path => path.includes("vendor") ? vendor : sdk,
  });
  api.setAccessToken("previous-business-access-token");
  await api.apiClient.exchangeMiniProgramSession({ platform: "mp-xhs", js_code: "one-use-fixture-code" });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, identityOrigin + "/v1/mini-program/sessions");
  assert.equal(requests[0].header.Authorization, undefined);
  assert.equal(requests[0].data.js_code, "one-use-fixture-code");
  const photoRequest = api.photoRequestForCurrentSession();
  const path = '/v1/timelines/photo-' + '1'.repeat(64) + '%3Aage/nodes/62/image';
  await photoRequest(path, { method: 'GET', responseType: 'arraybuffer' });
  assert.equal(requests[1].responseType, 'arraybuffer');
  assert.equal(requests[1].dataType, '其他');
  assert.equal(requests[1].method, 'GET');
  assert.equal(requests[1].header.Authorization, 'Bearer previous-business-access-token');
  assert.equal(requests[1].header['X-Purpose'], 'age_transformation');
  const privacyRequest = api.privacyRequestForCurrentSession();
  await privacyRequest('/v1/queries', { body: { query: 'rights-request.list', input: { limit: 50 } },
    headers: { 'X-Purpose': 'commerce' } });
  assert.equal(requests.at(-1).header['X-Purpose'], 'privacy_rights');
  assert.equal(requests.at(-1).header.Authorization, 'Bearer previous-business-access-token');
  vendor.index.request = options => requests.push(options);
  const pending = photoRequest(path, { method: 'GET', responseType: 'arraybuffer' });
  api.setAccessToken('new-account-token');
  requests.at(-1).success({ statusCode: 200, data: new ArrayBuffer(4) });
  await assert.rejects(pending, { message: 'MINI_PROGRAM_SESSION_CHANGED' });
  const count = requests.length;
  await assert.rejects(photoRequest(path, { method: 'GET', responseType: 'arraybuffer' }),
    { message: 'MINI_PROGRAM_SESSION_CHANGED' });
  assert.equal(requests.length, count);
  await assert.rejects(privacyRequest('/v1/queries', { body: {} }), { message: 'MINI_PROGRAM_SESSION_CHANGED' });
  assert.equal(requests.length, count);
}

async function verifyCompiledOrderPage(dir, t) {
  const lifecycle = {};
  const native = {
    createPage(page) { native.page = page; },
    requestOrderPayment(input) { native.cashier = input; },
  };
  t.after(() => native.cashier?.fail());
  const vendor = {
    defineComponent: page => page,
    _export_sfc: page => page,
    ref: value => ({ value }),
    unref: value => value,
    onLoad: handler => { lifecycle.load = handler; },
    onShow: handler => { lifecycle.show = handler; },
    onHide: handler => { lifecycle.hide = handler; },
    onUnload: handler => { lifecycle.unload = handler; },
    e: (...objects) => Object.assign({}, ...objects),
    o: handler => handler,
    t: value => value,
    f: (items, handler) => items.map(handler),
    index: { login: ({ success }) => success({ code: "native-fixture-code" }) },
  };
  const orderId = "order_review_1";
  let token;
  let state = "awaiting-payment";
  let queries = 0;
  const sessionApi = {}, sessionSdk = {};
  runInNewContext(readFileSync(join(dir, "sdk/index.js"), "utf8"), { exports: sessionSdk });
  runInNewContext(readFileSync(join(dir, "services/api.js"), "utf8"), {
    exports: sessionApi, require: path => path.includes("vendor") ? vendor : sessionSdk,
  });
  const api = {
    IS_SANDBOX_MODE: false,
    getCurrentPlatformChannel: () => "mp-xhs",
    getLatestShareId: () => "",
    getTrackedShare: () => null,
    purgeEphemeralMediaCache() {},
    captureSessionContinuity: sessionApi.captureSessionContinuity,
    setAccessToken: value => { token = value; sessionApi.setAccessToken(value); },
    apiClient: {
      async exchangeMiniProgramSession(body) {
        assert.deepEqual({ ...body }, { platform: "mp-xhs", js_code: "native-fixture-code" });
        return { platform: "mp-xhs", access_token: "fixture-test-session-token",
          expires_at: new Date(Date.now() + 60_000).toISOString() };
      },
      async getOrder(id) {
        assert.equal(id, orderId);
        queries++;
        if (!token) throw new Error("MINI_PROGRAM_LOGIN_REQUIRED");
        return {
          id, state, amount_minor: 9900, currency: "CNY", items: [],
          xhs_custom_checkout: {
            order_id: id, provider_order_id: "xhs_review_1", pay_token: "short-lived-fixture-token",
            amount_minor: 9900, currency: "CNY", expires_at_unix: Math.floor(Date.now() / 1000) + 60,
            zfb_url: "https://cashier.example.cn/pay",
          },
        };
      },
    },
  };
  const platform = {};
  runInNewContext(readFileSync(join(dir, "utils/xhs-platform.js"), "utf8"), {
    exports: platform, xhs: native, Error, setTimeout, clearTimeout, require: () => vendor,
  });
  runInNewContext(readFileSync(join(dir, "pages/profile/index.js"), "utf8"), {
    xhs: native, Error,
    require(path) {
      return {
        "../../common/vendor.js": vendor, "../../services/api.js": api, "../../utils/xhs-platform.js": platform,
      }[path];
    },
  });
  const render = native.page.setup();
  lifecycle.load({ order_id: orderId });
  lifecycle.show();
  await setImmediate();
  assert.equal(queries, 2);
  const template = readFileSync(join(dir, "pages/profile/index.xhsml"), "utf8");
  const payBinding = /bindtap="\{\{(\w+)\}\}"[^>]*>继续支付<\/button>/.exec(template)?.[1];
  assert.equal(typeof render()[payBinding], "function");
  const paying = render()[payBinding]();
  await setImmediate();
  assert.equal(queries, 3);
  assert.equal(native.cashier.orderInfo.orderId, "xhs_review_1");
  native.cashier.success({ success: true });
  await paying;
  assert.equal(queries, 4);
  assert.ok(Object.values(render()).includes("订单状态待确认，请稍后刷新"));
  assert.ok(!Object.values(render()).includes("paid"));
  assert.equal(render()[payBinding], undefined);
  state = "paid";
  lifecycle.show();
  await setImmediate();
  assert.equal(queries, 5);
  assert.ok(Object.values(render()).includes("paid"));
  lifecycle.hide();
  assert.ok(!Object.values(render()).includes("paid"));
}
