import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { runInNewContext } from 'node:vm';
const require = createRequire(new URL('../package.json', import.meta.url)), ts = require('typescript');
const nativeFailures = [
  ['request:fail url not in domain list', 'NETWORK_DOMAIN_NOT_ENROLLED'],
  ['REQUEST:FAIL SSL handshake failed', 'NETWORK_TLS_FAILED'],
  ['request:fail TLS handshake error', 'NETWORK_TLS_FAILED'],
  ['request:fail certificate expired', 'NETWORK_TLS_FAILED'],
  ['request:fail 证书验证失败', 'NETWORK_TLS_FAILED'],
  ['request:fail timeout', 'NETWORK_TIMEOUT'],
  ['request:fail connection timed out', 'NETWORK_TIMEOUT'],
  ['request:fail disconnected synthetic-private-detail', 'API_NETWORK_FAILED'],
  [null, 'API_NETWORK_FAILED'],
];
for (const mode of ['private', 'exchange', 'public']) for (const [errMsg, expected] of nativeFailures) {
  test(`XHS ${mode} native failure is classified as ${expected}: ${errMsg}`, async () => {
    const f = transport();
    const path = mode === 'private' ? '/v1/orders/synthetic' : mode === 'exchange' ? '/v1/mini-program/sessions' : '/v1/templates';
    const pending = f.api.requestLive({ path: 'https://api.fixture.product.cn' + path, method: 'GET',
      headers: mode === 'private' ? { Authorization: 'Bearer synthetic-xhs-owner-token' } : {} });
    const rejected = assert.rejects(pending, error => { assert.equal(error.message, expected); return true; });
    f.calls[0].fail(errMsg === null ? undefined : { errMsg }); await rejected;
    assert.equal(f.context.currentAccessToken, 'synthetic-xhs-owner-token'); assert.equal(f.calls.length, 1);
  });
}
for (const mode of ['private', 'exchange']) test(`XHS stale ${mode} callback never reads native error details`, async () => {
  const f = transport(), path = mode === 'private' ? '/v1/orders/synthetic' : '/v1/mini-program/sessions';
  const pending = f.api.requestLive({ path: 'https://api.fixture.product.cn' + path, method: 'GET',
    headers: mode === 'private' ? { Authorization: 'Bearer synthetic-xhs-owner-token' } : {} });
  const rejected = assert.rejects(pending, /MINI_PROGRAM_SESSION_CHANGED/); f.api.setAccessToken('synthetic-new-owner');
  f.calls[0].fail({ get errMsg() { throw Error('native detail must remain unread'); } }); await rejected;
  assert.equal(f.context.currentAccessToken, 'synthetic-new-owner');
});
function transport(token = 'synthetic-xhs-owner-token') {
  const source = readFileSync(new URL('../src/services/api.ts', import.meta.url), 'utf8');
  const tree = ts.createSourceFile('api.ts', source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const names = ['validateProductionApiOrigin', 'requestLive', 'setAccessToken', 'captureSessionContinuity', 'photoRequestForCurrentSession', 'requestForCapturedMiniSession'];
  const selected = tree.statements.filter(n => names.includes(n.name?.text)).map(n => n.getText(tree)).join('\n');
  assert.equal(tree.statements.filter(n => names.includes(n.name?.text)).length, names.length);
  const code = ts.transpileModule(selected + '\nexport {requestLive};', { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const calls = [], exports = {}, context = { exports, currentAccessToken: token, currentSessionGeneration: {}, IS_SANDBOX_MODE: false, getCurrentPlatformChannel: () => 'mp-xhs', DEFAULT_API_BASE_URL: 'https://api.fixture.product.cn', Error,
    uni: { request: input => calls.push(input) } };
  runInNewContext(code, context); return { api: exports, calls, context };
}
test('XHS shared transport rejects stale protected success,401 and failure while preserving the new token', async () => {
  for (const outcome of ['success', '401', 'network']) {
    const f = transport(), pending = f.api.requestLive({ path: 'https://api.fixture.product.cn/v1/orders/order_1', method: 'GET', headers: { Authorization: 'Bearer synthetic-xhs-owner-token' } });
    f.api.setAccessToken('synthetic-xhs-new-token');
    if (outcome === 'network') f.calls[0].fail(); else f.calls[0].success({ statusCode: outcome === '401' ? 401 : 200, data: { ownerOnly: true } });
    await assert.rejects(pending, /MINI_PROGRAM_SESSION_CHANGED/); assert.equal(f.context.currentAccessToken, 'synthetic-xhs-new-token');
  }
});
test('XHS session exchanges reject superseded identity responses while public templates stay available', async () => {
  const f = transport(null);
  const pending = f.api.requestLive({ path: 'https://identity.fixture.product.cn/v1/mini-program/sessions', method: 'POST', headers: {} }, 'https://identity.fixture.product.cn');
  f.api.setAccessToken('synthetic-new-session'); f.calls[0].success({ statusCode: 200, data: { access_token: 'late-session' } });
  await assert.rejects(pending, /MINI_PROGRAM_SESSION_CHANGED/);
  const publicRead = f.api.requestLive({ path: 'https://api.fixture.product.cn/v1/templates', method: 'GET', headers: {} });
  f.api.setAccessToken('another-session'); f.calls[1].success({ statusCode: 200, data: [] }); await publicRead;
  await assert.rejects(f.api.requestLive({ path: 'https://api.fixture.product.cn/v1/orders/one', method: 'GET', headers: { Authorization: 'Bearer old-token' } }), /MINI_PROGRAM_SESSION_CHANGED/);
  assert.equal(f.calls.length, 2);
});
test('XHS protected callbacks and login exchanges cannot revive after a token returns to its original value',async()=>{
 for(const initial of [null,'synthetic-xhs-owner-token'])for(const outcome of ['success','401','network']){
  const f=transport(initial),pending=f.api.requestLive({path:initial?'https://api.fixture.product.cn/v1/orders/order_1':'https://api.fixture.product.cn/v1/mini-program/sessions',method:initial?'GET':'POST',headers:initial?{Authorization:'Bearer '+initial}:{}});
  f.api.setAccessToken('synthetic-intermediate-token');f.api.setAccessToken(initial);
  if(outcome==='network')f.calls[0].fail();else f.calls[0].success({statusCode:outcome==='401'?401:200,data:{private:true}});
  await assert.rejects(pending,/MINI_PROGRAM_SESSION_CHANGED/);assert.equal(f.context.currentAccessToken,initial);
 }
});
test('XHS captured photo request cannot resume a previous operation after the same credential is reinstalled',async()=>{
 const f=transport(),request=f.api.photoRequestForCurrentSession();f.api.setAccessToken(null);f.api.setAccessToken('synthetic-xhs-owner-token');
 await assert.rejects(request('/v1/session',{method:'GET'}),/MINI_PROGRAM_SESSION_CHANGED/);assert.equal(f.calls.length,0);
});
test('XHS studio never installs a hidden login or restarts authentication after a session change', async () => {
  const compiler = require('vue/compiler-sfc');
  const descriptor = compiler.parse(readFileSync(new URL('../src/components/LivePhotoStudio.vue', import.meta.url), 'utf8')).descriptor;
  const code = ts.transpileModule(compiler.compileScript(descriptor, { id: 'login-lifecycle' }).content,
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  for (const mode of ['exchange-hide', 'exchange-unmount', 'verification-hide', 'session-changed']) {
    const hooks = {}; let release, entered, exchanges = 0, installs = 0, uploads = 0;
    const ready = new Promise(resolve => { entered = resolve; });
    const api = { captureSessionContinuity: () => () => true, photoRequestForCurrentSession() { if (mode !== 'verification-hide') throw new Error(mode === 'session-changed'
      ? 'MINI_PROGRAM_SESSION_CHANGED' : 'MINI_PROGRAM_LOGIN_REQUIRED'); return async () => ({}); },
      setAccessToken() { installs++; }, createIdempotencyKey: prefix => prefix + '-synthetic', apiClient: {} };
    const ports = { vue: { defineComponent: c => c, ref: value => ({ value }), watch: (_, h) => { hooks.watch = h; },
      onMounted: h => { hooks.mount = h; }, onBeforeUnmount: h => { hooks.unmount = h; } },
      '../services/api': api,
      '../services/real-photo-upload': { async chooseAndUploadXhsPhoto() { uploads++; return { assetId: 'private-asset' }; } },
      '../services/real-photo-generation': { verifiedPhotoActor() { entered(); return new Promise((resolve, reject) => { release = () => reject(new Error('API_HTTP_401')); }); } },
      '../services/real-photo-export': { reconcileXhsPhotoExports() {} },
      '../utils/xhs-platform': { async exchangePlatformSession() { exchanges++; if (mode === 'session-changed' || mode === 'verification-hide') return { platform: 'mp-xhs', access_token: 'late-token' };
        entered(); return new Promise(resolve => { release = () => resolve({ platform: 'mp-xhs', access_token: 'late-token' }); }); } } };
    const exports = {}; runInNewContext(code, { exports, Error, require: path => { assert.ok(ports[path], path); return ports[path]; } });
    const props = { active: true }, ui = exports.default.setup(props, { expose() {} }); hooks.mount(); ui.accepted.value = true;
    const pending = ui.uploadPhoto();
    if (mode !== 'session-changed') { await ready;
      if (mode === 'exchange-unmount') hooks.unmount(); else { props.active = false; hooks.watch(false); } release(); }
    await pending; assert.equal(installs, 0); assert.equal(uploads, 0);
    assert.equal(exchanges, mode.startsWith('exchange') ? 1 : 0);
    assert.equal(ui.asset.value, null); hooks.unmount();
  }
});
test('live XHS profile cannot invoke the draft demo sharing path while sandbox keeps its isolated demo', async () => {
  const compiler = require('vue/compiler-sfc');
  const descriptor = compiler.parse(readFileSync(new URL('../src/pages/profile/index.vue', import.meta.url), 'utf8')).descriptor;
  const code = ts.transpileModule(compiler.compileScript(descriptor, { id: 'live-profile-boundary' }).content,
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  for (const sandbox of [false, true]) {
    let revocations = 0; const hooks = {}, exports = {};
    const ports = { vue: { defineComponent: c => c, ref: value => ({ value }) },
      '@dcloudio/uni-app': Object.fromEntries(['onLoad', 'onShow', 'onHide', 'onUnload'].map(n => [n, h => { hooks[n] = h; }])),
      '../../services/api': { IS_SANDBOX_MODE: sandbox, getLatestShareId: () => 'demo-share', getTrackedShare: () => null,
        apiClient: { async revokeShare() { revocations++; } } }, '../../services/real-privacy-rights': {}, '../../utils/xhs-platform': {} };
    runInNewContext(code, { exports, require: path => ports[path], uni: { showToast() {} } });
    const ui = exports.default.setup({}, { expose() {} }); hooks.onShow(); await ui.handleRevokeShare();
    assert.equal(revocations, sandbox ? 1 : 0);
  }
  assert.match(descriptor.template.content, /<view v-if="IS_SANDBOX_MODE" class="card">\s*<view class="section-title">撤销分享短链/);
});
test('XHS studio native login cannot revive a prior upload intent after login and logout',async()=>{
 const compiler=require('vue/compiler-sfc'),descriptor=compiler.parse(readFileSync(new URL('../src/components/LivePhotoStudio.vue',import.meta.url),'utf8')).descriptor;
 const code=ts.transpileModule(compiler.compileScript(descriptor,{id:'studio-session-generation'}).content,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText;
 for(const stage of ['native','exchange']){
  const f=transport(null),hooks={},exports={};let entered,release,installs=0,exchanges=0,uploads=0;const ready=new Promise(resolve=>entered=resolve);
  const wait=async current=>{if(stage===current){entered();await new Promise(resolve=>release=resolve);}};
  const api={captureSessionContinuity:f.api.captureSessionContinuity,photoRequestForCurrentSession(){throw Error('MINI_PROGRAM_LOGIN_REQUIRED');},
   setAccessToken:value=>{installs++;f.api.setAccessToken(value);},createIdempotencyKey:p=>p+'-synthetic',
   apiClient:{async exchangeMiniProgramSession(){exchanges++;await wait('exchange');return{platform:'mp-xhs',access_token:'synthetic-candidate'};}}};
  const ports={vue:{defineComponent:c=>c,ref:value=>({value}),watch:(_value,hook)=>hooks.watch=hook,onMounted:h=>hooks.mount=h,onBeforeUnmount:h=>hooks.unmount=h},
   '../services/api':api,'../services/real-photo-generation':{},'../services/real-photo-export':{reconcileXhsPhotoExports(){}},
   '../services/real-photo-upload':{async chooseAndUploadXhsPhoto(){uploads++;return{assetId:'private-asset'};}},
   '../utils/xhs-platform':{async exchangePlatformSession(exchange){await wait('native');return exchange({platform:'mp-xhs',js_code:'synthetic-code'});}}};
  runInNewContext(code,{exports,Error,require:path=>ports[path]});const ui=exports.default.setup({active:true},{expose(){}});hooks.mount();ui.accepted.value=true;
  const pending=ui.uploadPhoto();await ready;f.api.setAccessToken('synthetic-other-token');f.api.setAccessToken(null);release();await pending;
  assert.equal(installs,0);assert.equal(uploads,0);assert.equal(ui.asset.value,null);if(stage==='native')assert.equal(exchanges,0);hooks.unmount();
 }
});
