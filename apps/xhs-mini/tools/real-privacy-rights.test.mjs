import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { test } from 'node:test';
import { runInNewContext } from 'node:vm';
const require = createRequire(new URL('../package.json', import.meta.url));
const ts = require('typescript');

export function loadPrivacy() {
  const code = readFileSync(new URL('../src/services/real-privacy-rights.ts', import.meta.url), 'utf8');
  const program = ts.transpileModule(code, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const exports = {}; runInNewContext(program, { exports },{filename:new URL('../src/services/real-privacy-rights.ts',import.meta.url).href+'#rights-parent'}); return exports;
}
export function privacyCase(requestId = 'rights-fixture-request-0001', requestType = 'delete') {
  return { requestId, requestType, subjectReference: 'subject_' + 'a'.repeat(16), requestedProcessingPurpose: 'all',
    status: 'propagation_pending', submittedAt: '2026-12-04T00:00:00.000Z', dueAt: '2026-12-05T00:00:00.000Z', completedAt: null,
    progress: { total: 1, succeeded: 0, pending: 1, blocked: 0, failed: 0 },
    tasks: [{ taskId: 'rights-task-1', target: 'object_storage', assetReference: null, state: 'pending', attempts: 0 }],
    review: { approvals: 0, denials: 0, requiredDistinctReviewers: 2 } };
}

function deniedCase() {
  const row=privacyCase();return {...row,status:'denied',tasks:row.tasks.map(task=>({...task,state:'succeeded'})),
    progress:{total:1,succeeded:1,pending:0,blocked:0,failed:0},review:{approvals:0,denials:2,requiredDistinctReviewers:2}};
}
for(const [name,patch]of [
  ['no-review',{review:{approvals:0,denials:0,requiredDistinctReviewers:2}}],
  ['single-denial',{review:{approvals:0,denials:1,requiredDistinctReviewers:2}}],
  ['split-review',{review:{approvals:1,denials:1,requiredDistinctReviewers:2}}],
  ['excess-denials',{review:{approvals:0,denials:3,requiredDistinctReviewers:2}}],
  ['excess-approvals',{status:'completed',completedAt:privacyCase().dueAt,review:{approvals:3,denials:0,requiredDistinctReviewers:2}}],
  ['unfinished-propagation',{tasks:privacyCase().tasks,progress:privacyCase().progress}],
])test('XHS terminal projection rejects '+name,()=>{
  assert.throws(()=>loadPrivacy().projectPrivacyCase({...deniedCase(),...patch}),{message:'PRIVACY_RESPONSE_INVALID'});
});
for(const status of ['propagation_pending','review_pending','awaiting_second_review','escalated','denied'])test('XHS '+status+' cannot carry completion time',()=>{
  assert.throws(()=>loadPrivacy().projectPrivacyCase({...deniedCase(),status,completedAt:privacyCase().dueAt}),{message:'PRIVACY_RESPONSE_INVALID'});
});
test('XHS preserves legitimate review stages and both terminal outcomes',()=>{
  const client=loadPrivacy(),done=deniedCase();assert.equal(client.projectPrivacyCase(privacyCase()).status,'propagation_pending');
  for(const [status,approvals,denials]of [['review_pending',0,0],['awaiting_second_review',0,1],['escalated',1,1],['denied',0,2],['completed',2,0]]){
    assert.equal(client.projectPrivacyCase({...done,status,completedAt:status==='completed'?done.dueAt:null,
      review:{approvals,denials,requiredDistinctReviewers:2}}).status,status);
  }
});
for(const phase of ['submit','list'])test('XHS '+phase+' rejects a false denial on actual HTTP',async t=>{
  const client=loadPrivacy(),key='terminal-http-request-0001';let falseDenial=false;
  const server=createServer(async(req,res)=>{
    for await(const chunk of req)void chunk;const row={...deniedCase(),requestId:key,
      review:{approvals:0,denials:falseDenial?1:2,requiredDistinctReviewers:2}};
    res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url==='/v1/session'?{
      session:{authenticationState:'server_verified',actorId:'verified-consumer',tenantId:'verified-tenant',roles:['consumer'],purpose:'privacy_rights'}}:
      req.url==='/v1/commands'?{data:{value:row}}:{data:[row]}));
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
  const request=async(path,options={})=>(await fetch(`http://127.0.0.1:${server.address().port}${path}`,{
    method:options.method??'POST',headers:options.headers,body:options.body===undefined?undefined:JSON.stringify(options.body)})).json();
  const invoke=()=>phase==='submit'?client.submitPrivacyForSelf(request,'delete',key,()=>true):client.listPrivacyRequests(request,()=>true);
  const value=await invoke();assert.equal(phase==='submit'?value.status:value[0].status,'denied');
  falseDenial=true;await assert.rejects(invoke(),{message:'PRIVACY_RESPONSE_INVALID'});
});

for(const parent of [undefined,null,'',false,0,{},[], 'rights-fixture-request-0001','../foreign'])test(`XHS appeal projection rejects invalid parent ${JSON.stringify(parent)}`,()=>{
  const row={...privacyCase(),requestType:'appeal',parentRequestId:parent,status:'review_pending',tasks:[],
    progress:{total:0,pending:0,succeeded:0,blocked:0,failed:0}};
  assert.throws(()=>loadPrivacy().projectPrivacyCase(row),{message:'PRIVACY_RESPONSE_INVALID'});
});
for(const parent of ['',false,0,{},[], 'rights-prior-request-0001'])test(`XHS non-appeal projection rejects extraneous parent ${JSON.stringify(parent)}`,()=>{
  assert.throws(()=>loadPrivacy().projectPrivacyCase({...privacyCase(),parentRequestId:parent}),{message:'PRIVACY_RESPONSE_INVALID'});
});
test('XHS privacy keeps legacy missing/null parents and accepts a valid prior appeal',()=>{
  const client=loadPrivacy();assert.equal(client.projectPrivacyCase(privacyCase()).requestType,'delete');
  assert.equal(client.projectPrivacyCase({...privacyCase(),parentRequestId:null}).requestType,'delete');
  assert.equal(client.projectPrivacyCase({...privacyCase(),requestType:'appeal',parentRequestId:'rights-prior-request-0001',
    status:'review_pending',tasks:[],progress:{total:0,pending:0,succeeded:0,blocked:0,failed:0}}).requestType,'appeal');
});
for(const phase of ['submit','list'])test(`XHS ${phase} validates parent binding on actual HTTP`,async t=>{
  const client=loadPrivacy(),key='rights-parent-http-0001';let malformed=false;
  const server=createServer(async(req,res)=>{
    for await(const chunk of req)void chunk;
    const appeal={...privacyCase('rights-appeal-http-0001','appeal'),status:'review_pending',tasks:[],
      progress:{total:0,pending:0,succeeded:0,blocked:0,failed:0},parentRequestId:malformed?null:'rights-prior-request-0001'};
    res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url==='/v1/session'?{
      session:{authenticationState:'server_verified',actorId:'verified-consumer',tenantId:'verified-tenant',roles:['consumer'],purpose:'privacy_rights'}}:
      req.url==='/v1/commands'?{data:{value:{...privacyCase(key),parentRequestId:malformed?'foreign-parent':null}}}:{data:[appeal]}));
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
  const request=async(path,options={})=>(await fetch(`http://127.0.0.1:${server.address().port}${path}`,{
    method:options.method??'POST',headers:options.headers,body:options.body===undefined?undefined:JSON.stringify(options.body)})).json();
  const invoke=()=>phase==='submit'?client.submitPrivacyForSelf(request,'delete',key,()=>true):client.listPrivacyRequests(request,()=>true);
  const value=await invoke();assert.equal(phase==='submit'?value.requestId:value[0].requestType,phase==='submit'?key:'appeal');
  malformed=true;await assert.rejects(invoke(),{message:'PRIVACY_RESPONSE_INVALID'});
});

test('privacy adapter uses canonical HTTP commands/queries with the verified self and stable request ID', async t => {
  const client = loadPrivacy(), calls = [], key = 'rights-fixture-request-0001';
  const server = createServer(async (req, res) => {
    let bytes = ''; for await (const part of req) bytes += part;
    calls.push({ path: req.url, method: req.method, key: req.headers['idempotency-key'], body: bytes ? JSON.parse(bytes) : null });
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(req.url === '/v1/session' ? { session: { authenticationState: 'server_verified',
      actorId: 'verified-consumer', tenantId: 'verified-tenant', roles: ['consumer'], purpose: 'privacy_rights' } }
      : req.url === '/v1/commands' ? { data: { value: privacyCase(key), replayed: false } } : { data: [privacyCase(key)] }));
  });
  server.listen(0, '127.0.0.1'); await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const request = async (path, options = {}) => (await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
    method: options.method ?? 'POST', headers: options.headers, body: options.body === undefined ? undefined : JSON.stringify(options.body),
  })).json();
  const result = await client.submitPrivacyForSelf(request, 'delete', key, () => true);
  assert.equal(result.requestId, key); assert.equal(result.status, 'propagation_pending');
  assert.equal(calls[1].path, '/v1/commands'); assert.equal(calls[1].key, key);
  assert.deepEqual(calls[1].body, { command: 'rights-request.submit', input: {
    requestId: key, participantId: 'verified-consumer', requestType: 'delete', requestedProcessingPurpose: 'all',
  } });
  assert.equal((await client.listPrivacyRequests(request, () => true)).length, 1);
  assert.deepEqual(calls.at(-1).body, { query: 'rights-request.list', input: { limit: 50 } });
  assert.ok(calls.every(c => c.path !== '/v1/data-rights/requests'));
});

test('privacy receipts reject unknown state, false completion, inconsistent counts and crossed requests', async () => {
  const client = loadPrivacy(), valid = privacyCase();
  for (const patch of [{ status: 'done' }, { status: 'completed' }, { progress: { ...valid.progress, succeeded: 1 } },
    { tasks: [...valid.tasks, valid.tasks[0]] }, { review: { ...valid.review, requiredDistinctReviewers: 1 } }]) {
    assert.throws(() => client.projectPrivacyCase({ ...valid, ...patch }), { message: 'PRIVACY_RESPONSE_INVALID' });
  }
  const complete = { ...valid, status: 'completed', completedAt: valid.dueAt,
    tasks: [{ ...valid.tasks[0], state: 'succeeded' }], progress: { total: 1, succeeded: 1, pending: 0, blocked: 0, failed: 0 },
    review: { approvals: 2, denials: 0, requiredDistinctReviewers: 2 } };
  assert.equal(client.projectPrivacyCase(complete).status, 'completed');
  const session = { session: { authenticationState: 'server_verified', actorId: 'verified-consumer', tenantId: 'tenant',
    roles: ['consumer'], purpose: 'privacy_rights' } };
  const request = async path => path === '/v1/session' ? session : { data: { value: { ...valid, requestId: 'different-request-id' } } };
  await assert.rejects(client.submitPrivacyForSelf(request, 'delete', valid.requestId, () => true), { message: 'PRIVACY_RECEIPT_MISMATCH' });
});

test('privacy adapter cancels before an unsent write and refuses an unverified or wrong-purpose principal', async () => {
  const client = loadPrivacy(); let writes = 0, active = true;
  const request = async path => {
    if (path !== '/v1/session') { writes++; return {}; }
    active = false; return { session: { authenticationState: 'server_verified', actorId: 'user', tenantId: 'tenant',
      roles: ['consumer'], purpose: 'privacy_rights' } };
  };
  await assert.rejects(client.submitPrivacyForSelf(request, 'withdraw', 'rights-cancel-00001', () => active), { message: 'PRIVACY_OPERATION_CANCELLED' });
  assert.equal(writes, 0);
  for (const purpose of ['age_transformation', undefined]) {
    await assert.rejects(client.submitPrivacyForSelf(async () => ({ session: { actorId: 'user', tenantId: 'tenant', roles: ['consumer'], purpose } }),
      'delete', 'rights-invalid-00001', () => true), { message: 'PRIVACY_SESSION_REQUIRED' });
  }
});

test('profile confirms self withdrawal, retries one intent, recovers truthful cases and clears hidden or switched sessions', async () => {
  const hooks = {}, calls = []; let token = 'owner', confirm = true, fail = true, release, entered;
  const service = loadPrivacy();
  const api = { IS_SANDBOX_MODE: false, getCurrentPlatformChannel: () => 'mp-xhs',
    getLatestShareId: () => '', getTrackedShare: () => null, purgeEphemeralMediaCache() {},
    createIdempotencyKey: () => 'profile-privacy-request-0001',
    privacyRequestForCurrentSession() {
      const captured = token;
      return async (path, options) => {
        assert.equal(token, captured, 'bound session changed');
        if (path === '/v1/session') return { session: { actorId: token, tenantId: 'tenant', roles: ['consumer'],
          purpose: 'privacy_rights', authenticationState: 'server_verified' } };
        calls.push({ path, options });
        if (path === '/v1/commands' && fail) throw new Error('uncertain transport');
        if (entered) { entered(); await new Promise(resolve => { release = resolve; }); }
        assert.equal(token, captured, 'bound session changed');
        return path === '/v1/commands' ? { data: { value: privacyCase(options.body.input.requestId, options.body.input.requestType) } }
          : { data: [privacyCase('profile-privacy-request-0001', 'withdraw')] };
      };
    }, apiClient: { submitRightsRequest() { assert.fail('live UI called legacy demo path'); } } };
  const ports = { vue: { defineComponent: c => c, ref: value => ({ value }) },
    '@dcloudio/uni-app': Object.fromEntries(['onLoad','onShow','onHide','onUnload'].map(n => [n, h => { hooks[n] = h; }])),
    '../../services/api': api, '../../services/real-privacy-rights': service, '../../utils/xhs-platform': {} };
  const compiler = require('vue/compiler-sfc');
  const descriptor = compiler.parse(readFileSync(new URL('../src/pages/profile/index.vue', import.meta.url), 'utf8')).descriptor;
  const code = ts.transpileModule(compiler.compileScript(descriptor, { id: 'privacy-profile' }).content,
    { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
  const exports = {};
  runInNewContext(code, { exports, require: path => { assert.ok(ports[path], path); return ports[path]; },
    uni: { showModal: input => input.success({ confirm }), showToast() {} } });
  const ui = exports.default.setup({}, { expose() {} }); hooks.onShow();
  confirm = false; await ui.handleSubmitDeletion('withdraw-consent'); assert.equal(calls.length, 0);
  confirm = true; await ui.handleSubmitDeletion('withdraw-consent'); assert.equal(calls.length, 1);
  fail = false; await ui.handleSubmitDeletion('withdraw-consent'); assert.equal(calls.length, 2);
  assert.equal(calls[0].options.body.input.requestId, calls[1].options.body.input.requestId);
  assert.equal(ui.privacyCases.value[0].status, 'propagation_pending');
  assert.match(ui.privacyMessage.value, /尚未完成/);
  await ui.handleQueryPrivacy(); assert.equal(ui.privacyCases.value.length, 1);
  for (const scenario of ['hide', 'session']) {
    const ready = new Promise(resolve => { entered = resolve; });
    const pending = ui.handleQueryPrivacy(); await ready;
    if (scenario === 'hide') hooks.onHide(); else token = 'other';
    release(); await pending; entered = null;
    assert.equal(ui.privacyCases.value.length, 0);
    hooks.onShow();
  }
  hooks.onUnload(); assert.equal(ui.privacyCases.value.length, 0);
});
