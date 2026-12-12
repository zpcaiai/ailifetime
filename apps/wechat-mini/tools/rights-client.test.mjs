import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { randomBytes } from 'node:crypto';
import { sessionFixture } from './session-continuity-harness.mjs';
function receipt(id='rights-native-request-0001') {
  return { requestId:id, requestType:'withdraw', subjectReference:'subject_'+ 'a'.repeat(16), requestedProcessingPurpose:'all',
    status:'propagation_pending', submittedAt:'2026-12-04T00:00:00Z',dueAt:'2026-12-05T00:00:00Z',completedAt:null,
    progress:{total:1,succeeded:0,pending:1,blocked:0,failed:0},
    tasks:[{taskId:'task-1',target:'object_storage',state:'pending',attempts:0,assetReference:null}],
    review:{approvals:0,denials:0,requiredDistinctReviewers:2},explanationCode:'propagation_pending' };
}
function load(api) { const module={exports:{}},port={...api,boundRequestForPurpose:purpose=>(path,options)=>api.requestForPurpose(path,purpose,options)};
  runInNewContext(readFileSync(new URL('../miniprogram/services/rights.js',import.meta.url),'utf8'),
  {module,require:()=>port,Error},{filename:new URL('../miniprogram/services/rights.js',import.meta.url).href+'#rights-parent'});return module.exports; }

const rightsInput = () => ({ participantId: 'self', requestType: 'withdraw', requestedProcessingPurpose: 'all' });
function releaseRightsEntropy(f, index = 0) {
  const input = f.native.entropy[index]; assert.equal(input?.length, 16); assert.equal(typeof input.success, 'function');
  const bytes = randomBytes(16); input.success({ randomValues: Uint8Array.from(bytes).buffer }); return bytes.toString('hex');
}
test('native rights entropy completes before a private HTTP write and supplies the same request/header ID', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), rights = f.load('services/rights.js'), pending = rights.submit(rightsInput()); pending.catch(() => {});
  assert.equal(f.native.entropy.length, 1); assert.equal(f.calls.length, 0);
  const suffix = releaseRightsEntropy(f), result = await pending;
  assert.equal(f.calls.length, 1); assert.equal(f.calls[0].purpose, 'privacy_rights');
  assert.ok(result.requestId.startsWith('rights-')); assert.ok(result.requestId.endsWith(suffix));
  assert.equal(f.calls[0].idempotency, result.requestId); assert.equal(f.calls[0].data.input.requestId, result.requestId);
  assert.equal(result.status, 'propagation_pending');
});
for (const clear of [false, true]) test(`native rights entropy blocks replacement identity clear=${clear}`, async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), pending = f.load('services/rights.js').submit(rightsInput()); pending.catch(() => {});
  assert.equal(f.native.entropy.length, 1); const replacement = f.reinstall(clear);
  const checked = assert.rejects(pending, /SESSION_CHANGED/); releaseRightsEntropy(f); await checked;
  assert.equal(f.calls.length, 0); assert.equal(f.session.get(), replacement);
});
test('native rights entropy failure sends nothing and explicit retry can submit once', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), rights = f.load('services/rights.js'), pending = rights.submit(rightsInput()); pending.catch(() => {});
  assert.equal(f.native.entropy.length, 1); const checked = assert.rejects(pending, /SECURE_RANDOM_FAILED/);
  f.native.entropy[0].fail({ errMsg: 'synthetic entropy failure' }); await checked; assert.equal(f.calls.length, 0);
  const retry = rights.submit(rightsInput()); assert.equal(f.native.entropy.length, 2); releaseRightsEntropy(f, 1);
  assert.equal((await retry).status, 'propagation_pending'); assert.equal(f.calls.length, 1);
});
test('native rights explicit intent ID remains stable without requesting new entropy', async t => {
  const f = await sessionFixture(t, { deferEntropy: true }), requestId = 'synthetic-existing-rights-intent';
  const result = await f.load('services/rights.js').submit({ ...rightsInput(), requestId });
  assert.equal(f.native.entropy.length, 0); assert.equal(result.requestId, requestId);
  assert.equal(f.calls[0].idempotency, requestId);
});
test('native rights automatic callback uses crypto bytes in the default HTTP fixture', async t => {
  const f = await sessionFixture(t), result = await f.load('services/rights.js').submit(rightsInput());
  assert.equal(f.native.entropy.length, 1); assert.match(result.requestId, /^rights-\d+-[0-9a-f]{32}$/);
  assert.equal(f.calls[0].idempotency, result.requestId); assert.equal(f.calls.length, 1);
});

function deniedReceipt() {
  const row=receipt();return {...row,status:'denied',tasks:row.tasks.map(task=>({...task,state:'succeeded'})),
    progress:{total:1,succeeded:1,pending:0,blocked:0,failed:0},review:{approvals:0,denials:2,requiredDistinctReviewers:2}};
}
for(const [name,patch] of [
  ['no-review',{review:{approvals:0,denials:0,requiredDistinctReviewers:2}}],
  ['single-denial',{review:{approvals:0,denials:1,requiredDistinctReviewers:2}}],
  ['split-review',{review:{approvals:1,denials:1,requiredDistinctReviewers:2}}],
  ['excess-denials',{review:{approvals:0,denials:3,requiredDistinctReviewers:2}}],
  ['excess-approvals',{status:'completed',completedAt:receipt().dueAt,review:{approvals:3,denials:0,requiredDistinctReviewers:2}}],
  ['unfinished-propagation',{tasks:receipt().tasks,progress:receipt().progress}],
]) test('privacy terminal projection rejects '+name,()=>{
  assert.throws(()=>load({}).project({...deniedReceipt(),...patch}),/RIGHTS_PROJECTION_INVALID/);
});
for(const status of ['propagation_pending','review_pending','awaiting_second_review','escalated','denied'])test('privacy '+status+' cannot carry completion time',()=>{
  assert.throws(()=>load({}).project({...deniedReceipt(),status,completedAt:receipt().dueAt}),/RIGHTS_PROJECTION_INVALID/);
});
test('privacy projection preserves actual review stages and legitimate terminal outcomes',()=>{
  const client=load({}),done=deniedReceipt();assert.equal(client.project(receipt()).status,'propagation_pending');
  for(const [status,approvals,denials] of [['review_pending',0,0],['awaiting_second_review',0,1],['escalated',1,1],['denied',0,2],['completed',2,0]]){
    const value={...done,status,completedAt:status==='completed'?done.dueAt:null,review:{approvals,denials,requiredDistinctReviewers:2}};
    assert.equal(client.project(value).status,status);
  }
});
test('privacy denial follows real signed propagation, distinct reviewers and durable SQLite reopen',async()=>{
  const [{LifeTimeMachineRuntime,participantEvidenceScope,rightsTaskEvidenceScope,signExternalEvidence},
    {generateKeyPairSync,createHash},{mkdtempSync,rmSync},{tmpdir},{join}]=await Promise.all([
    import('../../../packages/core/dist/index.js'),import('node:crypto'),import('node:fs'),import('node:os'),import('node:path')]);
  const directory=mkdtempSync(join(tmpdir(),'privacy-terminal-')),pair=generateKeyPairSync('ed25519'),
    privateKey=pair.privateKey.export({type:'pkcs8',format:'pem'}).toString(),issuedAt=new Date(Date.now()-60000).toISOString(),
    expiresAt=new Date(Date.now()+3600000).toISOString();
  const trusted={issuer:'terminal-test-authority',provider:'terminal-test-processor',keyId:'terminal-test-key',algorithm:'Ed25519',
    publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'}).toString(),allowedScopes:['identity.*','B04:rights-task-receipt:v1:*'],allowedEnvironments:['sandbox']};
  const options={databasePath:join(directory,'runtime.sqlite'),evidencePolicy:'development',evidenceEnvironment:'sandbox',trustedEvidenceKeys:[trusted],allowLegacyConsentPolicy:true};
  const service={actorId:'terminal-service',tenantId:'terminal-tenant',roles:['platform_admin','service_account'],purpose:'privacy_rights',stepUp:true,requestId:'terminal-service-request'},
    actor={...service,actorId:'terminal-owner',roles:['consumer'],stepUp:false};let runtime=new LifeTimeMachineRuntime(options);const client=load({});
  function evidence(evidenceId,scope,artifactSha256){const value=signExternalEvidence({version:'ltm.external-evidence.v1',evidenceId,
    tenantId:service.tenantId,issuer:trusted.issuer,provider:trusted.provider,environment:'sandbox',scope,artifactSha256,issuedAt,expiresAt,
    nonce:'terminal-nonce-'+evidenceId,replayPolicy:'single_use',algorithm:'Ed25519',keyId:trusted.keyId},privateKey);
    runtime.registerExternalEvidence({...service,operationId:'register-'+evidenceId},{evidence:value,idempotencyKey:'register-'+evidenceId});}
  try{
    const mutation={operation:'participant.register',tenantId:service.tenantId,participantId:'terminal-person',ownerActorId:actor.actorId,minorStatus:'adult',expiresAt,expectedVersion:null};
    evidence('terminal-person-evidence',participantEvidenceScope(mutation),'1'.repeat(64));
    runtime.registerParticipant({...service,operationId:'terminal-register-person'},{...mutation,evidenceId:'terminal-person-evidence',idempotencyKey:'terminal-register-person'});
    const requestId='terminal-rights-request-0001';let projection=runtime.submitRightsRequest(actor,{requestId,participantId:mutation.participantId,
      requestType:'access',requestedProcessingPurpose:'all',idempotencyKey:'terminal-submit'}).value;
    assert.equal(projection.progress.total,8);
    for(const [index,task]of projection.tasks.entries()){
      const resultSha256=createHash('sha256').update('terminal-target-'+index).digest('hex'),providerOccurredAt=new Date().toISOString(),evidenceId='terminal-receipt-'+index;
      evidence(evidenceId,rightsTaskEvidenceScope({tenantId:service.tenantId,requestId,task:{taskId:task.taskId,target:task.target,operation:'access',assetId:null},
        outcome:'succeeded',resultSha256,providerOccurredAt,errorCode:null}),resultSha256);
      projection=runtime.recordRightsTaskReceipt({...service,operationId:'terminal-record-'+index},{requestId,taskId:task.taskId,outcome:'succeeded',
        resultSha256,providerOccurredAt,evidenceId,idempotencyKey:'terminal-record-'+index}).value;
    }
    assert.equal(projection.status,'review_pending');
    for(const index of [1,2]){
      projection=runtime.reviewRightsRequest({...service,actorId:'terminal-reviewer-'+index,roles:['privacy_officer'],operationId:'terminal-review-'+index},
        {requestId,decision:'deny',reasonCode:'REQUEST_NOT_APPLICABLE',caseReference:'terminal-review-case',idempotencyKey:'terminal-review-'+index}).value;
      assert.equal(client.project(projection).status,index===1?'awaiting_second_review':'denied');
    }
    assert.equal(projection.review.denials,2);assert.equal(projection.review.approvals,0);assert.equal(projection.completedAt,null);
    runtime.close();runtime=new LifeTimeMachineRuntime(options);
    assert.deepEqual(client.project(runtime.getRightsRequest(actor,requestId)),client.project(projection));
  }finally{runtime.close();rmSync(directory,{recursive:true,force:true});}
});

for(const parent of [undefined,null,'',false,0,{},[], 'rights-native-request-0001','../foreign'])test(`appeal projection rejects invalid parent ${JSON.stringify(parent)}`,()=>{
  const client=load({}),row={...receipt(),requestType:'appeal',parentRequestId:parent,status:'review_pending',tasks:[],
    progress:{total:0,pending:0,succeeded:0,blocked:0,failed:0}};
  assert.throws(()=>client.project(row),/RIGHTS_PROJECTION_INVALID/);
});
for(const parent of ['',false,0,{},[], 'rights-prior-request-0001'])test(`non-appeal projection rejects extraneous parent ${JSON.stringify(parent)}`,()=>{
  assert.throws(()=>load({}).project({...receipt(),parentRequestId:parent}),/RIGHTS_PROJECTION_INVALID/);
});
test('privacy projection preserves omitted/null legacy parents and valid appeal bindings',()=>{
  const client=load({});assert.equal(client.project(receipt()).parentRequestId,null);
  assert.equal(client.project({...receipt(),parentRequestId:null}).parentRequestId,null);
  const parent='rights-prior-request-0001';assert.equal(client.project({...receipt(),requestType:'appeal',parentRequestId:parent,
    status:'review_pending',tasks:[],progress:{total:0,pending:0,succeeded:0,blocked:0,failed:0}}).parentRequestId,parent);
});
test('self-parent appeal is rejected before any request dispatch',async()=>{
  let calls=0;const client=load({requestForPurpose:async()=>{calls++;throw new Error('UNEXPECTED_WRITE');}});
  await assert.rejects(client.submit({participantId:'user',requestType:'appeal',requestedProcessingPurpose:'all',
    requestId:'rights-self-parent-0001',parentRequestId:'rights-self-parent-0001'}),/RIGHTS_PARENT_INVALID/);
  assert.equal(calls,0);
});
test('appeal submits only its exact parent and rejects a crossed receipt over real HTTP',async t=>{
  const {createServer}=await import('node:http'),{once}=await import('node:events');
  const calls=[];let crossed=false;
  const server=createServer(async(req,res)=>{
    let bytes='';for await(const chunk of req)bytes+=chunk;const body=JSON.parse(bytes);calls.push(body);
    res.setHeader('content-type','application/json');res.end(JSON.stringify({data:{value:{...receipt(body.input.requestId),
      requestType:'appeal',parentRequestId:crossed?'another-prior-request':body.input.parentRequestId,status:'review_pending',
      tasks:[],progress:{total:0,pending:0,succeeded:0,blocked:0,failed:0}}}}));
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');t.after(async()=>{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
  const client=load({requestForPurpose:async(path,purpose,options)=>{
    assert.equal(purpose,'privacy_rights');return(await fetch(`http://127.0.0.1:${server.address().port}${path}`,{
      method:'POST',headers:{'content-type':'application/json',...options.headers},body:JSON.stringify(options.data)})).json();
  }});
  const input={participantId:'user',requestType:'appeal',requestedProcessingPurpose:'all',requestId:'rights-appeal-request-0001',parentRequestId:'rights-prior-request-0001'};
  assert.equal((await client.submit(input)).parentRequestId,input.parentRequestId);assert.equal(calls[0].input.parentRequestId,input.parentRequestId);
  crossed=true;await assert.rejects(client.submit(input),/RIGHTS_RECEIPT_MISMATCH/);
  const count=calls.length;await assert.rejects(client.submit({...input,parentRequestId:input.requestId}),/RIGHTS_PARENT_INVALID/);assert.equal(calls.length,count);
});
test('native privacy service replays a stable request ID and rejects crossed receipts',async()=>{
  const calls=[];let wrong=false;
  const client=load({idempotencyKey:()=> 'generated-native-request-0001',requestForPurpose:async(path,purpose,options)=>{
    calls.push({path,purpose,options});return {data:{value:receipt(wrong?'crossed-native-request-0001':options.data.input.requestId)}};
  }});
  const input={participantId:'user',requestType:'withdraw',requestedProcessingPurpose:'all',requestId:'rights-native-request-0001'};
  await client.submit(input);await client.submit(input);
  assert.equal(calls[0].options.headers['Idempotency-Key'],input.requestId);
  assert.deepEqual(calls[0],calls[1]);assert.equal(calls[0].purpose,'privacy_rights');
  wrong=true;await assert.rejects(client.submit(input),/RIGHTS_RECEIPT_MISMATCH/);
  await assert.rejects(client.submit({...input,requestId:'bad'}),/RIGHTS_REQUEST_ID_INVALID/);
});
test('native privacy projection rejects false completion, forged progress and unknown task/status',()=>{
  const client=load({}),valid=receipt();
  for(const patch of [{status:'done'},{status:'completed'}, {progress:{...valid.progress,succeeded:1}},
    {tasks:[{...valid.tasks[0],state:'done'}]},{tasks:[valid.tasks[0],valid.tasks[0]]},
    {dueAt:'yesterday'},{review:{...valid.review,requiredDistinctReviewers:1}}]) assert.throws(()=>client.project({...valid,...patch}),/RIGHTS_PROJECTION_INVALID/);
  const complete={...valid,status:'completed',completedAt:valid.dueAt,progress:{total:1,succeeded:1,pending:0,blocked:0,failed:0},
    tasks:[{...valid.tasks[0],state:'succeeded'}],review:{approvals:2,denials:0,requiredDistinctReviewers:2}};
  assert.equal(client.project(complete).status,'completed');
});
test('native privacy list rejects duplicate or excessive receipts',async()=>{
  let rows=[receipt(),receipt()];const client=load({requestForPurpose:async()=>({data:rows})});
  await assert.rejects(client.list(),/RIGHTS_RESPONSE_INVALID/);
  rows=Array.from({length:51},(_,i)=>receipt('rights-native-request-'+i));await assert.rejects(client.list(),/RIGHTS_RESPONSE_INVALID/);
});
test('native privacy service submits and replays through actual API and SQLite',async()=>{
  const [{createApiServer,StaticTokenAuthenticator},{timelineFixture},{mkdtemp,rm},{tmpdir},{join},{once}]=await Promise.all([
    import('../../../services/api/dist/index.js'),import('../../../services/api/test/timeline-fixtures.mjs'),
    import('node:fs/promises'),import('node:os'),import('node:path'),import('node:events')]);
  const dir=await mkdtemp(join(tmpdir(),'native-privacy-'));
  const f=await timelineFixture(join(dir,'runtime.sqlite'),{verifiedConsent:true});
  const server=createApiServer({runtime:f.runtime,capabilityRegistry:f.registry,appEnvironment:'test',staticDirectory:null,
    authenticator:new StaticTokenAuthenticator([{token:'native-privacy-synthetic-token',actorId:'user',tenantId:'tenant',roles:['consumer'],allowedPurposes:['privacy_rights','age_transformation']}])});
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const base='http://127.0.0.1:'+server.address().port;
  const client=load({requestForPurpose:async(path,purpose,options)=>{
    const response=await fetch(base+path,{method:options.method||'POST',headers:{'Content-Type':'application/json',
      Authorization:'Bearer native-privacy-synthetic-token','X-Purpose':purpose,...options.headers},body:JSON.stringify(options.data)});
    assert.equal(response.status,200);return response.json();
  }});
  try {
    const input={participantId:'user',requestType:'withdraw',requestedProcessingPurpose:'all',requestId:'native-durable-privacy-0001'};
    const first=await client.submit(input);assert.equal(first.status,'propagation_pending');assert.equal(first.progress.pending,8);
    assert.deepEqual(await client.submit(input),first);assert.equal((await client.list()).length,1);
    const denied=await fetch(base+'/v1/timelines/root',{headers:{Authorization:'Bearer native-privacy-synthetic-token','X-Purpose':'age_transformation'}});
    assert.equal(denied.status,409);assert.equal((await denied.json()).error.code,'CONSENT_WITHDRAWN');
  } finally { await new Promise(resolve=>server.close(resolve));f.runtime.close();await rm(dir,{recursive:true,force:true}); }
});
