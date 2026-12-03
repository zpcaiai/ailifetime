import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
function receipt(id='rights-native-request-0001') {
  return { requestId:id, requestType:'withdraw', subjectReference:'subject_'+ 'a'.repeat(16), requestedProcessingPurpose:'all',
    status:'propagation_pending', submittedAt:'2026-12-04T00:00:00Z',dueAt:'2026-12-05T00:00:00Z',completedAt:null,
    progress:{total:1,succeeded:0,pending:1,blocked:0,failed:0},
    tasks:[{taskId:'task-1',target:'object_storage',state:'pending',attempts:0,assetReference:null}],
    review:{approvals:0,denials:0,requiredDistinctReviewers:2},explanationCode:'propagation_pending' };
}
function load(api) { const module={exports:{}};runInNewContext(readFileSync(new URL('../miniprogram/services/rights.js',import.meta.url),'utf8'),
  {module,require:()=>api,Error});return module.exports; }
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
