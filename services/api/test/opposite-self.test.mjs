import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
import {Pool} from 'pg';
import {timelineFixture,syntheticPng} from './timeline-fixtures.mjs';
import {WardrobeService} from '../dist/wardrobe.js';
import {FileTimelineArtifactStore} from '../dist/timeline-artifacts.js';
import {TimelineSeedreamService} from '../dist/timeline-seedream.js';
import {SeedreamImageGenerator,SEEDREAM_MODEL} from '../dist/seedream.js';

// Synthetic identity and external image boundary only: real JPEG, SQLite,
// PostgreSQL generation journal, HTTP egress, signatures and immutable assets.
export const appearance={sourceGender:'male',targetGender:'female',hairstyleId:'bob-v1'};
export async function withOppositeFixture(run,{couple=false}={}) {
  const dir=mkdtempSync(join(tmpdir(),'opposite-self-')),store=new FileTimelineArtifactStore(join(dir,'images'));
  const jpeg=createRequire(new URL('../../client-integration-broker/package.json',import.meta.url))('jpeg-js');
  const sourceBytes=jpeg.encode({data:Buffer.alloc(64*48*4,128),width:64,height:48},82).data;
  const sourceAsset=await store.put('source',sourceBytes,'image/jpeg');
  const f=await timelineFixture(join(dir,'state.sqlite'),{couple,targetAges:[37],sourceAsset});
  const image=await store.put('accepted-age',syntheticPng(1),'image/png');
  f.runtime.applyExternalBusinessEvent(f.service,f.callback('root','succeeded',{schemaVersion:'ltm.timeline-results.v1',sourceAssetId:'source',planVersion:'age-portrait-plan.v1',aiLabel:true,nodes:[await f.readyNode(image,37)]}));
  const wardrobe=new WardrobeService(f.runtime,f.registry,store);
  const grant=async action=>{await f.runtime.grantConsent(f.actor,{participantId:'user',grantorCapacity:'self',purpose:'age_transformation',scope:{resource:'media.asset:source',actions:[action]},policyVersion:action==='opposite_self'?'opposite-self-test-policy':'wardrobe-test-policy',evidenceHash:'e'.repeat(64),idempotencyKey:'grant-'+action});return f.runtime.listConsents(f.actor).find(c=>c.scope.actions.includes(action));};
  const selections=[{participantId:'user',styleId:'east-qipao-v1',oppositeSelf:appearance}];
  try {await run({...f,dir,store,wardrobe,grant,selections,sourceAsset,sourceBytes,image});}
  finally {f.runtime.close();rmSync(dir,{recursive:true,force:true});}
}
test('opposite self requires separate current consent; real SQL replay binds hairstyle and keeps original photo',()=>withOppositeFixture(async f=>{
  let context=await f.wardrobe.context(f.actor,'root',37);assert.equal(context.oppositeSelf.available,true);assert.equal(context.oppositeSelf.hairstyles.length,6);assert.equal(context.oppositeSelf.authorized,false);
  await f.grant('wardrobe');await assert.rejects(f.wardrobe.create(f.actor,'root',37,{selections:f.selections},'variant'),{code:'CONSENT_REQUIRED'});
  const grant=await f.grant('opposite_self');const first=await f.wardrobe.create(f.actor,'root',37,{selections:f.selections},'variant');
  assert.equal((await f.wardrobe.create(f.actor,'root',37,{selections:f.selections},'variant')).commandId,first.commandId);
  await assert.rejects(f.wardrobe.create(f.actor,'root',37,{selections:[{...f.selections[0],oppositeSelf:{...appearance,hairstyleId:'side-part-v1'}}]},'variant'),/idempotency|conflict/i);
  const stored=f.runtime.getRecord(f.actor,'generation.timeline-commands',first.commandId);
  assert.deepEqual(stored.data.wardrobeEdit.selections,f.selections);assert.equal(stored.data.generationPlan.promptPolicyVersion,'opposite-self.v1');
  assert.equal(f.runtime.getRecord(f.actor,'generation.timeline-commands','root').data.resultManifest.nodes[0].asset.sha256,f.image.sha256);
  f.runtime.withdrawConsent(f.actor,{consentId:grant.id,expectedVersion:grant.version,reason:'withdraw appearance',idempotencyKey:'withdraw-opposite'});
  await assert.rejects(f.wardrobe.create(f.actor,'root',37,{selections:f.selections},'after-withdraw'),{code:'CONSENT_REQUIRED'});
}));
test('couple contexts do not offer opposite self',()=>withOppositeFixture(async f=>{
  const context=await f.wardrobe.context(f.actor,'root',37);assert.equal(context.oppositeSelf.available,false);
  await f.grant('wardrobe');await f.grant('opposite_self');
  await assert.rejects(f.wardrobe.create(f.actor,'root',37,{selections:[...f.selections,{participantId:'partner',styleId:'formal'}]},'couple'),/single person/);
},{couple:true}));
test('actual Seedream HTTP receives both reference images, target appearance, chosen hair and garment; PostgreSQL replay never re-bills',()=>withOppositeFixture(async f=>{
  assert.ok((process.env.LTM_OPPOSITE_TEST_POSTGRES_URL ?? process.env.LTM_PHOTO_TEST_POSTGRES_URL),'task-owned disposable PostgreSQL required');
  const pool=new Pool({connectionString:(process.env.LTM_OPPOSITE_TEST_POSTGRES_URL ?? process.env.LTM_PHOTO_TEST_POSTGRES_URL),max:2});
  try {
    const setup=await pool.connect();
    try {
      await setup.query('BEGIN');
      await setup.query("SELECT pg_advisory_xact_lock(hashtext('ltm-test-photo-service-schema'))");
      await setup.query(readFileSync(new URL('../../../infra/photo-service/001_media.sql',import.meta.url),'utf8'));
      await setup.query('COMMIT');
    } catch(error) {
      await setup.query('ROLLBACK');
      throw error;
    } finally {
      setup.release();
    }
  } catch(error) {
    await pool.end();
    throw error;
  }
  const seen=[],key='timeline:';let server;
  await f.grant('wardrobe');const consent=await f.grant('opposite_self');const job=await f.wardrobe.create(f.actor,'root',37,{selections:f.selections},'provider-'+f.dir.split('/').pop());
  try {
    server=createServer(async(req,res)=>{const chunks=[];for await(const chunk of req)chunks.push(chunk);seen.push(JSON.parse(Buffer.concat(chunks)));res.setHeader('content-type','application/json');res.end(JSON.stringify({model:SEEDREAM_MODEL,data:[{size:'2048x2048',b64_json:syntheticPng(7,2048,2048).toString('base64')}]}));});
    server.listen(0,'127.0.0.1');await once(server,'listening');
    const generator=new SeedreamImageGenerator(pool,{put:i=>f.store.put(i.id,i.bytes,'image/png')},'synthetic-opposite-provider-key',{environment:'test',url:'http://127.0.0.1:'+server.address().port+'/images'});
    const generation=new TimelineSeedreamService(f.runtime,f.store,f.store,generator);
    const result=await generation.generate(f.service,job.commandId,37);assert.equal(result.publishable,false);assert.equal(seen.length,1);
    const prompt=JSON.parse(seen[0].prompt);assert.match(prompt.instruction,/opposite-gender/);assert.doesNotMatch(prompt.instruction,/Change clothing only/);
    assert.deepEqual(prompt.wardrobe.selections[0].oppositeSelf,appearance);assert.match(prompt.wardrobe.selections[0].instruction,/chin-length bob/);assert.match(prompt.wardrobe.selections[0].instruction,/qipao/);
    assert.equal(seen[0].image.length,2);assert.deepEqual(Buffer.from(seen[0].image[0].split(',')[1],'base64'),Buffer.from(f.sourceBytes));
    assert.equal(createHash('sha256').update(Buffer.from(seen[0].image[1].split(',')[1],'base64')).digest('hex'),f.image.sha256);
    assert.deepEqual(await generation.generate(f.service,job.commandId,37),result);assert.equal(seen.length,1);
    const row=(await pool.query('SELECT state,asset FROM photo_service.generations WHERE tenant_id=$1 AND idempotency_key=$2',['tenant',key+job.commandId+':age:37'])).rows[0];assert.equal(row.state,'succeeded');assert.equal(row.asset.sha256,result.asset.sha256);
    console.log(JSON.stringify({postgresRowSha256:createHash('sha256').update(JSON.stringify(row)).digest('hex'),generationState:row.state}));
    f.runtime.withdrawConsent(f.actor,{consentId:consent.id,expectedVersion:consent.version,reason:'stop before egress',idempotencyKey:'withdraw-egress'});
    await assert.rejects(generation.generate(f.service,job.commandId,37),/consent/i);assert.equal(seen.length,1);
  } finally {
    if(server?.listening)await new Promise(r=>server.close(r));
    await pool.query('DELETE FROM photo_service.generations WHERE tenant_id=$1 AND idempotency_key=$2',['tenant',key+job.commandId+':age:37']);await pool.end();
  }
}));
