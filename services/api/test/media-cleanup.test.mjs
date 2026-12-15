import assert from 'node:assert/strict';
import test from 'node:test';
import {readFile,writeFile,mkdtemp,rm,access} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomUUID} from 'node:crypto';
import {Pool} from 'pg';
import {PostgresGeneratedMedia} from '../dist/generated-media.js';
import {drainExpiredMedia} from '../dist/media-cleanup.js';
import {syntheticPng} from './timeline-fixtures.mjs';

test('real SQL cleanup drains21 photos, preserves failed deletion for retry and honors object/time budgets',async t=>{
 assert.ok(process.env.LTM_PHOTO_TEST_POSTGRES_URL,'disposable PostgreSQL required');
 const pool=new Pool({connectionString:process.env.LTM_PHOTO_TEST_POSTGRES_URL,max:3}),directory=await mkdtemp(join(tmpdir(),'cleanup-drain-'));
 const owner={tenantId:'cleanup-'+randomUUID(),actorId:'owner'},path=key=>join(directory,key.replaceAll('/','_'));
 let fail=false,delay=0,afterRemove;
 const objects={put:(key,bytes)=>writeFile(path(key),bytes,{flag:'wx'}),get:key=>readFile(path(key)),exists:async key=>{try{await access(path(key));return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}},remove:async key=>{if(fail)throw Error('object boundary unavailable');if(delay)await new Promise(r=>setTimeout(r,delay));await rm(path(key),{force:true});await afterRemove?.(key);}};
 const media=new PostgresGeneratedMedia(pool,objects),lock=await pool.connect();
 await lock.query("SELECT pg_advisory_lock(hashtextextended('ltm-photo-test:retention',0))");
 try{
  for(const name of ['001_media.sql','002_retention.sql'])await pool.query(await readFile(new URL('../../../infra/photo-service/'+name,import.meta.url),'utf8'));
  async function create(count,prefix){
   for(let i=0;i<count;i++)await media.put({...owner,id:prefix+i,bytes:syntheticPng(i+1),generatedAt:new Date().toISOString()});
   await pool.query("UPDATE photo_service.media SET generated_at=statement_timestamp()-interval '721 hours',expires_at=statement_timestamp()-interval '1 hour' WHERE tenant_id=$1 AND state='ready'",[owner.tenantId]);
  }
  await create(21,'set-');
  assert.deepEqual(await drainExpiredMedia(media),{claimed:21,deleted:21,retrying:0,stopped:'empty'});
  const first=(await pool.query('SELECT object_key,state FROM photo_service.media WHERE tenant_id=$1',[owner.tenantId])).rows;
  assert.equal(first.length,21);for(const row of first){assert.equal(row.state,'deleted');assert.equal(await objects.exists(row.object_key),false);}
  await create(1,'retry-');fail=true;
  assert.deepEqual(await drainExpiredMedia(media),{claimed:1,deleted:0,retrying:1,stopped:'empty'});
  const failed=(await pool.query("SELECT state,attempts,next_attempt_at>clock_timestamp() AS delayed FROM photo_service.media WHERE tenant_id=$1 AND asset_id='retry-0'",[owner.tenantId])).rows[0];
  assert.deepEqual(failed,{state:'deleting',attempts:1,delayed:true});fail=false;
  await pool.query('UPDATE photo_service.media SET next_attempt_at=clock_timestamp() WHERE tenant_id=$1',[owner.tenantId]);
  assert.deepEqual(await drainExpiredMedia(media),{claimed:1,deleted:1,retrying:0,stopped:'empty'});
  await create(3,'budget-');
  assert.deepEqual(await drainExpiredMedia(media,{maximumObjects:1}),{claimed:1,deleted:1,retrying:0,stopped:'object_limit'});
  delay=20;assert.deepEqual(await drainExpiredMedia(media,{timeBudgetMs:1}),{claimed:1,deleted:1,retrying:0,stopped:'time_budget'});delay=0;
  assert.deepEqual(await drainExpiredMedia(media),{claimed:1,deleted:1,retrying:0,stopped:'empty'});
  for(const limits of [{maximumObjects:0},{maximumObjects:1001},{timeBudgetMs:0},{timeBudgetMs:150001}])await assert.rejects(drainExpiredMedia(media,limits),{code:'VALIDATION_FAILED'});

  const readLease=async id=>(await pool.query(
   'SELECT object_key,state,attempts,fence,deleted_at FROM photo_service.media WHERE tenant_id=$1 AND actor_id=$2 AND asset_id=$3',
   [owner.tenantId,owner.actorId,id])).rows[0];
  const expireLease=async id=>{
   const result=await pool.query(
    "UPDATE photo_service.media SET lease_until=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND actor_id=$2 AND asset_id=$3 AND state='deleting' RETURNING fence",
    [owner.tenantId,owner.actorId,id]);
   assert.equal(result.rowCount,1);
   return result.rows[0].fence;
  };
  await t.test('counts a deletion whose confirmation lease expired as retrying',async()=>{
   const id='expired-fence-0';
   await create(1,'expired-fence-');
   afterRemove=async()=>{afterRemove=undefined;await expireLease(id);};
   const stale=await media.cleanup(1);
   const pending=await readLease(id);
   assert.equal(pending.state,'deleting');
   assert.equal(pending.deleted_at,null);
   assert.equal(await objects.exists(pending.object_key),false);
   assert.deepEqual(await media.cleanup(1),{claimed:1,deleted:1,retrying:0});
   const done=await readLease(id);
   assert.equal(done.state,'deleted');
   assert.equal(done.attempts,2);
   assert.notEqual(done.fence,pending.fence);
   assert.deepEqual(stale,{claimed:1,deleted:0,retrying:1});
  });
  await t.test('preserves the newer worker confirmation when a stale attempt returns',async()=>{
   const id='reclaimed-fence-0';
   await create(1,'reclaimed-fence-');
   let staleFence;
   afterRemove=async()=>{
    afterRemove=undefined;
    staleFence=await expireLease(id);
    assert.deepEqual(await new PostgresGeneratedMedia(pool,objects).cleanup(1),{claimed:1,deleted:1,retrying:0});
   };
   const stale=await media.cleanup(1);
   const done=await readLease(id);
   assert.equal(done.state,'deleted');
   assert.equal(done.attempts,2);
   assert.ok(done.deleted_at);
   assert.notEqual(done.fence,staleFence);
   assert.equal(await objects.exists(done.object_key),false);
   assert.deepEqual(stale,{claimed:1,deleted:0,retrying:1});
  });
  const setOtherClaimLease=async(firstKey,seconds)=>{
   const result=await pool.query(
    "UPDATE photo_service.media SET lease_until=clock_timestamp()+($4::integer*interval '1 second') WHERE tenant_id=$1 AND actor_id=$2 AND object_key<>$3 AND state='deleting' RETURNING asset_id,object_key,fence",
    [owner.tenantId,owner.actorId,firstKey,seconds]);
   assert.equal(result.rowCount,1);
   return result.rows[0];
  };
  await t.test('a later expired batch claim preserves the object for a fresh worker',async()=>{
   await create(2,'later-expired-');
   let waiting;
   afterRemove=async key=>{
    afterRemove=undefined;
    waiting=await setOtherClaimLease(key,-1);
   };
   const old=await media.cleanup(2);
   const presentBeforeReclaim=await objects.exists(waiting.object_key);
   const next=await media.cleanup(1);
   assert.deepEqual(old,{claimed:2,deleted:1,retrying:1});
   assert.equal(presentBeforeReclaim,true);
   assert.deepEqual(next,{claimed:1,deleted:1,retrying:0});
   assert.equal(await objects.exists(waiting.object_key),false);
  });
  await t.test('skips an object already reclaimed by the newer cleanup worker',async()=>{
   await create(2,'later-reclaimed-');
   const laterRemovals=[];
   let waiting,successor;
   afterRemove=async key=>{
    waiting=await setOtherClaimLease(key,-1);
    afterRemove=async removed=>{laterRemovals.push(removed);};
    successor=await new PostgresGeneratedMedia(pool,objects).cleanup(1);
   };
   const old=await media.cleanup(2);
   afterRemove=undefined;
   const done=await readLease(waiting.asset_id);
   assert.deepEqual(old,{claimed:2,deleted:1,retrying:1});
   assert.deepEqual(successor,{claimed:1,deleted:1,retrying:0});
   assert.deepEqual(laterRemovals,[waiting.object_key]);
   assert.equal(done.state,'deleted');
   assert.notEqual(done.fence,waiting.fence);
  });
  await t.test('renews an active later batch lease before reaching storage',async()=>{
   await create(2,'later-active-');
   let waiting,lease;
   afterRemove=async key=>{
    waiting=await setOtherClaimLease(key,30);
    afterRemove=async removed=>{
     afterRemove=undefined;
     assert.equal(removed,waiting.object_key);
     lease=(await pool.query(
      "SELECT fence,lease_until>clock_timestamp()+interval '1 minute' AS renewed FROM photo_service.media WHERE tenant_id=$1 AND actor_id=$2 AND asset_id=$3",
      [owner.tenantId,owner.actorId,waiting.asset_id])).rows[0];
    };
   };
   assert.deepEqual(await media.cleanup(2),{claimed:2,deleted:2,retrying:0});
   assert.deepEqual(lease,{fence:waiting.fence,renewed:true});
  });
  await t.test('a late storage failure leaves an expired claim immediately retryable',async()=>{
   const id='late-failure-0';
   await create(1,'late-failure-');
   let previousFence;
   afterRemove=async()=>{
    afterRemove=undefined;
    previousFence=await expireLease(id);
    throw Error('synthetic acknowledgement failure after lease expiry');
   };
   const old=await media.cleanup(1);
   const pending=(await pool.query(
    "SELECT state,fence,lease_until<=clock_timestamp() AS expired,next_attempt_at<=clock_timestamp() AS due FROM photo_service.media WHERE tenant_id=$1 AND actor_id=$2 AND asset_id=$3",
    [owner.tenantId,owner.actorId,id])).rows[0];
   const next=await new PostgresGeneratedMedia(pool,objects).cleanup(1);
   assert.deepEqual(old,{claimed:1,deleted:0,retrying:1});
   assert.deepEqual(pending,{state:'deleting',fence:previousFence,expired:true,due:true});
   assert.deepEqual(next,{claimed:1,deleted:1,retrying:0});
  });
 }finally{
  await pool.query('DELETE FROM photo_service.media WHERE tenant_id=$1',[owner.tenantId]);await lock.query("SELECT pg_advisory_unlock(hashtextextended('ltm-photo-test:retention',0))");lock.release();await pool.end();await rm(directory,{recursive:true,force:true});
 }
});
