import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {qualityTemplate} from '@ltm/core';
import {TimelinePhotoQualityService,photoQualityId} from '../dist/timeline-photo-quality.js';
import {HttpPhotoScorer} from '../dist/photo-score-client.js';
import {policy,response} from './photo-score-fixtures.mjs';
import {withOppositeFixture} from './opposite-self.test.mjs';
import {syntheticPng} from './timeline-fixtures.mjs';

test('opposite scoring uses its own calibration and full appearance instruction; revocation blocks further scoring',()=>withOppositeFixture(async f=>{
  await f.grant('wardrobe');const consent=await f.grant('opposite_self');
  const command=await f.wardrobe.create(f.actor,'root',37,{selections:f.selections},'quality-variant');
  const plan=f.runtime.getRecord(f.actor,'generation.timeline-commands',command.commandId).data.generationPlan;
  const p=policy();p.id='test-opposite-calibration';p.context.operation='wardrobe';p.context.templateId=qualityTemplate(plan);p.thresholds.garmentMatch=.8;p.thresholds.regionPreservation=.8;
  const output=await f.store.put('opposite-output',syntheticPng(15),'image/png');
  const id=photoQualityId('tenant',command.commandId,37,output.sha256,f.sourceAsset.sha256,p);
  for(const [purpose,resource] of [['quality_assurance','media.asset:source'],['quality_assurance','media.quality-decisions:'+id],['age_transformation','media.quality-decisions:'+id]]) f.runtime.grantConsent({...f.actor,purpose},{participantId:'user',grantorCapacity:'self',purpose,scope:{resource,actions:['process']},policyVersion:'test-opposite-quality',evidenceHash:'d'.repeat(64),idempotencyKey:purpose+resource});
  const seen=[],errors=[];let server;
  try {
    server=createServer(async(req,res)=>{try{const parts=[];for await(const c of req)parts.push(c);const request=JSON.parse(Buffer.concat(parts));seen.push(request);
      const result=response(request,p);result.imageScores.garmentMatch=.95;result.imageScores.regionPreservation=.95;result.participants[0].garmentMatch=.95;
      res.setHeader('content-type','application/json');res.end(JSON.stringify(result));}catch(e){errors.push(e);res.writeHead(500).end();}});
    server.listen(0,'127.0.0.1');await once(server,'listening');const token=join(f.dir,'score-token');writeFileSync(token,'synthetic-opposite-scoring-token',{mode:0o600});
    const remote=new HttpPhotoScorer({baseUrl:'http://127.0.0.1:'+server.address().port,workloadTokenFile:token,allowInsecureLoopback:true,timeoutMs:1000});
    const old={...p,context:{...p.context,templateId:'wardrobe:old-clothing-context'}};
    await assert.rejects(new TimelinePhotoQualityService(f.runtime,f.registry,f.store,remote,[old],'wechat').evaluate(f.service,command.commandId,37,output),/no unique calibration/);assert.equal(seen.length,0);
    const quality=new TimelinePhotoQualityService(f.runtime,f.registry,f.store,remote,[p],'wechat');
    assert.equal((await quality.evaluate(f.service,command.commandId,37,output)).decision,'pass');
    assert.equal(seen.length,1);assert.equal(seen[0].context.templateId,p.context.templateId);assert.match(seen[0].wardrobe.selections[0].instruction,/female.*chin-length bob.*qipao/);
    const row=f.runtime.getRecord(f.service,'media.quality-decisions',id);assert.equal(row.data.artifactBinding.wardrobeBinding.selectionsSha256,plan.wardrobeBinding.selectionsSha256);
    f.runtime.withdrawConsent(f.actor,{consentId:consent.id,expectedVersion:consent.version,reason:'withdraw appearance quality',idempotencyKey:'quality-withdraw'});
    await assert.rejects(quality.evaluate(f.service,command.commandId,37,output),/consent/i);assert.equal(seen.length,1);assert.deepEqual(errors,[]);
  } finally {if(server?.listening)await new Promise(r=>server.close(r));}
}));
