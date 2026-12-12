import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {wardrobeStylesForCatalog,wardrobeSeriesForCatalog,OPPOSITE_SELF_HAIRSTYLES} from '../../../packages/capabilities/dist/wardrobe-plan.js';
const plain=value=>JSON.parse(JSON.stringify(value));
const event=(key,value)=>({currentTarget:{dataset:{[key]:value}}});
function policy(name){const module={exports:{}};runInNewContext(readFileSync(new URL('../miniprogram/policies/'+name+'.js',import.meta.url),'utf8'),{module});return module.exports;}
const discovery={exports:{}};
runInNewContext(readFileSync(new URL('../miniprogram/services/wardrobe-catalog.js',import.meta.url),'utf8'),{module:discovery});
function fixture({couple=false,age=37,failCreate=false,version='lifetime-wardrobe.v3'}={}) {
  let page,sequence=0,order=null,releaseCreate;
  const calls=[],removed=[],timers=new Map(),installedSession={actorId:'user',tenantId:'tenant'};
  const context={sourceAssetId:'source',sourceRootCommandId:'root',sourceCommandId:'root',targetAge:age,policyVersion:'wardrobe-edit-consent-v1',catalogVersion:version,series:wardrobeSeriesForCatalog(version),
    sourceNode:{status:'ready',targetAge:age,asset:{sha256:'a'.repeat(64)},downloadPath:'/original'},participants:(couple?['user','partner']:['user']).map((participantId,index)=>({participantId,position:couple?(index?'right':'left'):'single',authorized:false})),
    styles:wardrobeStylesForCatalog(version).map(s=>({...s,description:s.description??s.label,seriesId:s.seriesId??'legacy',seriesLabel:s.seriesLabel??'原有基础款',minAge:s.minAge??0,maxAge:s.maxAge??100,minPeople:s.minPeople??1,available:age>=(s.minAge??0)&&age<=(s.maxAge??100)&&(couple?2:1)>=(s.minPeople??1),unavailableReason:'适用范围',legacy:!s.seriesId})),
    oppositeSelf:{schemaVersion:'ltm.opposite-self-options.v1',policyVersion:'opposite-self-consent-v1',available:!couple&&age>=18,authorized:false,hairstyles:OPPOSITE_SELF_HAIRSTYLES.map(({id,label})=>({id,label}))}};
  function makeOrder(input){const styles=context.styles.filter(s=>s.seriesId===input.seriesId&&s.available&&(!input.styleIds||input.styleIds.includes(s.id)));return{purchaseId:'photo-'+'b'.repeat(64),sku:'wardrobe-series',catalogVersion:version,sourceRootCommandId:'root',seriesId:input.seriesId,seriesTitle:styles[0].seriesLabel,expectedCount:styles.length,amountMinor:1990,currency:'CNY',readyCount:0,items:styles.map(s=>({itemId:s.id,targetAge:age,status:'pending'})),...(input.oppositeSelf?{oppositeSelf:input.oppositeSelf,selectedStyleIds:styles.map(s=>s.id)}:{})};}
  const api={idempotencyKey:prefix=>prefix+'-'+(++sequence),requestForPurpose:async(path,purpose,options)=>{calls.push({path,purpose,options:plain(options)});
    if(path.split('?')[0].endsWith('/wardrobe'))return{data:plain(context)};
    if(path==='/v1/commands') {const input=options.data.input;if(options.data.command==='consent.grant'){if(input.scope.actions[0]==='wardrobe')context.participants[0].authorized=true;else context.oppositeSelf.authorized=true;}return{data:{}};}
    if(path==='/v1/queries')return{data:[{id:'appearance-grant',participantId:'user',purpose:'age_transformation',status:'active',version:1,scope:{resource:'media.asset:source',actions:['opposite_self']}},{id:'wardrobe-grant',participantId:'user',purpose:'age_transformation',status:'active',version:1,scope:{resource:'media.asset:source',actions:['wardrobe']}}]};
    throw Error('unexpected API '+path);
  }};
  const purchases={PRICES:{'wardrobe-series':1990},money:n=>'¥'+(n/100).toFixed(2),errorText:e=>e.message,
    async create(input,key){calls.push({create:plain(input),key});if(failCreate)throw Error('NETWORK_UNCERTAIN');order=makeOrder(plain(input));if(releaseCreate)await releaseCreate();return plain(order);},
    async get(id){calls.push({get:id});return plain(order);},async execute(value){calls.push({execute:value.purchaseId});return value;}};
  const module={exports:{}};
  runInNewContext(readFileSync(new URL('../miniprogram/services/wardrobe-page.js',import.meta.url),'utf8'),{module,require:name=>name.endsWith('/api')?api:name.endsWith('/session')?{get:()=>installedSession,requireSession:()=>installedSession}:name.endsWith('/timeline-media')?{download:async()=> 'private-original',remove:async p=>removed.push(p)}:name.endsWith('/photo-purchases')?purchases:name.endsWith('/wardrobe-catalog')?discovery.exports:name.endsWith('/opposite-self')?policy('opposite-self'):name.endsWith('/wardrobe')?policy('wardrobe'):undefined,
    wx:{navigateTo(){},switchTab(){},redirectTo(){},pageScrollTo(){}},setTimeout:fn=>{const id=++sequence;timers.set(id,fn);return id;},clearTimeout:id=>timers.delete(id),console});
  page=module.exports(version);
  page.setData=(value,rendered)=>{Object.assign(page.data,value);rendered?.();};
  return{page,calls,context,purchases,removed,timers,setOrder:value=>order=value,get order(){return order;},delayCreate:fn=>releaseCreate=fn};
}
async function select(f){await f.page.onLoad({rootId:'root',age:'37'});await f.page.chooseMode(event('mode','opposite'));await f.page.chooseSourceGender(event('gender','male'));await f.page.chooseHairstyle(event('hair','soft-waves-v1'));await f.page.selectBundle(event('series','east'));}
test('page selects gender, hairstyle and individual outfits, grants independent consent and submits exact paid scope',async()=>{
  const f=fixture();await select(f);
  for(const style of f.context.styles.filter(s=>s.seriesId==='east'&&s.available&&s.id!=='east-qipao-v1'))await f.page.toggleOutfit(event('style',style.id));
  assert.deepEqual(plain(f.page.data.selectedStyleIds),['east-qipao-v1']);assert.equal(f.page.data.generationCount,1);assert.equal(f.page.data.bundleCount,9);assert.equal(f.page.data.accepted,false);
  f.page.consentChanged({detail:{value:['accepted']}});await f.page.submit();
  const grants=f.calls.filter(c=>c.options?.data?.command==='consent.grant');assert.equal(grants.length,2);assert.deepEqual(grants.map(c=>c.options.data.input.scope.actions),[['wardrobe'],['opposite_self']]);
  assert.equal(grants[1].options.data.input.policyVersion,'opposite-self-consent-v1');
  const create=f.calls.find(c=>c.create);assert.deepEqual(create.create.oppositeSelf,{sourceGender:'male',targetGender:'female',hairstyleId:'soft-waves-v1'});assert.deepEqual(create.create.styleIds,['east-qipao-v1']);assert.equal(f.page.data.seriesItems.length,1);assert.equal(f.page.data.priceSeries,'¥19.90');
  const key=create.key;f.page.data.accepted=true;await f.page.submit();assert.equal(f.calls.filter(c=>c.create).length,1);assert.equal(f.page.intent.key,key);
  f.page.onHide();assert.equal(f.page.data.sourcePath,'');f.page.onShow();for(let i=0;i<30&&!f.page.data.seriesPurchase;i++)await Promise.resolve();
  assert.equal(f.page.data.creationMode,'opposite');assert.equal(f.page.data.hairstyleId,'soft-waves-v1');assert.deepEqual(plain(f.page.data.selectedStyleIds),['east-qipao-v1']);assert.equal(f.calls.filter(c=>c.create).length,1);
});
test('uncertain submit retains its exact request and blocks hairstyle, direction, mode, outfit and series changes',async()=>{
  const f=fixture({failCreate:true});await select(f);f.page.data.accepted=true;await f.page.submit();assert.equal(f.page.intent.uncertain,true);
  const before=plain({mode:f.page.data.creationMode,gender:f.page.data.sourceGender,hair:f.page.data.hairstyleId,series:f.page.data.selectedSeriesId,styles:f.page.data.selectedStyleIds});
  await f.page.chooseHairstyle(event('hair','bob-v1'));await f.page.chooseSourceGender(event('gender','female'));await f.page.chooseMode(event('mode','wardrobe'));await f.page.toggleOutfit(event('style','east-song-v1'));await f.page.selectBundle(event('series','winter'));
  assert.deepEqual(plain({mode:f.page.data.creationMode,gender:f.page.data.sourceGender,hair:f.page.data.hairstyleId,series:f.page.data.selectedSeriesId,styles:f.page.data.selectedStyleIds}),before);
  const key=f.page.intent.key;f.page.data.accepted=true;await f.page.submit();assert.equal(f.calls.filter(c=>c.create).length,2);assert.equal(f.calls.filter(c=>c.create)[1].key,key);
});
test('missing source presentation, unavailable portraits and last-outfit removal cannot submit invalid opposite requests',async()=>{
  const f=fixture();await f.page.onLoad({rootId:'root',age:'37'});await f.page.chooseMode(event('mode','opposite'));f.page.data.accepted=true;await f.page.submit();assert.equal(f.calls.some(c=>c.create),false);assert.match(f.page.data.error,/确认原照/);
  for(const options of [{couple:true,age:37},{age:17}]){const g=fixture(options);await g.page.onLoad({rootId:'root',age:String(options.age)});await g.page.chooseMode(event('mode','opposite'));assert.equal(g.page.data.creationMode,'wardrobe');}
  await f.page.chooseSourceGender(event('gender','female'));const ids=f.page.data.bundleStyles.map(s=>s.id);for(const id of ids.slice(0,-1))await f.page.toggleOutfit(event('style',id));await f.page.toggleOutfit(event('style',ids.at(-1)));assert.equal(f.page.data.generationCount,1);assert.match(f.page.data.error,/至少保留/);
});
test('revoke in opposite mode withdraws only appearance scope and clears private views',async()=>{
  const f=fixture();await select(f);await f.page.revoke();const calls=f.calls.filter(c=>c.options?.data?.command==='consent.withdraw');assert.equal(calls.length,1);assert.equal(calls[0].options.data.input.consentId,'appearance-grant');assert.equal(f.page.data.context,null);assert.match(f.page.data.message,/普通换装授权未改动/);
});
test('opening an existing opposite order restores its own direction, hair and garment subset before payment',async()=>{
  const f=fixture();f.setOrder({purchaseId:'photo-'+'b'.repeat(64),sku:'wardrobe-series',catalogVersion:'lifetime-wardrobe.v3',sourceRootCommandId:'root',seriesId:'winter',seriesTitle:'冬日衣橱',expectedCount:1,amountMinor:1990,readyCount:0,oppositeSelf:{sourceGender:'female',targetGender:'male',hairstyleId:'side-part-v1'},selectedStyleIds:['winter-wool-v1'],items:[{itemId:'winter-wool-v1',targetAge:37,status:'pending'}]});
  await f.page.onLoad({purchaseId:f.order.purchaseId});assert.equal(f.page.data.sourceGender,'female');assert.equal(f.page.data.targetGender,'male');assert.equal(f.page.data.hairstyleId,'side-part-v1');assert.equal(f.page.data.bundleCount,1);assert.equal(f.page.data.selectedSeriesId,'winter');assert.equal(f.page.data.accepted,false);
});
test('WXML exposes every bound choice and visibly discloses subset series price before one-click generation',()=>{
  const html=readFileSync(new URL('../miniprogram/views/wardrobe.wxml',import.meta.url),'utf8')+readFileSync(new URL('../miniprogram/pages/wardrobe/appearance.wxml',import.meta.url),'utf8');
  for(const handler of ['chooseMode','chooseSourceGender','chooseHairstyle','toggleOutfit','submit'])assert.ok(html.includes('bindtap="'+handler+'"'));
  assert.match(html,/减少款式不改变系列总价/);assert.match(html,/一键生成异性版自己/);assert.match(html,/oppositeDisclosure/);
});
for(const version of ['lifetime-wardrobe.v4','lifetime-wardrobe.v5'])test(`${version} keeps preview navigation and submits/reopens its exact opposite outfit subset`,async()=>{
  const f=fixture({version});await f.page.onLoad({rootId:'root',age:'37'});
  assert.equal(f.page.data.bundleCount,9);
  await f.page.chooseMode(event('mode','opposite'));await f.page.chooseSourceGender(event('gender','female'));await f.page.chooseHairstyle(event('hair','side-part-v1'));
  const all=plain(f.page.data.bundleStyles.map(s=>s.id)),keep=all[4];
  for(const id of all.filter(id=>id!==keep))await f.page.toggleOutfit(event('style',id));
  assert.equal(f.page.data.bundleCount,9);assert.equal(f.page.data.generationCount,1);
  f.page.previewOutfit(event('style',all[8]));assert.equal(f.page.data.templatePosition,9);assert.deepEqual(plain(f.page.data.selectedStyleIds),[keep]);
  f.page.data.accepted=true;await f.page.submit();
  const create=f.calls.find(c=>c.create).create;
  assert.equal(create.catalogVersion,version);assert.deepEqual(create.styleIds,[keep]);assert.deepEqual(create.oppositeSelf,{sourceGender:'female',targetGender:'male',hairstyleId:'side-part-v1'});
  const reopened=fixture({version});reopened.setOrder(f.order);await reopened.page.onLoad({purchaseId:f.order.purchaseId});
  assert.equal(reopened.page.data.creationMode,'opposite');assert.equal(reopened.page.data.hairstyleId,'side-part-v1');assert.equal(reopened.page.data.generationCount,1);assert.deepEqual(plain(reopened.page.data.selectedStyleIds),[keep]);
});

const appearanceMemberOrders = [
  ['sourceGender','targetGender','hairstyleId'], ['sourceGender','hairstyleId','targetGender'],
  ['targetGender','sourceGender','hairstyleId'], ['targetGender','hairstyleId','sourceGender'],
  ['hairstyleId','sourceGender','targetGender'], ['hairstyleId','targetGender','sourceGender'],
];
for (const version of ['lifetime-wardrobe.v3','lifetime-wardrobe.v4','lifetime-wardrobe.v5']) {
  for (const members of appearanceMemberOrders) test(`${version} accepts equivalent purchase JSON order ${members.join(',')} and recovers the same order`, async () => {
    const f=fixture({version});
    const wire=value=>JSON.parse(JSON.stringify({...value,oppositeSelf:Object.fromEntries(members.map(key=>[key,value.oppositeSelf[key]]))}));
    const create=f.purchases.create,get=f.purchases.get;
    f.purchases.create=async(...args)=>wire(await create(...args));
    f.purchases.get=async(...args)=>wire(await get(...args));
    await f.page.onLoad({rootId:'root',age:'37'});
    await f.page.chooseMode(event('mode','opposite'));
    await f.page.chooseSourceGender(event('gender','male'));
    await f.page.chooseHairstyle(event('hair','soft-waves-v1'));
    const selection=plain(f.page.data.selectedStyleIds);
    f.page.data.accepted=true;await f.page.submit();
    assert.equal(f.page.data.error,'');
    assert.equal(f.calls.filter(call=>call.execute).length,1);
    assert.deepEqual(plain(f.page.data.selectedStyleIds),selection);
    const key=f.page.intent.key,id=f.page.data.purchaseId;
    f.page.data.accepted=true;await f.page.submit();
    assert.equal(f.page.data.error,'');
    assert.equal(f.calls.filter(call=>call.create).length,1);
    assert.equal(f.calls.filter(call=>call.execute).length,2);
    assert.equal(f.page.data.purchaseId,id);assert.equal(f.page.intent.key,key);
    assert.equal(f.page.data.sourceGender,'male');assert.equal(f.page.data.targetGender,'female');
    assert.equal(f.page.data.hairstyleId,'soft-waves-v1');
  });
  for (const changed of ['direction','hairstyle','garment-order']) test(`${version} rejects changed purchase ${changed} and retains reconciliation`, async () => {
    const f=fixture({version}),create=f.purchases.create;
    f.purchases.create=async(...args)=>{
      const value=await create(...args);
      if(changed==='direction')value.oppositeSelf={...value.oppositeSelf,sourceGender:'female',targetGender:'male'};
      if(changed==='hairstyle')value.oppositeSelf={...value.oppositeSelf,hairstyleId:'bob-v1'};
      if(changed==='garment-order')value.selectedStyleIds.reverse();
      return value;
    };
    await f.page.onLoad({rootId:'root',age:'37'});
    await f.page.chooseMode(event('mode','opposite'));
    await f.page.chooseSourceGender(event('gender','male'));
    await f.page.chooseHairstyle(event('hair','soft-waves-v1'));
    assert.ok(f.page.data.selectedStyleIds.length>1);
    f.page.data.accepted=true;await f.page.submit();
    assert.equal(f.page.data.error,'PHOTO_PURCHASE_SCOPE_CHANGED');
    assert.equal(f.calls.some(call=>call.execute),false);
    assert.equal(f.page.intent.uncertain,true);
  });
}
