import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { webcrypto } from 'node:crypto';
import { runInNewContext } from 'node:vm';

// Actual client modules and HTTP; platform dialogs and backend DTOs are synthetic.
// This does not qualify an official device, provider or production authorization.
export async function sessionFixture(t, options = {}) {
  const app={globalData:{policy:null}},cache=new Map(),calls=[],native={subscribe:[],chat:[],modal:[],entropy:[]};
  const manifest={schemaVersion:'ltm.visible-capability-manifest.v1',count:1,requestId:'synthetic-manifest',
    capabilities:[{batchId:'B80',skill:'support',operation:'create',permission:'support:create',portalId:'consumer',
      mode:'resource',requirements:Array.from({length:5},(_,i)=>`B80-R0${i+1}`),requiresExternalEvidence:false}],
    portals:[{id:'consumer',skills:['support'],capabilityCount:1}]};
  const offer=()=>({schemaVersion:'ltm.wechat.subscription-offer.v1',offerId:'synthetic-offer',revision:1,
    templateIds:['synthetic_template_0000001'],expiresAt:new Date(Date.now()+60000).toISOString()});
  let page,session,gate=null,failure=null;
  const stageFor=(path,data)=>path.endsWith('/refresh')?'refresh':path.endsWith('/logout')?'logout':
    path==='/v1/session'?'verify':path.endsWith('/visible')?'catalog':path.endsWith('/B80')?'support':
    path.endsWith('/subscription-offer')?'offer':path.endsWith('/subscription-authorizations')?'record':
    path.endsWith('/customer-service-grants')?'grant':data?.command==='consent.grant'?'consent':
    data?.query==='rights-request.list'?'rights-list':data?.command==='rights-request.submit'?'rights-submit':
    data?.command==='support-ticket.create'?'support-minimal':'unexpected';
  const server=createServer(async(req,res)=>{
    const chunks=[];for await(const chunk of req)chunks.push(chunk);
    const data=chunks.length?JSON.parse(Buffer.concat(chunks)):undefined,stage=stageFor(req.url,data);
    calls.push({stage,path:req.url,data,authorization:req.headers.authorization,purpose:req.headers['x-purpose'],idempotency:req.headers['idempotency-key']});
    const value=session.get();
    let body;
    if(stage==='refresh')body={session:{...value,accessToken:'synthetic-refreshed-session-token'}};
    else if(stage==='verify')body={session:{actorId:value.actorId,tenantId:value.tenantId,roles:[...value.roles],
      purpose:value.purpose,authenticationState:'server_verified',stepUp:false,guardianVerified:false},requestId:'synthetic-verification'};
    else if(stage==='catalog')body=manifest;
    else if(stage==='offer')body={data:offer()};
    else if(stage==='record')body={data:{schemaVersion:'ltm.wechat.subscription-authorization.v1',offerId:'synthetic-offer',revision:1,state:'server_recorded',authorizationReferences:['synthetic-reference']}};
    else if(stage==='grant')body={data:{schemaVersion:'ltm.wechat.customer-service-grant.v1',corpId:'ww0123456789abcdef',
      extInfoUrl:'https://support.product.cn/chat',ticketId:'synthetic-ticket',expiresAt:new Date(Date.now()+60000).toISOString()}};
    else if(stage==='support')body={data:{batchId:'B80',recordId:'synthetic-ticket'}};
    else if(stage==='support-minimal')body={data:{ticketId:'synthetic-ticket',state:'queued'}};
    else if(stage==='consent'||stage==='logout')body={data:{value:{status:'active'}}};
    else if(stage==='rights-list')body={data:[]};
    else if(stage==='rights-submit')body={data:{value:{requestId:data.input.requestId,requestType:data.input.requestType,
      subjectReference:'subject_0123456789abcdef',requestedProcessingPurpose:'all',status:'propagation_pending',
      submittedAt:new Date().toISOString(),dueAt:new Date(Date.now()+60000).toISOString(),completedAt:null,
      parentRequestId:null,tasks:[],progress:{total:0,pending:0,succeeded:0,blocked:0,failed:0},
      review:{approvals:0,denials:0,requiredDistinctReviewers:2},explanationCode:'pending'}}};
    else {res.statusCode=404;body={error:{code:'SYNTHETIC_ROUTE_NOT_DECLARED'}};}
    if(gate?.stage===stage){gate.enter();await gate.wait;}
    if(failure===stage){res.statusCode=503;body={error:{code:'SYNTHETIC_UNCERTAIN_RESPONSE'}};}
    res.setHeader('content-type','application/json');res.end(JSON.stringify(body));
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  t.after(async()=>{gate?.release();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));});
  const origin=`http://127.0.0.1:${server.address().port}`;
  const wx={getExtConfigSync:()=>({apiBaseUrl:origin}),getAccountInfoSync:()=>({miniProgram:{envVersion:'develop'}}),
    getRandomValues(input){
      // Preserve the old test port until its remaining callers are migrated.
      if(ArrayBuffer.isView(input))return webcrypto.getRandomValues(input);
      native.entropy.push(input);
      if(!options.deferEntropy)queueMicrotask(()=>input.success({randomValues:webcrypto.getRandomValues(new Uint8Array(input.length)).buffer}));
    },removeStorageSync(){},navigateTo(){},navigateBack(){},switchTab(){},
    requestSubscribeMessage:input=>native.subscribe.push(input),openCustomerServiceChat:input=>native.chat.push(input),
    showModal:input=>native.modal.push(input),request(input){
      fetch(input.url,{method:input.method,headers:input.header,...(input.data===undefined?{}:{body:JSON.stringify(input.data)})})
        .then(async response=>input.success({statusCode:response.status,data:await response.json()}),error=>input.fail({errMsg:String(error)}));
    }};
  const root=new URL('../miniprogram/',import.meta.url);
  function load(path){
    const url=new URL(path,root);assert.ok(url.href.startsWith(root.href));
    if(cache.has(url.href))return cache.get(url.href).exports;
    const module={exports:{}};cache.set(url.href,module);
    runInNewContext(readFileSync(url,'utf8'),{module,exports:module.exports,Error,URL,Uint8Array,setTimeout,clearTimeout,
      getApp:()=>app,wx,Page:value=>{page=value;},require:name=>{
        assert.ok(name.startsWith('.'));return load(new URL(name+'.js',url).href);
      }},{filename:url.pathname});
    return module.exports;
  }
  session=load('services/session.js');
  const install=()=>session.set({accessToken:'synthetic-original-session-token',expiresAt:new Date(Date.now()+3600000).toISOString(),
    actorId:'self',tenantId:'tenant',roles:['consumer'],purpose:'age_transformation'});
  install();app.globalData.policy=manifest;
  return {session,app,calls,native,offer,load,fail:stage=>{failure=stage;},
    page(kind){assert.ok(['service','account','privacy'].includes(kind));load(`pages/${kind}/index.js`);
      page.setData=values=>Object.assign(page.data,values);page.onLoad?.(kind==='privacy'?{assetId:'source',participantId:'self'}:{});page.onShow?.();return page;},
    reinstall(clear=false){const value={...session.requireSession()};if(clear)session.clear();return session.set(value);},
    hold(stage){let enter,release;const ready=new Promise(resolve=>enter=resolve),wait=new Promise(resolve=>release=resolve);
      gate={stage,enter,wait,release};return{ready,release};},
    async settle(){await new Promise(resolve=>setImmediate(resolve));},
  };
}
