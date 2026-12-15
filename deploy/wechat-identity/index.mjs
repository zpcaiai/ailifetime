import {WechatIdentityAuthority} from '../../services/api/src/wechat-identity.ts';
import {canonicalPostgresEndpointHost} from '../../services/api/src/staging-postgres-endpoint.ts';
let authority;
let xhsAuthority;
const sharedRoutes = new Set(['/health/live', '/health/ready', '/.well-known/jwks.json']);
function identityEnvironment(environment){
 if(environment.VERCEL_ENV!=='preview')return environment;
 if(environment.LTM_VERCEL_PREVIEW_PROFILE!=='staging')throw new Error('STAGING_IDENTITY_CONFIGURATION_INVALID');
 const connection=environment.LTM_MINIAPP_PREVIEW_DATABASE_URL;
 if(typeof connection!=='string'||!connection||connection!==connection.trim())throw new Error('STAGING_IDENTITY_CONFIGURATION_INVALID');
 const database=new URL(connection),name=decodeURIComponent(database.pathname.slice(1));
 if(!['postgres:','postgresql:'].includes(database.protocol)||!database.hostname||!database.username||!database.password||
    !name||name.includes('\u0000')||database.hash||database.searchParams.getAll('sslmode').join(',')!=='verify-full'||
    [...database.searchParams].some(([key,value])=>key!=='sslmode'&&!(key==='channel_binding'&&value==='require'))){
  throw new Error('STAGING_IDENTITY_CONFIGURATION_INVALID');
 }
 if(environment.DATABASE_URL){
  const production=new URL(environment.DATABASE_URL);
  if(canonicalPostgresEndpointHost(production.hostname)===canonicalPostgresEndpointHost(database.hostname)&&
     (production.port||'5432')===(database.port||'5432')&&
     decodeURIComponent(production.pathname.slice(1))===name)throw new Error('STAGING_IDENTITY_CONFIGURATION_INVALID');
 }
 // Keep credential reads attached to the host's rotating source. Only the
 // approved database and environment are fixed on this authority instance.
 return Object.create(environment,{APP_ENV:{value:'staging'},DATABASE_URL:{value:connection}});
}
export default async function handler(request,response){
 try{
  const environment=identityEnvironment(process.env);
  const path=new URL(request.url??'/','https://identity.invalid').pathname;
  const xhsOnly = Boolean(process.env.LTM_XHS_APP_ID && !process.env.LTM_WECHAT_APP_ID);
  if(path==='/v1/mini-program/sessions' || (xhsOnly && sharedRoutes.has(path))){
   xhsAuthority??=new WechatIdentityAuthority(environment,undefined,'xhs');
   await xhsAuthority.handle(request,response);
  }else{
   authority??=new WechatIdentityAuthority(environment);
   // The authority invokes this only after authenticating the ready request.
   // Keep peer construction lazy so public routes and rejected requests do not
   // initialize an unrelated provider or touch its database.
   const peerReadiness=environment.LTM_XHS_APP_ID?async()=>{
    xhsAuthority??=new WechatIdentityAuthority(environment,undefined,'xhs');
    await xhsAuthority.ready();
   }:undefined;
   await authority.handle(request,response,peerReadiness);
  }
 }
 catch{response.statusCode=503;response.setHeader('content-type','application/json; charset=utf-8');response.setHeader('cache-control','private, no-store');response.end(JSON.stringify({error:{code:'IDENTITY_NOT_CONFIGURED'}}));}
}
