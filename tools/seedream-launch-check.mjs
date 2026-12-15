import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const previewProfiles = ['miniapp-staging-api', 'miniapp-staging-identity'];
const variableNamePattern = /^[A-Z][A-Z0-9_]{0,127}$/;
const previewFields = ['key', 'targets', 'git_branch', 'custom_environment_ids'];
const deploymentTargets = ['development', 'preview', 'production'];
const maxInventoryBytes = 256 * 1024;

async function readInventoryJson(path) {
 if (!Number.isInteger(constants.O_NONBLOCK)) throw Error('Inventory input unavailable');
 const file = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
 try {
  const before = await file.stat({ bigint: true });
  if (!before.isFile() || before.size > BigInt(maxInventoryBytes)) throw Error('Invalid inventory file');
  const bytes = Buffer.alloc(Number(before.size) + 1);
  let offset = 0;
  while (offset < bytes.length) {
   const { bytesRead } = await file.read(bytes, offset, bytes.length - offset, offset);
   if (!bytesRead) break;
   offset += bytesRead;
  }
  const after = await file.stat({ bigint: true });
  if (BigInt(offset) !== before.size || before.size !== after.size ||
      before.mtimeNs !== after.mtimeNs || before.ctimeNs !== after.ctimeNs) {
   throw Error('Inventory file changed during read');
  }
  return JSON.parse(bytes.subarray(0, offset).toString('utf8'));
 } finally {
  await file.close();
 }
}

function isBranchName(value) {
 return typeof value === 'string' && value.length > 0 && value.length <= 255 &&
  value !== '@' && !value.startsWith('-') && !value.endsWith('.') &&
  !/[\u0000-\u0020\u007f~^:?*\[\\]/.test(value) && !value.includes('..') && !value.includes('@{') &&
  value.split('/').every(part => part.length > 0 && !part.startsWith('.') && !part.endsWith('.lock'));
}

/** Accept the projected metadata fields only. Values and raw provider responses
 * have no place in this inventory. Custom environment rows are a separate scope. */
function namesForPreviewBranch(rows, branch) {
 if (!isBranchName(branch) || !Array.isArray(rows) || rows.length > 512) {
  throw Error('Invalid Preview inventory');
 }
 const names = new Set();
 for (const row of rows) {
  if (row === null || typeof row !== 'object' || Array.isArray(row) ||
      Object.keys(row).length !== previewFields.length || !previewFields.every(field => Object.hasOwn(row, field)) ||
      typeof row.key !== 'string' || !variableNamePattern.test(row.key) ||
      !Array.isArray(row.targets) || row.targets.length > deploymentTargets.length ||
      !row.targets.every(target => deploymentTargets.includes(target)) ||
      (row.git_branch !== null && !isBranchName(row.git_branch)) ||
      !Array.isArray(row.custom_environment_ids) || row.custom_environment_ids.length > 128 ||
      !row.custom_environment_ids.every(id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id))) {
   throw Error('Invalid Preview inventory row');
  }
  if (row.targets.includes('preview') && row.custom_environment_ids.length === 0 &&
      (row.git_branch === null || row.git_branch === branch)) {
   names.add(row.key);
  }
 }
 return [...names];
}

const groups = {
 runtime:[['DATABASE_URL'],['LTM_AUTH_MODE'],['LTM_OIDC_ISSUER'],['LTM_OIDC_AUDIENCE'],['LTM_OIDC_JWKS_URL'],['LTM_EVIDENCE_TRUST_KEYS_JSON'],['LTM_METRICS_TOKEN_SHA256']],
 consent:[['LTM_CONSENT_POLICY_CATALOG_JSON','LTM_CONSENT_POLICY_CATALOG_FILE'],['LTM_CONSENT_POLICY_TRUST_KEYS_JSON'],['LTM_CONSENT_POLICY_JURISDICTION'],['LTM_CONSENT_POLICY_LOCALE']],
 brokers:[['LTM_WECHAT_IDENTITY_BROKER_URL'],['LTM_WECHAT_IDENTITY_TOKEN','LTM_WECHAT_IDENTITY_TOKEN_FILE'],['LTM_WECHAT_PLATFORM_BROKER_URL'],['LTM_WECHAT_PLATFORM_BROKER_TOKEN','LTM_WECHAT_PLATFORM_BROKER_TOKEN_FILE'],['LTM_WECHAT_CUSTOMER_SERVICE_ALLOWED_ORIGINS'],['LTM_UPLOAD_BROKER_URL'],['LTM_UPLOAD_BROKER_TOKEN','LTM_UPLOAD_BROKER_TOKEN_FILE']],
 storage:[['LTM_PHOTO_S3_ENDPOINT'],['LTM_PHOTO_S3_REGION'],['LTM_PHOTO_S3_BUCKET'],['LTM_PHOTO_S3_ACCESS_KEY_ID'],['LTM_PHOTO_S3_SECRET_ACCESS_KEY'],['CRON_SECRET']],
 generation:[['LTM_SEEDREAM_ENABLED'],['ARK_API_KEY','LTM_SEEDREAM_API_KEY_FILE']],
 quality:[['LTM_PHOTO_SCORER_URL'],['LTM_PHOTO_SCORER_TOKEN','LTM_PHOTO_SCORER_TOKEN_FILE'],['LTM_PHOTO_SCORER_POLICIES_JSON','LTM_PHOTO_SCORER_POLICY_FILE'],['LTM_PHOTO_SCORER_CHANNEL']],
};

/** Presence is an inventory, never proof of live credentials or service readiness.
 * No value, caller-provided name, request body or secret is returned. */
export function inspectSeedreamLaunch({environment,names,profile='production'}={}) {
 if(profile!=='production'&&!previewProfiles.includes(profile))throw Error('Invalid launch inventory profile');
 const identity=profile==='miniapp-staging-identity',staging=profile!=='production';
 if(staging&&environment!==undefined)throw Error('Staging inventory accepts variable names only');
 if((environment===undefined)===(names===undefined))throw Error('Provide environment or variable names');
 if(names!==undefined&&(!Array.isArray(names)||names.length>512||names.some(n=>typeof n!=='string'||!variableNamePattern.test(n))))throw Error('Invalid variable name inventory');
 const has=name=>names!==undefined?names.includes(name):typeof environment[name]==='string'&&environment[name].trim().length>0;
 const selected=identity?{
  deployment:[['LTM_VERCEL_PREVIEW_PROFILE'],['LTM_MINIAPP_PREVIEW_DATABASE_URL']],
  identity:[['LTM_IDENTITY_ISSUER'],['LTM_IDENTITY_AUDIENCE'],['LTM_IDENTITY_SIGNING_JWK'],['LTM_IDENTITY_ENCRYPTION_KEY'],['LTM_IDENTITY_WORKLOAD_TOKEN_SHA256']],
  wechat:[['LTM_WECHAT_APP_ID'],['LTM_WECHAT_APP_SECRET'],['LTM_IDENTITY_CONSENT_VERSION']],
  xhs:[['LTM_XHS_APP_ID'],['LTM_XHS_RMP_ACCESS_TOKEN'],['LTM_XHS_IDENTITY_CONSENT_VERSION']],
 }:staging?{
  deployment:[['LTM_VERCEL_PREVIEW_PROFILE']],...groups,
  runtime:groups.runtime.map(alternatives=>alternatives[0]==='DATABASE_URL'?['LTM_MINIAPP_PREVIEW_DATABASE_URL']:alternatives),
  storage:['ENDPOINT','REGION','BUCKET','ACCESS_KEY_ID','SECRET_ACCESS_KEY'].map(suffix=>['LTM_MINIAPP_PREVIEW_PHOTO_S3_'+suffix]),
 }:groups;
 const missing=[],conflicts=[];
 for(const [group,requirements] of Object.entries(selected))for(const alternatives of requirements){
  const present=alternatives.filter(has);
  if(!present.length)missing.push({group,oneOf:[...alternatives]});
  if(present.length>1)conflicts.push({group,oneOf:[...alternatives]});
 }
 const invalid=[];
 if(environment!==undefined){
  if(has('LTM_AUTH_MODE')&&environment.LTM_AUTH_MODE!=='oidc')invalid.push('LTM_AUTH_MODE');
  if(has('LTM_SEEDREAM_ENABLED')&&environment.LTM_SEEDREAM_ENABLED!=='true')invalid.push('LTM_SEEDREAM_ENABLED');
  if(has('CRON_SECRET')&&environment.CRON_SECRET.length<32)invalid.push('CRON_SECRET');
  if(has('DATABASE_URL')){try{const u=new URL(environment.DATABASE_URL);if(!['postgres:','postgresql:'].includes(u.protocol)||u.searchParams.get('sslmode')!=='verify-full'||!u.username||!u.hostname||u.pathname.length<2||u.hash)invalid.push('DATABASE_URL');}catch{invalid.push('DATABASE_URL');}}
  for(const name of ['LTM_OIDC_JWKS_URL','LTM_WECHAT_IDENTITY_BROKER_URL','LTM_WECHAT_PLATFORM_BROKER_URL','LTM_UPLOAD_BROKER_URL','LTM_PHOTO_S3_ENDPOINT','LTM_PHOTO_SCORER_URL']){
   if(!has(name))continue;
   try{const u=new URL(environment[name]);if(u.protocol!=='https:'||u.username||u.password||u.hash||u.search)invalid.push(name);}catch{invalid.push(name);}
  }
 }
 const blocked=missing.length+conflicts.length+invalid.length>0;
 const report={status:blocked?'BLOCKED_INCOMPLETE':names!==undefined?'NAMES_PRESENT_RUNTIME_UNVERIFIED':'STATIC_CONFIGURATION_PRESENT_RUNTIME_UNVERIFIED',mode:names!==undefined?'names-only':'environment',missing,conflicts,invalid,
  runtimeVerification:'NOT_RUN',realGeneration:'NOT_RUN',publishable:false,
  remainingVerification:['restricted SQL role and migrations','signed consent/catalog and trusted evidence','approved live brokers and owner-authorized original','private unversioned object store and deletion schedule','calibrated scorer and B15/B17 publication','Ark model access and bounded real one-image response/readback','provider controller dispatch and WeChat device/domain acceptance']};
 if(identity){
  const requiredNameCount=Object.values(selected).reduce((count,requirements)=>count+requirements.length,0);
  Object.assign(report,{profile,deploymentRole:'identity-authority',requiredNameCount,
   presentRequiredNameCount:requiredNameCount-missing.length,identityVerification:'NOT_RUN',
   isolationVerification:'NOT_RUN',deploymentVerification:'NOT_RUN',startupInventory:{missing,conflicts},
   remainingVerification:['effective Vercel Preview staging profile and isolated database',
    'restricted SQL role, migrations and FORCE RLS for each approved AppID',
    'approved issuer, audience, signing/encryption key references and workload-token digest',
    'public JWKS and authenticated broker readiness; API issuer/audience/workload binding',
    'approved platform credentials and fresh native login codes for both WeChat and Xiaohongshu',
    'official device consent, login, refresh and revocation journeys']});
 }else if(staging){
  const generation=entry=>['generation','quality'].includes(entry.group);
  Object.assign(report,{profile,isolationVerification:'NOT_RUN',deploymentVerification:'NOT_RUN',
   startupInventory:{missing:missing.filter(entry=>!generation(entry)),conflicts:conflicts.filter(entry=>!generation(entry))},
   generationInventory:{missing:missing.filter(generation),conflicts:conflicts.filter(generation)}});
  report.remainingVerification.push('Vercel effective deployment VERCEL_ENV=preview and LTM_VERCEL_PREVIEW_PROFILE=staging',
   'independent Preview database, restricted role and private unversioned bucket credentials',
   'Preview cleanup/retention approval and execution; Preview packaging does not install production cron',
   'registered platform HTTPS readiness200 with ready:true; identity service AppIDs and approved secret references');
 }
 return report;
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 try{
  const args=process.argv.slice(2);let input;
  if(args.length===0)input={environment:process.env};
  else if(args.length===2&&args[0]==='--names-json'){
   input={names:await readInventoryJson(args[1])};
  }else if(args.length===4&&args[0]==='--profile'&&args[2]==='--names-json'){
   input={profile:args[1],names:await readInventoryJson(args[3])};
  }else if(args.length===6&&args[0]==='--profile'&&previewProfiles.includes(args[1])&&args[2]==='--preview-inventory'&&args[4]==='--git-branch'){
   input={profile:args[1],names:namesForPreviewBranch(await readInventoryJson(args[3]),args[5])};
  }else throw Error('Invalid arguments');
  const report=inspectSeedreamLaunch(input);console.log(JSON.stringify(report,null,2));if(report.status==='BLOCKED_INCOMPLETE')process.exitCode=1;
 }catch{console.error('Launch inventory invalid. Use no arguments, --names-json PATH, or --profile miniapp-staging-api|miniapp-staging-identity with --names-json PATH or --preview-inventory PATH --git-branch BRANCH.');process.exitCode=2;}
}
