import { parseDocument, stringify } from 'yaml';

const invalid=()=>new Error('Vercel dependency lock is incomplete or unsupported');
const record=value=>value!==null&&typeof value==='object'&&!Array.isArray(value);
const namePattern=/^(?:@[a-z0-9._-]+\/)?[a-z0-9._-]+$/i;
const versionPattern=/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\([^()]+\))*$/;
const equalKeys=(actual,expected)=>JSON.stringify(Object.keys(actual).sort())===JSON.stringify([...expected].sort());

function readLock(text){
 if(typeof text!=='string'||Buffer.byteLength(text)>2*1024*1024)throw invalid();
 const document=parseDocument(text,{uniqueKeys:true});
 if(document.errors.length||document.warnings.length)throw invalid();
 const lock=document.toJS({maxAliasCount:0});
 if(!record(lock)||lock.lockfileVersion!=='9.0'||
    !equalKeys(lock,['lockfileVersion','settings','importers','packages','snapshots'])||
    !record(lock.settings)||!record(lock.importers)||!record(lock.packages)||!record(lock.snapshots)||
    Object.keys(lock.packages).length>8192||Object.keys(lock.snapshots).length>8192)throw invalid();
 return lock;
}

function project(lock,dependencies,importer){
 if(!record(dependencies)||Object.keys(dependencies).length<1||Object.keys(dependencies).length>32)throw invalid();
 const source=lock.importers[importer]?.dependencies;
 if(!record(source))throw invalid();
 const direct={},packages={},snapshots={},pending=[];
 for(const name of Object.keys(dependencies).sort()){
  const version=dependencies[name],binding=source[name];
  if(!namePattern.test(name)||typeof version!=='string'||!/^\d+\.\d+\.\d+$/.test(version)||
     !record(binding)||binding.specifier!==version||binding.version!==version)throw invalid();
  direct[name]={specifier:version,version};pending.push([name,version]);
 }
 while(pending.length){
  const [name,version]=pending.pop();
  if(!namePattern.test(name)||typeof version!=='string'||!versionPattern.test(version))throw invalid();
  const key=name+'@'+version;
  if(Object.hasOwn(snapshots,key))continue;
  const snapshot=lock.snapshots[key],packageKey=name+'@'+version.split('(')[0],metadata=lock.packages[packageKey];
  if(!record(snapshot)||!record(metadata)||!record(metadata.resolution)||
     !equalKeys(metadata.resolution,['integrity'])||typeof metadata.resolution.integrity!=='string'||
     !/^sha512-[A-Za-z0-9+/]+={0,2}$/.test(metadata.resolution.integrity))throw invalid();
  snapshots[key]=snapshot;packages[packageKey]=metadata;
  for(const field of ['dependencies','optionalDependencies']){
   if(snapshot[field]===undefined)continue;
   if(!record(snapshot[field]))throw invalid();
   for(const entry of Object.entries(snapshot[field]))pending.push(entry);
  }
 }
 const sorted=values=>Object.fromEntries(Object.entries(values).sort(([a],[b])=>a.localeCompare(b,'en')));
 return {lockfileVersion:lock.lockfileVersion,settings:lock.settings,importers:{'.':{dependencies:direct}},
  packages:sorted(packages),snapshots:sorted(snapshots)};
}

/** Project the reviewed workspace lock, without resolving versions or fetching packages. */
export function projectVercelDependencyLock(text,dependencies){
 try{return stringify(project(readLock(text),dependencies,'services/api'),{lineWidth:0});}
 catch{throw invalid();}
}

/** Reject extra importers/packages and require the complete exact runtime closure. */
export function validateVercelDependencyLock(text,dependencies){
 try{
  const lock=readLock(text),expected=project(lock,dependencies,'.');
  if(!equalKeys(lock.importers,['.'])||!equalKeys(lock.importers['.'],['dependencies'])||
     !equalKeys(lock.importers['.'].dependencies,Object.keys(dependencies))||
     !equalKeys(lock.packages,Object.keys(expected.packages))||!equalKeys(lock.snapshots,Object.keys(expected.snapshots)))throw invalid();
 }catch{throw invalid();}
}
