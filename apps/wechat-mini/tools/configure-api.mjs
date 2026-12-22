import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync, writeFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import{resolve,relative,isAbsolute,sep}from'node:path';
import{fileURLToPath}from'node:url';
import{parseArgs}from'node:util';
const DEFAULT_PROJECT=fileURLToPath(new URL('..',import.meta.url));
const PROJECT_CONFIG_MAX_BYTES = 1024 * 1024;
const EXT_CONFIG_MAX_BYTES = 16_384;
const FILE_IDENTITY_FIELDS = ["dev", "ino", "mode", "size", "mtimeNs", "ctimeNs"];
function origin(value){
 if(typeof value!=='string'||value!==value.trim()||value.length>1024)throw Error('API_ORIGIN_INVALID');
 let u;try{u=new URL(value);}catch{throw Error('API_ORIGIN_INVALID');}
 const h=u.hostname.toLowerCase();
 if(u.protocol!=='https:'||u.username||u.password||u.port||u.pathname!=='/'||u.search||u.hash||
  !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}$/.test(h)||/(?:^|\.)(?:localhost|local|test|invalid|example)$/.test(h))throw Error('API_ORIGIN_INVALID');
 return u.origin;
}
function readStableConfiguration(path, maxBytes, errorCode, allowMissing = false) {
 const sameFile = (left, right) => FILE_IDENTITY_FIELDS.every(field => left[field] === right[field]);
 try {
   const initial = lstatSync(path, { bigint: true, throwIfNoEntry: !allowMissing });
   if (initial === undefined) return null;
   if (!initial.isFile() || initial.size > BigInt(maxBytes) ||
       !Number.isInteger(constants.O_NOFOLLOW) || !Number.isInteger(constants.O_NONBLOCK)) {
     throw Error(errorCode);
   }
   const descriptor = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
   try {
     const before = fstatSync(descriptor, { bigint: true });
     if (!before.isFile() || !sameFile(initial, before)) throw Error(errorCode);
     const bytes = Buffer.alloc(Number(before.size) + 1);
     let offset = 0;
     while (offset < bytes.length) {
       const count = readSync(descriptor, bytes, offset, bytes.length - offset, offset);
       if (count === 0) break;
       offset += count;
     }
     const after = fstatSync(descriptor, { bigint: true });
     if (BigInt(offset) !== before.size || !sameFile(before, after) ||
         !sameFile(after, lstatSync(path, { bigint: true }))) throw Error(errorCode);
     return bytes.subarray(0, offset);
   } finally {
     closeSync(descriptor);
   }
 } catch {
   throw Error(errorCode);
 }
}

function projectConfig(project) {
 const root = realpathSync(project);
 const bytes = readStableConfiguration(resolve(root, "project.config.json"), PROJECT_CONFIG_MAX_BYTES,
   "RELEASE_API_CONFIGURATION_UNAVAILABLE");
 const config = JSON.parse(bytes);
 if(config.compileType!=='miniprogram'||!/^wx[a-f0-9]{16}$/.test(config.appid)||config.setting?.urlCheck!==true||config.__usePrivacyCheck__!==true)throw Error('PROJECT_CONFIGURATION_INVALID');
 const program=realpathSync(resolve(root,config.miniprogramRoot)),inside=relative(root,program);
 if(inside==='..'||inside.startsWith('..'+sep)||isAbsolute(inside))throw Error('MINIPROGRAM_ROOT_OUTSIDE_PROJECT');
 return { appId: config.appid, path: resolve(program, "ext.json") };
}

function readConfiguration({ path, appId }, expectedOrigin) {
 const bytes = readStableConfiguration(path, EXT_CONFIG_MAX_BYTES, "EXT_CONFIGURATION_UNSAFE", true);
 if (bytes === null) return null;
 let existing;
 try { existing = JSON.parse(bytes); } catch { throw Error("EXT_CONFIGURATION_INVALID"); }
 const api = existing?.ext?.apiBaseUrl;
 if (existing?.extEnable !== true || existing.extAppid !== appId ||
     (expectedOrigin !== undefined && expectedOrigin !== api)) {
   throw Error("EXT_CONFIGURATION_EXISTS");
 }
 const allowedOrigins = existing.ext?.apiAllowedOrigins;
 if (!isCanonicalOrigin(api) || !Array.isArray(allowedOrigins) ||
     allowedOrigins.length < 1 || allowedOrigins.length > 16 ||
     !allowedOrigins.includes(api) || !allowedOrigins.every(isCanonicalOrigin)) {
   throw Error("EXT_CONFIGURATION_ALLOWLIST_INVALID");
 }
 return { existing, sha256: createHash("sha256").update(bytes).digest("hex") };
}

function isCanonicalOrigin(value) {
 try { return origin(value) === value; } catch { return false; }
}

const RELEASE_CONFIGURATION_ERRORS = new Set([
 "PROJECT_CONFIGURATION_INVALID", "MINIPROGRAM_ROOT_OUTSIDE_PROJECT",
 "RELEASE_PROJECT_APP_ID_MISMATCH", "RELEASE_API_CONFIGURATION_REQUIRED",
 "EXT_CONFIGURATION_UNSAFE", "EXT_CONFIGURATION_INVALID", "EXT_CONFIGURATION_EXISTS",
 "EXT_CONFIGURATION_ALLOWLIST_INVALID", "RELEASE_API_CONFIGURATION_UNEXPECTED_FIELDS",
]);

export function readVerifiedApiConfiguration(project, expectedAppId) {
 try {
 const config = projectConfig(project);
 if (config.appId !== expectedAppId) throw Error("RELEASE_PROJECT_APP_ID_MISMATCH");
 const result = readConfiguration(config);
 if (!result) throw Error("RELEASE_API_CONFIGURATION_REQUIRED");
 if (Object.keys(result.existing).some(key => !["extEnable", "extAppid", "ext"].includes(key)) ||
     Object.keys(result.existing.ext).some(key => !["apiBaseUrl", "apiAllowedOrigins"].includes(key))) {
   throw Error("RELEASE_API_CONFIGURATION_UNEXPECTED_FIELDS");
 }
 return { apiOrigin: result.existing.ext.apiBaseUrl, sha256: result.sha256 };
 } catch (error) {
   if (error instanceof Error && RELEASE_CONFIGURATION_ERRORS.has(error.message)) throw error;
   throw new Error("RELEASE_API_CONFIGURATION_UNAVAILABLE");
 }
}

function disallowsReadinessCaching(header) {
  if (header === null) return false;
  // Consume each complete directive, including quoted arguments with escaped characters.
  const directive = /[ \t]*(?:,|([!#$%&'*+.^_\x60|~0-9A-Za-z-]+)(?:=([!#$%&'*+.^_\x60|~0-9A-Za-z-]+|"(?:[^"\\\r\n]|\\[^\r\n])*"))?[ \t]*(?:,|$))/y;
  let noStore = false;
  while (directive.lastIndex < header.length) {
    const match = directive.exec(header);
    if (!match) return false;
    const name = match[1]?.toLowerCase();
    if (name === "public") return false;
    if (name === "no-store") {
      if (match[2] !== undefined) return false;
      noStore = true;
    }
  }
  return noStore;
}

export async function probeApiReadiness(apiOrigin, fetcher = globalThis.fetch) {
 const endpoint = new URL("/health/ready", origin(apiOrigin));
 const requestId = `miniapp-ready-${randomUUID()}`;
 const maxBytes = 16_384;
 let body;
 try {
   const response = await fetcher(endpoint, {
     method: "GET",
     headers: { accept: "application/json", "cache-control": "no-cache", "x-request-id": requestId },
     cache: "no-store",
     redirect: "error",
     signal: AbortSignal.timeout(5_000),
   });
   body = response.body?.getReader();
   if (response.status !== 200 || !body ||
       response.headers.get("x-request-id") !== requestId ||
       !disallowsReadinessCaching(response.headers.get("cache-control")) ||
       !/^application\/json(?:\s*;|$)/i.test(response.headers.get("content-type") ?? "")) {
     throw Error("API_NOT_READY");
   }
   const chunks = [];
   let bytes = 0;
   for (let result = await body.read(); !result.done; result = await body.read()) {
     bytes += result.value.byteLength;
     if (bytes > maxBytes) throw Error("API_NOT_READY");
     chunks.push(result.value);
   }
   const responseBytes = Buffer.concat(chunks, bytes);
   const readiness = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(responseBytes));
   if (readiness?.ready !== true || readiness.requestId !== requestId) throw Error("API_NOT_READY");
   return Object.freeze({
     apiOrigin: endpoint.origin,
     httpStatus: response.status,
     checkedAt: new Date().toISOString(),
     requestId,
     responseSha256: createHash("sha256").update(responseBytes).digest("hex"),
   });
 } catch {
   throw Error("EXPERIENCE_API_NOT_READY");
 } finally {
   if (body) void body.cancel().catch(() => {});
 }
}

export function configureApi({project=DEFAULT_PROJECT,apiBaseUrl}={}){
 const api = origin(apiBaseUrl);
 const config = projectConfig(project);
 const { path, appId } = config;
 const created = readConfiguration(config, api) === null;
 if (created) {
   const payload = { extEnable: true, extAppid: appId, ext: { apiBaseUrl: api, apiAllowedOrigins: [api] } };
   writeFileSync(path, JSON.stringify(payload, null, 2) + "\n", { flag: "wx", mode: 0o600 });
 }
 return{path,created,apiBaseUrl:api,domainEnrollment:'NOT_VERIFIED',nativeLogin:'NOT_RUN'};
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const{values}=parseArgs({options:{project:{type:'string'},'api-base-url':{type:'string'}}});
 console.log(JSON.stringify(configureApi({project:values.project,apiBaseUrl:values['api-base-url']})));
}
