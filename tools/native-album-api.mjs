import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs, promisify } from 'node:util';
import { crc32, deflate } from 'node:zlib';
import { DomainError } from '../packages/core/dist/index.js';
import { StaticTokenAuthenticator } from '../services/api/dist/auth.js';
import { createApiServer } from '../services/api/dist/server.js';
import { FileTimelineArtifactStore } from '../services/api/dist/timeline-artifacts.js';
import { timelineFixture } from '../services/api/test/timeline-fixtures.mjs';

const ASSET_BATCH_SIZE = 4;
const compressPixels = promisify(deflate);

async function syntheticPng(age, width = 512, height = 512) {
  if (!Number.isInteger(age) || age < 0 || age > 100 || width !== 512 || height !== 512) throw Error('NATIVE_IMAGE_SCOPE_INVALID');
  function chunk(type, data) {
    const body = Buffer.concat([Buffer.from(type), data]);
    const length = Buffer.alloc(4), checksum = Buffer.alloc(4);
    length.writeUInt32BE(data.length); checksum.writeUInt32BE(crc32(body));
    return Buffer.concat([length, body, checksum]);
  }
  const header = Buffer.alloc(13); header.writeUInt32BE(width); header.writeUInt32BE(height, 4); header[8] = 8; header[9] = 2;
  const stride = width * 3 + 1, pixels = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) for (let x = 0; x < width; x++) {
    const p = y * stride + 1 + x * 3; pixels[p] = age * 11 % 256; pixels[p + 1] = x % 256; pixels[p + 2] = y % 256;
  }
  const compressed = await compressPixels(pixels);
  return Buffer.concat([Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]), chunk('IHDR', header), chunk('IDAT', compressed), chunk('IEND', Buffer.alloc(0))]);
}

// An explicitly synthetic transport/permission test dataset. No model is called,
// and sandbox fixture quality records are not production or image-quality proof.
export async function createNativeAlbumService({
  directory, syntheticTestImages, lifetimeSeconds = 1800, identityClock = Date.now,
} = {}) {
  if (syntheticTestImages !== true) throw Error('EXPLICIT_SYNTHETIC_TEST_IMAGES_REQUIRED');
  if (typeof directory !== 'string' || !isAbsolute(directory)) throw Error('ABSOLUTE_OUTPUT_REQUIRED');
  if (!Number.isInteger(lifetimeSeconds) || lifetimeSeconds < 1 || lifetimeSeconds > 3600) throw Error('LIFETIME_MUST_BE_1_TO_3600_SECONDS');
  try { mkdirSync(directory, {mode:0o700}); } catch (error) { if (error.code === 'EEXIST') throw Error('OUTPUT_MUST_NOT_EXIST'); throw error; }
  let fixture, core, server, starting, closing;
  try {
    fixture = await timelineFixture(join(directory, 'runtime.sqlite'), {verifiedConsent:true});
    const store = new FileTimelineArtifactStore(join(directory, 'images'));
    const batch = [];
    const ages = Array.from({length:21}, (_, index) => index * 5);
    for (let index = 0; index < ages.length; index += ASSET_BATCH_SIZE) {
      const group = ages.slice(index, index + ASSET_BATCH_SIZE);
      const images = await Promise.all(group.map(age => syntheticPng(age)));
      const writes = await Promise.allSettled(group.map(async (age, position) =>
        store.put(`native-test-${age}`, images[position], 'image/png')));
      const failure = writes.find(write => write.status === 'rejected');
      if (failure) throw failure.reason;
      for (const [position, {value: asset}] of writes.entries()) {
        batch.push(await fixture.readyNode(asset, group[position]));
      }
    }
    const manifest = nodes => ({schemaVersion:'ltm.timeline-results.v1', sourceAssetId:'source', planVersion:'age-portrait-plan.v1', aiLabel:true, nodes});
    fixture.runtime.applyExternalBusinessEvent(fixture.service, fixture.callback('root', 'succeeded', manifest(batch)));
    await fixture.registry.execute(fixture.runtime, 'B14', {actor:fixture.actor, idempotencyKey:'single-root', input:{
      jobId:'single-root', sourceAssetId:'source', participantIds:['user'], targetAges:[37], currentAge:35,
      timelineProfile:'single-age-v1', seed:'native-album-test-only', promptPolicyVersion:'age-policy-v1', illustrativeLabel:true,
    }});
    const singleImage = await syntheticPng(37);
    const single = await fixture.readyNode(await store.put('native-test-single', singleImage, 'image/png'), 37);
    fixture.runtime.applyExternalBusinessEvent(fixture.service, fixture.callback('single-root', 'succeeded', manifest([single])));
    const expiresAtMs = identityClock() + lifetimeSeconds * 1000;
    const identity = {accessToken:randomBytes(32).toString('hex'), expiresAt:new Date(expiresAtMs).toISOString(),
      actorId:fixture.actor.actorId, tenantId:fixture.actor.tenantId, roles:['consumer'], purpose:'age_transformation'};
    const delegate = new StaticTokenAuthenticator([{tokenSha256:createHash('sha256').update(identity.accessToken).digest('hex'),
      actorId:identity.actorId, tenantId:identity.tenantId, roles:identity.roles, allowedPurposes:[identity.purpose]}]);
    const authenticator = { authenticate(request) {
      if (!(identityClock() < expiresAtMs)) throw new DomainError('AUTH_UNAUTHENTICATED', 'Test identity expired');
      return delegate.authenticate(request);
    }};
    writeFileSync(join(directory, 'identity.json'), JSON.stringify(identity, null, 2) + '\n', {flag:'wx',mode:0o600});
    writeFileSync(join(directory, 'manifest.json'), JSON.stringify({schemaVersion:'ltm.native-album-test.v1',fixtureKind:'synthetic-album-transport-only',
      single:{commandId:'single-root',count:1},batch:{commandId:'root',count:21},expiresAt:identity.expiresAt,
      nativeAcceptance:'NOT_RUN',modelQuality:'NOT_CERTIFIED',paidModelCalls:0}, null, 2) + '\n', {flag:'wx',mode:0o600});
    core = createApiServer({runtime:fixture.runtime, authenticator, capabilityRegistry:fixture.registry,
      timelineArtifacts:store, appEnvironment:'test',staticDirectory:null});
    const [dispatch] = core.listeners('request');
    core.removeListener('request', dispatch);
    server = core;
    server.on('request', (request,response) => {
      // This dedicated test listener is read-only and never exposes generation,
      // purchases, administration or the normal WeChat code-exchange endpoint.
      const path = request.url || '';
      if (request.headers.origin || request.headers.cookie) { response.writeHead(403); response.end(); return; }
      if (request.method !== 'GET' || !/^\/(?:native-album\/config|v1\/session|v1\/capabilities\/visible|v1\/timelines\/(?:root|single-root)(?:\/nodes\/(?:0|[1-9][0-9]?|100)\/image)?)$/.test(path)) {
        response.writeHead(404); response.end(); return;
      }
      if (path !== '/native-album/config') { dispatch(request, response); return; }
      try {
        const actor = authenticator.authenticate({authorization:request.headers.authorization,
          purpose:request.headers['x-purpose'],requestId:randomUUID()});
        response.writeHead(200, {'content-type':'application/json','cache-control':'no-store'});
        response.end(JSON.stringify({fixtureKind:'synthetic-album-transport-only',expiresAt:identity.expiresAt,
          commands:{single:'single-root',batch:'root'},actor:{actorId:actor.actorId,tenantId:actor.tenantId,roles:actor.roles,purpose:actor.purpose}}));
      } catch (error) {
        response.writeHead(error.code === 'AUTH_FORBIDDEN' ? 403 : 401, {'cache-control':'no-store'}); response.end();
      }
    });
    return {identity, directory,
      listen(port = 8189) {
        if (closing) return Promise.reject(Error('NATIVE_ALBUM_CLOSED'));
        if (!Number.isInteger(port) || port < 0 || port > 65535) return Promise.reject(Error('PORT_INVALID'));
        if (starting) return Promise.reject(Error('NATIVE_ALBUM_ALREADY_LISTENING'));
        starting = new Promise((resolve,reject) => { const fail = error => { starting = null; reject(error); }; server.once('error',fail);
          server.listen(port, '127.0.0.1', () => {server.removeListener('error',fail);resolve(server.address());}); });
        return starting;
      },
      close() {
        if (closing) return closing;
        closing = (async () => {
          try {
            if (starting) await starting;
            const stopped = server.listening
              ? new Promise((resolve,reject) => server.close(error => error ? reject(error) : resolve()))
              : Promise.resolve();
            server.closeAllConnections();
            await stopped;
          } finally { fixture.runtime.close(); }
        })();
        return closing;
      },
    };
  } catch (error) { if (server?.listening) server.close(); core?.closeAllConnections(); fixture?.runtime.close(); throw error; }
}

async function main() {
  const {values} = parseArgs({options:{output:{type:'string'},'synthetic-test-images':{type:'boolean'},port:{type:'string',default:'8189'},'lifetime-seconds':{type:'string',default:'1800'}}});
  const service = await createNativeAlbumService({directory:values.output,syntheticTestImages:values['synthetic-test-images'],lifetimeSeconds:Number(values['lifetime-seconds'])});
  const address = await service.listen(Number(values.port));
  console.log(JSON.stringify({event:'native-album-test-listening',pid:process.pid,host:'127.0.0.1',port:address.port,
    expiresAt:service.identity.expiresAt,identityFile:join(service.directory,'identity.json'),nativeAcceptance:'NOT_RUN',modelQuality:'NOT_CERTIFIED'}));
  let closing = false;
  const close = async () => {if (closing) return; closing = true; await service.close();};
  process.once('SIGINT',close); process.once('SIGTERM',close);
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main().catch(error => {console.error(error instanceof Error ? error.message : 'NATIVE_ALBUM_START_FAILED');process.exitCode=1;});
