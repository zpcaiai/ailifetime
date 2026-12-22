import assert from 'node:assert/strict';
import test from 'node:test';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {mkdtempSync,writeFileSync,readFileSync,rmSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
function load(file,env){const module={exports:{}};runInNewContext(readFileSync(new URL('../miniprogram/services/'+file,import.meta.url),'utf8'),{module,ArrayBuffer,Uint8Array,setTimeout,clearTimeout,...env});return module.exports;}
test('actual HTTP/file upload accepts native-realm bytes and cancels after final chunk without completion',async()=>{
 const dir=mkdtempSync(join(tmpdir(),'ltm-upload-lifecycle-'));const path=join(dir,'image.jpg'),bytes=Buffer.from([1,2,3,4]);writeFileSync(path,bytes);
 let signal={cancelled:false},cancelAfterChunk=false,spoof=false;const calls=[],received=[];
 const server=createServer(async(req,res)=>{calls.push(req.url);const chunks=[];for await(const b of req)chunks.push(b);if(req.url.endsWith('/chunks'))received.push({bytes:Buffer.concat(chunks),range:req.headers['content-range'],digest:req.headers['x-chunk-sha256']});res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url==='/v1/uploads'?{uploadId:'upload',nextOffset:0, chunkBytes: 5 * 1024 * 1024}:req.url.endsWith('/chunks')?{nextOffset:bytes.length}:req.url.endsWith('/complete')?{uploadId:'upload',assetId:'asset',state:'available'}:{state:'cancelled'}));});server.listen(0,'127.0.0.1');await once(server,'listening');
 const api={idempotencyKey:prefix=>prefix,async requestForPurpose(route,purpose,options){assert.equal(purpose,'age_transformation');const response=await fetch('http://127.0.0.1:'+server.address().port+route,{method:'POST',headers:options.headers,body:route.endsWith('/chunks')?Buffer.from(options.data):JSON.stringify(options.data)});const data=await response.json();if(cancelAfterChunk&&route.endsWith('/chunks'))signal.cancelled=true;return data;}};
 api.boundRequestForPurpose=purpose=>(route,options)=>api.requestForPurpose(route,purpose,options);
 const sha=load('sha256.js',{});const wx={getImageInfo:({success})=>success({type:'jpeg',width:512,height:512}),getFileSystemManager:()=>({stat:({path,success})=>success({stats:statSync(path)}),readFile({filePath,position,length,success}){const part=readFileSync(filePath).subarray(position,position+length);success({data:spoof?{byteLength:length,[Symbol.toStringTag]:'ArrayBuffer'}:runInNewContext('Uint8Array.from(bytes).buffer',{bytes:[...part]})});}})};
 const upload=load('upload.js',{wx,require:n=>n==='./api'?api:sha});
 try{
  const file=await upload.preflight(path);assert.equal(file.digest,createHash('sha256').update(bytes).digest('hex'));
  signal.cancelled=true;await assert.rejects(upload.resumableUpload(file,()=>{},signal),/UPLOAD_CANCELLED/);assert.equal(calls.length,0);
  signal={cancelled:false};cancelAfterChunk=true;await assert.rejects(upload.resumableUpload(file,()=>{},signal),/UPLOAD_CANCELLED/);assert.deepEqual(calls,['/v1/uploads','/v1/uploads/upload/chunks','/v1/uploads/upload/cancel']);assert.deepEqual(received[0],{bytes,range:'bytes 0-3/4',digest:file.digest});
  calls.length=0;signal={cancelled:false};cancelAfterChunk=false;assert.equal((await upload.resumableUpload(file,()=>{},signal)).assetId,'asset');assert.ok(calls.includes('/v1/uploads/upload/complete'));
  spoof=true;await assert.rejects(upload.preflight(path),/MEDIA_READ_LENGTH_MISMATCH/);
 }finally{await new Promise(r=>server.close(r));rmSync(dir,{recursive:true,force:true});}
});

test('compression preserves portrait and landscape proportions without enlarging a small source',async()=>{
 for(const [width,height,expected]of [[4000,3000,[2048,1536]],[3000,4000,[1536,2048]],[8192,2048,[2048,512]],[640,800,[640,800]]]){
  let compressed;
  const wx={getImageInfo:input=>input.success({width,height,type:'jpeg'}),compressImage:input=>{compressed=input;input.success({tempFilePath:'/private/compressed.jpg'});}};
  const upload=load('upload.js',{wx,require:()=>({})});
  assert.equal(await upload.sanitize('/original.jpg'),'/private/compressed.jpg');
  assert.deepEqual([compressed.compressedWidth,compressed.compressedHeight],expected);
 }
});

test('invalid source dimensions fail before native compression',async()=>{
 for(const width of [0,-1,1.5,Infinity,NaN,65536]){
  let compressed=0;
  const upload=load('upload.js',{require:()=>({}),wx:{getImageInfo:input=>input.success({width,height:1024}),compressImage:input=>{compressed++;input.success({tempFilePath:'/bad'});}}});
  await assert.rejects(upload.sanitize('/source.jpg'),/MEDIA_DIMENSIONS_INVALID/);assert.equal(compressed,0);
 }
});

test('photos above4MiB are rejected before preflight reads or upload-session creation',async()=>{
 const directory=mkdtempSync(join(tmpdir(),'upload-size-boundary-')),path=join(directory,'too-large.jpg');
 writeFileSync(path,Buffer.alloc(4*1024*1024+1));let reads=0,requests=0;
 const wx={getImageInfo:input=>input.success({type:'jpeg',width:2048,height:2048}),getFileSystemManager:()=>({stat:input=>input.success({stats:statSync(input.path)}),readFile:input=>{reads++;const b=readFileSync(path).subarray(input.position,input.position+input.length);input.success({data:Uint8Array.from(b).buffer});}})};
 const sha=load('sha256.js',{}),api={idempotencyKey:p=>p,boundRequestForPurpose:()=>async()=>{requests++;return{uploadId:'upload',nextOffset:4*1024*1024+1,assetId:'unexpected'};}};
 const upload=load('upload.js',{wx,require:n=>n==='./api'?api:sha});
 try{
  await assert.rejects(upload.preflight(path),/MEDIA_SIZE_INVALID/);assert.equal(reads,0);
  await assert.rejects(upload.resumableUpload({path,size:4*1024*1024+1,digest:'a'.repeat(64),digestAlgorithm:'sha256'},()=>{}),/MEDIA_SIZE_INVALID/);
  assert.equal(requests,0);
 }finally{rmSync(directory,{recursive:true,force:true});}
});

test('an exact4MiB synthetic JPEG passes file hashing and HTTP ingress in a single final multipart part',async()=>{
 const {createRequire}=await import('node:module');const jpeg=createRequire(new URL('../../../services/client-integration-broker/package.json',import.meta.url))('jpeg-js');
 const pixels=Buffer.alloc(512*512*4,127),encoded=jpeg.encode({data:pixels,width:512,height:512},80).data;
 const padding=[];let remaining=4*1024*1024-encoded.length;
 while(remaining){let size=Math.min(65537,remaining);if(remaining-size>0&&remaining-size<4)size-=4-(remaining-size);const segment=Buffer.alloc(size,32);segment[0]=255;segment[1]=254;segment.writeUInt16BE(size-2,2);padding.push(segment);remaining-=size;}
 const bytes=Buffer.concat([encoded.subarray(0,2),...padding,encoded.subarray(2)]);
 const decoded=jpeg.decode(bytes,{useTArray:true});assert.equal(decoded.width,512);assert.equal(decoded.height,512);
 const directory=mkdtempSync(join(tmpdir(),'upload-ingress-')),path=join(directory,'synthetic.jpg');writeFileSync(path,bytes);
 const sizes=[],digests=[],progress=[];let rejected=0;
 const server=createServer(async(req,res)=>{const chunks=[];let size=0;for await(const b of req){size+=b.length;chunks.push(b);}if(size>4500000){rejected++;res.writeHead(413);res.end();return;}
  if(req.url.endsWith('/chunks')){sizes.push(size);digests.push(createHash('sha256').update(Buffer.concat(chunks)).digest('hex'));assert.equal(req.headers['content-range'],`bytes 0-${bytes.length-1}/${bytes.length}`);}
  res.setHeader('content-type','application/json');res.end(JSON.stringify(req.url==='/v1/uploads'?{uploadId:'upload',nextOffset:0, chunkBytes: 5 * 1024 * 1024}:req.url.endsWith('/chunks')?{nextOffset:bytes.length}:{uploadId:'upload',assetId:'synthetic-asset',state:'available'}));});
 server.listen(0,'127.0.0.1');await once(server,'listening');
 const api={idempotencyKey:p=>p,boundRequestForPurpose:()=>async(route,options)=>{const response=await fetch('http://127.0.0.1:'+server.address().port+route,{method:'POST',headers:options.headers,body:route.endsWith('/chunks')?Buffer.from(options.data):JSON.stringify(options.data)});assert.equal(response.ok,true);return response.json();}};
 const wx={getImageInfo:input=>input.success({type:'jpeg',width:512,height:512}),getFileSystemManager:()=>({stat:input=>input.success({stats:statSync(input.path)}),readFile:input=>{const part=readFileSync(input.filePath).subarray(input.position,input.position+input.length);input.success({data:Uint8Array.from(part).buffer});}})};
 const sha=load('sha256.js',{}),upload=load('upload.js',{wx,require:n=>n==='./api'?api:sha});
 try{const file=await upload.preflight(path);const result=await upload.resumableUpload(file,value=>progress.push(value));
  assert.equal(result.assetId,'synthetic-asset');assert.deepEqual(sizes,[4*1024*1024]);assert.deepEqual(digests,[file.digest]);assert.deepEqual(progress,[100]);assert.equal(rejected,0);
 }finally{await new Promise(resolve=>server.close(resolve));rmSync(directory,{recursive:true,force:true});}
});

async function receiver(t) {
 const directory=mkdtempSync(join(tmpdir(),'upload-terminal-')),path=join(directory,'photo.jpg');
 const bytes=Buffer.from([255,216,255,217]);writeFileSync(path,bytes);
 const file={path,size:bytes.length,digest:createHash('sha256').update(bytes).digest('hex'),digestAlgorithm:'sha256'};
 const calls=[],signal={cancelled:false};let reads=0;
 const state={created:{uploadId:'upload-owned',nextOffset:0, chunkBytes: 5 * 1024 * 1024},completed:{uploadId:'upload-owned',assetId:'asset-owned',state:'available'},cancelOnComplete:false};
 const server=createServer(async(req,res)=>{
  const parts=[];for await(const part of req)parts.push(part);
  calls.push({route:req.url,bytes:Buffer.concat(parts)});
  const result=req.url==='/v1/uploads'?state.created:req.url.endsWith('/chunks')?{nextOffset:file.size}:req.url.endsWith('/complete')?state.completed:{state:'cancelled'};
  res.setHeader('content-type','application/json');res.end(JSON.stringify(result));
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 t.after(async()=>{await new Promise(resolve=>server.close(resolve));rmSync(directory,{recursive:true,force:true});});
 const api={idempotencyKey:p=>p,boundRequestForPurpose:purpose=>{assert.equal(purpose,'age_transformation');return async(route,options)=>{
  const response=await fetch('http://127.0.0.1:'+server.address().port+route,{method:'POST',headers:options.headers,body:route.endsWith('/chunks')?Buffer.from(options.data):JSON.stringify(options.data)});
  const result=await response.json();if(state.cancelOnComplete&&route.endsWith('/complete'))signal.cancelled=true;return result;
 };}};
 const wx={getFileSystemManager:()=>({readFile:input=>{reads++;const part=readFileSync(input.filePath).subarray(input.position,input.position+input.length);input.success({data:Uint8Array.from(part).buffer});}})};
 const sha=load('sha256.js',{}),upload=load('upload.js',{wx,require:n=>n==='./api'?api:sha});
 return{upload,file,calls,state,signal,get reads(){return reads;}};
}

for(const [label,chunkBytes]of [['missing',undefined],['null',null],['zero',0],['negative',-1],['fraction',1.5],
 ['string','5242880'],['boolean',false],['object',{}],['short-final-capacity',3],['unsafe',Number.MAX_SAFE_INTEGER+1]]){
 test('upload grant capacity rejects '+label+' before private file reads',async t=>{
  const f=await receiver(t);f.state.created.chunkBytes=chunkBytes;
  await assert.rejects(f.upload.resumableUpload(f.file,()=>{}),/UPLOAD_SESSION_INVALID/);
  assert.equal(f.reads,0);assert.deepEqual(f.calls.map(c=>c.route),['/v1/uploads']);
  assert.deepEqual(readFileSync(f.file.path),Buffer.from([255,216,255,217]));
 });
}
for(const chunkBytes of [4,5*1024*1024])test('upload accepts a valid final-part grant capacity '+chunkBytes,async t=>{
 const f=await receiver(t);f.state.created.chunkBytes=chunkBytes;const progress=[];
 assert.equal((await f.upload.resumableUpload(f.file,p=>progress.push(p))).assetId,'asset-owned');
 assert.equal(f.reads,1);assert.deepEqual(progress,[100]);
 assert.deepEqual(f.calls.map(c=>c.route),['/v1/uploads','/v1/uploads/upload-owned/chunks','/v1/uploads/upload-owned/complete']);
 f.calls.length=0;f.state.created.nextOffset=f.file.size;const reads=f.reads;
 assert.equal((await f.upload.resumableUpload(f.file,()=>{})).assetId,'asset-owned');
 assert.equal(f.reads,reads);assert.deepEqual(f.calls.map(c=>c.route),['/v1/uploads','/v1/uploads/upload-owned/complete']);
});

test('cached upload rejects invalid digest metadata before local reads or HTTP effects',async t=>{
 const f=await receiver(t);
 for(const delta of [{digest:''},{digest:'A'.repeat(64)},{digest:'a'.repeat(63)},{digest:42},{digestAlgorithm:'md5'},{digestAlgorithm:undefined}]){
  await assert.rejects(f.upload.resumableUpload({...f.file,...delta},()=>{}),/MEDIA_DIGEST_INVALID/);
 }
 assert.equal(f.reads,0);assert.equal(f.calls.length,0);
});

test('single-final-part upload refuses unsafe identifiers and partial resume offsets before reading',async t=>{
 const f=await receiver(t);
 for(const created of [null,{uploadId:'',nextOffset:0},{uploadId:'../other',nextOffset:0},{uploadId:'x'.repeat(257),nextOffset:0},{uploadId:'upload-owned',nextOffset:1}]){
  f.state.created=created;
  await assert.rejects(f.upload.resumableUpload(f.file,()=>{}),/UPLOAD_SESSION_INVALID/);
 }
 assert.equal(f.reads,0);assert.ok(f.calls.every(call=>call.route==='/v1/uploads'));
});

test('HTTP completion must bind an available asset to the exact created upload',async t=>{
 const f=await receiver(t);
 const valid=f.state.completed;
 for(const completed of [null,{assetId:'asset-owned'},{...valid,uploadId:'other-upload'},{...valid,state:'scanning'},{...valid,state:'quarantined'},{...valid,assetId:''},{...valid,assetId:'../../other'},{...valid,assetId:'x'.repeat(257)}]){
  f.state.completed=completed;
  await assert.rejects(f.upload.resumableUpload(f.file,()=>{}),/UPLOAD_COMPLETION_INVALID/);
 }
 f.state.completed=valid;
 assert.equal((await f.upload.resumableUpload(f.file,()=>{})).assetId,'asset-owned');
 assert.ok(f.calls.some(call=>call.route.endsWith('/complete')));
 const chunks=f.calls.filter(call=>call.route.endsWith('/chunks'));
 assert.ok(chunks.length>0);for(const chunk of chunks)assert.deepEqual(chunk.bytes,readFileSync(f.file.path));
 f.state.created.nextOffset=f.file.size;const before=f.reads;
 assert.equal((await f.upload.resumableUpload(f.file,()=>{})).assetId,'asset-owned');assert.equal(f.reads,before);
});

test('cancellation while completion is pending never returns the available asset',async t=>{
 const f=await receiver(t);f.state.cancelOnComplete=true;
 await assert.rejects(f.upload.resumableUpload(f.file,()=>{},f.signal),/UPLOAD_CANCELLED/);
 assert.deepEqual(f.calls.map(call=>call.route),['/v1/uploads','/v1/uploads/upload-owned/chunks','/v1/uploads/upload-owned/complete']);
});

test('sanitization checks current authorization before inspecting or compressing a photo',async()=>{
 let inspected=0,compressed=0;
 const wx={getImageInfo:input=>{inspected++;input.success({width:2048,height:1024});},compressImage:input=>{compressed++;input.success({tempFilePath:'/private/clean.jpg'});}};
 const upload=load('upload.js',{wx,require:()=>({})});
 await assert.rejects(upload.sanitize('/original.jpg',()=>false),/MEDIA_OPERATION_CANCELLED/);
 assert.equal(inspected,0);assert.equal(compressed,0);
});

test('authorization lost during source inspection cannot start native compression',async()=>{
 let release,compressed=0,current=true;
 const wx={getImageInfo:input=>{release=input.success;},compressImage:input=>{compressed++;input.success({tempFilePath:'/private/clean.jpg'});}};
 const upload=load('upload.js',{wx,require:()=>({})});
 const pending=upload.sanitize('/original.jpg',()=>current);
 assert.equal(typeof release,'function');current=false;release({width:2048,height:1024});
 await assert.rejects(pending,/MEDIA_OPERATION_CANCELLED/);assert.equal(compressed,0);
});
