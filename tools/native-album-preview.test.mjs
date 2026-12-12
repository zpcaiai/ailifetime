import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync,readFileSync,rmSync,writeFileSync,statSync,utimesSync,symlinkSync,unlinkSync,cpSync,existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { prepareNativeAlbumPreview,verifyNativeAlbumPreviewConfiguration } from './native-album-preview.mjs';
import { validateMiniProgram } from '../apps/wechat-mini/tools/validate-miniprogram.mjs';

test('isolated preview adds only a development entry, keeps source and security gates intact',()=>{
  const directory=mkdtempSync(join(tmpdir(),'ltm-native-preview-'));
  const sourceRoot=fileURLToPath(new URL('../apps/wechat-mini',import.meta.url));
  const original=readFileSync(join(sourceRoot,'miniprogram/app.json'));
  try {
    const output=join(directory,'preview');
    const manifest=prepareNativeAlbumPreview({sourceRoot,output,apiBaseUrl:'http://127.0.0.1:8189',allowLoopbackDevtools:true});
    assert.equal(manifest.nativeAcceptance,'NOT_RUN');assert.equal(manifest.apiOriginKind,'DEVTOOLS_LOOPBACK_ONLY');
    assert.deepEqual(readFileSync(join(sourceRoot,'miniprogram/app.json')),original);
    const app=JSON.parse(readFileSync(join(output,'miniprogram/app.json')));
    assert.equal(app.pages[0],'pages/native-album-test/index');
    assert.equal(app.pages.length,JSON.parse(original).pages.length+1);
    const project=JSON.parse(readFileSync(join(output,'project.config.json')));
    assert.equal(project.setting.urlCheck,true);assert.equal(project.__usePrivacyCheck__,true);
    assert.doesNotThrow(()=>verifyNativeAlbumPreviewConfiguration(output));
    const configPath=join(output,'miniprogram/services/native-album-ext.js'),configBytes=readFileSync(configPath);
    try {
      writeFileSync(configPath,Buffer.concat([configBytes,Buffer.from('\nthrow Error("unapproved executable payload");\n')]));
      assert.throws(()=>verifyNativeAlbumPreviewConfiguration(output),/PREVIEW_CONFIG_MODULE_PROVENANCE_MISMATCH/);
    } finally {writeFileSync(configPath,configBytes);}
    const extra=join(output,'miniprogram/services/unapproved-origin.js');
    writeFileSync(extra,'module.exports="https://unapproved.example.org";\n');
    assert.throws(()=>verifyNativeAlbumPreviewConfiguration(output),/PREVIEW_BUSINESS_ORIGIN_LITERAL_FORBIDDEN/);
    rmSync(extra);
    const ext=JSON.parse(readFileSync(join(output,'miniprogram/ext.json')));
    assert.equal(ext.ext.nativeAlbumTestEnabled,true);
    assert.equal('accessToken' in ext.ext,false);
    assert.doesNotThrow(()=>validateMiniProgram(output));
    assert.throws(()=>prepareNativeAlbumPreview({sourceRoot,output,apiBaseUrl:'https://album-test.product.cn'}),/OUTPUT_MUST_NOT_EXIST/);
    for(const origin of ['http://127.0.0.1:8189','https://user:pass@domain.cn','https://domain.cn?token=secret','https://fake.invalid']) {
      assert.throws(()=>prepareNativeAlbumPreview({sourceRoot,output:join(directory,'rejected'),apiBaseUrl:origin}),/ACTUAL_HTTPS_ORIGIN_REQUIRED/);
    }
  } finally {rmSync(directory,{recursive:true,force:true});}
});

function preview(t) {
 const directory=mkdtempSync(join(tmpdir(),'native-origin-cache-'));t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const output=join(directory,'preview');
 prepareNativeAlbumPreview({sourceRoot:fileURLToPath(new URL('../apps/wechat-mini',import.meta.url)),output,apiBaseUrl:'https://album-test.holiness.uk'});
 return output;
}

test('origin analysis reuses exact bytes but rechecks same-path same-length backdated changes',t=>{
 const output=preview(t),warm=verifyNativeAlbumPreviewConfiguration(output);
 assert.equal(warm.originAnalysis.parsedFiles,0);assert.ok(warm.originAnalysis.cacheHits>0);
 const path=join(output,'miniprogram/services/cache-probe.js');
 const good='module.exports="http://localhost:1234";\n',bad='module.exports="https://bad.example";\n'.padEnd(good.length);
 assert.equal(Buffer.byteLength(good),Buffer.byteLength(bad));
 writeFileSync(path,good);const fresh=verifyNativeAlbumPreviewConfiguration(output);assert.equal(fresh.originAnalysis.parsedFiles,1);
 const old=statSync(path);writeFileSync(path,bad);utimesSync(path,old.atime,old.mtime);
 assert.throws(()=>verifyNativeAlbumPreviewConfiguration(output),/PREVIEW_BUSINESS_ORIGIN_LITERAL_FORBIDDEN/);
 writeFileSync(path,good);const restored=verifyNativeAlbumPreviewConfiguration(output);assert.equal(restored.originAnalysis.parsedFiles,0);
});

test('origin analysis cache is bounded and neither eviction nor cached bytes authorize a symlink',t=>{
 const output=preview(t);
 for(let i=0;i<257;i++)writeFileSync(join(output,`miniprogram/services/cache-${i}.js`),`module.exports=${i};\n`);
 const checked=verifyNativeAlbumPreviewConfiguration(output);
 assert.equal(checked.originAnalysis.cacheLimit,256);assert.ok(checked.originAnalysis.cacheEntries<=256);assert.ok(checked.originAnalysis.evictions>0);
 const path=join(output,'miniprogram/services/cache-0.js');
 writeFileSync(path,'module.exports="https://unapproved.example.org";\n');
 assert.throws(()=>verifyNativeAlbumPreviewConfiguration(output),/PREVIEW_BUSINESS_ORIGIN_LITERAL_FORBIDDEN/);
 writeFileSync(path,'module.exports=0;\n');assert.doesNotThrow(()=>verifyNativeAlbumPreviewConfiguration(output));
 const alias=join(output,'miniprogram/services/cache-alias.js');symlinkSync(path,alias);
 try {assert.throws(()=>verifyNativeAlbumPreviewConfiguration(output),/PREVIEW_SYMLINK_FORBIDDEN/);}finally{unlinkSync(alias);}
});

test('invalid JavaScript never receives a positive origin-analysis cache entry',t=>{
 const output=preview(t),path=join(output,'miniprogram/services/broken-source.js');
 writeFileSync(path,'function broken( {');
 for(let i=0;i<2;i++)assert.throws(()=>verifyNativeAlbumPreviewConfiguration(output),/PREVIEW_JS_SYNTAX_INVALID/);
 writeFileSync(path,'module.exports=42;\n');assert.doesNotThrow(()=>verifyNativeAlbumPreviewConfiguration(output));
 assert.equal(verifyNativeAlbumPreviewConfiguration(output).originAnalysis.parsedFiles,0);
});

for(const kind of ['dot-prefixed child','output parent alias','source alias','outside sibling'])test(`preview output containment: ${kind}`,t=>{
 const directory=mkdtempSync(join(tmpdir(),'native-output-boundary-'));
 t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const source=join(directory,'source');cpSync(fileURLToPath(new URL('../apps/wechat-mini',import.meta.url)),source,{recursive:true});
 const alias=join(directory,'alias');symlinkSync(source,alias);
 const sourceRoot=kind==='source alias'?alias:source;
 const output=kind==='dot-prefixed child'?join(source,'..preview'):kind==='outside sibling'?join(directory,'source-preview'):join(kind==='source alias'?source:alias,'preview');
 const before=readFileSync(join(source,'miniprogram/app.json'));
 const prepare=()=>prepareNativeAlbumPreview({sourceRoot,output,apiBaseUrl:'https://album-test.holiness.uk'});
 if(kind==='outside sibling'){assert.equal(prepare().nativeAcceptance,'NOT_RUN');assert.ok(existsSync(output));}
 else {assert.throws(prepare,/OUTPUT_MUST_BE_OUTSIDE_SOURCE/);assert.equal(existsSync(output),false);}
 assert.deepEqual(readFileSync(join(source,'miniprogram/app.json')),before);
});
