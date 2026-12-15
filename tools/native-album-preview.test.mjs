import assert from 'node:assert/strict';
import test from 'node:test';
import { existsSync,mkdirSync,mkdtempSync,readFileSync,rmSync,symlinkSync,writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { prepareNativeAlbumPreview,verifyNativeAlbumPreviewConfiguration } from './native-album-preview.mjs';
import { validateMiniProgram } from '../apps/wechat-mini/tools/validate-miniprogram.mjs';

test('preview rejects output inside the physical source through dot-prefixed children and aliases',t=>{
  const directory=mkdtempSync(join(tmpdir(),'ltm-native-preview-location-'));
  const sourceRoot=join(directory,'source'), alias=join(directory,'alias');
  try {
    mkdirSync(sourceRoot);
    symlinkSync(sourceRoot,alias,'dir');
    const locations=[
      [sourceRoot,join(sourceRoot,'..preview')],
      [sourceRoot,join(alias,'preview')],
      [alias,join(sourceRoot,'preview')],
    ];
    const alternateCase=join(directory,'SOURCE');
    if(existsSync(alternateCase)) {
      locations.push([sourceRoot,join(alternateCase,'case-preview')]);
      t.diagnostic('Case-insensitive source alias exercised');
    }
    for(const [source,output] of locations) {
      assert.throws(()=>prepareNativeAlbumPreview({sourceRoot:source,output,apiBaseUrl:'https://album-test.product.cn'}),/OUTPUT_MUST_BE_OUTSIDE_SOURCE/);
      assert.equal(existsSync(output),false);
    }
  } finally {rmSync(directory,{recursive:true,force:true});}
});

test('isolated preview adds only a development entry, keeps source and security gates intact',()=>{
  const directory=mkdtempSync(join(tmpdir(),'ltm-native-preview-'));
  const sourceRoot=fileURLToPath(new URL('../apps/wechat-mini',import.meta.url));
  const original=readFileSync(join(sourceRoot,'miniprogram/app.json'));
  const originalServices=readFileSync(join(sourceRoot,'miniprogram/services/wardrobe-page.js'));
  try {
    const output=join(directory,'preview');
    const manifest=prepareNativeAlbumPreview({sourceRoot,output,apiBaseUrl:'http://127.0.0.1:8189',allowLoopbackDevtools:true});
    assert.equal(manifest.nativeAcceptance,'NOT_RUN');assert.equal(manifest.apiOriginKind,'DEVTOOLS_LOOPBACK_ONLY');
    assert.deepEqual(readFileSync(join(sourceRoot,'miniprogram/app.json')),original);
    assert.deepEqual(readFileSync(join(sourceRoot,'miniprogram/services/wardrobe-page.js')),originalServices);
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
    assert.ok(validateMiniProgram(output).packages.main <= 2_000_000);
    assert.throws(()=>prepareNativeAlbumPreview({sourceRoot,output,apiBaseUrl:'https://album-test.product.cn'}),/OUTPUT_MUST_NOT_EXIST/);
    for(const origin of ['http://127.0.0.1:8189','https://user:pass@domain.cn','https://domain.cn?token=secret','https://fake.invalid']) {
      assert.throws(()=>prepareNativeAlbumPreview({sourceRoot,output:join(directory,'rejected'),apiBaseUrl:origin}),/ACTUAL_HTTPS_ORIGIN_REQUIRED/);
    }
  } finally {rmSync(directory,{recursive:true,force:true});}
});
