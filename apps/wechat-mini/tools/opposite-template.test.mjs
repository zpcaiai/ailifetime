import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
const read=path=>readFileSync(new URL('../miniprogram/'+path,import.meta.url),'utf8');
test('both wardrobe subpackages carry the same complete native appearance templates and real handler bindings',()=>{
  const fragment=read('pages/wardrobe/appearance.wxml');
  assert.equal(fragment,read('pages/wardrobe-cinema/appearance.wxml'));
  for(const name of ['appearance-heading','appearance-outfits','appearance-actions','appearance-results'])assert.ok(fragment.includes('<template name="'+name+'">'));
  const controller=read('services/wardrobe-page.js');
  for(const handler of fragment.matchAll(/bindtap="([A-Za-z]+)"/g))assert.ok(controller.includes(handler[1]+'('),handler[1]);
  for(const text of ['chooseMode','chooseSourceGender','chooseHairstyle','toggleOutfit','oppositeDisclosure','一键生成异性版自己','撤回我的异性形象授权','不重复付款','saveSeries','retrySeries'])assert.ok(fragment.includes(text),text);
});
test('each native entry imports its own appearance definitions and passes complete creation and delivery data',()=>{
  for(const page of ['wardrobe','wardrobe-cinema']){
    const entry=read('pages/'+page+'/index.wxml');
    assert.ok(entry.startsWith('<import src="../../views/wardrobe.wxml" />'));
    assert.ok(entry.includes('<import src="./appearance.wxml" />'));
    for(const name of ['appearance-heading','wardrobe-gallery','appearance-outfits','appearance-actions','appearance-results','wardrobe-status']){
      const call=[...entry.matchAll(/<template is="([^"]+)" data="\{\{([^}]+)\}\}" \/>/g)].find(m=>m[1]===name);
      assert.ok(call,name);
      for(const key of ['context','creationMode','hairstyles','sourceGender','hairstyleId','bundleStyles','generationCount','oppositeDisclosure','seriesItems','seriesPurchase','result','accepted','busy','sourcePath'])assert.ok(call[2].split(',').includes(key),name+':'+key);
    }
  }
});
