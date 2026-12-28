import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const program = new URL("../miniprogram/", import.meta.url);
const read = path => readFileSync(new URL(path, program), "utf8");
const film = path => read("pages/spring-film/" + path);
const common = { exports: {} };
runInNewContext(film("storyboard.js"), { module: common });
const { createPlan, subtitles, defaultGreeting, formats, motifs } = common.exports;
const event = (dataset, value) => ({ currentTarget: { dataset }, detail: { value } });

function openPage() {
  let page, clipboard;
  runInNewContext(film("index.js"), {
    require(name) {
      assert.equal(name, "./storyboard");
      return common.exports;
    },
    Page(config) { page = config; },
    wx: {
      setClipboardData(options) { clipboard = options; },
      pageScrollTo() {}, showToast() {},
    },
  });
  page.setData = (patch, done) => { Object.assign(page.data, patch); done?.(); };
  page.onLoad();
  return { page, lastCopy: () => clipboard };
}

test("home links to a registered subpackage and all template handlers exist", () => {
  const route = "pages/spring-film";
  const pkg = JSON.parse(read("app.json")).subpackages.find(item => item.root === route);
  assert.deepEqual(pkg.pages, ["index"]);
  assert.ok(read("pages/home/index.wxml").includes('url="/' + route + '/index"'));
  const { page } = openPage();
  for (const [, handler] of film("index.wxml").matchAll(/bind\w+="(\w+)"/g)) {
    assert.equal(typeof page[handler], "function", handler);
  }
});

test("each framing and motif propagates to reference sheets and all seven shots", () => {
  formats.forEach((format, f) => motifs.forEach((motif, m) => {
    const { sheets, shots } = createPlan(f, m);
    assert.equal(sheets.length, 4);
    assert.ok(sheets[0].text.includes(motif) && sheets[2].text.includes(motif));
    assert.ok(sheets[2].text.includes(format));
    assert.equal(shots.length, 7);
    for (const { prompts, number, refs, cut, retry } of shots) {
      assert.equal(prompts.length, [2, 7].includes(number) ? 3 : 2);
      assert.ok(refs && cut && retry);
      assert.ok(prompts[0].text.startsWith(format));
      assert.ok(prompts[0].text.includes(motif));
      assert.match(prompts[0].text, /三团大卷.*黄铜铃铛.*腰线/);
      assert.ok(prompts[1].text.includes((number === 7 ? 6 : 4) + "秒内完成"));
    }
  }));
});

test("SRT stays inside the seven cuts and custom greetings cannot insert extra cues", () => {
  const cuts = [0, 4, 8, 12, 16, 20, 24, 30];
  assert.equal(cuts.at(-1) * 24, 720);
  const blocks = subtitles("平安\n\n新春").trim().split("\n\n");
  assert.equal(blocks.length, 7);
  blocks.forEach((block, i) => {
    const [id, times, text] = block.split("\n");
    assert.equal(Number(id), i + 1);
    assert.ok(text);
    assert.match(times, /^00:00:\d{2},\d{3} --> 00:00:\d{2},\d{3}$/);
    const [start, end] = times.split(" --> ").map(t => Number(t.slice(6).replace(",", ".")));
    assert.ok(start >= cuts[i] && start < end && end <= cuts[i + 1]);
    assert.equal(createPlan().shots[i].time, cuts[i] + "–" + cuts[i + 1] + " 秒");
  });
  assert.ok(blocks[6].endsWith("平安 新春"));
  assert.ok(subtitles(" ").endsWith(defaultGreeting + "\n"));
  assert.equal(Array.from(subtitles("春".repeat(24)).trim().split("\n").at(-1)).length, 20);
});

test("reviews follow the shot and reset only on a new visual choice", () => {
  const { page } = openPage();
  page.switchTab(event({ tab: "1" }));
  page.selectScene(event({ index: "6" }));
  page.review();
  page.selectScene(event({ index: "1" }));
  assert.equal(page.data.scene.checked, false);
  assert.equal(page.data.timeline[6].checked, true);
  page.review();
  page.review();
  page.choose(event({ field: "format" }, "0"));
  assert.equal(page.data.count, 1);
  page.choose(event({ field: "format" }, "1"));
  assert.equal(page.data.count, 0);
  page.review();
  page.choose(event({ field: "motif" }, "2"));
  assert.equal(page.data.count, 0);
  assert.match(page.data.scene.prompts[0].text, /竖屏.*小星星/);
});

test("copy uses the selected scene, reports failure, and exports current subtitles", () => {
  const { page, lastCopy } = openPage();
  page.copy(event({ group: "sheets", index: "1" }));
  assert.equal(lastCopy().data, page.data.sheets[1].text);
  lastCopy().fail();
  assert.equal(page.data.failed, true);
  page.selectScene(event({ index: "6" }));
  page.copy(event({ group: "prompts", index: "2" }));
  assert.match(lastCopy().data, /烟花/);
  assert.equal(page.data.failed, false);
  page.editGreeting(event({}, "新春平安"));
  page.copy(event({ group: "srt" }));
  assert.equal(lastCopy().data, subtitles("新春平安"));
  assert.equal(openPage().page.data.srt, subtitles());
});
