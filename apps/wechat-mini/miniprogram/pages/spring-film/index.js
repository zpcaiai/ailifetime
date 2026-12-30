const { formats, motifs, defaultGreeting, createPlan, subtitles, fixes } = require("./storyboard");

function sceneView(shots, index, checked) {
  return {
    index,
    scene: { ...shots[index], checked: checked[index] },
    timeline: shots.map(({ number, title, time }, i) => ({ number, title, time, checked: checked[i] })),
    count: checked.filter(Boolean).length,
  };
}

Page({
  data: {
    tabs: ["定妆", "分镜", "剪辑"], tab: 0, formats, motifs, format: 0, motif: 0,
    fixes, greeting: "", defaultGreeting, srt: subtitles(), failed: false,
  },
  onLoad() {
    this.updatePlan(0, 0);
  },
  updatePlan(format, motif) {
    const { sheets, shots } = createPlan(format, motif);
    this.shots = shots;
    this.checked = shots.map(() => false);
    this.setData({ format, motif, sheets, ...sceneView(shots, 0, this.checked) });
  },
  choose(event) {
    const field = event.currentTarget.dataset.field;
    const value = Number(event.detail.value);
    if (value === this.data[field]) return;
    if (field === "format" && formats[value]) this.updatePlan(value, this.data.motif);
    if (field === "motif" && motifs[value]) this.updatePlan(this.data.format, value);
  },
  switchTab(event) {
    this.setData({ tab: Number(event.currentTarget.dataset.tab), failed: false });
    wx.pageScrollTo({ scrollTop: 0, duration: 0 });
  },
  selectScene(event) {
    const index = Number(event.currentTarget.dataset.index);
    if (!this.shots[index]) return;
    this.setData(sceneView(this.shots, index, this.checked), () => {
      wx.pageScrollTo({ selector: "#scene-detail", duration: 200 });
    });
  },
  review() {
    const index = this.data.index;
    this.checked[index] = !this.checked[index];
    this.setData(sceneView(this.shots, index, this.checked));
  },
  editGreeting(event) {
    const greeting = event.detail.value;
    this.setData({ greeting, srt: subtitles(greeting) });
  },
  copy(event) {
    const { group, index } = event.currentTarget.dataset;
    const groups = { sheets: this.data.sheets, prompts: this.data.scene.prompts, fixes };
    const data = group === "srt" ? this.data.srt : groups[group][index].text;
    this.setData({ failed: false });
    wx.setClipboardData({ data, fail: () => {
      this.setData({ failed: true });
      wx.showToast({ title: "请长按文字复制", icon: "none" });
    } });
  },
});
