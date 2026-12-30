# AILifetime · 年年都在一起
## 30 秒自动制片开发包 v1.0

[仓库 PR #98](https://github.com/zpcaiai/ailifetime/pull/98) · [本包核对的提交](https://github.com/zpcaiai/ailifetime/commit/ee57153c60de0656e255db887fab87a55706bdb5)

**直接试用**　进入 local-studio，将它视为仓库根，按 tools/spring-film/README.md 配置和启动。本包已包含该工具需要的分镜源文件，可以脱离整个仓库运行。默认仅在本人电脑运行。没有云端授权也可以执行下面的离线测试。真实生成只在配置独立付费项目并勾选授权后进行，先核实费用与数据处理范围。照片仅限已授权的单人成人照。

**交给开发代理**　保留四个 skills 同级目录，交付完整解压目录和 MASTER_PROMPT.md。只需读取这些文件，不必全局安装。ACCEPTANCE.tsv 共 16 项，contracts/implementation.md 区分已实现功能与正式微信服务仍需开发的内容。

**手工制作**　用浏览器打开 assets 内的 30 秒分镜手册，配合 SRT 文件。七个镜头依次为雪夜相遇、贴春联、爆竹声、年夜饭、拜年、提灯、烟花。新增的三秒分给提灯停步一秒、尾镜两秒。

### 回归命令

在包根执行，使用 Node、Python 和 FFmpeg。工作室依赖参见 assets/Studio.md。

```bash
node --test tests/workflow.test.mjs
node skills/spring-film-orchestrator/scripts/plan.mjs landscape --first-only
python3 -B tests/render_test.py
(cd local-studio/tools/spring-film && python3 -B -m unittest -v)
```

生成计划默认含第 2、7 镜可选尾帧，使用 --first-only 后与当前自动路径一致，11 个图片任务、7 个视频任务。脚本生成的预算与状态机为离线参考，不替代真实生产账本。合成器另支持自己的素材，按 skills/spring-film-render/SKILL.md 执行。

### 补丁选择

当前 PR 已包含代码，直接检出时不需要再应用补丁。只有在离线还原时，才在干净工作分支逐个执行 git apply --check，再 git apply。文件路径均相对仓库根。若有冲突，先比对改动，不要覆盖已有文件。

| 原始版本 | 适用操作 |
|---|---|
| 390f28c192671497ecbcdb1d936e8c8f5df43dc4，尚无该功能 | 仅 Spring30-full.patch，含全部 15 个文件的差异 |
| aea4ea21b372562011042ce82ae850f3472c90f0，原 27 秒版 | PR98-27-to-30.patch → Studio-only.patch → cross-check.patch |
| 90a9abac516b1d3f3a5a48cb53b6837cbe419aba，30 秒版 | Studio-only.patch → cross-check.patch |
| 91d0aa005e747bc77278c6edbde0d1d4738fccab，已含本地工作室 | 仅 cross-check.patch |
| ee57153c60de0656e255db887fab87a55706bdb5 | 无需补丁 |

### 结果边界

verification 记录本地聚焦测试，含小程序 42 项、参考状态机 8 项、工作室 4 项及实际 FFmpeg 横竖屏合成。测试使用模拟的模型响应、色块片段和测试音，未产生真实模型费用。合成只校验媒体完整性，不能证明定妆像本人。需单独取得真人授权、逐镜观感、真实供应商回执和微信真机结果。此包不附带已生成的真人影片、密钥或账户信息。
