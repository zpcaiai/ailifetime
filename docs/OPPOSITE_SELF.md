# 异性版自己

入口：微信小程序已完成年龄照片的“一生衣橱”页面，选择“异性版自己”。使用本人的单人、成年年龄照片；多人及未成年年龄节点保留普通衣橱流程。

用户主动选择原照性别呈现（男性→女性版，或女性→男性版），从六种发型中选择一项，再从现有衣橱系列勾选一款或多款服装。默认选中该系列全部适用款式。每款服装生成一张，均使用所选发型。原照片、年龄和时间轴保留，生成结果标识为 AI 创作，不推断用户真实性别身份。

奇幻英雄服（`lifetime-wardrobe.v4`）和经典影视套装（`lifetime-wardrobe.v5`）共用 `services/wardrobe-page.js` 与 `views/wardrobe.wxml`。保留原有搜索、九款预览和服装细节翻页；勾选生成数量独立计算，预览翻页不改变购买选择。历史经典衣橱目录仍兼容，不改写已保存的目录、服装 ID 或旧订单。

界面由两个衣橱入口分别导入共享目录模板和本分包的 `appearance.wxml`，再按页面顺序实例化。两份形象模板保持字节一致并受测试约束，避免增加主包体积；原有主包和分包大小限制继续生效。

## 价格和恢复

沿用服务端现有 `wardrobe-series` 系列固定价（当前价格版本 `photo-retail-cny.v4`）。减少服装款式不降低系列总价；页面在付款前显示实际生成张数和总价。未增加新价格，也未绕过原支付链路。

订单范围同时绑定原图摘要、参与人、系列、所选服装、原照/目标呈现及发型。相同幂等键不能换发型、换方向或换服装；SQL 重启后可恢复原订单，重复履约不会重复创建生成任务。请求效果不确定时先按原选择恢复，不能改选后另行付款。

## API

`GET /v1/timelines/{root}/nodes/{age}/wardrobe` 返回新增 `oppositeSelf` 选项，其中包含可用性、独立授权状态、策略版本和六个发型 ID。

消费者提交 `POST /v1/photo-purchases`，携带原有认证、`X-Purpose: age_transformation` 及 `Idempotency-Key`：

```json
{
  "sku": "wardrobe-series",
  "sourceRootCommandId": "owned-original-timeline",
  "targetAge": 37,
  "seriesId": "east",
  "oppositeSelf": {
    "sourceGender": "male",
    "targetGender": "female",
    "hairstyleId": "bob-v1"
  },
  "styleIds": ["east-song-v1", "east-qipao-v1"]
}
```

发型 ID：`natural-short-v1`、`side-part-v1`、`bob-v1`、`shoulder-v1`、`long-straight-v1`、`soft-waves-v1`。不接受任意提示词。服装必须属于所选系列、适合当前照片年龄和人数，不接受空集合、重复 ID 或跨系列 ID。省略 `styleIds` 会选择本系列所有可用款式。

上例使用默认经典目录。奇幻和影视系列必须同时提交上下文中的 `catalogVersion` 与该版本的 `seriesId`、`styleIds`，单系列最多九款；不能混用目录或沿用旧 ID 代替新系列。

订单回读增加 `oppositeSelf`、`selectedStyleIds`。原有 checkout / confirm / fulfill / retry / 图像下载路径继续使用。操作员 wardrobe POST 的 `selections[0].oppositeSelf` 使用相同闭合格式；该入口仍不向消费者开放。

## 同意和发布依赖

普通 `wardrobe-edit-consent-v1` 授权仍只覆盖衣着。新模式额外要求资源 `media.asset:{originalAssetId}` 的 `opposite_self` 动作，策略版本 `opposite-self-consent-v1`，仅本人 self 授权。完整披露文案位于 `apps/wechat-mini/miniprogram/policies/opposite-self.js`，页面展示该文案后明确确认。撤回新动作停止后续生成、评分与相关结果下载，原年龄及普通换装授权独立管理。

部署前，策略所有者需把该精确文案的 SHA256、用途 `age_transformation`、资源类型 `media.asset`、动作 `opposite_self`、self/adult 范围和有效期加入受信签名目录。代码不会伪造签名或以普通换装授权替代；目录缺失时拒绝授权。

生成计划版本为 `opposite-self.v1`。保留原始身份参考和已接受年龄照片，供应商提示明确包含目标呈现、所选发型及服装，保持辨识特征、年龄、体型、姿态和场景。候选图仍经过现有质量、安全、签名交付门禁，HTTP 返回或生成出字节都不表示可发布。

质量上下文通过核心 `qualityTemplate(plan)` 计算为 `opposite-self:{sha256}`，摘要覆盖策略版本、服装和变换配置，不绑定具体参与人 ID。普通换装旧摘要保持兼容。质量所有者需为新上下文提供独立校准；不能把普通换装“脸与发型不变”的校准直接用于异性形象。缺失校准时明确失败，不伪造通过。

## 验证与边界

新增测试覆盖闭合解析、所有发型和双向变换、衣橱目录、独立同意和撤回、实际 SQLite 状态、PostgreSQL 生成幂等记录、HTTP 供应商请求和评分绑定、订单重启恢复、付款范围校验、页面选择/后台恢复/不确定效果锁定。外部图像与评分服务使用明确标记的测试边界，素材为非人物像素；它们不能证明真实模型的视觉效果。

真实模型照片效果、正式签名策略/校准和真机操作仍属于部署/外部验收。本次实现不包含生产部署、收费调用真实模型或小程序发布。

复现本功能测试：准备只供测试使用的 PostgreSQL，设置 `APP_ENV=test`、`LTM_PHOTO_TEST_POSTGRES_URL`（或 `LTM_OPPOSITE_TEST_POSTGRES_URL`）后，先构建 `pnpm --filter @ltm/api... run build`，再执行 `node --test services/api/test/opposite-*.test.mjs apps/wechat-mini/tools/opposite-*.test.mjs`。同时运行既有 wardrobe、photo-purchases 和 wardrobe-page 回归以检查目录与历史订单兼容。

## 原生执行回执

`python3 -m unittest discover -s tools/acceptance -p test_opposite_self.py -v`
会创建独占的临时 PostgreSQL，运行受影响的 SQLite/PostgreSQL/HTTP/订单测试、
完整微信小程序回归和源码/密钥门禁，最后停止自己的数据库。需要 Node、pnpm、
PostgreSQL 17 工具、至少 1 GiB 可用磁盘及主机 load1 ≤64；不复用共享数据库。

使用受信共享执行器记录回执时，先在协调工具中声明并领取准确文件范围，再运行：

```sh
python3 tools/acceptance/record_opposite_self.py \
  --coordination-cli /absolute/path/to/ai_progress_sync.py \
  --progress-dir /absolute/path/to/shared/.ai-progress \
  --task-id YOUR_CLAIMED_TASK --agent codex
```

入口调用执行器现有的 `EvidenceStore.enroll/run/verify` API，为原生 SQL 显式选择
64 MiB 单文件配额（PostgreSQL WAL 超过默认 1 MB）。配置参与 profile 摘要和回执绑定。
回执同时固定 packages、API、微信小程序、核心 SQL 迁移 `infra/postgres` 和照片服务迁移
`infra/photo-service` 中已跟踪的源码、测试及配置输入；后者包含生成测试实际读取的 `001_media.sql`。
执行器默认值、1 MB 日志上限、300 秒超时、容量检查、源码/测试摘要、HMAC 验证、
零失败/零跳过及进程清理规则保持不变；不修改执行器或 Zero-Fake 门禁。
该回执仍是 `LOCAL_EXECUTED_SELF_ATTESTED / NOT_CERTIFIED`，不表示真实模型视觉效果、
生产发布或第三方独立验收通过。

可用原执行器验证迁移输入绑定：

```sh
python3 tools/acceptance/check_receipt_inputs.py \
  --engine /absolute/path/to/coding_evidence.py \
  --coordination-cli /absolute/path/to/ai_progress_sync.py
```

该检查只改动真实输入的临时 Git 副本，用执行器的 `enroll/profile/snapshot` API 证明：
同一 Git 提交下改动照片迁移会改变输入摘要，原有输入仍受绑定，生成的 dist 文件仍在摘要范围之外。
它不修改工作区中的迁移，也不替代上述 PostgreSQL/HTTP 生成回归。

PostgreSQL 以前台子进程运行，并验证其 PID/进程组与实际数据目录。这样执行器强制超时时，
数据库及其子进程也会随工作进程组退出；正常路径仍通过独占数据目录停止自己的实例。
可用以下真实正反测试检查正常退出和强制超时后的数据库 PID 消失，超时反例保留为失败回执：

```sh
python3 tools/acceptance/check_postgres_cleanup.py \
  --engine /absolute/path/to/coding_evidence.py \
  --evidence-dir /absolute/path/to/cleanup-evidence
```

## 回滚

使用本功能的独立 Git 提交进行审查后反向应用。存在后续编辑时停止覆盖并解决冲突，不要重置包含其他任务未提交改动的工作区。不得修改已签名旧作业的服装 ID 或旧版摘要。
