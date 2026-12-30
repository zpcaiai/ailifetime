# AILifetime · 自动制片接入契约

## 已实现与待接入的边界

| 部分 | 实际入口 | 约束 |
|---|---|---|
| 微信端 | apps/wechat-mini/miniprogram/pages/spring-film | 30 秒指南、定妆、逐镜词、复核和 SRT。未授权其上传真人照片做短片。 |
| 单机版 | tools/spring-film/studio.py、index.html | 仅 127.0.0.1:8765，一名本机操作者。授权后发起付费请求，定妆后再次确认。照片不进仓库。 |
| 模型 | Vertex.image/start/poll | 图片 global，视频 us-central1。图片 11 次、视频 7 次为单任务计划，另计轮询。价格及配额由实际项目决定。 |
| 合成 | tools/spring-film/render.py | 7 个 MP4 与 SRT。默认静音。仅下载，不自动发布。 |
| 参考编排器 | skills/spring-film-orchestrator/scripts/plan.mjs | 单独验证的接口样例，含可选尾帧和预算规则。不能当作线上账本。 |
| 正式跨租户服务 | 需开发 | 补充鉴权、独立授权、私有对象、成本预留、持久队列、撤回与删除证据。 |

## 仓库适配

- services/api/src/seedream.ts 的 SeedreamImageGenerator 接收 source 和可选 editReference，已有单次付费提交意图设计。B 属于无图生图，三张参考也超出该输入形态。不要默认其支持所有节点。
- services/api/src/generated-media.ts 和 timeline-artifacts.ts 偏向时间线图片。为视频扩展独立私有媒体类型，不能用假年龄或假图片占位。服务端限定 tenant、owner、purpose、job、版本、有效期。
- services/experience-platform/src/media-pipeline.ts 的 VideoPipelineService 有 AI 标识、地区许可及质量门控，还存在内存去重和有限转场集合。正式实现扩展硬切、逐镜资产 ID 与真实 VideoRenderer。不得填造质量分。
- services/orchestration-platform/src/durable-workflow.ts 复用活动意图和补偿结构，生产存储需真实持久化。packages/core/src/consent-scope.ts 和小程序 services/upload.js 必须协同改造。现有 age_transformation 上传目的不可直接用于短片。
- 主包空间有限，微信新 UI 进入独立分包。长任务放在预装媒体工具的独立 worker；不把模型密钥或长任务放进小程序和同步 HTTP 请求。

## 建议的正式 API（尚未上线）

- POST /v1/spring-films/quote 接收 aspect、motif、模型版本、尾帧开关，返回 quoteId、expiresAt、币种、单价版本、上限和范围。前六镜各 4 秒，最后 6 秒。如供应商按 8 秒计费，必须按原始计费时长报价。
- POST /v1/spring-films 接收私有 sourceAssetId、consentId、quoteId、maxCostMinor、greeting、planDigest、Idempotency-Key。租户和操作者由验证会话确定，拒绝请求正文覆盖。返回 202、jobId、revision。重复同键同请求返回同任务，异体返回 409。
- GET /v1/spring-films/{jobId} 返回阶段、节点状态、可审核的短时引用、费用与允许操作。POST .../approve 使用角色内容摘要及 If-Match；旧版 409。POST .../shots/{n}/retry 仅对确认失败且预算允许的节点创建新 attempt。POST .../cancel 阻止新提交并隔离迟到结果。DELETE ... 级联清理，保留必要的脱敏凭证。
- GET .../delivery 在授权和资产仍有效、媒体与内容双验收通过后返回短时下载地址。非所有者不得获取存在性、预览图或签名地址。

## 失败处理与核算

建议状态为 RECEIVED → CAST → WAIT_CAST_REVIEW → FRAMES → CLIPS → RENDER → REVIEW → READY。分支状态为 HOLD、RECONCILE、CANCELLED、DELETING、DELETED。持久化不可变工作版本。

1. 在同一事务写任务、预算冻结和 outbox。唯一约束覆盖租户、主体、job、版本、节点、attempt。跨实例争用以数据库结果为准。
2. 发起模型请求前再次检查授权和剩余额度，写 durable intent。收到操作号即落库。上传响应丢失查原上传，模型响应不明只对账，不能按超时推断未计费。
3. 回执按 provider、operation、event 去重。完成时在一个事务登记资产、实际用量、费用结算、下一活动和 outbox。取消后回执只核账和清理。
4. 已确认未提交才释放该笔预留。供应商已扣款但用户未收到成片时按实际商户规则补偿。故障恢复不得自动再扣整单。
5. 空缺输入、角色版本混用、短片段、额外人物、字幕越界、下载过期及未确认授权均不得进入 READY。自动通过必须有证据，无法计算的视觉维度转人工。
