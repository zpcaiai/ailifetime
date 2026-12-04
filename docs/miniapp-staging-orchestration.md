# 双端预发工作树编排状态

以下命令从当前仓库根目录执行。仓库中的
`.ai-life-time-machine/state/orchestration.json` 是历史编排记录，绑定其原始仓库；
不要修改它的 `repo_root`，也不要把历史完成状态或报告复制到当前工作树。

使用现有编排 CLI 建立独立本地状态：

```sh
python3 skills/orchestrating-life-time-machine/scripts/orchestrate_batches.py \
  --repo . --state .ai-life-time-machine/state/miniapp-staging-local.json init
```

初始化只绑定当前工作树与当时的 HEAD，并创建尚无完成报告、租约或执行回执的
128 项记录。`ready` 只表示依赖允许开始准备，不表示功能通过。此文件已精确忽略，
不提交机器路径；每个工作树应单独初始化。已有文件时初始化会拒绝覆盖，续作不要
使用 `--force`，先检查其仓库、基线和在途任务。

读取状态与依赖：

```sh
python3 skills/orchestrating-life-time-machine/scripts/orchestrate_batches.py \
  --repo . --state .ai-life-time-machine/state/miniapp-staging-local.json --json status
python3 skills/orchestrating-life-time-machine/scripts/orchestrate_batches.py \
  --repo . --state .ai-life-time-machine/state/miniapp-staging-local.json --json ready
```

B70/B72 验收必须显式使用同一个状态：

```sh
python3 skills/certifying-life-time-machine-release/scripts/verify_release.py \
  --repo . --batch B70 --orchestration-state .ai-life-time-machine/state/miniapp-staging-local.json
python3 skills/certifying-life-time-machine-release/scripts/verify_release.py \
  --repo . --batch B72 --orchestration-state .ai-life-time-machine/state/miniapp-staging-local.json
```

正确绑定只能消除“状态属于另一仓库”的错误。缺少本工作树完成报告、依赖、受信执行
回执或独立证据时仍应失败；本地测试和 CI 不能直接充当完整 Batch 或生产认证。
发布证据负责人需要通过现有 `start`、`run-gates`、`finish` 工作流建立真实绑定，
遵守原依赖、所有权和签署门禁，不能手写 `passed` 或 `factory_attested`。

平台管理员仍需确认域名、AppID 和批准的密钥引用；云与 API 负责人交付只读 SSO、
隔离资源、真实身份/上传 broker 及 staging 签署配置。业务 `/health/ready` 以正常
HTTPS 实测 200 且 `ready:true` 后才发体验码，再进行双端真机验收。支付等收单开通。
Git 交付仍经功能分支和 PR；真实治理检查、必需测试与 CODEOWNERS 审查齐备后才能合并。
