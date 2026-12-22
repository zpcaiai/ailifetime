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

微信 CLI 使用 `pnpm --dir apps/wechat-mini/release preview`。成功回执的
`previewImage.path` 指向当前用户私有临时目录里的扫码文件，并附格式、字节数和
SHA-256。扫码时打开该文件，结束联调后删除临时目录。若收到
`RELEASE_CONTEXT_REQUIRES_RECONCILIATION`，先按回执确认本次平台操作终态，再决定是否重新生成。

独立身份服务的 Preview 配置清单使用以下命令。输入为该身份项目当前分支适用的变量
名称 JSON 数组，包含全局 Preview 和本分支覆盖；不要只取分支专属覆盖，也不要导出值：

```sh
node tools/seedream-launch-check.mjs --profile miniapp-staging-identity --names-json /absolute/private/identity-names.json
```

此 profile 固定核对双端 13 项：Preview 标志及隔离数据库、issuer/audience、身份
签名和加密密钥、工作负载摘要、微信 AppID/secret/隐私版本，以及小红书
AppID/RMP token/隐私版本。生产 DATABASE_URL 或另一平台凭据不能替代缺项。
身份私钥只配置在独立身份服务；业务 API 使用公开 JWKS 和匹配的 issuer/audience。
缺项退出 1，输入错误退出 2；名称齐全退出 0 仅表示清单齐全，运行、隔离、真实登录
仍为 NOT_RUN，publishable 仍为 false。值有效性、批准引用、SQL 权限、认证 ready、
实际平台 code 交换和真机旅程必须分别验证；本命令不读取密钥或连接平台。
