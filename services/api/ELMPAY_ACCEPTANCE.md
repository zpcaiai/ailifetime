# ElmPay 验收运行入口

本入口复用现有 mTLS 查账、AWS Secrets Manager、Vercel Production OIDC 和短期令牌适配器。正式凭据经安全渠道交付，配置文件只允许文件拥有者读写，使用普通文件和绝对路径。

配置文件及其引用的 OIDC、回调正文、签名请求头和数据库连接文件均由同一私有文件读取器检查。相对路径会在打开文件前拒绝；相对配置路径不会触发 readiness 或任何正式凭据请求。此检查不替代原发布审批、B127、文件权限和 HTTPS 门禁。

本次源码从原诊断候选 6a25dfa382bf8effc53fb3fb3e863d749484c264 建立独立后续分支。任何既有审批、签署清单或包摘要仍绑定原候选，新提交须按原流程重新绑定。代码验证、正式上线及手机验收分别保留实际状态。

运行本地 HTTPS／SQLite 集成验证。

```bash
node services/api/elmpay-acceptance.mjs local
```

商户配置尚未交付时，可独立运行只读 HTTPS 就绪诊断。操作人在工作区外创建自己拥有的 0600 普通文件，内容仅为 `{"productionApiOrigin":"https://ailifetime-private-api.vercel.app"}`，再将其绝对路径赋给 `ELMPAY_READINESS_CONFIG`。相对路径、符号链接、宽松文件权限、HTTP、带凭据／路径／查询／片段的地址及多余配置键均拒绝。

```bash
node services/api/elmpay-acceptance.mjs ready "$ELMPAY_READINESS_CONFIG"
```

`ready` 只发送一次无认证的 `GET /health/ready`，使用 `Connection: close` 结束本次探测连接，保持 TLS 验证、10 秒期限且不跟随重定向；它不读取商户凭据、OIDC、AWS Secret 或订单，不查账、不续签、不换证、不投递回调。响应正文、URL、证书内容及原始异常不会写入回执；非 200 记录真实 HTTP 状态，传输异常仅记录封闭类别 `tls_certificate`、`connection_reset`、`connection_refused`、`dns`、`timeout` 或 `transport`。无法确定的 TLS 握手问题保留为 `transport`，不伪装为已定位的服务端故障。

回执明确标记 `scope=READ_ONLY_HTTPS_READINESS`、`formalOperations=NOT_RUN`；只有真实 HTTP200 才退出0，其余退出1。即使此模式通过，也不代表商户、B127、生产变更、真机或出图验收，不能替代下面正式模式的原门禁。`elmpay-readiness.test.mjs` 使用实际子进程和随机端口 HTTPS 验证成功、503／401／重定向、私有文件边界、证书拒绝、连接重置／拒绝和真实超时，原正式模式测试保持不变。

运行正式模式前，发布负责人完成原 B127 和生产变更门禁，商户、AWS、Production 配置通过受控预检，生产 API readiness 实测为 200。管理员在工作区外准备 0600 配置文件，通过环境中的 ELMPAY_ACCEPTANCE_CONFIG 引用其绝对路径。正式执行账户只需读取指定私有文件、指定 AWSCURRENT Secret 和获准支付意图。实际 OIDC、证书信任和 mTLS 校验沿用原服务。

```json
{
  "productionChangeApproved": true,
  "productionApiOrigin": "<获批业务 API HTTPS origin>",
  "productionOidcFile": "<私有 Production OIDC 文件绝对路径>",
  "environment": {
    "LTM_ELMPAY_API_ORIGIN": "<正式支付 API origin>",
    "LTM_ELMPAY_CHECKOUT_ORIGIN": "<正式收银台 origin>",
    "LTM_ELMPAY_PROJECT_ID": "<正式商户项目 UUID>",
    "LTM_ELMPAY_RETURN_ROUTE_ID": "<获批回跳路由>",
    "LTM_ELMPAY_TOKEN_ENDPOINT": "<正式 mTLS 签发端点>",
    "LTM_ELMPAY_TOKEN_CLIENT_ID": "<商户机器身份>",
    "LTM_ELMPAY_TOKEN_ISSUER": "<正式令牌 issuer>",
    "LTM_ELMPAY_TOKEN_AUDIENCE": "<正式令牌 audience>",
    "LTM_ELMPAY_CREDENTIALS_SECRET_ARN": "<指定 Secret ARN>",
    "LTM_ELMPAY_CREDENTIALS_ROLE_ARN": "<限定 Production OIDC 的 AWS 角色 ARN>"
  },
  "intent": {
    "orderId": "<获批既有支付意图 UUID>",
    "checkoutId": "<对应业务 photo 订单 ID>",
    "amountMinor": 1990
  }
}
```

以上金额必须与指定既有订单一致。productionChangeApproved 由受控操作人根据实际批准填写，批准依据随变更单交付。

```bash
node services/api/elmpay-acceptance.mjs ledger "$ELMPAY_ACCEPTANCE_CONFIG"
node services/api/elmpay-acceptance.mjs renew "$ELMPAY_ACCEPTANCE_CONFIG"
node services/api/elmpay-acceptance.mjs rotate "$ELMPAY_ACCEPTANCE_CONFIG"
```

ledger 仅读取既有意图。renew 等待短期令牌刷新后再次查账，要求证书相同、令牌变更且到期时间推进。rotate 需配置 expectedNewCertificateSha256，操作人在独立受控渠道发布获批 AWSCURRENT，随后在交互终端确认。脚本要求同一进程读取新证书和新令牌。轮换的发布权限由独立 Secret 管理员持有。

callback 额外需要以下配置。样片授权、真实出图预算和正式付款均按原约定核验。

```json
{
  "callback": {
    "approvedForThisOrder": true,
    "tenantId": "<对应正式业务租户>",
    "eventId": "<商户原事件 UUID>",
    "bodyFile": "<原始签名正文私有文件>",
    "firstHeadersFile": "<首份有效签名请求头私有 JSON>",
    "repeatHeadersFile": "<同事件重复投递有效签名请求头私有 JSON>",
    "readonlyDatabaseUrlFile": "<生产只读 PostgreSQL URL 私有文件>"
  }
}
```

签名头为小写 x-elmpay-event-id、x-elmpay-event-type、x-elmpay-key-id、x-elmpay-timestamp 和 x-elmpay-signature，两次保持同一正文和事件 ID，并满足签名时效。数据库角色仅允许目标租户 ltm.records 与 ltm.outbox 的 SELECT，保留强制 RLS。records 用于读取原始订单报价和已持久化的命令绑定。URL 省略查询参数，连接始终验证 TLS 证书。

```bash
node services/api/elmpay-acceptance.mjs callback "$ELMPAY_ACCEPTANCE_CONFIG"
```

callback 从持久库读取指定订单的完整任务绑定。年龄／相册订单为一个 B14 聚合命令，衣橱系列为每款一个命令。先确认到账和零条基线，两次投递后逐个命令核对恰有一条任务，重复通知前后所有记录 ID 相同。缺款、额外重复任务、替换记录或报价不一致均失败。真实回调出图继续等待授权样片，预算上限 10 元，部分退款等待权益规则。

每次执行输出一行脱敏 JSON，包含运行 ID、时间、PID、阶段、状态及计数。失败退出 1。网络异常或付款状态不确定时，由操作人先核对商户投递和持久库记录，再决定后续操作。

## 衣橱报价版本兼容

当前 `photo-retail-cny.v4` 衣橱报价为 CNY 1990 分，微信平台报价接入边界允许服务端绑定的 1 至 9 款。历史 v1／v2／v3 衣橱报价保留 CNY 990 分及 1 至 4 款上限；固定张数的其他 SKU 仍须匹配其精确张数。金额、币种、款数及范围摘要均由服务端报价绑定。

此兼容修复沿用主线的数量约束，ElmPay 支付渠道和正式验收门禁保持原配置。`wechat-photo-quote-http.test.mjs` 使用真实本机 HTTP 验证报价传输、历史版本隔离及非法输入／篡改响应拒绝；它不代表正式商户或真实出图验收。后续提交须重新绑定 CI 制品和审批材料，旧提交的预审包不能覆盖新提交。

## 新建收银会话检查

`preparePhotoCheckout` 接收新建的 `OPEN` 会话时，要求 `expires_at` 晚于当前时间，收银 URL 的片段中解码后的 `session` 和 `token` 各出现一次。相同值重复、不同值重复、百分号编码键名重复及空值重复均拒绝，错误只返回通用依赖不可用信息。

`elmpay-checkout-session.test.mjs` 通过实际双向 TLS 和随机本机端口验证这些边界、报价绑定及失败后恢复。商户响应使用合成数据；正式商户、收银通道、查账、续签、换证和真实出图继续按各自门禁验收。

## 已记录退款的状态保护

生成工作进程在读取源图、提交模型请求、读取已有候选结果前，重复核对已绑定订单的当前付款状态、付款凭证、账户、命令、报价摘要、金额和币种。重试使用原购买命令的权益；历史未绑定订单的非交易命令沿用原授权路径。工作进程须已有同租户 `commerce.photo-command-bindings` 和 `commerce.photo-purchases` 的只读权限；缺权限时拒绝执行，不授予更宽权限。

`elmpay-generation-entitlement.test.mjs` 使用真实 SQLite、隔离 PostgreSQL 17.5、文件存储及随机本机 HTTP 端口验证这些边界。模型响应只用合成像素。此检查拒绝已观察到的退款或未付款状态，不提供跨退款与模型请求的分布式原子性保证，也不批准部分退款规则。正式商户、样片、生产工作进程和发布审批仍需原门禁验收。

订单一旦记录 ElmPay 的 `refunded` 状态，后续查账／签名通知返回非 `refunded` 状态时拒绝处理，即使其版本更高。检查位于既有乐观锁重试的当前记录处理函数中，矛盾回执不会改写订单、重建付款凭证或提交生成任务。新的合法 `refunded` 版本及同版本重复回执继续幂等处理。

`elmpay-photo-payments.test.mjs` 通过实际签名 HTTP、双向 TLS 和 SQLite／配置后的 PostgreSQL 验证记录哈希及任务条数。退款前尚未生成的订单保持零任务。测试使用合成商户数据；本保护不执行真实退款，部分退款的权益处理规则继续等待用户提供。
