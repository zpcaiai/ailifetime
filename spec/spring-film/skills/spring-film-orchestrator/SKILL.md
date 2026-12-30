---
name: spring-film-orchestrator
description: 在 zpcaiai/ailifetime 开发与复验 30 秒春节短片。用于照片授权、任务编排、费用约束、断点恢复、微信接入和跨模块验收。
---

# 编排一部 30 秒短片

先读包根的 MASTER_PROMPT.md 和 contracts/implementation.md。在仓库对照 tools/spring-film 与小程序 spring-film，记录工作分支与 commit。已有实现先测再改，不重复应用补丁。

1. 先运行 node --test tests/workflow.test.mjs 和 node skills/spring-film-orchestrator/scripts/plan.mjs portrait --first-only。后者只生成任务清单。保留四个同级技能目录。样例引用图均为逻辑 ID。
2. 分别执行 spring-film-characters、spring-film-shots、spring-film-render。前一阶段不可用时，仍可用明确标注的合成素材独立验证下游。
3. 参考脚本的 drive() 演示预算预留、外部结果不明时暂停、审核后恢复。注入的 store.claim 必须原子绑定任务与费用上限。已完成的节点按不可变资产 ID 复用；由服务端复核身份、授权、归属与预算。不要将内存测试存储用于线上。
4. 区分本机单人工作室、微信正式服务、离线模拟。禁止自动使用账户额度。运行真实任务需用户已授权其照片、供应商和费用范围。工作室未设置货币限额，需先在项目侧控制费用。
5. 对照包根 ACCEPTANCE.tsv 输出每项状态、证据路径、实际费用、失败原因、下一项可执行动作。未取得证据填 NOT_RUN。不得用 mock 的成功宣称真实模型或终端验收通过。
