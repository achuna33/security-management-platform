# S9 · Agent 运行时统一（PiAgentLoop 取代 NativeAgentRuntime）

| 字段 | 值 |
|------|----|
| 台账 | TODO-077 |
| Phase | 并行轨道（无前置依赖，可与 S1 同时开工；S8 依赖本方案） |
| 依赖 | 无（Phase A 自足；Phase C 灰度建议晚于 S2 合入，以便用链契约做对照断言） |
| 承接 | 母方案 KD1「一个大脑」的运行时实体化；自建 Agent 方案 KD4 例外的正式解除与升格 |
| 状态 | Draft |
| 硬约束 | backend 仅 JDK 8；开关 `ai.audit.agent-runtime=NATIVE\|PI\|PI_SHADOW` 默认 NATIVE；全程进程内，禁止 HTTP 打自己 |

## 1. Overview

把 `PiAgentLoop` 升格为**唯一**的审计 Agent 运行时，`NativeAgentRuntime` 退役——但以其 API 为**稳定门面**不动，用绞杀者模式替换内脏：`run(NativeAgentRequest, StreamDeltaListener) → NativeAgentOutcome` 契约、全部调用方（Orchestrator / 聊天 / 报告 / S6 scope_audit）零改动。过渡分三阶段：**提取上移**（PiAgentLoop 公共化 + 工具 SPI 双宿主适配）→ **契约对齐**（Pi 实现完整覆盖 Native 能力清单，双实现并存）→ **影子对照与逐场景切换**（PI_SHADOW 双跑比指标 → 按 scene 灰度翻转 → 烘焙期后清理退役）。

**为什么过渡是平稳的（结构依据，2026-09-24 核实代码）**：
- `PiAgentLoop`（backend `analysis/aimem/PiAgentLoop.java`，357 行）的 `TurnRunner` 接口可插拔，且已骑在与 Native 相同的 LLM Port 上（`AuditLlmMessage/AuditLlmResult/AuditLlmToolCall` + `LlmErrorClassifier`）——两个运行时共享底层引擎，替换面收敛在循环层；
- `ExecutionListener`（checkAbort / message / toolStarted / toolCompleted+durationMs）提供了比 Native 现有 metrics 更细的观测缝，S4 前端工具时间线可从中取数；
- `NativeAgentRuntime` 本就定位为「深模块门面」（自建方案 Key Decision 1），调用方只依赖其请求/结果类型——门面保持，内脏可换。

## 2. 背景与现状

| 维度 | NativeAgentRuntime（现状大脑） | PiAgentLoop（未来大脑） |
|------|-------------------------------|------------------------|
| 位置 | `backend/.../audit/ai/nativeagent/` | `backend/.../analysis/aimem/`（package-private） |
| 循环形态 | AUDIT 内循环（LLM→解析→need_more 补码→再审→规范化）；CHAT/REPORT 单次 | Pi 风格通用循环：系统提示放 skill 目录 → 模型 read 加载 playbook → grep/find/read 漫游 → submit_findings 收束 |
| 工具 | `AgentTool` SPI：SupplementMethodsTool、RagSearchTool | read/grep/find/submit_findings（3303 行实现，含 search-page 渲染与 tool receipt 留痕） |
| 会话 | AiChatSessionService + 历史回放，`conversationId=native:{sessionId}` | 消息列表自带（`run(..., messages)` 重载） |
| 预算 | maxIterations=3、补码 24k/轮、segmentMaxRounds=8 | maxTurns 2..64、工具输出 clip 12k/32k |
| 归宿 | 本方案后退役（保留至烘焙期结束） | 上移为公共运行时，AI_MEM 与审计共用 |

母方案原将「PiAgent 工具并入审计图」放在 S8；用户决策升格为**运行时取代**：一个引擎的大脑只有一个。S8 的巡检能力因此变为「统一运行时之上的纪律层」（见 08 文档同步修订）。

## 3. Goals / Non-Goals

**Goals**
- G1 门面零破坏：`NativeAgentRuntime.run(...)` 签名、`NativeAgentRequest/Outcome` 语义、全部调用方不动。
- G2 PiAgentLoop 公共化：从 aimem 包私有上移到公共 agent 运行时包，AI_MEM 场景行为零变化（同一实现两处用）。
- G3 能力对齐清单全覆盖（§4.2），双实现并存期行为等价可测。
- G4 影子对照与逐场景灰度：PI_SHADOW 双跑产出对照报告；audit → chat → report 顺序翻转；随时可回退。
- G5 退役清理：烘焙期后删 Native 内循环实现，门面类保留为 API（或改名 `AuditAgentRuntime`，旧名 @Deprecated 委托）。

**Non-Goals**
- 不改 Orchestrator 外循环（候选/并发/上下文策略/落库守门，自建方案 KD1 的分工不变）。
- 不做巡检纪律（单元域白名单、run_sast_rules、提交去重——S8 在统一运行时上叠加）。
- 不动 `ai-audit-worker`（独立服务与 CLI 执行器，运行时统一后自然受益，不在本方案改）。
- 不实现 RAG（RagSearchTool 的 503 暂停 seam 原样迁移）。

## 4. 设计

### 4.1 Phase A · 提取与上移（无行为变化）

1. **公共化**：`PiAgentLoop`、`TurnRunner`、`ExecutionListener` 上移至 `audit/ai/agentloop/`（公共包），aimem 改引公共实现；`PiAgentTools` 的工具定义/分发框架抽为 `AgentToolbox`（工具注册表 + definitions() 生成 + dispatch + receipt 留痕），read/grep/find/submit_findings 留在 aimem 作为注册方。
2. **双宿主工具适配**：新增 `AgentToolAdapter`——把 Native 侧 `AgentTool`（supplement_methods、RagSearchTool）包成 AgentToolbox 可分发的形态。效果：**一份工具实现，两个运行时都能挂**。S4 的 expand_frontier/query_callers 落在 AgentToolAdapter 上，天然与 S9 解耦（先合哪个都不返工）。
3. **流式桥**：`TurnRunner.complete(messages, tools)` 目前无增量语义——扩展 `StreamingTurnRunner`（complete + StreamDeltaListener 直通 AuditLlmClient 的 SSE delta），Phase B 的 parity 硬项在此解决。

### 4.2 Phase B · 契约对齐（Pi 实现 Native 能力清单）

| # | 能力项（Native 现状） | Pi 侧对齐方式 |
|---|----------------------|---------------|
| 1 | Scene 语义：AUDIT（requireIntactContextChain、内循环补码）、CHAT/REPORT 单次 | `PiScenePolicy`：AUDIT=多轮+工具；CHAT/REPORT 强制单轮（maxTurns=1 语义、不注册工具），杜绝闲聊场景承担 agent 开销 |
| 2 | Outcome 契约：fullAnswer/fullThinking/error/errorCode/model | `OutcomeAdapter`：final-turn 收割（PiAgentLoop 已有 finalTurn 处理）+ `emit_answer` 显式收束工具双通道；thinking 取 delta 流 |
| 3 | 内循环补码：need_more → supplement_methods → 再审 | 补码即工具调用（AgentToolAdapter 挂载），Pi 天然多轮；`maxIterations=3` 映射为轮次预算配置 |
| 4 | 会话与历史：AiChatSession、回放、`conversationId` 兼容字段 | 消息列表种子化：历史（AuditChatHistoryReplayer）→ 首轮 messages；会话服务照旧，SSE 字段不变 |
| 5 | Prompt 组装：AuditPromptBuilder 权威 + 技能（SkillPromptComposer/SkillScriptRunner） | AUDIT 场景禁用 Pi 的 skill 目录自加载（空 catalog/专用固定 catalog），系统提示仍由 AuditPromptBuilder 产出——**prompt 权威不换手** |
| 6 | 错误与限流：LlmErrorClassifier、429 指数退避、超时 | 共享同一分类器（已同包）；退避/超时配置沿用 `ai.audit.*` 既有键 |
| 7 | 预算：补码 24k/轮、segment 轮次、工具输出 clip | 统一 budget 配置面：`agentloop.tool-output-max-chars` 等对齐既有 12k/32k/24k 三值并 config 化（缺省=现值，零漂移） |
| 8 | 观测：NativeAgentMetrics、AiAuditLogService 事件 | ExecutionListener 桥接：toolStarted/Completed → metrics + 工具时间线事件（S4 前端数据源在双运行时同构）；**落库后端复用 TODO-068（协作者 2026-09-24 已合入）的 Agent 事件持久化/脱敏/分页 API**——AI_MEM 运行记录页已接同源，审计场景接入即同构 |
| 9 | 取消与生命周期：checkAbort、EngineCancelProgressReporter | ExecutionListener.checkAbort 接既有取消登记 |
| 10 | RAG seam：RagSearchTool（503 暂停） | AgentToolAdapter 原样挂载，行为不变 |

### 4.3 Phase C · 影子对照与逐场景切换

```
ai.audit.agent-runtime:
    NATIVE     默认。走现实现（Phase B 期间 Pi 代码在库但不被调用）
    PI_SHADOW  主路径仍 Native；同请求异步跑 Pi，双结果落对照表（不返回用户）
    PI         走 Pi。回退=改回 NATIVE（配置级，秒级）
```

- **对照断言（不比文本等价，比契约等价）**：schema 合法率、S2 链契约通过率（INV-4）、错误率/错误码分布、轮次与成本、端到端时延。`PI_SHADOW` 对照报告进 `AiAuditLogService`，TaskMonitor 批卡片显示 runtime 徽标便于灰度观察。
- **切换顺序**：audit 场景先（有链契约与超集校验兜底，最可观测）→ chat → report。每步烘焙窗口：对照报告连续 N 批无契约回归（N 默认 10）才翻转下一场景。
- **退役**：全场景 PI 稳定一个发布周期后，清理 PR 删除 Native 内循环实现（SupplementMethodsTool 等已由 Adapter 迁移）；`NativeAgentRuntime` 保留为门面类委托 Pi（或改名 + @Deprecated 旧名），调用方仍零改动。

### 4.4 前端增量（AICodeaudit/frontend，随本方案补充）

1. **runtime 徽标**：`TaskMonitor.tsx` 批卡片与 `VulnerabilityAiAuditDrawer` 头部显示 NATIVE / PI / PI_SHADOW 徽标（灰度可观测）；`Settings` 关于区显示当前 agent-runtime 与实现版本。
2. **工具时间线数据源统一**：S4 的 `AIThinkingPanel` 工具时间线改读 ExecutionListener 事件流（双运行时同构），PHASE B 后 Native/Pi 的工具展示无差异。
3. **对照报告入口**（PI_SHADOW 期间）：TaskMonitor 批详情增加「运行时对照」抽屉，展示双跑契约等价指标；NATIVE/PI 模式下隐藏。

## 5. 实施顺序

- **PR-A1**：PiAgentLoop/TurnRunner/ExecutionListener 上移公共包 + aimem 改引 + 回归（AI_MEM 扫描全绿，零行为变化）。
- **PR-A2**：AgentToolbox 抽取 + AgentToolAdapter（supplement_methods/RagSearchTool 双宿主）+ StreamingTurnRunner + 单测。
- **PR-B1**：PiScenePolicy + OutcomeAdapter + 会话/预算/取消对齐（§4.2 全表）+ parity 单测（对照矩阵：scene × outcome 字段 × 错误分类）。
- **PR-C1**：agent-runtime 三态开关 + PI_SHADOW 对照表与报告 + runtime 徽标/对照抽屉。
- **PR-C2**：审计场景翻转（试点项目）→ 烘焙 → chat/report 翻转。
- **PR-D**：退役清理（删 Native 内循环，门面委托 Pi + @Deprecated）。

## 6. 验收标准

- [ ] 门面零破坏：全部调用方（Orchestrator/聊天/报告/S6 scope_audit 编译期与运行期）零改动合入（PR 评审核对 diff 仅限 runtime 包）。
- [ ] AI_MEM 零回归：上移后 AI_MEM 扫描行为与指标与基线一致（InternalFast/现有用例全绿）。
- [ ] parity 清单可执行：§4.2 十项各有对应单测/集成断言；CHAT/REPORT 在 PI 下单轮、无工具调用（防 agent 开销泄漏）。
- [ ] 契约等价：PI_SHADOW 连续 ≥10 批，链契约通过率与 NATIVE 差 ≤1 个百分点、错误码分布无新增类别、时延 P90 偏差 ≤20%（阈值可调，超标不翻转）。
- [ ] 回退演练：PI 翻转后一键回 NATIVE，批处理不中断、会话可续（端到端用例）。
- [ ] 退役后：仓库无 Native 内循环残余（唯一大脑），AI_MEM 与审计同一 loop 实现。
- [ ] 台账回写 TODO-077。

## 7. 风险与对策

| 风险 | 对策 |
|------|------|
| Pi 循环语义与审计内循环不等价（补码时机、收敛条件差异） | 补码=工具调用后收敛条件 config 对齐；PI_SHADOW 对照先行；翻转仅限有链契约兜底的 audit 场景先试 |
| chat/report 被 agent 化拖慢（多轮/工具开销） | PiScenePolicy 硬约束单轮零工具；parity 时延纳入对照指标 |
| prompt 权威漂移（Pi skill 自加载 vs AuditPromptBuilder） | §4.2-5 明令 AUDIT 禁用目录自加载，prompt 组装单测锁定 |
| 双实现并存期工具重复维护 | AgentToolAdapter 单实现双宿主，新增工具只写一次 |
| 上移破坏 AI_MEM（公共化牵动 3300 行 PiAgentTools） | PR-A1 只上移 loop/接口，PiAgentTools 拆移随 PR-A2 分步；AI_MEM 回归是每步合并门槛 |
| 影子双跑成本翻倍 | PI_SHADOW 仅试点项目+抽样批次开启；对照达标即关 |

## 8. 关联

- 母方案 §4 KD1（一个大脑）、§7 积木表 PiAgent 行（升格说明）。
- 自建 Agent 方案 KD4（「本期不合并」例外由本方案解除并升格为取代）。
- 后继：S8（统一运行时之上的巡检纪律与基准）；解耦：S4 工具经 AgentToolAdapter 与本方案互不阻塞。
