# 开发设计方案：Agent 运行时韧性与收敛整改

| 字段 | 值 |
|------|----|
| 文档标题 | Agent 运行时韧性与收敛整改（止血包 / 场景策略 / 上下文账本 / 断点续跑 / 模型层韧性 / 运行时收敛） |
| 日期 | 2026-10-23 |
| 状态 | W0–W3 已实施完成、W4 部分完成（fallback 链降范围待产品决策）、W5 未开工（前置 TODO-162）；台账 TODO-165~170（2026-10-23 登记，见文末实施记录） |
| 主工程 | `AICodeaudit/backend`（少量涉及 `security-agent-verifier` 之外的运行时边界不动） |
| 关联文档 | `开发设计方案-AI能力六项问题整改.md`（TODO-159~164，A2/A4 与本方案联动）、`docs/自建Agent体系设计开发方案.md`（Dify 拆除基线）、`contracts/feature-flags.md` |
| 问题来源 | 2026-10-23 Agent 缺陷分析（运行时层五项：迁移债组合爆炸、轮次双标准、上下文无账本、失败处理粗糙、模型层无 fallback） |
| 硬约束 | backend / backend-scan-orch 仅 JDK 8（禁 `var`、`List.of`、`CompletableFuture.delayedExecutor` 等 Java 9+ API）；Spring Boot 2.7；增量 PR 可独立合入；所有新开关默认值=现状，登记 `contracts/feature-flags.md` |

> **实施记录（2026-10-23，TODO-165~169 代码级完成，详见 TODO.md 台账）**
> - **W0 止血包 [完成]**：NPE 判空前移；`AgentCancelledException` 取消穿透（编排器两处 run 调用点接球转 `failed(AUDIT_CANCELLED)`）；`ClipMode.HEAD_TAIL` 技能契约文档保头尾；chat 白名单改 `toolNames()` 单源（grep 行截断经核实本已带标记未改）。
> - **W1 场景策略 [完成，轮预算默认未调]**：`PiScenePolicy` 完整化 + `forInspection` + `scene.audit.*` 配置族（零漂移）+ `turnBudgetExhausted` seam；审计轮预算 2→6 按纪律留待对拍。
> - **W2 上下文账本 [完成，默认关]**：Ledger（估算+权威回填校准）/Compactor（载体保护+协议安全边界）/Governor 四链路接线（audit/chat/shadow-quiet/巡检）；RAG query 头尾各 600 修复。
> - **W3 失败分类与续跑 [完成]**：六类矩阵；`TIMEOUT_PARTIAL` 端到端并**连带修复存量 bug**（编排器超时码 `"timeout"` vs 运行时 `"TIMEOUT"` 大小写不匹配，「超时有部分答案」放行从未生效）；就地恢复 + 跨 run 断点续跑（同开关 `ai.audit.run-resume-enabled`：种子机制 `seedMessages`/`rebuildSeedMessages` 原已就绪，**2026-12-16 触发点接线**于 `NativeAgentRuntime.runViaAgentGraph` 运行时侧——整 run 至多恢复一次，同 runId 续写而非 `-r2`，详见 §W3 实施记录）；孤儿批次 skipAudited 自动续跑（默认关）；SSE 终态闭锁去自旋；派发 64 分片。**偏差**：异步退避未做（需调用链异步化，风险不成比例）。
> - **W4 模型层韧性 [部分]**：流池有界化（`max(8,2×CPU)`+队列 256+CallerRuns）；影子采样 `ShadowSampleGate`（确定性哈希+60s 花费窗，rate=1.0 零漂移）。**fallback 链降范围**：核实 `AiProviderEntry` 无默认模型字段、每用途单绑定——「换端点用哪个模型」缺数据支撑，需产品决策后另列。
> - **W5 [未开工]**：前置 TODO-162（replay 夹具）未就绪；W0–W4 已全部落在收敛后保留侧。
> - **验证**：backend 全量 `mvn -pl backend -am test`（三模块 reactor）= 2468 tests / 0 fail / 0 error / 1 skip，BUILD SUCCESS（JDK 8）；新增 5 测试类 35 例；feature-flags.md 登记 9 键。

> **一句话**：不改审计语义，只治理运行时——先用止血包修掉三个确定的 bug（NPE、取消触发重跑、截断丢契约尾部），再把「轮次 / 工具 / 输出 / 预算」收进单一场景策略、给对话加 token 账本与压缩、给失败加分类矩阵与断点续跑、给模型调用加 fallback 与异步退避，最后在 A4 replay 夹具的保护下把三套运行时收敛为一套内核。**W0~W4 不依赖 A4 可先行，W5 以 A4（TODO-162）为前置。**

---

## 0. 结论先行

| 问题 | 工作包 | 交付物 | 新开关（默认） | 估算 |
|------|--------|--------|----------------|------|
| P0 三个确定 bug（NPE / 取消触发重跑 / 截断丢尾）+ 白名单双源 | **W0 止血包** | NPE 前移判空、`AgentCancelledException` 穿透、keepTail 截断、chat 白名单单一事实源 | 无（纯修复） | 2–3 人日 |
| P1 轮次/工具/输出/预算散落三处、审计与巡检深度差一个数量级 | **W1 场景策略统一** | `PiScenePolicy` 扩展为完整场景策略（含巡检场景），配置族 `ai.audit.scene.*`，审计轮预算 2→6（replay 对拍后调默认） | `ai.audit.agent-max-inner-rounds`（先=2 现状，对拍后提 6） | 3–5 人日 |
| P2 对话上下文无 token 总账、截断一律掐头丢尾、超窗靠 Provider 报错 | **W2 上下文账本与压缩** | `ContextBudgetLedger` + `ContextCompactor`（载体保护式压缩）、keepTail 截断模式、RAG 查询取尾部 Sink 段 | `ai.audit.context-ledger-enabled`（false） | 8–10 人日 |
| P3 单轮失败整 run 报废、吞异常降级重跑、批任务无断点续跑、SSE 自旋占线程 | **W3 失败分类与断点续跑** | `AgentFailureClassifier` 六类处置矩阵、基于 conversation log 的 run 恢复、批任务重启自动续跑（skipAudited）、派发分片、SSE 回调化 | `ai.audit.run-resume-enabled`（false）、`ai.audit.batch-resume-on-restart`（false） | 10–14 人日 |
| P4 无跨 Provider fallback、Thread.sleep 同步退避、影子双倍成本无采样、流线程池无界 | **W4 模型层韧性** | fallback 候选链（快照可见）、共享调度器异步退避（退避期释放许可）、影子采样与预算帽、`STREAM_EXECUTOR` 有界化 | `ai.audit.provider-fallback-enabled`（false）、`ai.audit.agent-shadow-sample-rate`（1.0=现状） | 8–12 人日 |
| P5 三运行时 × 两循环 × 两技能 × 两 prompt 迁移债 | **W5 运行时收敛**（前置 TODO-162） | 单循环内核（AgentGraphRunner 泛化）、NATIVE 内循环删除、技能/prompt 单一注册表 | 退役 `agent-runtime` 三态 → 单态 + shadow 采样 | 15–20 人日 |

**路线**：W0（立即）→ W1/W2 并行 → W3 → W4 →（等 A4 replay 夹具就绪）→ W5。总计 46–64 人日，1.5 人并行约 9–12 周。

---

## 1. 问题定义与现状证据

> 判定标准同六项整改方案：只列代码可核对的事实。以下行号以 2026-10-23 工作区为准。

### P0 三个确定 bug + 一个双源漂移

1. **先解引用后判空**：`audit/ai/agentloop/AgentGraphRunner.java:174-179`——`tokensInTotal += result.getPromptTokens()` 在 `if (result == null)` 之前执行，`executeTurn` 返回 null 必 NPE；该 NPE 又被 `NativeAgentRuntime.runViaAgentGraph` 的兜底 catch 吞掉降级 NATIVE（`NativeAgentRuntime.java:418-421`），错误被双重掩盖。
2. **取消信号触发全新 LLM 调用**：PI 路径在 `GraphListener.onTurnStarted` 里以裸 `RuntimeException("AUDIT_CANCELLED")` 表达取消（`NativeAgentRuntime.java:376-379` 附近），外层 `catch (Exception e)` 不区分类型一律 `log.warn` 后整单重走 NATIVE 手卷内循环——用户点取消反而多付一次模型调用。
3. **截断丢契约尾部**：所有裁剪一律 `substring(0, limit)`——`AgentToolbox.capOutput`（147-155）、`PiAgentLoop.clipToolOutput`（302-311）、`AuditChatHistoryReplayer.cap`（185-191）；而 `PiAgentLoop.java:36-37` 注释明确技能文档「must retain their tail」（输出契约在尾部），实现与契约自相矛盾。
4. **chat 工具白名单双源**：`NativeAgentRuntime.CHAT_AGENT_TOOL_WHITELIST`（143-146）与 `ChatAgentToolboxConfig` 注册清单（27-32）靠注释「保持一致」维系，漂移即运行期 UNKNOWN_TOOL。

### P1 场景参数三处散落、深度双标准

- 巡检循环默认 48 轮（`AiMemEngineProperties agent.max-turns:48`）；审计 PI 路径实际 `max(3, min(maxInnerRounds+2, 16))`、`maxInnerRounds` 默认 2 → 实际 4 轮（`PiScenePolicy.forScene` 36-44、`NativeAgentAuditContext:24`）；chat 8 轮（`chat-agent-max-turns:8`）。同一平台三种「Agent 深度」，且 4 轮要覆盖首轮判定 + 补码 + 链契约修复轮（`runChainContractRepairRound`）明显不足。
- 轮次/输出上限/clip 限额分布在 `PiScenePolicy`、`AiMemEngineProperties`、`NativeAgentRuntime` @Value、`AgentGraphRunner.maxToolOutputChars` 四处，无单一权威。
- 佐证：`agent-runtime-pi-audit` 默认已 `true`（S9 Phase C 已翻转），审计主路径就是 PI，NATIVE 仅剩兜底职责——轮预算问题在主路径上真实生效。

### P2 上下文无全局账本

- `PiAgentLoop` 的 `messages` 只增不减（270-274），64 轮 × 每轮最多 12k 工具消息可超任何模型窗口；除单条 clip 外无对话级 token 账本、无滑窗/摘要压缩，超窗只能等 Provider 报错后整 run 报废。
- `enrichWithRag` 用 prompt 前 1200 字符做检索 query（`NativeAgentRuntime.java:717-719`），Sink 段在尾部永远不参与检索。
- chat 会话历史仅「条数 × 单条字符」双限（12 条 × 6000 字符），无 token 总量口径。

### P3 失败处理粗糙、无断点续跑

- Pi 循环对超时/异常 finishReason 直接 `throw IllegalStateException`（`PiAgentLoop.java:113-123`），已消耗的 N-1 轮全部丢弃；异常路径不落 checkpoint。
- PI→NATIVE 兜底吞一切异常（含取消），成本翻倍且不可预测（见 P0-2）。
- 超时但已有部分内容的响应：`retriable` 要求 `!result.hasAnswer()`（`SkillEngineInvoker.java:266`），半截答案直接上抛，Pi 循环整轮报废——部分产出无定义语义。
- 批任务队列仅存内存：重启即全部标 failed（`AiAuditBatchJobStartupRecovery.java:24-35` 自述「执行队列仅存内存、重启后不可恢复」）；`auditBatch` 一次性构建全量 CompletableFuture 再 join（598-606），千级 finding 同时驻留内存。
- `subscribeProgress` 以 `Thread.sleep(1500)` 自旋占住 servlet 线程直至终态（`AiAuditBatchJobService.java:205-211`）；`jobExecutor` 为 1–4 线程 + 32 队列 + `CallerRunsPolicy`——队列满时整批审计在 HTTP 请求线程上执行。

### P4 模型层单点与同步阻塞

- `AiModelRouter.resolve` 单绑定、失败即失败（59-110「不静默降级」）；重试只打同一 endpoint——单 Provider 故障 = 全平台审计停摆。
- 重试退避是调用线程 `Thread.sleep`（`SkillEngineInvoker.java:293-298,410-415`）：批量档最坏 180s 超时 + 3×120s 退避 ≈ 9 分钟占用一个批次线程，退避期间不释放 AIMD 并发许可。
- `PI_SHADOW` 影子模式每次双跑完整 LLM 链路（`NativeAgentRuntime.java:256-287`），无采样比例、无预算帽（对比：链融合已有 `chain-fusion.shadow-sample-rate` 先例，370-371 行）。
- `AbstractSseLlmClient.STREAM_EXECUTOR` 为无界 cachedThreadPool（35-39）。

### P5 迁移债组合爆炸

- 三运行时（NATIVE/PI/PI_SHADOW）由 `ai.audit.agent-runtime` 三态 + 三个场景级翻转 + `chat-agent-loop` 共 5 个开关加 Bean 缺席降级共同路由（`NativeAgentRuntime.java:50-51,107-124,200-249`）。
- `PiAgentLoop` 与 `AgentGraphRunner` 语义重叠（后者注释自认「同一 SPI」），同一修复打双份补丁（TODO-130 漏设 toolName 全 NULL 即例证，`AgentGraphRunner.java:233-235`）。
- 两套技能（YAML 清单 PROMPT/SCRIPT vs SKILL.md 渐进披露）、两套 prompt（Pi 硬编码 vs DB `Audit_prompt` 模板，占位符拼错仅静默空段，`AuditPromptBuilder.java:61-70`）。
- 上帝类：`HitDefectAuditOrchestrator` 4941 行、`PiAgentTools` 3451 行。

---

## 2. 目标与非目标

### Goals

- **G-0**：三个确定 bug 清零；取消信号在任何路径不触发新 LLM 调用。
- **G-1**：轮次、工具白名单、输出上限、clip 策略、预算绑定收进单一场景策略对象；巡检/审计/chat 三场景同一工厂产出。
- **G-2**：每次模型调用前过 token 账本；超窗先压缩再发送；任何截断带标记且不丢契约尾部。
- **G-3**：失败六分类处置；可恢复失败支持 run 级断点续跑与批任务重启续跑；SSE 不再自旋占线程。
- **G-4**：Provider 故障可 failover 且实际所用模型在结论/日志/指标三处可见；退避不占批量线程；影子可采样限费。
- **G-5**：单一循环内核 + 单一技能注册表 + 单一 prompt 注册表；退役 `agent-runtime` 三态开关；等价性以 A4 replay 夹具证明。

### Non-Goals

- 不改审计判定语义、prompt 业务内容、SAST/污点引擎（那是六项整改方案与母方案的地界）。
- 不做技能脚本沙箱（seccomp/容器）——另立安全债条目，本方案只在技能注册表统一时预留 tier 枚举。
- 不拆 `HitDefectAuditOrchestrator`/`PiAgentTools` 上帝类——只在 §5.W5 列拆缝建议，独立立项。
- 不升级 JDK / Spring Boot / 异步框架（WebFlux 化不做）。
- 不做多模型投票、自动重试无限化。

---

## 3. 统一不变量（机器可检验）

| 编号 | 不变量 | 检验方式 |
|------|--------|----------|
| INV-R0 | 取消信号穿透一切兜底/重试，之后不再发生新的 LLM 调用 | 单测：mock TurnRunner 首轮抛 `AgentCancelledException`，断言 fallback 路径未被进入、invoker 调用数=取消前 |
| INV-R1 | 任何截断输出必须含截断标记；技能文档裁剪保留尾部契约段 | 单测：超长技能文档 keepTail 后断言尾部 N 字符存在且含 `[...截断...]` 标记 |
| INV-R2 | 发送前上下文估算 ≤ 窗口预算 − 预留；超限必须先压缩；压缩不得裁剪 system 与首条 user 载体 | 构造 64 轮 × 12k 用例：断言无 CONTEXT_OVERFLOW 泄漏、载体逐字保留（对齐 AuditChatHistoryReplayer 的链完整性校验思想） |
| INV-R3 | 断点续跑幂等：同 runId 恢复 N 次，已提交 findings/指纹集不变、token 账本累计单调不重置 | 恢复幂等单测（kill -9 模拟：截断 conversation log 后恢复） |
| INV-R4 | failover 实际使用模型必须落 model snapshot，且结论、`agent_conversation_log`、指标三处一致 | fallback 用例三处断言一致；未开启 fallback 时行为=现状（默认关） |
| INV-R5 | 内核收敛等价：同一 replay 夹具下旧/新内核 outcome 字节级一致（口径同 INV-A3） | A4 record/replay 回归（W5 合并门禁） |

---

## 4. 路线与依赖

```
W0 止血包（立即，无依赖）
   │
   ├─► W1 场景策略统一 ─┐
   │                    ├─► W3 失败分类与断点续跑 ─► W4 模型层韧性
   └─► W2 上下文账本 ──┘                                   │
                                            TODO-162 (A4 replay 夹具)
                                                            ▼
                                                   W5 运行时收敛（删 NATIVE/统一技能/统一 prompt）
```

- W1/W2 无相互依赖可并行；W3 依赖 W1（错误分类要引用场景预算）与 W2（CONTEXT_OVERFLOW 处置依赖账本）；W4 依赖 W3 的失败分类（failover 只在 PROVIDER_FATAL 类触发）。
- W5 硬前置是 A4 的 replay 夹具（没有确定性裁判不动内核）；W0~W4 全部向前兼容 W5（它们落在将被保留的一侧：AgentGraphRunner/场景策略/账本/分类器）。

---

## 5. 工作包详解

### W0 止血包（2–3 人日，单 PR 或拆两个）

1. **NPE 修复**：`AgentGraphRunner.run` 中 `if (result == null) return OutcomeAdapter.toOutcome(...)` 前移到 token 累计之前（174-179 行重排）。单测：TurnRunner 返回 null → 正常降级 outcome，无 NPE。
2. **取消穿透**：新增 `audit/ai/agentloop/AgentCancelledException extends RuntimeException`；`onTurnStarted` 的取消检查改抛该类型；`runViaAgentGraph` 的 catch 拆为 `catch (AgentCancelledException e) { throw e; } catch (Exception e) { 现状兜底 }`；编排器侧对该类型走既有 cancel 台账（不新增状态）。INV-R0 单测必须先行。
3. **keepTail 截断**：`AgentToolbox.capOutput` 与 `PiAgentLoop.clipToolOutput` 增加 `clip(text, limit, ClipMode.HEAD_TAIL)`——保头 25% + 保尾 75%、中间插 `[...截断 N 字符...]`；技能文档读取（PiSkillCatalog 路径）强制 `HEAD_TAIL`，兑现 36-37 行注释契约；grep 单行截断加 `…` 尾标。普通工具输出保持现状 HEAD 模式（行为不变，仅技能文档切换）。
4. **chat 白名单单一事实源**：删除 `CHAT_AGENT_TOOL_WHITELIST` 常量，`forChat` 的白名单由 `ChatAgentToolboxConfig` 注入的 Bean 提供（注册清单即白名单）；加一致性契约测试（注册名集合 == forChat 白名单）。

**验收**：四个单测全绿；既有 `mvn -pl backend test` 无回归；无新开关。

### W1 场景策略统一（3–5 人日）

**设计要点**

1. `PiScenePolicy` 扩展字段：`maxTurns`、`allowedTools`、`maxToolOutputChars`、`clipMode`、`contextWindowTokens`（W2 消费）、`turnBudgetReason`（对齐 A2 `BUDGET_TURNS` 口径）。新增 `forInspection(AiMemEngineProperties)`——巡检 48 轮收进同一工厂；`forChat`/`forScene` 保持现值。**纯搬家不改数值**（数值调整见第 3 点单独拍板）。
2. 配置族收敛：`ai.audit.scene.audit.max-inner-rounds`、`ai.audit.scene.chat.max-turns`、`ai.audit.scene.inspection.max-turns`——旧 key 读取兼容（沿用 357-358 行已有的旧 key 兼容模式），`contracts/feature-flags.md` §4 登记。
3. **审计轮预算 2→6**：`maxInnerRounds=2` 时 PI 实际 4 轮，无法覆盖「首轮判定 + 补码 + 链契约修复轮」；提默认到 6（实际 8 轮）。**流程纪律**：先合搬家 PR（默认仍 2），在 replay 夹具或试点批次对拍（结论分布/成本增幅）后再提默认，PR 里记录对拍数据；对齐六项方案 §13 开放问题 2（巡检预算上调同口径）。
4. 轮次消耗回写 `CoverageLedger`/`auditSummary.bound`（BUDGET_TURNS）——与 TODO-160 A2 的接线点，本包只留 seam 不做 A2 的展示。

**验收**：三场景策略单测锁定数值来源唯一；审计试点批次对拍记录落 `docs/`；旧 key 兼容测试。

### W2 上下文账本与压缩（8–10 人日）

**设计要点**

1. `ContextBudgetLedger`（进程内，按 runId）：发送前估算（chars/4 启发式，JDK 8 无 tokenizer 依赖）+ 发送后以 `result.getPromptTokens()` 权威回填修正系数；窗口预算 `ai.audit.context-window-tokens`（默认 131072）、预留 `ai.audit.context-reserve-tokens`（8192，收束轮答案空间）。
2. `ContextCompactor`：估算超阈值时压缩——保 system + 首条 user 载体逐字（复用 `AuditChatHistoryReplayer` 的载体/contextVersion 校验语义）+ 最近 K=3 轮逐字，中段替换为结构化摘要（每轮一行：`turn N: tool=read file.java (receipt r-12, 4200c clipped)`）；`PiAgentLoop` 的 findings checkpoint 与收据台账不入压缩（它们在工具侧状态，不在 messages）。
3. 接线点：`AgentGraphRunner.run` 与 `PiAgentLoop` 每轮 `executeTurn` 前过账本；超限先压缩再发送，仍超限产出 `CONTEXT_OVERFLOW` 错误码（W3 分类矩阵消费，而非让 Provider 报模糊错）。
4. RAG 查询修复：`enrichWithRag` 的 query 改取 prompt 尾部 Sink/规则段（`{Slink}` 附近窗口），或头尾各 600 字符拼接。
5. 开关 `ai.audit.context-ledger-enabled` 默认 false：关闭时行为=现状（账本仍静默记账供指标，不压缩不拦截）。

**验收**：INV-R1/INV-R2 用例；64 轮 × 12k 构造用例从「Provider 报错报废」变为「压缩后完成」；关闭开关回归现状。

### W3 失败分类与断点续跑（10–14 人日）

**设计要点**

1. `AgentFailureClassifier` 六类处置矩阵（对齐 SkillEngineInvoker 现有 `LlmErrorClassifier`，不重复造分类，只补处置）：

   | 类别 | 判定 | 处置 |
   |------|------|------|
   | CANCELLED | `AgentCancelledException` / 取消标志 | 穿透，不重试不兜底（W0 已做，此处收口为矩阵） |
   | CONFIG | 端点未配/协议不支持/Bean 缺席 | 快速失败，错误码直出，不兜底不重试 |
   | PROVIDER_TRANSIENT | 限流/瞬时流错误（`isRateLimit/isTransientStream`） | 同端点退避重试（W4 异步化） |
   | PROVIDER_FATAL | 401/403/404/5xx/连接拒绝/超时无产出 | W4 failover 候选；fallback 关闭时=现状失败 |
   | TIMEOUT_PARTIAL | 超时且 `hasAnswer()`（半截答案） | **定义语义**：不再整 run 报废——outcome 携带部分文本 + `timeout-partial` 标记，编排器按「需要人工复核 + review_reason=TIMEOUT_PARTIAL」落库（复用 SUPPLEMENT_EXHAUSTED 同类通道，`forcedReviewReason` 加一枚举） |
   | CONTEXT_OVERFLOW | W2 账本产出 | 压缩后重试 1 次，仍溢出转人工复核 |

2. **run 级断点续跑**（`ai.audit.run-resume-enabled`，默认 false）：利用既有资产——`AgentConversationLogService` 已逐轮逐消息落库（含 runId 分组）、`AgentGraphRunner.run(seedMessages)` 已有种子参数。失败 run 落 `resumable` 标记后，恢复 = 从 conversation log 重建 seedMessages 重开 run（续 runId 加 `-r2` 后缀），`ContextBudgetLedger` 跨恢复累计（防无限续跑：续跑次数上限 1），Pi 侧 findings checkpoint 合并去重已有、不重复落库。**不新增表**（conversation log 即 checkpoint）；只加恢复入口与幂等守卫。
   > **实施记录（2026-12-16，触发点接线）**：触发点下沉到运行时 `NativeAgentRuntime.runViaAgentGraph`（编排器零改动），不需要独立的 `resumable` 落库标记——失败 outcome 在进程内直接判定。与本节设计稿的三处差异：①续跑**沿用同一 runId**（不加 `-r2`）：前端时间线/消息日志按 runId 跟随，续跑段轮号经 `AgentGraphRunner.turnOffset` 接着失败段往下编；②恢复预算是「整 run 至多一次」——就地恢复（`recoveryAttempts>0`）已用则不再续跑，续跑 run 自身关闭就地恢复；③墙钟不翻倍：续跑只拿原预算的剩余部分，不足一个单轮帽则放弃。只救 PROVIDER_FATAL / UNKNOWN_FATAL 且错误文本不含鉴权/计费/模型不存在类确定性失败；墙钟超时、上下文溢出、超时半截答案不续（后者已由 TIMEOUT_PARTIAL 通道落「需人工复核」）。种子 = 本轮会话历史种子 + 本 run 留痕（`rebuildSeedMessages(defectId, runId, max)` 指定 runId；`AuditRunResume.closeDanglingToolGroups` 修剪未闭合的工具调用组防 Provider 400；种子内 tool 回执回放证据台账）。
3. **批任务重启续跑**（`ai.audit.batch-resume-on-startup`，默认 false）：`AiAuditBatchJobStartupRecovery` 从「标 failed」改为「以 `skipAudited=true` 自动重新入队」（语义已有，`PostScanAutoAiAuditListener.java:91`），job 记录 `resumedFromJobId` 链；用户显式取消的 job 不自动续。
4. **派发分片**：`auditBatch` 的全量 future 构建改为按 64 一组分批构建-join-下一批（semaphore 并发语义不变），千级 finding 不再同时驻留千级 future。
5. **SSE 去自旋**：`subscribeProgress` 的 `Thread.sleep(1500)` 循环改为 jobReporter 终态回调 `emitter.complete()` + 共享 `ScheduledThreadPoolExecutor` 超时看护（SseEmitter 本身异步，不应占线程自旋）；保留一个低频（10s）兜底查库以防回调丢失。
6. **jobExecutor 拒绝策略**：32 队列满时不再 `CallerRunsPolicy`（HTTP 线程跑整批），改拒绝并落 job 状态 `queued`（DB 已有 job 实体），由现有 executor 空闲后拾取。

**验收**：INV-R0/INV-R3 用例；kill -9 模拟（跑批中重启容器）恢复后 findings 指纹集不变；TIMEOUT_PARTIAL 用例不再产生「整 run 无产出」；关闭两开关回归现状。

### W4 模型层韧性（8–12 人日）

**设计要点**

1. **fallback 候选链**（`ai.audit.provider-fallback-enabled` 默认 false）：`AiModelRouter` 新增 `resolveChain(scene)` 返回有序候选（主绑定 + 同能力档位备选，来源=既有供应商注册表 TODO-126 资产）；`SkillEngineInvoker` 仅在 PROVIDER_FATAL 且同端点重试耗尽后 failover 下一候选。**快照可见**：每次尝试把实际 provider/model 写入 outcome（`request.snapshotModel` 字段已有），结论、conversation log、`NativeAgentMetrics` 三处一致（INV-R4）；failover 事件进 `ai_audit_log`。退避与 failover 的关系：限流→退避同端点；致命→直接 failover（不浪费退避窗口）。
2. **异步退避**：新增共享 `ScheduledThreadPoolExecutor`（2 线程）；重试等待改为「释放 AIMD 许可 → 调度延迟任务 → 重新获取许可再发起」。JDK 8 实现：手动 `CompletableFuture` + scheduler 回调 complete，不依赖 `delayedExecutor`。批量线程在退避期可服务其他 target（AIMD governor 的许可语义不变）。
3. **影子采样**：`ai.audit.agent-shadow-sample-rate`（默认 1.0=现状全量）+ `ai.audit.agent-shadow-max-tokens-per-batch`（默认 200000）：复用链融合的确定性采样模式（defectId 哈希，`chain-fusion.shadow-sample-rate` 先例，application.properties:370-371）；超帽后本批剩余 target 只跑主路径。
4. **STREAM_EXECUTOR 有界化**：cachedThreadPool → 固定 `max(8, 2×CPU)` + 有界队列 256 + `AbortPolicy`（拒绝时该次流调用同步降级执行，保不炸进程）。

**验收**：INV-R4；主 Provider 401 构造用例走备选且结论模型字段=备选；关闭开关零漂移（A/B 指纹对拍，模式同 TODO-095~101 的零漂移验收）；退避期许可释放的单测（许可可用数恢复）。

### W5 运行时收敛（15–20 人日，前置：TODO-162 replay 夹具）

**设计要点（按 PR 粒度递进，每步 replay 等价后才走下一步）**

1. **PR-1 巡检迁移**：`PiAgentLoop`（AI_MEM）改为 `AgentGraphRunner` + `forInspection` 策略驱动；巡检特有逻辑（receipt 台账、覆盖账本、checkpoint 合并、末轮保工具的收束差异——见下）留在 `PiAgentTools`/listener 侧。**收束策略统一**：末轮不再「清空 tools 强收」也不「无限保留」，统一为「末轮注入收束提示 + 保留白名单工具」（Pi 循环现行语义，`PiAgentLoop.java:86-92,97-100` 注释已论证优于清空）；`AgentGraphRunner` 的 `finalTurn ? new JSONArray()` 改为策略字段 `finalTurnTools`。
2. **PR-2 NATIVE 删除**：`runViaAgentGraph` 兜底从「整单重走 NATIVE」改为「按 W3 分类矩阵处置」；删除 `runAuditGraph` 手卷内循环与 `applyLastResortSupplement`（其语义已被 PI 工具化补码覆盖，S3 注释自认是安全网——保留同等能力为：矩阵 TIMEOUT_PARTIAL/CONTEXT_OVERFLOW 处置）。`agent-runtime` 三态退化为 `PI` 单态 + `agent-shadow-sample-rate`；`agent-runtime-pi-chat/report` 翻转开关随场景策略统一（W1）自然退役。
3. **PR-3 技能注册表统一**：单一清单 schema——`tier: PROMPT_SECTION | PROGRESSIVE | SCRIPT`、`scenes: [audit, chat, inspection]`；`AuditSkillRegistry` 与 `PiSkillCatalog` 合并为一个注册表按场景+tier 解析；SCRIPT tier 本期只做「默认禁用 chat 触发 + 登记安全债」，沙箱另项。
4. **PR-4 prompt 注册表统一**：prompt 模板（Pi 硬编码 systemPrompt、`Audit_prompt` DB 模板）收进统一注册表（DB 表 `prompt_template`：scene/key/version/checksum/placeholders JSON）；**保存时占位符 schema 校验**（拼错占位符保存即拒绝，消除静默空段）；Pi 硬编码串迁为内置 seed 版本。DDL 走 `ddl-auto版本化迁移方案.md` 的 `V3__` 序列占号。

**验收**：INV-R5（每 PR 一次 replay 全量对拍）；删除后 `mvn -pl backend test` 与巡检测试全绿；`contracts/feature-flags.md` 退役段登记三个下线开关；上帝类拆缝建议（`HitDefectAuditOrchestrator` → BatchPlanner / DispatchGate / PersistenceGate / ContextAssembler）单独出提案不入本包。

---

## 6. 里程碑与 DoD

| 里程碑 | 周期 | 内容 | 退出条件 |
|--------|------|------|----------|
| M0 | 第 1 周 | W0 止血包 | 四修复合入；INV-R0/R1 单测绿；无新开关 |
| M1 | 第 2–4 周 | W1 + W2 并行 | 三场景策略单源；轮预算对拍记录；账本+压缩在构造用例上生效；开关默认关、关=现状 |
| M2 | 第 4–7 周 | W3 | kill -9 续跑演练记录；TIMEOUT_PARTIAL 语义落地；SSE 回调化；派发分片 |
| M3 | 第 6–9 周 | W4（与 M2 尾部并行） | fallback 401 用例；退避许可释放；影子采样灰度参数就绪 |
| M4 | A4 就绪后 5–6 周 | W5 四个 PR | 每 PR replay 等价对拍记录；NATIVE/三态开关/双技能/双 prompt 删除；flag 台账退役登记 |

---

## 7. 开关与灰度

| 开关 | 类型 | 默认 | 回滚 |
|------|------|------|------|
| `ai.audit.agent-max-inner-rounds`（`scene.*` 族） | 参数 | 2（现状）→ 对拍后 6 | 回 2 |
| `ai.audit.context-ledger-enabled` | 灰度 | false（静默记账） | 关=现状 |
| `ai.audit.context-window-tokens` / `context-reserve-tokens` | 参数 | 131072 / 8192 | — |
| `ai.audit.run-resume-enabled` | 灰度 | false | 关=失败即现状 |
| `ai.audit.batch-resume-on-startup` | 灰度 | false | 关=标 failed 现状 |
| `ai.audit.provider-fallback-enabled` | 灰度 | false | 关=单绑定现状 |
| `ai.audit.agent-shadow-sample-rate` | 参数 | 1.0（现状全量） | 回 1.0 |
| `ai.audit.agent-shadow-max-tokens-per-batch` | 参数 | 200000 | 调大/置 0=不限 |
| 退役：`ai.audit.agent-runtime`（三态）、`agent-runtime-pi-chat/report`、`chat-agent-loop` | 退役 | W5 后删除 | — |

登记纪律：新开关全部进 `contracts/feature-flags.md`（§4 运行时段），默认值=现状；数值默认调整（轮预算 2→6）必须附对拍记录走 PR。

---

## 8. 测试与验收命令

```bash
mvn -pl backend test                 # W0/W1/W2/W3/W4 单测与契约
mvn -pl backend-scan-orch test       # 编排器/AiAuditAnswerParser 侧回归
# W5 每 PR：
mvn -pl backend -Dtest=*ReplayEquivalence* test   # A4 replay 夹具对拍（TODO-162 交付后）
# 零漂移对拍（W4 fallback 关/开 A/B，模式同 TODO-095~101）：
#   同项目同 revision 双跑，findings 指纹集一致（fallback 关闭侧）
```

---

## 9. 风险登记册

| # | 风险 | 概率/影响 | 缓解 |
|---|------|-----------|------|
| R1 | keepTail/压缩改变模型行为，结论漂移 | 中/中 | 开关默认关；试点批次对拍（结论分布）；replay 等价（W5 前） |
| R2 | 续跑幂等破绽：恢复重复落 findings / 预算重置 | 中/高 | INV-R3 强制用例；findings 指纹去重已有；续跑上限 1 次 |
| R3 | fallback 引入「更差但可用的模型」拉低审计质量 | 中/高 | 默认关；同能力档位才入链；结论标注实际模型，指标可按模型分组观测 |
| R4 | 删除 NATIVE 后 PI 路径未知缺陷无兜底 | 低/高 | 删除前置：PI 已默认主路径运行一个里程碑 + replay 等价 + W3 分类矩阵承接所有失败处置 |
| R5 | prompt 注册表 DDL 迁移风险 | 低/中 | 走 `V3__` 版本化占号；seed 内置兜底 |
| R6 | SSE 回调化与前端契约破裂 | 低/中 | 事件名/负载不变，只改服务端线程模型；前端仅回归订阅 |
| R7 | 与六项整改（TODO-160/162）抢同一批代码（bound 接线、replay 夹具） | 中/中 | 本方案 W1 只留 seam；W5 显式依赖 A4；排期上 M0–M3 与 A2/A4 并行不冲突 |

---

## 10. 台账登记建议（待评审后登记）

| 建议编号 | 标题 | 依赖 | 主要验收 |
|----------|------|------|----------|
| TODO-165 | W0 Agent 运行时止血包（NPE/取消穿透/keepTail/白名单单源） | 无 | 四单测 + 无回归 |
| TODO-166 | W1 场景策略统一与轮预算收敛 | 165 | 三场景单源 + 轮预算对拍 |
| TODO-167 | W2 上下文 token 账本与压缩 | 165 | INV-R1/R2 + 构造超窗用例 |
| TODO-168 | W3 失败分类矩阵与断点续跑 | 166/167 | kill -9 续跑演练 + TIMEOUT_PARTIAL |
| TODO-169 | W4 模型层 fallback 与异步退避 | 168 | INV-R4 + 零漂移 A/B |
| TODO-170 | W5 运行时收敛（单内核/单技能/单 prompt） | TODO-162 | INV-R5 replay 等价 + 开关退役 |

---

## 附录 代码锚点速查

| 锚点 | 位置 | 问题/用途 |
|------|------|-----------|
| NPE | `agentloop/AgentGraphRunner.java:174-179` | W0-1 |
| 取消裸异常 | `nativeagent/NativeAgentRuntime.java:376-379`（onTurnStarted）、418-421（catch all 兜底） | W0-2 |
| 掐头截断 | `agentloop/AgentToolbox.java:147-155`、`agentloop/PiAgentLoop.java:302-311`、`engine/AuditChatHistoryReplayer.java:185-191` | W0-3 |
| 白名单双源 | `nativeagent/NativeAgentRuntime.java:143-146` vs `agentloop/ChatAgentToolboxConfig.java:27-32` | W0-4 |
| 场景策略 | `agentloop/PiScenePolicy.java:36-53`、`nativeagent/NativeAgentAuditContext.java:24`、`analysis/aimem/AiMemEngineProperties.java`（agent.max-turns:48） | W1 |
| messages 只增不减 | `agentloop/PiAgentLoop.java:270-274` | W2 |
| RAG query 取头 | `nativeagent/NativeAgentRuntime.java:717-719` | W2 |
| 失败即抛 | `agentloop/PiAgentLoop.java:113-123` | W3 |
| 重启标 failed | `audit/ai/AiAuditBatchJobStartupRecovery.java:24-35` | W3 |
| 全量 future | `audit/ai/HitDefectAuditOrchestrator.java:598-606` | W3 |
| SSE 自旋 | `audit/ai/AiAuditBatchJobService.java:205-211` | W3 |
| sleep 退避 | `engine/SkillEngineInvoker.java:293-298,410-415` | W4 |
| 单绑定 | `service/aiprovider/AiModelRouter.java:59-110` | W4 |
| 影子双跑 | `nativeagent/NativeAgentRuntime.java:256-287` | W4 |
| 无界流池 | `engine/client/AbstractSseLlmClient.java:35-39` | W4 |
| 五开关路由 | `nativeagent/NativeAgentRuntime.java:50-51,107-124` | W5 |
| 采样先例 | `application.properties:370-371`（chain-fusion.shadow-sample-rate） | W4 复用 |
