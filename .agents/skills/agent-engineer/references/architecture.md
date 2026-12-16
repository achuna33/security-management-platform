# 本项目 Agent 体系速览

事实取数日期 **2026-12-16**。只写类名、方法名、配置键——行号会漂，不写。代码改了之后这里可能过期，拿不准时按类名搜一遍再下判断。

路径约定：仓库相对路径从 `AICodeaudit/` 或 `docs/` 写起。本文件讲的是缺陷审计这条轨道，Java 代码主要在 backend 模块的 `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/` 下，外循环的 `HitDefectAuditOrchestrator` 就在这个包的根上。**例外**：一部分接口、实体和解析器放在 `backend-scan-orch` 模块里，包名相同（比如 `EntryPatrolAnswerParser`、`AiAuditLogService`、`ProjectFinding`、`AiAuditBatchJob`）。按类名在整个 `AICodeaudit/` 下搜，别只在 backend 里找。

## 一句话架构

一条**固定的流水线**（外循环：筛候选、分组、并发、决定怎么送代码、守门落库），里面包着一个**会自己调工具的循环**（内循环）。模型只负责「看证据、下判断」，不决定流程。整套体系手写，没有用任何 Agent 框架；Java 8、Spring Boot 2.7.18、Maven 多模块，JSON 用 fastjson2。

## 调用链

```
前端 SSE → AIAuditController
  → HitDefectAuditOrchestrator.auditBatch          外循环
    → NativeAgentRuntime.run                      内循环入口（按场景路由）
      → AgentGraphRunner                          PI 路径：模型自主调工具的循环
        或 runAuditGraph                           NATIVE 路径：固定的补码环
        → SkillEngineStreamingTurnRunner
          → SkillEngineInvoker.stream / sendBlocking
            → AuditLlmClient.sendBlocking          三种协议的 SSE 客户端
```

聊天和报告走同一个 `NativeAgentRuntime` 的 CHAT、REPORT 场景；入口巡检走 `PiAgentLoop`（INSPECTION 场景）。

## 内循环的两种形态

选哪种由 `ai.audit.agent-runtime`（NATIVE / PI / PI_SHADOW）加场景开关决定：代码默认 NATIVE，但 `ai.audit.agent-runtime-pi-audit` 默认 true，所以**审计默认走 PI**。

| | PI 路径（`AgentGraphRunner`） | NATIVE 路径（`runAuditGraph`） |
|---|---|---|
| 形态 | 模型自主的多轮工具调用 | 固定形状：问一次 → 要代码 → 补 → 再问 |
| 轮数 | `ai.audit.scene.audit.turns`（10；下限 3，上限由 `ai.audit.scene.audit.max-turns` 定，现值 16） | `ai.audit.max-iterations` 减 1（即最多 2 轮补码、3 次模型调用） |
| 终止 | 模型不再调工具；或轮数、墙钟用完 | 连续 2 轮只要「引导文案」就熔断；要的代码取不到就停 |
| 额外保护 | 失败整体回退到 NATIVE；收束后有一轮兜底补码再审 | — |

两边的轮次预算是分开的，不要互相推导。场景参数集中在 `PiScenePolicy`（轮次、工具白名单、单工具输出上限、上下文窗口预算）。

**PI_SHADOW**：主路径走 NATIVE，同时跑一份 PI 做比对（`ShadowComparison`、`ShadowSampleGate`，比 schema、错误码、链覆盖、时延），用来在切换前验证新路径。要试任何大的改法，先想想能不能复用这套影子机制。

**时间护栏**三层：单次模型调用 `ai.audit.llm-timeout-seconds`（600 秒）、单轮 `ai.audit.agent-turn-timeout-seconds`（300 秒）、整次运行 `ai.audit.agent-run-timeout-seconds`（1800 秒；耗尽时报 `RUN_WALL_CLOCK_TIMEOUT`）。

## 入口巡检是另一条轨道

巡检不经过 `HitDefectAuditOrchestrator`。代码在 `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/`：

- 调度在 `EntryPatrolOrchestrator`（选哪些入口、并发、预算都是代码写死的），`EntryPatrolV2Coordinator` 负责协调；模型循环用 `PiAgentLoop`（INSPECTION 场景），输出由 `EntryPatrolAnswerParser` 解析（这个类在 `backend-scan-orch` 模块）。
- 提示词在 `EntryPatrolPrompts` 和 `EntryPatrolDeepAuditPrompts`；可以绑技能包（`ai.audit.entry-patrol.skill-id`，配置文件里没配，默认空即不绑定）。
- 自己的一族配置 `ai.audit.entry-patrol.*`：轮数、每批入口数、并发、配额暂停、深度审计、对抗复核等。
- 它是「领域智能体」的第一个实例，多 Agent 的规划见 `multi-agent.md`。
- 全貌单独写在 `references/patrol-track.md`：五道关（进清单、被选中、审到、过守门、看得见）、漏了一个入口怎么对账、结果表 `entry_patrol_jobs` 和 `entry_patrol_results`、巡检这一族的配置。

## 工具

契约是 `AgentToolbox.Tool` 接口：`name()`、`description()`、`parametersSchema()`、`execute(Map)`。在工具箱配置里 `register()` 注册，`definitions(allowedTools)` 产出函数声明，`dispatch()` 统一分发（未知工具名拒绝，记 `UNKNOWN_TOOL`），`capOutput` 统一截断输出。

| 工具箱 | 配置类 | 工具 |
|---|---|---|
| 审计 | `AuditAgentToolboxConfig` | `supplement_methods`（进程内补码）、`expand_frontier` / `query_callers`（调用图，`GraphTools`）、`verify_no_callers`；按缺陷范式再挂 `search_security_config`、`read_source_file`、`discover_source`、`grep_source`（`ArchiveSearchTools`） |
| 聊天 | `ChatAgentToolboxConfig` | `rag_search`、`get_project_context`、`list_findings`、`get_current_model`、`search_vuln_intel` |

- 旧接口 `AgentTool` 经 `AgentToolAdapter` 接入，一份实现两个运行时共用。
- **服务端强制注入**项目、缺陷、上下文参数（`ToolContextEnricher`），模型传的同名参数一律作废；读源码类工具经 `UnitScopedTools` 限定路径，越界直接拒答。新工具必须守住这两条。
- 补码规则在 `SupplementMethodService`：每轮最多 8 个方法，整文件回传最多 2 个；有歧义返回 AMBIGUOUS，不猜。

## 提示词在哪

三处，按优先级：

1. 数据库表 `env_variables` 里的 `Audit_prompt`。
2. 库里没有时回落到代码：`AuditPromptDefaults.DEFAULT_TEMPLATE`（占位符 `{Type}`、`{Slink}`、`{RulePattern}`、`{Stack}`、`{Code}`、`{CodeBlocks}`）。
3. 运行时由 `AuditPromptBuilder` 组装；分段模式再追加 `AuditPromptDefaults.SEGMENTED_ROUND_RULES`。判定决策树在 `VulnerabilityDecisionTrees`。

入口巡检的提示词可以绑技能包：`ai.audit.entry-patrol.skill-id`（空 = 用内置提示词）。

**升级机制是脆弱点**：没有版本表。`AuditPromptUpgradePolicy.shouldUpgrade` 靠检查库里那份模板是否包含最新的几个 marker 字符串，缺了就在启动时整体替换成当前默认模板。所以改默认模板时，要么同步加一个新 marker，要么库里那份不会跟着变。

## 上下文

- **预算账本** `ContextBudgetLedger`：按「字符数除以 4」估算，再用模型返回的 `promptTokens` 校准。窗口默认 131072，输出预留 8192，可按模型覆盖（`ContextWindowResolver`）。
- **压缩** `ContextCompactor`：系统消息和首条用户消息（审计提示词的载体）不动，最近 3 条原样保留，中间换成结构化摘要（工具消息只留骨架，`ToolSkeletonExtractor`）。模型报上下文超长时跳过估算、强制压缩并重试 1 次。
- **单条截断**：审计 24000 字符、聊天 8000 字符（`capOutput`，对证据字段做契约感知的截断）。
- **聊天历史回放** `AuditChatHistoryReplayer`：12 条 × 6000 字。
- 分段模式（外循环决定，见下）本身就是一种上下文策略：代码太长就不一次送完。

## 模型接入

- `AuditLlmClient` 是纯接口：`protocol()` 加 `sendBlocking(request, callback)`，全程流式、结果阻塞聚合。
- 三个实现：`OpenAiCompatibleLlmClient`、`AnthropicLlmClient`、`DashScopeLlmClient`，公共部分在 `AbstractSseLlmClient`（手写 SSE，连接 10 秒、读 120 秒）。端点归一在 `LlmEndpointResolver`。
- 模型、端点、密钥存在数据库（表 `env_variables`、`skill_engine_config`），不在环境变量里；`SharedModelConfigResolver` 按 AUDIT_LLM、RAG_LLM 两种用途解析。密钥不写进任何文档或技能。
- **重试**在 `SkillEngineInvoker`：批量档 3 次、20 / 40 / 80 秒退避；聊天档 2 次、3 秒起步、最长 30 秒。错误先经 `LlmErrorClassifier` 分类（限流、配额、瞬时、鉴权、空结果），配额类不重试。
- **并发**：`AiAuditConcurrencyGovernor` 自适应（2–8，初始 4；遇限流减半）；聊天另有 `ChatModelCallGate`（并发 2、排队 30 秒）。

## 外循环做了什么

`HitDefectAuditOrchestrator`（约 6900 行，是全项目最大的类）：

1. **筛候选**：`DefectScreeningPolicy`（控制范式候选必进模型）、`AiAuditScopeFilter`。
2. **分组**：`AuditTargetGrouper` 按路径分组，只审代表，成员结论由 `PathVerdictDeriver` 派生。
3. **决定怎么送代码**：`CallChainSendModeSelector`——调用链 8 帧以上、或代码 36000 字符以上、或提示词 40000 字符以上，就走分段模式（每批 3 帧、最多 8 轮）；否则整链一次送完。
4. **并发与失败**：限流退避、批次级限流重审、流错误重审、`BatchBudgetBreaker` 预算熔断（超限的目标挂起为可续跑）、`AiAuditBatchJobStartupRecovery` 启动恢复；幂等靠共享的补码签名集和 `ai.audit.skip-audited-default`。

## 守门链（结论落库前）

`persistAuditAnswer` 里的顺序，模型给出的结论要全部走完才能落库：

```
空答案拒绝
→ enforceChainContract        链契约
→ runChainClosureGate         链闭环门（补齐链集合缺口）
→ enhanceReviewReasonWithContext   复核原因三档分桶（无法发现 / 无法确认）
→ forcedReviewReason          送码守门：点名的方法没送到 → 强制人工复核，并对账告警
→ AdversarialRecheckService   对抗复核（控制范式、秘密范式）：推翻只降级为复核，不删结论
→ savePathResult              落库 → 成员派生 → 通知与发布
```

失败分类有两套现成的：运行时的 `AgentFailureClassifier`（CANCELLED、CONFIG、PROVIDER_TRANSIENT、PROVIDER_FATAL、TIMEOUT_PARTIAL、CONTEXT_OVERFLOW 六类）；复核原因的 `reviewReasonCode`（SUPPLEMENT_UNRESOLVED、SUPPLEMENT_EXHAUSTED、EVIDENCE_GAP、MODEL_UNCERTAIN、CONCLUSION_UNPARSEABLE、PATH_AUDIT_FAILED、PATH_AUDIT_SKIPPED、BUDGET_EXCEEDED 等）。

**看复核原因，别只信原因码。** `reviewReasonCode` 里认不出的原因一律落进 EVIDENCE_GAP；预算熔断的映射是 2026-12 才加的，之前被熔断的行都记成了 EVIDENCE_GAP。真实原因在 `ai_audit_result` 的 `review_reason` 里，按原因码统计之前先对一遍。没审完的批次可以续跑：`POST /api/ai-audit/hit-defects/jobs/{jobId}/resume`。

## RAG

`AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/rag/`。接口 `/api/ai-audit/rag/local/status`、`build`、`delete`，构建在 `LocalRagIndexService`：读上传的制品，800 字符切块、重叠 80。检索是 BM25 加 64 维哈希向量的混合（`RagBm25Index`、`HashedEmbedding`），**是关键词级，不是语义级**；可选接真实向量（`OpenAiCompatibleEmbeddingClient`）。审计前由 `NativeAgentRuntime.enrichWithRag` 预取 3 条；聊天用 `rag_search` 工具。

## 观测：数据在哪

| 表 | 内容 | 怎么查 |
|---|---|---|
| `agent_conversation_log` | 逐轮逐消息：提示 token、输出 token、耗时、思考内容 | `AgentConversationLogRepository.findByDefectIdAndRunIdOrderByTurnNumberAscIdAsc` |
| `agent_execution_events` | 每一步事件：轮次、工具名、耗时 | `AgentExecutionEventRepository.findByRunIdOrderByIdAsc`；门面 `AgentRecordQueryService` |
| `ai_audit_logs` | 每次审计的事件：调用次数、耗时、模型、错误码 | `AiAuditLogService.search`（可按项目、缺陷、批次过滤） |
| `project_findings` | 最终判定与复核原因 | `ai_audit_conclusion`、`review_reason_code`、`ai_audit_result` |
| `ai_audit_batch_jobs` | 一个批次审了多少、失败多少、有没有出错或暂停 | 实体 `AiAuditBatchJob`；预算熔断的码是 `AI_BUDGET_EXCEEDED` |
| `entry_patrol_jobs` | 巡检任务：审了多少、各结论多少、有没有出错 | 实体 `EntryPatrolJob`；见 `references/patrol-track.md` |
| `entry_patrol_results` | 逐入口的巡检结论：结论、类别、门槛分、token、耗时、深审结论 | 实体 `EntryPatrolResult`（在 `backend-scan-orch` 模块） |

前端对应：`AICodeaudit/frontend/src/pages/settings/AiAuditLogsPanel.tsx`、`TokenUsagePanel.tsx`、`components/BlackboardModal.tsx`（执行黑板）。没有链路追踪体系，也没有指标化——这是已知缺口。

批次或项目审完后，`AuditDebriefService` 会做一次只读的复盘：通读全部判定，找系统性模式，不反写结论。

## 配置项：代码默认与配置文件实际值

「配置文件」指 `AICodeaudit/backend/src/main/resources/application.properties`。两者不一致时以配置文件为准。

| 配置键 | 代码默认 | 配置文件 | 管什么 |
|---|---|---|---|
| `ai.audit.agent-runtime` | NATIVE | 未设 | 全局路径选择 |
| `ai.audit.agent-runtime-pi-audit` | true | 未设 | 审计走 PI |
| `ai.audit.scene.audit.turns` | 10 | 10 | 审计轮数（上限见下一行） |
| `ai.audit.scene.audit.max-turns` | 16 | 16 | 审计轮数的上限 |
| `ai.audit.scene.audit.tool-output-max-chars` | 24000 | 24000 | 单工具输出上限 |
| `ai.audit.max-iterations` | — | 3 | NATIVE 路径的循环上限；高危缺陷另有一个上限（`ai.audit.max-iterations-high-sev`，4） |
| `ai.audit.context-ledger-enabled` | false | **true** | 上下文预算账本 |
| `ai.audit.context-window-tokens` | 131072 | 131072 | 窗口大小 |
| `ai.audit.run-resume-enabled` | false | **true** | 失败的运行带着之前的对话续跑一次（配置文件里 2026-12-16 刚打开，当时还没提交）。2026-12-16 隔离栈实跑 19 个 run 触发 1 次：模型调用撞上单轮 300 秒墙钟超时，就地恢复后下一轮给出结论、run 成功收束 |
| `ai.audit.agent-final-turn-harvest-enabled` | false | **true** | 末轮收束：轮数用完前逼出结论 |
| `ai.audit.agent-shadow-sample-rate` | 1.0 | 1.0 | 影子采样率 |
| `ai.audit.archive-read-tools.enabled` | false | **true** | 读源码类工具 |
| `ai.audit.secret-paradigm-tools.enabled` | false | **true** | 秘密范式工具 |
| `ai.audit.control-paradigm-tools.enabled` | false | 未设 | 控制范式工具 |
| `ai.audit.evidence-guard-enabled` | — | true | 送码守门 |
| `ai.audit.chat-agent-loop` | true | true | 聊天走工具循环 |
| `ai.audit.chat-agent-max-turns` | 8 | 8 | 聊天轮数 |
| `ai.audit.chat.session-max-tokens` | 2000000 | 未设 | 聊天会话预算 |
| `ai.audit.batch.max-total-tokens` | 5000000 | 未设 | 一个批次的 token 预算；超了就熔断，没审的目标挂起为可续跑（`BatchBudgetBreaker`）。2026-12-16 实测单个目标 10–25 万 token（ShenYu 上 25–50 万），500 万只够审几十个目标 |
| `ai.audit.batch.per-target-tokens` | 0 | 未设 | 按批次规模放宽预算：开启后预算在「固定值 ~ 上限」之间取「每目标预算 × 目标数」。默认 0 即关，预算恒为固定值 |
| `ai.audit.batch.max-total-tokens-ceiling` | 30000000 | 未设 | 按规模放宽时的上限 |
| `ai.audit.auto-start-after-scan` | true | 未设 | 扫描成功后自动发起复核批次（`PostScanAutoAiAuditListener`）；它先占住缺陷的审计租约，之后再发的批次会全部互斥跳过 |
| `ai.audit.entry-patrol.priority-floor` | 3 | 未设 | 巡检的门槛分（巡检一族详见 `references/patrol-track.md`） |
| `ai.audit.entry-patrol.max-turns` | 8 | 未设 | 巡检每个入口的轮数上限 |
| `ai.audit.entry-patrol.deep-audit-enabled` | false | **true** | 巡检的深审 |
| `ai.audit.agent-history-seed-enabled` | false | **true** | 同一会话的后续轮带上之前几轮的对话历史（同上，2026-12-16 刚打开）。只在多轮会话上生效：主库近 60 天多轮会话占 12.7%，种子中位数 3.2 万字符、是末轮正文的 20 倍；2026-12-16 隔离栈实跑的 19 个会话全是单轮，没触发 |
| `ai.audit.chain-closure.enabled` | true | true | 链闭环门（守门链里的 `runChainClosureGate`） |

新能力一律带开关、默认关、有上限——这是项目既有的做法，照做。

## 想知道什么，去哪看

| 问题 | 去处 |
|---|---|
| 一次运行调了几次模型、各多久 | `agent_conversation_log` |
| 调了哪些工具、哪一步慢 | `agent_execution_events` |
| 结论为什么被改成「需要人工复核」 | `reviewReasonCode`、`forcedReviewReason`；逐条分析用项目技能 `manual-review-analysis` |
| 这次失败是哪一类 | `AgentFailureClassifier` |
| 限流、超时后为什么没重试 | `SkillEngineInvoker` 的重试档、`LlmErrorClassifier` |
| 实际发给模型的提示词是哪一份 | 先查库里的 `Audit_prompt`，没有才是 `AuditPromptDefaults` |
| 怎么加一个工具 | 实现 `AgentToolbox.Tool`，在工具箱配置里注册 |
| 轮数、超时、输出上限 | `PiScenePolicy`、`AgentGraphRunner`、`AgentLoopTimeoutDefaults` |
| 批次为什么暂停 | `BatchBudgetBreaker` |
| 巡检为什么慢、为什么没审某个入口 | `references/patrol-track.md`；代码在 `audit/patrol/` 包，入口清单和打分在 `backend-scan-orch` 模块的 `scan/inventory/` 包 |
| 跑一次评测、看历史成绩 | `AICodeaudit/eval/README.md` |

## 文档地图

| 文档 | 内容 |
|---|---|
| `docs/自建Agent体系设计开发方案.md` | 权威设计：拆除旧方案、内外循环分工、验收矩阵 |
| `AICodeaudit/docs/entry-patrol-track-dev-design.md` | 入口巡检与多 Agent 演进的规划（含技能契约） |
| `AICodeaudit/开发设计方案-入口巡检发现丢失整改.md` | 巡检「审到了却被弄丢」的三处原因与整改（状态栏已过期，见 `references/patrol-track.md`） |
| `AICodeaudit/contracts/feature-flags.md` | 全项目开关的台账 |
| `AICodeaudit/eval/README.md` | 评测方法与九轮修复的成绩记录 |
| `docs/复核残行信息供给总结-2026-11-05.md` | 619 条「需复核」的逐条归因 |
| `docs/Agent历史诊断评测指标与未决分母整改-2026-11-19.md` | 评测里「未执行 / 失败 / 部分完成」怎么计分 |
| `AICodeaudit/docs/批量审计熔断暂停与续跑机制.md` | 预算熔断与续跑 |
| `AICodeaudit/docs/ai-audit-current-flow.md` | 当前完整流程 |
| `AICodeaudit/docs/audit-prompt-template.md` | 提示词模板说明 |
| `AICodeaudit/docs/rag-kb-missing-capabilities.md` | RAG 的能力缺口 |
| `TODO.md` | 待办台账（编号体系，代码注释里大量引用） |

## 已知的薄弱环节（有据可查）

- **外循环巨型类**：`HitDefectAuditOrchestrator` 约 6900 行，守门、补码、链契约、分组都在里面。
- **大基准上召回仍不满**：authz 大基准 Java 召回 0.65、Go 0.60（零误报）；漏检里守门拦截、模型保守判复核、入口未入清单各占一部分。见 `AICodeaudit/eval/README.md`。
- **提示词没有版本管理**，靠 marker 字符串探测升级。
- **两处续跑刚在工作区打开**：`ai.audit.run-resume-enabled` 和 `ai.audit.agent-history-seed-enabled` 的代码默认都是关，配置文件里 2026-12-16 改成了开（当时还没提交）。隔离栈对照（同 8 例，开与关）：逐例结论 8/8 一致、开关全开没有多出触发事件；就地恢复在 19 个 run 里触发 1 次并救回。历史种子的开销还没有实测数——跑到的会话都是单轮（配方见 `references/evals.md`）。
- **RAG 是关键词级**，不是语义检索。
- **混语言项目的候选会被后结束的引擎盖住**：复核批次的候选源只取「最近一次成功扫描任务」的漏洞行（`VulnerabilityServiceImpl` 的 `resolveScopedTask`）。一次扫描落了两个成功任务（比如 INTERNAL 和 GO_DEEP）时，另一个任务的行对 AI 审计不可见。2026-12-16 在 #244 → #245 上发生过：530 个挂起目标续跑后批次 0 个目标。续跑模式已按 ID 直取补齐（`HitDefectAuditOrchestrator` 的 `appendNamedDefectsById`，只补续跑模式）；普通批次还是这个口径。
- **观测只有日志和数据库表**，没有追踪和指标；前端统计口径有混乱（见 `AICodeaudit/docs/AI审计工作台产品评审-2026-12-11.md`）。
- **两处补码互斥靠约定把守**：内外循环共享签名集要人工保持同步。
- **巡检失败是安静的**：入口没进清单、没被门槛选中都不报错，只能靠对账发现。
