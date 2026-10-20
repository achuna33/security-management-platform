# AICodeaudit 自建 Agent 体系设计开发方案

| 字段 | 值 |
|------|----|
| 文档标题 | 自建 Agent 体系（拆除 Dify）设计开发方案 |
| 作者 | TBD |
| 日期 | 2026-09-18 |
| 状态 | Reviewed-by-user |
| 主工程 | `AICodeaudit/` |
| 约束基线 | 第一刀切流已合入工作区；本期拆除 Dify、暂停 RAG、安装/Compose 物理去掉 Dify 栈 |

> **2026-10 现状注记**：本方案的拆除已落地（运行时/安装/Compose 均已去 Dify）；RAG 后续以**本地索引**恢复（`/api/ai-audit/rag/local/*`，项目配置页构建），文中「暂停 RAG / 检索节点本期不做」为当时约束；P2 命名残留清理即本文交付物：`difyCalls`→`llmCalls`、`/test-dify`→`/test-agent`、`supplementInDify`→`supplementInProcess`；P4 已删除历史 HTTP 补码口 `POST /api/ai-audit/supplement-methods`（补码仅走进程内 `supplement_methods`）。

---

## Overview

AICodeaudit 已完成「一刀切 Dify」的**运行时切流**：批量审计、聊天、报告不再调用 Dify Chat/Workflow，安装侧 `needs_dify()` 恒为假。但 `NativeAgentRuntime` 目前只是 `SkillEngineInvoker.stream(...)` 的薄门面；真正与原 Dify 图等价的「解析 → 进程内补码 → 再审 → 规范化 JSON」仍散落在 `HitDefectAuditOrchestrator` 外循环，且错误分类、Bean、DSL、前端命名、Go/微服务文档仍按 Dify 客户端设计。

本方案把自建 Agent 做成**深模块内循环图**（对齐原 DSL，RAG 检索节点本期不做），`HitDefectAuditOrchestrator` 只保留候选/并发/FULL_ONCE·SEGMENTED·SCA **上下文策略**与落库守门。补码工具禁止 HTTP 打自己，会话用 `AiChatSession` + `AuditChatHistoryReplayer` 替代 Dify `conversationId`，LLM Port 复用 `AuditLlmClient`，错误分类从 `DifyStreamClient` 静态方法抽到 `LlmErrorClassifier`。交付物按增量 PR 拆除残留，**零功能损失（RAG 暂停除外）**，backend 继续 JDK 8。

---

## Background & Motivation

### 原 Dify Agent 流程（必须对齐的能力）

原 DSL 图见 `docs/dify整改/Dify工作流架构图.md` 与 `AICodeaudit/config/dify-dsl/AI代码审计应用.project-*.yml`：

```
Start(inputs: Model_LEVEL, llm_model, audit_token, language/language_spec, skill_manifest)
  → 分支 Model_LEVEL 含 RAG vs 审计
  →（审计）可选知识检索 → 代码审计大模型(memory 50)
       → 解析结论 JSON → need_more?
            → HTTP 补码 POST /api/ai-audit/supplement-methods
            → 补码再审大模型 → 规范化 JSON → Answer
  →（RAG）知识检索 → 知识库生成大模型  【本期暂停】
```

DSL 补码 URL 硬编码为 `http://host.docker.internal:8082/api/ai-audit/supplement-methods`（例如 `config/dify-dsl/AI代码审计应用.project-51.yml` 约 L776）。Java 侧另有外循环：`HitDefectAuditOrchestrator` 的 FULL_ONCE / SEGMENTED / SCA，解析 `AiAuditAnswerParser`，补码 `resolveSupplementChunks` / `SupplementMethodService`，限流退避。

### 当前痛点

1. **切流完成、图未内聚**：聊天/报告走 `NativeAgentRuntime`，批量审计仍 `Orchestrator → SkillEngineInvoker`，两套入口。
2. **Dify 语义残留**：`resolveDifyClient` 恒 null，但 `invokeDifyStream`、`difyCalls`、`conversationId`、人读错误里的「请确认 Dify 工作流已发布」仍在。
3. **错误分类挂错模块**：`SkillEngineInvoker` / Orchestrator / `AIAuditController` 仍调用 `DifyStreamClient.isRateLimitMessage` 等静态方法（实现位于 `backend-scan-orch`）。
4. **安装已关、代码未删**：`DifyConfig` 仍注册 `DifyClient`/`DifyStreamClient` Bean；`DifyWorkflowSyncService` 与 8 份 DSL 仍在仓库。
5. **文档与前端仍教用户用 Dify**：`docs/微服务改造总体设计方案.md` §6.2、`docs/go引擎/Go版Dify审计流程设计方案.md`、`DifyWorkflowSetupModal.tsx`。

### 用户已拍板约束（不是 Open Questions）

1. 直接拆掉 Dify，自建与原 Dify Agent 流程等价的 Agent 体系。
2. RAG 知识库本期暂停（Dify Dataset 下线，本地检索下一期）。
3. 同一交付从安装/Compose **物理去掉** Dify 栈（不再 include 官方 Dify）。

---

## Goals & Non-Goals

### Goals

- **G1** 自建 Agent 内循环与原审计 DSL 节点等价（RAG 检索节点除外）：LLM 流式 → 解析 JSON → `need_more` 则进程内补码 → 再审 → 规范化 JSON → Answer。
- **G2** 批量审计零功能损失：FULL_ONCE / SEGMENTED / SCA、证据守门、结构化修复、限流/瞬态退避、上下文链校验保持。
- **G3** 聊天、报告、审计共用同一 Runtime 与 LLM Port。
- **G4** 拆除 Dify 运行时与安装依赖；错误分类、会话、工具不再经过 Dify HTTP。
- **G5** RAG HTTP 继续 503 暂停，并留下本地检索 seam，本期不实现。
- **G6** 增量 PR 可独立评审合并；第一刀标为已完成基线。
- **G7** backend / `backend-scan-orch` 仅 JDK 8（`backend/pom.xml` L31：`<java.version>8</java.version>`）。

### Non-Goals

- 本期不实现本地 RAG 分块/embedding/检索。
- 本期不把 `PiAgentLoop`（AI_MEM 扫描）与审计 Agent 合成同一个运行时循环。
- 本期不升级 Spring Boot 2.7 / JDK 8 单体。
- 本期不落地 Go 版编排服务（只修正文档衔接）。
- 不恢复 Dify 双模式灰度，不保留 `skillMode=DIFY` 作为可执行路径。

---

## Key Decisions

1. **Runtime 做深内循环，Orchestrator 做外循环（推荐）**  
   `NativeAgentRuntime.run()` 覆盖原 Dify 图；`HitDefectAuditOrchestrator` 继续管候选筛选、Semaphore 并发、FULL_ONCE/SEGMENTED/SCA 的**代码投递策略**、终局守门与落库。避免把 2700+ 行编排器再膨胀成第二个工作流引擎。

2. **禁止双补码：FULL_ONCE 的 `need_more` 下沉，SEGMENTED 批次推进不上收**  
   当 `ai.audit.native-inner-supplement=true`（加深 PR 合入后默认 true）时，FULL_ONCE **不再**在 Orchestrator 里 `resolveSupplementChunks` 迭代；只调用一次 `runtime.run(AUDIT_GRAPH)`。SEGMENTED 的「下一批帧」不是 Dify HTTP 补码节点，仍归外循环。双方共享 `supplementedSignatures`。

3. **`supplement_methods` 只走进程内 `SupplementMethodService`**  
   禁止 Agent 再 HTTP POST `/api/ai-audit/supplement-methods`。该 HTTP 接口降级为调试/兼容，默认 410/403，最终随 Dify 残留删除。

4. **ToolRegistry 分层，不把 PiAgent 工具并进审计图本期**  
   审计图只注册 `supplement_methods`（及后续 RAG seam 的 no-op）。`SkillScriptRunner` 保持审计前钩子；`PiAgentTools`（read/grep/find/submit_findings）留在 `analysis.aimem`，通过共同 SPI 预留，绑定不同沙箱。

5. **会话：`AiChatSession.id` 为权威，`conversationId` 兼容字段**  
   历史回放只用 `AuditChatHistoryReplayer`。`conversationId` 写入 `native:{sessionId}`；忽略存量 Dify UUID。SSE 仍回传该字段，前端零契约破裂。

6. **LLM Port = 现有 `AuditLlmClient` 三协议**  
   OpenAI 兼容 / DashScope / Anthropic（`engine/client/*`）。从 `DifyStreamClient` 抽出 `LlmErrorClassifier`，静态方法改委托后删除客户端。

7. **RAG 本期：Controller 503 + `RagRetriever` no-op seam**  
   不删 `RagKnowledgeBaseService` 实现体（避免误伤删除清理），但构建/检索入口保持暂停。

8. **安装物理去 Dify**  
   `needs_dify` 已恒 false；后续 PR 删除空 overlay、`wait_dify` 分支、文档 include 命令。禁止再 include 官方 `dify/` compose。

9. **微服务衔接改写，不按 Dify 迁入**  
   `ai-audit-service` 迁入清单改为 NativeAgent + Orchestrator + LLM clients；Go NativeAgent（LLM SSE + Agent 图）与 Java 加深**并行设计**，文档/设计不挡 Java 拆除 PR-1～7。

10. **JDK 8 硬约束**  
    新增代码禁止 `var`、`String.isBlank`、`List.of`、`Map.of`、`Files.readString` 等 Java 9+ API。

---

## 已落地（第一刀，基线）vs 待建设

### 已落地（核实代码，标为「已完成/基线」）

| 能力 | 真实位置 | 行为 |
|------|----------|------|
| 自建 Runtime 薄门面 | `backend/.../audit/ai/nativeagent/NativeAgentRuntime.java` L17–37 | `run()` 只调 `skillEngineInvoker.stream(..., requireIntactContextChain)` |
| Request 分场景 | `NativeAgentRequest.java` L7–71 | `AUDIT` 要上下文链；`CHAT`/`REPORT` 不要 |
| Outcome 对齐原流式字段 | `NativeAgentOutcome.java` | `fullAnswer/fullThinking/error/errorCode/model` |
| 技能引擎流式 | `SkillEngineInvoker.java` L94–199 | 历史回放 + `AuditLlmClient.sendBlocking`；限流/瞬态仍用 `DifyStreamClient.is*` |
| 固定 SKILL | `SkillModeRouter.java` L12–20 | `resolve()` 恒 `AuditSkillMode.SKILL`；配置表字段保留但不生效 |
| 审计不再拿 Dify 客户端 | `HitDefectAuditOrchestrator.java` L1979–1982 | `resolveDifyClient` 恒 `return null`；L562/750/1701 因此走 skillEngine |
| 聊天 SSE | `AIAuditController.java` L440、L612、L756 | `nativeAgentRuntime.run(NativeAgentRequest.chat(...))` |
| 报告 SSE | `AuditReportService.java` L110–111 | `NativeAgentRequest.report(prompt)` |
| 就绪不再 sync DSL | `ProjectDifyWorkflowService.java` L22–23、L53–97、L106–123 | 就绪 = `SharedModelConfigResolver` 可解析；`engine=NATIVE`，`needsEnsure=false` |
| RAG 暂停 | `RagKnowledgeBaseController.java` L64–65、L98–147 | 构建类接口 503；文案「Dify Dataset 已下线，本地检索将在后续版本提供」 |
| 模型列表本地化 | `ModelConfigController.java` L125–137 | `getAvailableModels` 读 `env_variables`，不再打 Dify Console |
| 安装不启 Dify | `install/docker/compose-common.sh` L237–239 | `needs_dify() { return 1; }` |
| 空 overlay | `AICodeaudit/docker-compose.dify.yml` | 注释说明已拆除，避免旧 `-f` 失败 |
| 单测 | `NativeAgentRuntimeTest.java`、`SkillModeRouterTest.java`、`ModelConfigControllerTest.java` | 聊天不校验链、审计校验链、路由恒 SKILL、模型走本地配置 |

第一刀**没有**做的事（必须写进后续 PR，不可假装完成）：

- 批量审计**不**经过 `NativeAgentRuntime`（`invokeSkillEngineStream` L2002–2035 直调 `SkillEngineInvoker`）。
- Runtime **没有**解析/补码/再审/规范化节点（类注释 L11–13 明确「补码仍由 Orchestrator 外循环执行」）。
- `DifyStreamClient` 仍被错误分类与人读化使用。
- Dify Bean / Sync / DSL / 前端命名 / Go 文档仍在。

### 已知残留（方案必须处理）

| 残留 | 位置 | 风险 |
|------|------|------|
| `DifyStreamClient` | `backend-scan-orch/.../utils/DifyStreamClient.java`（`isRateLimitMessage` L818、`isQuotaExhaustedMessage` L781、`isTransientStreamError` L800、`humanizeModelError` L725、`isWorkflowFailureMessage` L837） | 审计限流误判（GLM 429+1113 已在此类中特殊处理）；模块边界错误 |
| `DifyConfig` Bean | `backend/.../config/DifyConfig.java` L35–49 | 启动仍构造指向已不存在 Dify URL 的客户端 |
| `DifyClient` | `backend/.../utils/DifyClient.java` | 阻塞 `/v1/chat-messages`，无调用方应再走 |
| `DifyWorkflowSyncService` | `backend-scan-orch/.../service/DifyWorkflowSyncService.java`（~1675 行） | Console 导入 DSL |
| DSL 文件 | `AICodeaudit/config/dify-dsl/*.yml`（8 个 project 副本） | 误导运维再同步 |
| 死代码路径 | `HitDefectAuditOrchestrator.invokeDifyStream` L2076+ | `difyClient==null` 后不可达，仍编译依赖 |
| HTTP 补码口 | `SupplementMethodController` L41 | 原给 Dify HTTP 节点；Security permitAll + token |
| 会话 provider | `AiChatSessionService` L106、`AIAuditController` L1194 | 新建会话 `provider="dify"` |
| 空回答文案 | Orchestrator L653 | 「请确认 Dify 工作流已发布」 |
| 前端 | `DifyWorkflowSetupModal.tsx`、`AIThinkingPanel.tsx` L71「正在调用 Dify 模型」、`AIAudit.tsx` L696 | 用户以为还依赖 Dify |
| 设置页 | `AiModelSettings.tsx`（difyBaseUrl、`.difypkg`）、`SkillEngineSettings.tsx` `difySyncStatus` | 配置面残留 |
| Go 方案 | `docs/go引擎/Go版Dify审计流程设计方案.md` | 仍按 Dify 客户端设计 |
| 微服务方案 | `docs/微服务改造总体设计方案.md` L45、L361–366 | ai-audit-service 迁入 Dify*；补码回调指向 Dify |
| 测试 | `DifyStreamClient*Test`、`DifyWorkflowSyncService*Test` | 随抽取/删除迁移 |

---

## Proposed Design

### 分层与模块边界

```mermaid
flowchart TB
  subgraph Outer["HitDefectAuditOrchestrator 外循环（保留）"]
    CAND[候选筛选 / 准入阈值]
    CONC[Semaphore 并发<br/>ai.audit.dify-concurrency 默认 4]
    MODE[CallChainSendModeSelector<br/>FULL_ONCE / SEGMENTED / SCA]
    GUARD[persistAuditAnswer<br/>证据守门 / 人工复核]
  end

  subgraph Runtime["NativeAgentRuntime 内循环图（加深后）"]
    LLM1[AuditLlmClient 流式<br/>memory = 历史回放]
    PARSE[AiAuditAnswerParser]
    NEED{need_more?}
    TOOL[ToolRegistry.supplement_methods<br/>进程内 SupplementMethodService]
    LLM2[补码再审 LLM]
    NORM[规范化 JSON Answer]
  end

  subgraph Ports["Ports"]
    LLM[AuditLlmClient<br/>OpenAI / DashScope / Anthropic]
    ERR[LlmErrorClassifier]
    SES[AiChatSession + AuditChatHistoryReplayer]
    RAG[RagRetriever 本期 NoOp]
  end

  CAND --> CONC --> MODE
  MODE -->|AUDIT_GRAPH 一次| Runtime
  MODE -->|SEGMENTED 每批一 turn| LLM1
  Runtime --> GUARD
  LLM1 --> PARSE --> NEED
  NEED -->|是且未超 inner-rounds| TOOL --> LLM2 --> PARSE
  NEED -->|否| NORM
  Runtime --> LLM
  Runtime --> ERR
  Runtime --> SES
  PARSE -.-> RAG
```

**推荐：深 Runtime，而不是继续让 Orchestrator 当图、Runtime 只当 LLM 节点。**

理由：

- 用户决策是「与原 Dify Agent 流程等价」。原图是**单次用户输入后的内循环**，不是批量编排。
- 聊天/报告已经进 Runtime；审计若永远绕过，Agent 模块会永久偏薄，后续工具/RAG seam 无处挂。
- Orchestrator 已有 FULL_ONCE 外循环补码（`max-iterations=3`，L119、`application.properties` L277），若 Runtime 再做 need_more，**必然双补码**——必须在加深时把外循环 need_more **关掉**，而不是让 Runtime 保持薄来回避设计。

薄 Runtime 方案的问题：Dify 图的解析/规范化继续以「注释掉的 Python 节点」形式活在 Java 里，Agent 体系名不副实；工具注册、会话、错误分类仍会继续污染 Orchestrator。

### 与 FULL_ONCE 外循环如何避免双补码

当前 FULL_ONCE（`HitDefectAuditOrchestrator.auditOneFullOnce` L544–722）：

```
for iteration in 0 .. maxIterations-1:          # 默认 3
    invokeLlmStream(...)                        # 已是 SkillEngine
    parse(fullAnswer)
    if needsMoreInformation && iteration < limit-1:
        chunk = resolveSupplementChunks(...)    # Java 外循环补码
        continue
    tryStructuredRepair(...)
    persistAuditAnswer(...)
```

加深后的唯一所有者：

| 模式 | LLM 调用次数所有者 | 补码所有者 | Orchestrator 循环 |
|------|-------------------|------------|-------------------|
| FULL_ONCE | Runtime 内循环 | Runtime → `SupplementMethodService`（进程内） | **1 次** `run(AUDIT_GRAPH)` |
| SEGMENTED | 每批一 turn 经 Runtime | 点名方法：Runtime 内工具；**下一批帧**：Orchestrator `applyBatchToContext` | 仍 `segment.max-rounds`（默认 8） |
| SCA | Runtime 单 turn | 默认关闭 inner supplement（SCA 无调用链帧） | 1 次 |
| CHAT/REPORT | Runtime 单 turn | 无补码 | 无 |

共享状态 `NativeAgentAuditContext`（JDK 8 POJO，不引入 record）：

- `sessionId`、`projectId`、`defectId`、`archiveSession`
- `CallChainAuditContext ctx`
- `Set<String> supplementedSignatures`（与现 `seedAlreadyProvidedFrameSignatures` 同一套键：logical signature / `xml:` / `srcfile:` / `gosrc:` / `class:`）
- `innerSupplementRounds` 上限：默认 `ai.audit.max-iterations - 1`（即最多 2 轮补码、3 次 LLM），**对齐现网 FULL_ONCE 次数，保证零功能损失**；不是原 DSL 的「HTTP 补码仅 1 次」。原 DSL 1 次补码是 Dify 图限制，Java 外循环早已放宽到 3。
- `consecutiveGuidanceRounds` 上限 2（现 `MAX_CONSECUTIVE_GUIDANCE_ROUNDS`）

过渡开关：

```properties
# 加深 PR 合入后默认 true；回滚时 false，FULL_ONCE 恢复 Orchestrator.resolveSupplementChunks
ai.audit.native-inner-supplement=true
```

当 flag=false：Runtime 只当 LLM 节点（与第一刀行为一致），Orchestrator 外循环补码。**同一路径禁止 flag=true 且 Orchestrator 仍 iterate need_more。** 用单测断言：`native-inner-supplement=true` 时 `resolveSupplementChunks` 在 FULL_ONCE 中调用次数为 0。

SEGMENTED 防重：继续 `filterSupplementedFrames()`；Runtime 内工具写入的签名必须 `syncSessionSupplementSeeds` 回写，避免「内循环已补方法体、外循环下一批又带同一帧」。

### 内循环伪代码（JDK 8）

```java
public NativeAgentOutcome run(NativeAgentRequest request, StreamDeltaListener listener) {
    if (request.getScene() == Scene.CHAT || request.getScene() == Scene.REPORT) {
        return from(skillEngineInvoker.stream(..., request.requireIntactContextChain()));
    }
    // AUDIT_GRAPH
    NativeAgentAuditContext ctx = request.getAuditContext();
    EngineStreamOutcome last = skillEngineInvoker.stream(..., true);
    ParsedAiAnswer parsed = AiAuditAnswerParser.parse(last.getFullAnswer());
    int inner = 0;
    while (innerSupplementEnabled
            && parsed.needsMoreInformation()
            && inner < ctx.getMaxInnerRounds()
            && !isConsecutiveGuidanceExceeded(parsed)) {
        SupplementMethodResult sup = toolRegistry.invoke("supplement_methods", ctx, parsed);
        persistUserDelta(ctx.getSessionId(), formatSupplementPrompt(sup));
        last = skillEngineInvoker.stream(..., true);
        parsed = AiAuditAnswerParser.parse(last.getFullAnswer());
        inner++;
    }
    return NativeAgentOutcome.from(last).withParsed(parsed);
}
```

规范化 JSON：不在 Runtime 内重写 16 字段；**落库规范化仍走 Orchestrator `persistAuditAnswer` / `forcedReviewReason`**（Dify 图的「组装严格 JSON」在现网已被 Java 守门取代，零损失要求保留 Java 规则，而不是再实现一份 Python 规范化）。

结构化修复 `tryStructuredRepair`（Orchestrator L2359）留在外循环：它是 Java 后处理，不是原 Dify 节点。Runtime 返回后 Orchestrator 仍可补一轮「强制输出 JSON」。

### 工具

```mermaid
flowchart LR
  subgraph AuditTools["审计 Agent ToolRegistry（本期）"]
    SM[supplement_methods]
    RAGN[rag_search 本期 NoOp]
  end
  SM --> SMS[SupplementMethodService.resolve]
  SMS --> SSR[SupplementSourceRouter]
  SMS --> CCE[CallChainCodeExtractor]

  subgraph NotThisPhase["本期不并入审计图"]
    SCR[SkillScriptRunner 审计前钩子]
    PI[PiAgentTools read/grep/find]
  end
```

`supplement_methods` 契约对齐 `SupplementMethodService`（`MAX_METHODS_PER_ROUND=8`，歧义 AMBIGUOUS 不猜，guidance 文案 `AuditPromptDefaults.EMPTY_REQUESTED_METHODS_GUIDANCE`）。入参来自 `ParsedAiAnswer.requestedMethods` / `method`，**禁止**再组装 HTTP `audit_token` 打 `SupplementMethodController`。

技能脚本：保持 `runPreAuditScripts`（Orchestrator 在首轮 LLM 前调用 `SkillScriptRunner`，python3 -I、失败开放）。脚本产出 hints 写入 prompt，不是 LLM tool_call。

PiAgent：`PiAgentLoop.completeTurn` 已走 `SkillEngineInvoker.completeTurn`（`SkillEngineInvoker.java` L206）。共同 SPI：

```java
public interface AgentTool {
    String name();
    String description();
    String execute(Map<String, Object> args); // JDK 8，不用 Map.of
}
```

审计 Registry 与 `PiAgentTools` 可在后续 PR 都实现该接口；**本期不把 zip 沙箱工具暴露给漏洞审计图**（不同信任域：调用链帧 vs 制品 `/target`）。

HTTP `POST /api/ai-audit/supplement-methods`：加深后返回 410 + `use in-process tool`；测试 `SupplementMethodApiFlowTest` 改为断言 410。`SupplementInDifyPolicy` 随 DSL 删除。

### 会话

现状：`ai_chat_sessions.conversation_id` 原存 Dify 会话 UUID；SKILL 模式 `EngineStreamOutcome` 注释已写「conversationId 恒为 null」（`SkillEngineInvoker.java` L53）。Orchestrator 仍 `persistConversationId`（FULL_ONCE L619–621）。新建会话 `provider="dify"`（`AiChatSessionService.java` L106）。

目标：

| 字段 | 策略 |
|------|------|
| `AiChatSession.id` | 权威会话主键；LLM 历史按此回放 |
| `provider` | 新会话写 `native`；读路径容忍 `dify`/`skill` |
| `conversation_id` | 兼容列。native 写入 `native:{id}`；若读到非 `native:` 前缀的存量 UUID，**不**传给任何 HTTP 客户端，重审时 `resetForReaudit` 清空 |
| 前端 `conversation_id` | SSE/REST 继续回传；值为 `native:{id}` 或空。不 bump API 版本 |
| 回放 | `AuditChatHistoryReplayer`：`ai.audit.skill-history-max-messages=12`，单条 6000 字；审计 `inspectContextChain` 破链 → `AUDIT_CONTEXT_INCOMPLETE` |

`AIAuditController` 聊天已把 `chatSession.getId()` 传给 Runtime（L441、L757），只需停止把 Dify UUID 当会话句柄。

### LLM Port 与错误分类

```mermaid
sequenceDiagram
  participant Orch as Orchestrator / Controller
  participant RT as NativeAgentRuntime
  participant INV as SkillEngineInvoker
  participant C as AuditLlmClient
  participant E as LlmErrorClassifier
  Orch->>RT: run(request)
  RT->>INV: stream(sessionId, prompt, snapshots, chain?)
  INV->>INV: AuditChatHistoryReplayer.buildMessages
  INV->>C: sendBlocking(AuditLlmRequest)
  C-->>INV: AuditLlmResult
  INV->>E: classify(error)
  alt rate_limit or transient
    INV->>INV: backoff 20/40/80s cap 120s
  else quota / auth / empty
    INV-->>RT: failed no retry
  end
```

新建 `com.codeaudit.code_audit_backend.audit.ai.engine.LlmErrorClassifier`（建议放 `backend-scan-orch` 与现 `DifyStreamClient` 同模块，供 backend 依赖）：

- `isRateLimit(String)` — 迁自 L818–834，**先排除 quota**（GLM 429+1113）
- `isQuotaExhausted(String)` — L781–794
- `isTransientStream(String)` — L800–812
- `isProviderFailure(String)` — 原 `isWorkflowFailureMessage`，去掉「Dify 工作流」文案依赖，保留余额/限流/无供应商
- `humanize(String)` — L725–778，删除「请到 Dify 控制台」分支，改为「设置 → AI 模型配置」

`DifyStreamClient` 静态方法改为 `@Deprecated` 委托，下一 PR 删除类。`SkillEngineInvoker` L171–174、Orchestrator `isRetriableOutcome` L2127、`AIAuditController` L478/651/798/1100 全部改调 Classifier。

超时配置：`ai.audit.dify-timeout-seconds`（现默认 600）**改名** `ai.audit.llm-timeout-seconds`，旧 key 继续读（`DifyRuntimeConfig.readValue` 式双读），避免现场 application-local 失效。

并发：`ai.audit.dify-concurrency` 同样双读，内部字段改名 `defaultAuditConcurrency`。

### RAG 下一期 seam（本期不实现）

```java
public interface RagRetriever {
    List<RagHit> retrieve(RagQuery query); // 空实现
}
public final class NoOpRagRetriever implements RagRetriever {
    public List<RagHit> retrieve(RagQuery query) {
        return Collections.emptyList();
    }
}
```

- `Model_LEVEL` 含 RAG 的分支：Runtime 直接返回暂停说明（与 Controller 503 文案一致），**不**调用 LLM 知识库生成。
- 下一期：本地分块（扫描制品）+ 关键词 + 同源 embedding；**不**接回 Dify Dataset。
- `RagKnowledgeBaseController` 保持 503；`/history`、`/checkpoint`、`/md-ready` 只读可继续，避免报告页炸。
- `ProjectDeletionCleanupService` 仍可调 `RagKnowledgeBaseService` 做本地残留清理。

### 目标审计时序（FULL_ONCE）

```mermaid
sequenceDiagram
  participant U as 前端 SSE
  participant O as HitDefectAuditOrchestrator
  participant R as NativeAgentRuntime
  participant P as AiAuditAnswerParser
  participant T as SupplementMethodService
  participant L as AuditLlmClient
  U->>O: GET /api/ai-audit/hit-defects
  O->>O: ensureReady = 模型可解析
  O->>O: buildPrompt FULL_ONCE
  O->>R: run(AUDIT_GRAPH, ctx)
  R->>L: stream #1
  L-->>R: answer
  R->>P: parse
  alt need_more
    R->>T: resolve in-process
    T-->>R: chunks
    R->>L: stream #2 再审
  end
  R-->>O: outcome + parsed
  O->>O: tryStructuredRepair? persistAuditAnswer
  O-->>U: path_done / 终局
```

### 量化基线（沿用现网，不在本期放宽）

| 指标 | 现值 | 加深后 |
|------|------|--------|
| 批量并发 | `ai.audit.dify-concurrency=4`，上限 2× | 同 |
| 单次 LLM 超时 | 600s | 同（key 兼容改名） |
| 限流重试 | 最多 3，20/40/80s cap 120s | 同，分类器搬家 |
| FULL_ONCE LLM 次数 | ≤3 | ≤3（内循环） |
| 每轮补码 | ≤8 方法、≤24000 字 | 同 |
| 历史回放 | 12 条 × 6000 字 | 同（对标原 memory 50 的裁剪版，已是 SKILL 现状） |
| RAG | 暂停 | 暂停 |

---

## API / Interface Changes

对外 REST/SSE 前缀不变：`/api/ai-audit/**`。

| 接口 | 现状 | 目标 |
|------|------|------|
| `GET /hit-defects` SSE | Orchestrator → SkillEngineInvoker | Orchestrator → NativeAgentRuntime |
| 聊天 / stream-chat | NativeAgentRuntime | 不变，provider/conversationId 语义更新 |
| 报告 generate-md | NativeAgentRuntime | 不变 |
| `GET /workflow/readiness` `POST /workflow/ensure` | 已 native 就绪 | 可保留路径；响应去掉 `difyDslAppId` 或恒空；后续改名 `GET /agent/readiness` 并兼容旧路径 |
| `GET /model-config/models` | 本地配置 | 不变 |
| `/api/ai-audit/rag/**` | 503 暂停 | 不变 |
| `POST /supplement-methods` | Dify 回调 | 410 Gone |
| `POST /test-dify` | 已转 NativeAgent | **同一前端 PR** 改为 `POST /test-agent`；后端旧路径保留一版别名 |

SSE 事件名（`message` / thinking / answer / message_complete）不变。进度 phase 字符串 `dify`（Orchestrator L596）改为 `llm`。

---

## Data Model Changes

无强制 migration。兼容策略：

- `ai_chat_sessions.provider`：新写 `native`；不改列类型。
- `ai_chat_sessions.conversation_id`：写 `native:{id}`；长度 255 足够。
- `projects.dify_api_key`：本期**只停写、不 DROP 列**（下个大版本再物理 DROP）。清理 PR 可选 `UPDATE ... SET dify_api_key=NULL`，不得改表结构。
- `env_variables`：`DIFY_API_KEY`/`DIFY_API_URL`/`DIFY_DSL_APP_ID` 停止作为运行时依赖；`DIFY_LLM_MODEL_AUDIT` 继续作为模型名回退键，直到设置页改名为 `LLM_AUDIT_MODEL`（`ModelConfigController.configuredModels` 已双读）。
- `skill_engine_config.skill_mode`：忽略；可在设置 API 只读返回 `SKILL`。

不引入新表。Agent 运行日志继续 `AiAuditLogRecord`（`difyCalls` 字段语义改为 `llmCalls`，JSON/列名双写一版）。

---

## Alternatives Considered

### A. Orchestrator 继续当图，Runtime 永为 LLM 节点

- 优点：改动最小、无双补码风险、第一刀已是此形态。
- 缺点：与「自建与 Dify Agent 等价」不符；工具/RAG 只能继续堆在 2700 行 Orchestrator；聊天与审计两套入口。
- **不采用**（用户已要求等价 Agent 体系）。

### B. 完全删除 Orchestrator 外循环，Runtime 一次 run 吃掉 FULL_ONCE+SEGMENTED+SCA

- 优点：单一图引擎。
- 缺点：SEGMENTED 是**上下文预算**问题（帧阈值 8、字符 36k），不是 Dify 节点；迁入 Runtime 等于重写编排器，回归面过大，JDK 8 单体风险高。
- **不采用**。

### C. 推荐：内循环进 Runtime，外循环留 Orchestrator（本方案）

- 优点：对齐原 DSL；补码工具内聚；FULL_ONCE 次数可开关回滚；SEGMENTED 不动。
- 缺点：需要显式 anti-double-supplement 契约与单测。
- **采用**。

---

## Security & Privacy Considerations

| 威胁 | 严重度 | 缓解 |
|------|--------|------|
| `SupplementMethodController` permitAll + 短 TTL token，Dify 拆除后成为多余攻击面 | High | 立即 410；删除 Security 例外 |
| 进程内补码可读项目归档源码 | Medium（已有能力） | 不扩大权限；工具只在已绑定的 `AuditSupplementRuntimeBinding`/archive session 内取码 |
| 技能脚本 = 服务端代码（`SkillScriptRunner` 注释信任边界） | High | 维持仅管理员导入、python3 -I、超时强杀；不因 Agent 加深放开 |
| 历史回放把源码再送入 LLM | Medium | 保持 12×6000 裁剪与上下文链破链失败 |
| API Key 日志 | Medium | `AuditLlmRequest` 不得 log apiKey；Classifier 人读化不得附带完整 prompt |
| RAG 暂停后误开 Dataset 外发 | Low | Controller 503；无 Dify 网络 |

Auth：审计/聊天继续走现有 JWT；不新增匿名 Agent 口。

---

## Observability

- **日志**：用 `llmCalls`/`innerSupplementRound` 替代 `difyCalls`/`phase=dify`；错误带 `LlmErrorClassifier` 类别：`RATE_LIMIT` / `QUOTA` / `TRANSIENT` / `AUTH` / `EMPTY`。
- **指标（若已有 Micrometer 则挂，否则先日志）**：`ai.agent.llm.calls`、`ai.agent.llm.latency_ms`、`ai.agent.supplement.rounds`、`ai.agent.retry`{kind=rate_limit\|transient}、`ai.agent.context_incomplete`。
- **告警**：连续 QUOTA（GLM 1113）不重试，应立刻失败并提示充值（现网已有人读文案，搬家时保留）。
- **审计日志**：`AiAuditLogsPanel` 的「Dify 调用」改「LLM 调用」。

---

## Rollout Plan

1. **基线已在工作区**：运行时切流、安装 `needs_dify=false`、RAG 503。无 feature flag。
2. **Classifier 抽取**：行为不变，纯搬家 + 委托。可立刻合。
3. **Runtime 加深**：`ai.audit.native-inner-supplement` 先 false 合入代码，再默认 true；false 即回滚到 Orchestrator 外循环补码。
4. **删除 DSL/Bean/HTTP 补码**：确认无进程再 POST supplement-methods、无 compose include。
5. **前端去名**：文案/组件重命名，API 路径兼容。
6. **文档**：微服务 §6.2、Go 方案、`docs/docker.md`。

回滚：

- 内循环：flag=false（**不能**回滚到 Dify，栈已拆除）。
- 安装：空 overlay 已无 Dify 可回；回滚 Dify 不在范围内。

现场风险：已部署官方 Dify compose 的环境，新安装脚本不再拉起 Dify；需在发布说明写明「Dify 容器可手动 docker compose down 并删卷」。

---

## 测试与验收

### 节点级对照（原 Dify 图）

| 原节点 | 验收 |
|--------|------|
| Start inputs | `llm_model` 快照仍进 `SharedModelConfigResolver`；`language`/`skill_manifest` 仍进 prompt（SKILL 路径现通过 `SkillPromptComposer`/`LanguageSpecComposer`，不经 Dify inputs） |
| Model_LEVEL RAG 分支 | 返回暂停文案，不调知识库 LLM |
| 知识检索（审计侧） | 本期跳过；无 Dataset 调用 |
| 代码审计大模型 memory | 回放最近 12 条；thinking/answer SSE 分路 |
| 解析结论 JSON | `AiAuditAnswerParser` 16 字段 + `need_more_information` + `requested_methods` |
| HTTP 补码 | **无出站 HTTP**；`SupplementMethodService.resolve` 被调用；ALREADY_SENT / AMBIGUOUS / guidance 行为与现网单测 `SupplementMethodParityTest` 一致 |
| 补码再审大模型 | 同一 sessionId 第二轮 `stream`，上下文链 intact |
| 规范化 JSON / Answer | `persistAuditAnswer` + 证据守门 |
| Java 外循环 FULL_ONCE | inner flag 打开时 Orchestrator 不二次 `resolveSupplementChunks` |
| SEGMENTED | 批次推进 + `filterSupplementedFrames` 仍测 |
| SCA | `{Code}` 只发一次 scaBody（现 P4） |

### 回归

- `NativeAgentRuntimeTest` 扩展：AUDIT_GRAPH 补码一轮、guidance 熔断、CHAT 无工具。
- `HitDefectAuditOrchestratorCandidateTest`：flag 矩阵（inner on/off）、限流退避改测 Classifier。
- `DifyStreamClientRateLimitTest` / `QuotaTest` **搬迁改名** `LlmErrorClassifierTest`（含 1113 不重试、ChunkedEncoding 可重试）。
- 删除 Sync/DSL 测试；`ProjectDifyWorkflowService` 就绪测试保留。
- 前端：设置弹窗不再出现「创建 Dify 工作流」。

### 零功能损失例外

仅 RAG 构建/检索/同步 DSL 暂停（已 503）。其余 hit-defects / 聊天 / 报告 / 模型配置必须可用。

---

## 微服务文档衔接

`docs/微服务改造总体设计方案.md` 需在合并本方案后修订（本设计不直接改那份文档，由文档 PR 执行）：

| 原文 | 改为 |
|------|------|
| L45 Dify 为外部平台 compose include | 删除该行；AI 审计外部依赖 = 模型供应商 HTTP |
| L52 域职责「Dify/技能引擎编排」 | 「自建 NativeAgent + HitDefectAuditOrchestrator」 |
| §6.2 迁入 DifyWorkflowSyncService、DifyStreamClient、RAG 知识库 | 迁入 NativeAgentRuntime、SkillEngineInvoker、AuditLlmClient 族、LlmErrorClassifier、HitDefectAuditOrchestrator、SupplementMethod*（进程内）、AiAuditAnswerParser、aimem/PiAgent、agent 编排；RAG 仅 NoOp seam + 暂停 API |
| L364 语言决策「与 DIFY/SKILL 双模式同构」 | 删除 DIFY 维度；`ai.audit.orchestrator=JAVA\|GO` 仍可保留为未来灰度 |
| L365 补码回调必须指向 ai-audit-service 给 Dify | **无跨进程补码回调**；进程内工具。若 Go 替换 Java，SupplementMethodService 随编排进程走 |
| L366 Dify/DashScope 故障 | 模型供应商故障：熔断 + `degraded=AI_UNAVAILABLE` |

Go 方案 `docs/go引擎/Go版Dify审计流程设计方案.md`：目标从「替换 Dify 编排链路」改为「用 Go 实现对等 NativeAgent + Orchestrator」；删除 `stream/` 对 `DifyStreamClient` 的 `/v1/chat-messages` 设计，改为 OpenAI/DashScope/Anthropic SSE；会话改为 MySQL `ai_chat_sessions` 回放。该文档标题可改为《Go 版自建 Agent 审计流程设计方案》。**Go NativeAgent 设计与 Java 加深并行**（文档/设计即可），不挡 Java 拆除 PR-1～7。

---

## JDK 8 约束

- `backend/pom.xml` L30–31 团队注释：勿用 Java 9+。
- 新增 Agent 代码：显式类型、`Collections.emptyList()` / `Arrays.asList`、`String.trim().isEmpty()`，禁止 `isBlank`/`var`/`List.of`/`Map.of`/`Optional.orElseThrow` 方法引用花活。
- 不引入虚拟线程、Flow API、`java.net.http.HttpClient`（现 LLM 客户端已是 SSE 自研，保持）。
- `ai-audit-worker`（JDK 17）不在本期把 Agent 内循环迁出单体。

---

## Open Questions

三项均已拍板，本节无未决项。

| # | 原问题 | 状态 | 决议 |
|---|--------|------|------|
| 1 | `POST /test-dify` 与 `DifyWorkflowSetupModal` 改路由节奏 | **resolved** | **同一前端 PR** 一起改名/改路由；后端旧路径保留一版别名。 |
| 2 | `projects.dify_api_key` 列物理 DROP 时机 | **resolved** | **本期只停写，不 DROP**；下个大版本再 DROP。 |
| 3 | Go 编排是否仍推进 | **resolved** | 与 Java 加深**并行设计** Go NativeAgent（工作量从 Dify 客户端变为 LLM SSE + Agent 图）；文档/设计不挡 Java 拆除 PR-1～7。 |

---

## References

- `docs/dify整改/Dify工作流架构图.md`
- `docs/dify整改/整改实施清单.md`
- `docs/AI审计问题待办处理.md`（P1–P15 外循环行为，须零损失继承）
- `docs/微服务改造总体设计方案.md`
- `docs/go引擎/Go版Dify审计流程设计方案.md`
- `AICodeaudit/AI技能引擎与验证服务分离落地方案.md`
- `AICodeaudit/docs/ai-skill-framework-design.md`（SkillScriptRunner / SkillToolDecl）
- 代码：`NativeAgentRuntime`、`HitDefectAuditOrchestrator`、`SkillEngineInvoker`、`SupplementMethodService`、`AiAuditAnswerParser`、`DifyStreamClient`、`RagKnowledgeBaseController`、`compose-common.sh`

---

## Risks

| 风险 | 严重度 | 缓解 |
|------|--------|------|
| FULL_ONCE 与 Runtime 双补码导致重复方法体、烧 token | High | flag 互斥 + 单测调用次数为 0；共享 `supplementedSignatures` |
| Classifier 搬家漏掉 1113，再次 140s 假限流 | High | 原样搬迁 `DifyStreamClientQuotaTest` |
| 删除 Bean 后测试/反射仍 new DifyClient | Medium | 全仓 grep `DifyClient`/`DifyStreamClient` 作为删除 PR 门禁 |
| 前端仍写 Dify，支持成本 | Low | 去名 PR |
| 现场残留 Dify 容器占 80 端口 | Medium | 发布说明 + install 不再 check_port 80 |

---

## PR Plan

第一刀已合并进工作区的内容标成「已完成/基线」。后续 PR 从残留拆除与 Agent 加深开始。每个 PR 独立可评审、可合并。

> **2026-09-18 执行状态**：PR-0～PR-5 已落地；PR-6（安装/Compose 物理残留）、PR-7（前端文案/useAgentStream 重命名/Controller 文案）、PR-8（微服务 §6.2 / Go 方案 / dify整改 README 修订）已于本日完成（部分与并行会话协作完成，均在工作区待提交）。PR-9（本地 RAG）为下一期。

**并行（不挡 PR-1～7）**：Go NativeAgent 设计可与 Java 加深同时进行，范围是文档/设计（LLM SSE + Agent 图，不再设计 Dify 客户端），不作为 Java 拆除的合并门禁。实现 PR 另开，不插入下列 Java 序列。

### PR-0（已完成/基线）运行时切流与安装去 Dify

- **标题**：[已完成] 拆除 Dify 运行时切流：NativeAgent + SKILL 恒定 + RAG 暂停
- **影响文件**：`NativeAgentRuntime.java` / `NativeAgentRequest.java` / `NativeAgentOutcome.java`；`SkillModeRouter.java`；`HitDefectAuditOrchestrator.resolveDifyClient`；`AIAuditController.java`；`AuditReportService.java`；`ProjectDifyWorkflowService.java`；`RagKnowledgeBaseController.java`；`ModelConfigController.getAvailableModels`；`install/docker/compose-common.sh`；`docker-compose.dify.yml`；对应测试
- **依赖**：无
- **简述**：审计/聊天/报告不再打 Dify；安装 `needs_dify` 恒 false；模型列表本地化；RAG 503。Runtime 仍为薄门面；本 PR 不删除 DSL/Bean。

### PR-1 抽取 `LlmErrorClassifier`（残留拆除第一步）

- **标题**：将 DifyStreamClient 静态错误分类抽到 LlmErrorClassifier
- **影响文件**：新建 `backend-scan-orch/.../audit/ai/engine/LlmErrorClassifier.java`；`DifyStreamClient.java` 委托；`SkillEngineInvoker.java` L171–174；`HitDefectAuditOrchestrator.java` `isRateLimitOutcome`/`isRetriableOutcome`；`AIAuditController.java` humanize 调用；测试 `DifyStreamClientRateLimitTest`/`QuotaTest`/`WorkflowProgressTest` 迁为 Classifier 测试
- **依赖**：PR-0
- **简述**：行为对齐（含 GLM 1113 非限流、瞬态流可重试）。不删除 Dify HTTP 发送逻辑。人读文案去掉「Dify 控制台」指引。

### PR-2 NativeAgentRuntime 加深（内循环图 + 反双补码）

- **标题**：NativeAgent 内循环：解析 → 进程内 supplement_methods → 再审
- **影响文件**：`nativeagent/*`；新建 `AgentTool`/`ToolRegistry`/`SupplementMethodsTool`；`HitDefectAuditOrchestrator.auditOneFullOnce`（flag 打开时单次 `runtime.run`）；`invokeSkillEngineStream` 改为委托 Runtime；`NativeAgentRuntimeTest`；`HitDefectAuditOrchestratorCandidateTest`；`application.properties` 增加 `ai.audit.native-inner-supplement`
- **依赖**：PR-1（重试分类已稳定）
- **简述**：CHAT/REPORT 行为不变。FULL_ONCE 补码所有权迁入 Runtime；SEGMENTED 批次仍在 Orchestrator。禁止工具 HTTP 自调用。默认 flag 先 false 合入，跟随 PR-2b 改 true。

### PR-2b 打开内循环默认并收敛 Orchestrator 死路径

- **标题**：默认启用 native-inner-supplement，删除 invokeDifyStream 死代码
- **影响文件**：`HitDefectAuditOrchestrator.java`（删除 `invokeDifyStream`/`invokeDifyStreamOnce`/`resolveDifyClient`）；空回答文案去 Dify；`difyCalls` 日志字段改 `llmCalls`（兼容读）
- **依赖**：PR-2 + 对拍 FULL_ONCE 样例（need_more 真补码、guidance 熔断、max-iterations 回退）
- **简述**：不可达 Dify 分支删除，降低后续删客户端的编译依赖。

### PR-3 会话兼容：provider=native，conversationId=`native:{id}`

- **标题**：用 AiChatSession + Replayer 替代 Dify conversationId
- **影响文件**：`AiChatSessionService.java` L106；`AIAuditController` L1194 及 persist conversation；Orchestrator `persistConversationId`；前端若展示 conversation 则兼容前缀
- **依赖**：PR-2（审计已不依赖 Dify conv）
- **简述**：回放路径不变；存量 Dify UUID 忽略；重审 `resetForReaudit` 行为保持。

### PR-4 删除 DSL / Sync / Dify Bean / HTTP 补码口

- **标题**：删除 DifyWorkflowSyncService、DSL、DifyConfig、DifyClient、Supplement HTTP
- **影响文件**：`DifyWorkflowSyncService.java` 及 `DifyWorkflowSyncService*Test`；`config/dify-dsl/*.yml`；`DifyConfig.java`；`DifyClient.java`；`DifyDslPaths`；`SupplementMethodController` → 410 或删除 + Security 配置；`SupplementInDifyPolicy`；`ModelConfigController.fetchFromDify` 死方法；资源目录 `AI代码审计应用*.yml` 若仍在 classpath
- **依赖**：PR-2b、PR-3
- **简述**：grep 门禁：生产代码零 `new DifyClient` / `sendStreamingMessage`。`DifyRuntimeConfig.readValue` 可改名为 `EnvConfig` 或暂时保留作 env 读取工具（非 Dify 协议）。

### PR-5 删除 DifyStreamClient 类并完成 Classifier 唯一入口

- **标题**：删除 DifyStreamClient，错误分类仅 LlmErrorClassifier
- **影响文件**：`backend-scan-orch/.../utils/DifyStreamClient.java`；所有 import；`SelectorResidueTest` 等
- **依赖**：PR-1、PR-4（无 HTTP 发送调用方）
- **简述**：scan-orch 不再出现 Dify 协议客户端。超时/并发配置 key 双读改名。

### PR-6 安装/Compose/文档物理残留

- **标题**：Compose 去掉 docker-compose.dify.yml，install 删除 wait_dify
- **影响文件**：`docker-compose.dify.yml`（删文件）；`install/docker/start.sh` L65–87；`install.sh` L184–219；`compose-common.sh` 中 `needs_dify` 分支与 `dify_ok`；`AICodeaudit/docs/docker.md` L73/L87；可能的 `.env.example` `DIFY_*`
- **依赖**：PR-0（行为已不启动）；建议与 PR-4 同发布窗口
- **简述**：旧脚本 `-f docker-compose.dify.yml` 将失败，发布说明给出去掉该 `-f` 的命令。禁止 include 官方 `dify/`。

### PR-7 前端去 Dify 命名 + 后端旧路径别名（同一 PR）

- **标题**：DifyWorkflowSetupModal 更名为 AgentModelSetupModal；`/test-dify` 别名 `/test-agent`
- **影响文件**：前端 `DifyWorkflowSetupModal.tsx`（改名 `AgentModelSetupModal.tsx`）；`VulnerabilityAiAuditDrawer.tsx`；`AIThinkingPanel.tsx`；`AIAudit.tsx`；`AiModelSettings.tsx`；`SkillEngineSettings.tsx`；`AiAuditLogsPanel.tsx`。后端 `AIAuditController`：新增 `POST /test-agent`，**旧 `POST /test-dify` 保留一版别名**（同实现）；若有 `GET /agent/readiness` 则旧 `/workflow/readiness` 同样别名。
- **依赖**：PR-3（conversation 语义）、后端 readiness 已 native（PR-0）
- **简述**：**同一 PR** 完成前端改名/改路由与后端别名，避免前后端窗口不一致。弹窗只选审计模型、展示 Agent 就绪；删除「创建 Dify 工作流」；phase `dify` → `llm`；设置页去掉 difyBaseUrl / `.difypkg` 作为主路径（插件上传若仅 Dify 用则隐藏）。

### PR-8 文档：微服务 §6.2 + Go NativeAgent 设计（可与 PR-1～7 并行）

- **标题**：修订微服务与 Go 方案：ai-audit-service 不再迁入 Dify；Go NativeAgent 设计起步
- **影响文件**：`docs/微服务改造总体设计方案.md`；`docs/go引擎/Go版Dify审计流程设计方案.md`（可改名）；`docs/dify整改/README_整改文档说明.md` 增加「已拆除，见自建 Agent 方案」
- **依赖**：本设计已 Reviewed-by-user；**不阻塞 PR-1～7**，可并行开工（文档/设计 only）
- **简述**：按上文「微服务文档衔接」表逐条改；Go 侧从 Dify 客户端改为 LLM SSE + Agent 图设计。Java 拆除不以本 PR 为门禁。

### PR-9（可选，下一期）本地 RAG seam 实现

- **标题**：本地分块 + 关键词/embedding 检索替换 NoOp RagRetriever
- **影响文件**：`RagRetriever` 实现；`RagKnowledgeBaseController` 恢复非 503；不恢复 Dify Dataset
- **依赖**：PR-2 的 seam；明确非本期

每个 PR 合并门禁：JDK 8 编译；相关单测绿；FULL_ONCE 补码路径无出站 Dify HTTP（可用测试替身断言）。
