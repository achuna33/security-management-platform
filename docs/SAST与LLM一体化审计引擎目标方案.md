# SAST 与 LLM 一体化审计引擎目标方案

| 字段 | 值 |
|------|----|
| 文档标题 | SAST 与 LLM 一体化审计引擎目标方案（一个引擎） |
| 日期 | 2026-09-24 |
| 状态 | 方向共识（Reviewed-by-user，概念讨论定稿；各 Phase 实现设计另立文档） |
| 主工程 | `AICodeaudit/` |
| 台账 | TODO-078（原拟 TODO-068，编号被协作者任务占用顺延） |
| 前置文档 | `docs/自建Agent体系设计开发方案.md`（Dify 已拆除，NativeAgentRuntime 基线） |
| 核心命题 | SAST 是 LLM 审计的**必选项 + 传感器**，不是审计范围的**定义者**；二者对外是**一个引擎**，链路分析**只能比 SAST 多、不能比 SAST 少**——且该超集性由共享调用图**构造保证**，不靠模型自觉 |

---

## 1. Overview

把当前「SAST 先行、LLM 复核命中缺陷」的管道**倒置**为「一个引擎」：审计范围的定义权从 SAST findings 表移交给一个从代码库自身结构推导的**审计计划器**；SAST 在计划中享有「必须处置」的地位，同时降格为 agent 工具箱里的**传感器**。链路层面，LLM 的输出从「哪里有漏洞」（点）升级为「该 sink 的调用链全集分析」（链），并以 **∪ 调用图黑板**承载「LLM 链路 ⊇ SAST 链路」的超集不变量：SAST 的边先落图（构造上保证覆盖），LLM 以带证据的**修边**扩展图，路径枚举由图引擎完成，LLM 只做**判定**与**补边**。

## 2. 背景与现状病根

### 2.1 当前数据流（2026-09-24 核实）

```
各语言 SAST 引擎（CodeQL / Php / Csharp / Node / GoDeep + 调用图候选）
    → findings 落库为 Vulnerability
    → HitDefectAuditOrchestrator.auditBatch
        （vulnerabilityService.getVulnerabilitiesByProjectId(projectId)，见
         backend/.../audit/ai/HitDefectAuditOrchestrator.java:223）
    → 按 aiAuditConfidenceThreshold 过滤
    → LLM 逐缺陷复核（FULL_ONCE / SEGMENTED / SCA 上下文策略 + 补码循环）
```

### 2.2 病根

1. **召回天花板倒挂**：系统召回上限 = SAST 候选生成召回上限。SAST 规则未覆盖的洞（自定义框架误用、业务逻辑漏洞如越权/支付逻辑、语义层加密误用、新型漏洞形态），LLM 无机会看到——语义理解最强的一层只被用来做误报过滤。
2. **链路断链**：静态调用图在接口多态分发（`InterfaceImplementationBridgeProperties` 为此而生）、反射（`ReflectionCallGraphSettings`）、框架路由、事件回调、MQ/定时任务入口、存储介质中转污点、PHP include/eval 等边上系统性断链。断链处 SAST 要么链路级漏报、要么报残链，而 LLM 逐缺陷复核只是在被给定的（可能残缺的）链上做判断。
3. **多引擎末端合并症状**：「双报 dedup 收敛」（TODO-066 §6）治的是输出末端的多流合并；范围定义权不统一，dedup 永远是事后收敛而非循环内处置。

## 3. 总目标

- **G1（范围倒置）**：审计计划的单元集合从代码库结构推导（入口点、信任边界、调用图 source/sink 邻域、高风险模块启发式），SAST 结果是输入之一而非全部。
- **G2（SAST 必选）**：每条 ≥ 阈值的 SAST finding 必须出现在审计计划并获得 LLM 处置意见（确认 / 证据否决），不允许静默丢弃。
- **G3（单一契约）**：一套 finding schema、一套置信度词表、一套证据守门；`finding.source ∈ {sast, llm, hybrid}`，下游（漏洞运营、报告）只见一条流。
- **G4（链路升级）**：LLM 输出为 sink 的调用链全集分析；链路集合满足超集不变量（见 §5），判定粒度下沉到链级（finding = sink + 链级处置明细）。
- **G5（可验证性）**：所有不变量机器可检验（图查询 + 证据核对），违反触发既有 structured repair 路径；概念有效性由种子漏洞基准 harness 证明（自由巡检 vs 守门人模式的召回差）。

## 4. 核心决策

### KD1 一个大脑 + 一组传感器，不是物理熔合
「一个引擎」= 一个**权威**（谁决定审什么：审计计划器 + agent）+ 一份**输出契约**（单一 finding 流）。CodeQL 等确定性引擎照常独立运转（保住廉价全仓首过、回归测试、合规可复现性），但其结果作为**信号**进入统一世界模型，不再定义审计边界。

### KD2 SAST 的三重身份
1. **强制打卡点**：G2 的处置义务；
2. **可调用传感器**：agent 工具箱中的 `run_sast_rules(scope)`、`query_call_graph`、`get_finding`；
3. **证据锚点**：行号 / taint 链 / 规则指纹白送给 LLM 的发现，压低幻觉率。
融合是双向改进：SAST 给 LLM 的发现兜底证据，LLM 给 SAST 的发现补语义判断。

### KD3 链路超集不变量的正确实现：图性质，不是输出纪律
**反对**让 LLM 直接「输出全部链路并保证不少于 SAST」：长列表指令跟随会静默丢项（把不变量放在模型勤奋度上是道德约束）；无否决逃生门会迫使模型确认误报链（指标合规、质量反噬）；SAST 节点序列与 LLM 叙述性路径没有相等判定（不变量不可计算）。
**改为** ∪ 调用图黑板：
- SAST 的边**先落图** → ∪ 图枚举的链在构造上 ⊇ SAST 链，机器保证、零幻觉空间；
- LLM 的输出职责收敛为三件事：**判定**（每条链确认 / 否决 + 证据，否决须指出每条路径上的 sanitizer 或不可达原因）、**修边**（对断链断点提议新边，每条边引用 file:line 代码证据——路由注册处、反射字符串、回调注册）、**风险叙事**；
- **枚举交给图引擎**（BFS/DFS、环折叠、简单路径约束）；爆炸时按等价类折叠（同入口族 + 同 sanitizer 集合 = 一类，审代表元），每条链打覆盖标注：`完整枚举 | 有界枚举-理由`。

### KD4 「不能少」必须允许「出现但被证据否决」
超集不变量作用在**枚举层**（链路集合只增不减）；**判定层**可确认可否决，否决必须带证据。没有这个拆分，不变量会制造垃圾确认。

### KD5 边级证据守门
LLM 提议的每条边，验证器核对两件事：图中已有，或所引代码证据真实存在（可机械 re-grep 复验）。通过才并入 ∪ 图。复用 `FindingEvidencePersistenceService` 证据模型与 orchestrator 证据守门（`evidenceGuardEnabled`），从 finding 级扩展到边级。`NativeAgentRequest` 对 AUDIT 场景的 `requireIntactContextChain`（输入侧上下文链完整性）是同一思想，沿用到输出侧与图侧。

### KD6 修断链的操作界面：补码循环泛化
现有 `need_more → supplement_methods`（进程内 `SupplementMethodService`）本质是「按需取代码上下文」。泛化为**按需展开链路前沿**：`expand_frontier(node)` / `query_callers(node)`（背后 Neo4j）。模型审到断点，点名要谁的调用者，而不是一次性塞全图。

### KD7 链级 finding 粒度
finding = sink + 链级处置明细（每条链：入口、等价类、判定、证据）。影响 dedup 键设计与漏洞运营批量处置的排序维度（入口暴露面越广的链优先级越高）。

### KD8 覆盖台账（对抗注意力天花板）
换掉 SAST 召回天花板后，新天花板是 LLM **注意力天花板**。以文件/函数/模块为单元记录：是否被派发、带什么证据包（SAST 命中、调用图邻域、入口标记）、深审还是抽审。没有台账，「LLM 全量审计过」不可证伪。形态是**分层行程**：agent 自规划审计行程，SAST 命中是行程上的强制停靠点，不是行程的边界。

### KD9 成本分层
独立 SAST 仍是廉价全仓首过层；LLM 自由巡检按预算分级：高风险模块深审、低风险抽样、增量场景只审 diff。概念上「一个引擎」，工程上「一套分层预算」。

## 5. 不变量（机器可检验，验收依据）

| 编号 | 不变量 | 检验方式 |
|------|--------|----------|
| INV-1 | 覆盖：每条 ≥ 阈值 SAST finding 在审计计划中有 LLM 处置意见（确认/否决+理由），无静默丢弃 | 计划表 × finding 处置表联查 |
| INV-2 | 范围：审计计划单元集合 ⊇ SAST 候选集合，且包含 ≥1 个非 SAST 推导单元 | 计划单元来源标记统计 |
| INV-3 | 契约：单一 finding schema / 置信度 / 证据守门对所有 source 生效 | schema 校验 + 守门单测 |
| INV-4 | 链路超集：对每个被审 sink，∪ 图枚举链 ⊇ SAST 链（按 KD-链身份模型归一后）；被否决的 SAST 链必须出现且带证据 | 图查询 + 判定明细核对 |
| INV-5 | 边级证据：每条 LLM 新增边有 file:line 证据并通过验证器核对 | 边源标记 + 证据 re-grep 复验 |
| INV-6 | 覆盖台账：每个审计单元有派发记录、证据包与深度标注 | 台账完整性查询 |
| INV-7 | 链身份：SAST 与 LLM 链路使用同一 canonical schema（有序 (method@file:line) 边序列 + 入口分类 + 等价类键），超集比较在归一化后进行 | schema 单一维护点 + 归一化单测 |

前提约束：INV-1/INV-4 的比较需钉住 SAST 规则版本（finding 携带 `ruleVersion`，`SecurityAgentCandidate` 已有该字段）。

## 6. 目标形态

```
                    ┌────────────────────────────────────────────┐
                    │            审计计划器（范围定义权）          │
                    │  输入：代码库结构 + 调用图邻域 + 入口/信任边界  │
                    │        + 高风险启发式 + 【SAST findings=必选】│
                    │  输出：分层审计行程 + 覆盖台账                │
                    └───────────────┬────────────────────────────┘
                                    │
        ┌───────────────────────────▼────────────────────────────┐
        │              ∪ 调用图黑板（Neo4j，单一世界模型）          │
        │  SAST 边（先落图，构造保证⊇） ∪ LLM 修边（带证据，过守门） │
        │  路径枚举/等价类折叠/覆盖标注：图引擎负责                  │
        └───────┬───────────────────────────────┬────────────────┘
                │                               │
   ┌────────────▼───────────┐        ┌──────────▼─────────────────┐
   │  SAST 引擎群（传感器，   │        │  NativeAgentRuntime（大脑）  │
   │  独立运转，结果进图）     │◀──────▶│  工具：run_sast_rules /     │
   │  CodeQL/Php/C#/Node/Go │  调用   │  query_callers / expand_   │
   └────────────────────────┘        │  frontier / supplement     │
                                     │  输出：链级判定+新边+叙事     │
                                     └──────────┬─────────────────┘
                                                │
                     ┌──────────────────────────▼─────────────────┐
                     │  验证器：INV-1..7 检验，违反触发 structured  │
                     │  repair；单一 finding 流（source 标记）→ 漏洞运营│
                     └────────────────────────────────────────────┘
```

## 7. 现有积木与落点映射

| 积木 | 现位置 | 在目标形态中的角色 |
|------|--------|--------------------|
| NativeAgentRuntime 内循环 + ToolRegistry 分层 | `backend/.../audit/ai/nativeagent/` | 大脑的运行时门面；**2026-09-24 决策升格：由 PiAgentLoop 取代其实现（分方案 S9/TODO-077，绞杀者平稳过渡，门面契约保留）** |
| PiAgentLoop + 工具（read/grep/find/submit_findings） | `backend/.../analysis/aimem/` | **统一后的唯一大脑**（S9）：TurnRunner 可插拔、已共享 LLM Port；其 Agent 事件持久化/执行记录基建（TODO-068 已合入）为观测层后端 |
| 各语言 `*GraphCandidateService`（Neo4j，MAX_CANDIDATES=2000） | `backend-scan-orch/.../analysis/{php,csharp,node}/` | 「不依赖 SAST 命中的结构化候选源」的胚胎 → 计划器的邻域推导 |
| 补码循环（need_more → SupplementMethodService） | orchestrator + codestore | 泛化为 expand_frontier / query_callers（KD6） |
| FindingEvidencePersistenceService + 证据守门 | backend-scan-orch | 扩展为边级证据（KD5） |
| requireIntactContextChain | NativeAgentRequest | 输入侧链完整性 → 延伸到输出侧/图侧（INV-4） |
| 双报 dedup | TODO-066 收敛逻辑 | 上移为循环内处置：提交前查 SAST finding 库判「新发现 or 已知变体」 |
| ruleVersion 字段 | SecurityAgentCandidate 等 | INV-1/INV-4 版本钉住 |
| 漏洞运营批量处置 | 最近已落地 | 消费链级处置明细（KD7 排序维度） |

## 8. 阶段划分

- **Phase 0 —— 输出契约先行（不动范围定义权，先让链路可见）**
  链级 canonical schema（INV-7）；审计输出从「点」扩为「链路处置明细」；SAST 链注入输出（枚举层保底）；判定层带证据否决；超集校验器 + structured repair 触发（INV-4 首版：允许以「注入」方式保底）。
- **Phase 1 —— ∪ 图黑板与修边**
  SAST 边落图；expand_frontier / query_callers 工具；边级证据守门（INV-5）；图枚举替代模型枚举；等价类折叠与覆盖标注。至此 INV-4 从「注入保底」升级为「构造保证」。
- **Phase 2 —— 审计计划器与自由巡检**
  范围定义权移交（入口/信任边界/调用图邻域/高风险启发式）；PiAgent 工具并入审计图；覆盖台账（INV-6）；成本分层（KD9）；种子漏洞基准 harness（G5：自由巡检 vs 守门人模式召回差）。

**拆分已定稿**：见 `docs/一个引擎分方案/00-总览与拆分.md`——S1~S9 九个分方案（= TODO-069~077），每个独立可交付、独立验收、全走 feature flag；S9 为横切运行时轨道（PiAgentLoop 取代 NativeAgentRuntime，2026-09-24 决策升格）。依赖 DAG、跨方案统一约定（链身份/枚举/判定/覆盖标注的唯一定义点在 S1）、全局开关与前端落点一览均以该总览为准。本文件只锁方向与不变量。

## 9. 风险与对策

| 风险 | 对策 |
|------|------|
| 无逃生门的超集约束迫使模型确认误报链（metric gaming） | 枚举层/判定层拆分（KD4）：出现但可证据否决 |
| 幻觉边：模型编造貌似合理的链 | 边级证据守门 + re-grep 复验（KD5/INV-5） |
| 链路组合爆炸 | 等价类折叠 + 有界枚举 + 覆盖标注（KD3） |
| SAST 与 LLM 链身份漂移导致超集不可计算 | canonical schema 单一维护点（INV-7） |
| 注意力天花板换掉召回天花板后更隐蔽 | 覆盖台账（KD8/INV-6）：静默漏审从无声失败变响亮失败 |
| 全量深审成本失控 | 分层预算：深审/抽样/diff（KD9） |
| 概念无法证伪 | 基准 harness：两种模式召回差为证（G5） |

## 10. Non-Goals

- 不物理删除/熔合独立 SAST 引擎（KD1）。
- 不在本方案内实现本地 RAG 检索（沿用自建方案的暂停决议，留 seam）。
- 不承诺「全量穷举所有链路」的字面保证——以带覆盖标注的等价类枚举为验收形态（KD3）。
- 各 Phase 实现细节（schema 字段、图模型、PR 拆分）不在本文件展开。

## 11. 关联文档

- `docs/自建Agent体系设计开发方案.md` —— Dify 拆除基线；其 KD4（ToolRegistry 分层）与本方案 KD2 衔接。
- `AICodeaudit/docs/cross-engine-confidence-scoring-dev-design.md`（TODO-060）—— 跨引擎置信度同刻度，是 G3 单一置信度词表的前置。
- `docs/dify整改/Dify工作流架构图.md` —— 历史架构参照（Dify 已下线）。
- 台账：`TODO.md` TODO-078（母方案收口项）。
