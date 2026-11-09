# 开发设计方案：非 SAST 漏洞审计能力增强——工具面接线 / 确定性控制矩阵 / 对抗与迭代

> 日期：2026-11-09 ｜ 作者：本轮分析（ZCode 会话） ｜ Status：**方案冻结（待评审）；PR-A~I 已随 2026-11-09 工作区批次实现**
>
> **落地注记（2026-11-09 实现后追加）**：九个 PR 全部实现（TODO-213~221，台账含逐项验证记录）。
> 与 §4.10 开关表的实现差异：主轨道对抗复核独立开关 `ai.audit.hit-defect.adversarial-recheck-enabled`（默认 false）；
> 对照注入 `ai.audit.entry-patrol.contrast-injection-enabled`（默认 false）；其余开关与表一致
> （interceptor-coverage.enabled 生产默认 true=纯事实产出面；facts-injection 消费闸独立默认 false）。
> 形态适配两处：① 不一致检测器按 SecurityIssueDetector 单文件基建承载同控制器粒度，跨文件对照由注解矩阵
> 承载（§4.4 意图两层合计覆盖）；② 防护记忆按方案意图独立实现（PatrolMemoryService 文件背书+指纹失效），
> 未复用 RAG 块索引（其为源码全文块索引非结论记忆）。authz_control_coverage 表/扫描重建/coverage 端点
> 已落地（C4）；entry_flow_inventory 表未落（FLOW 单元随批次计算，审计消费闭环）。
> 遗留：扩样本语料 ≥40 例与 on/off 双跑对照（评测层，需真实模型跑批——伞项收口条件保留）。
>
> 关联任务：**TODO-212**（本方案伞项）；前置依赖 **TODO-191**（入口巡检轨道，已实施，本方案是其增强续篇）；
> 平行工作：主轨道 PoC 一致性门（`AiAuditExploitationGateTest`，2026-11 批次 #156 整改——与本文 PR-E 对抗复核正交，见 §4.5）。
> 本回合范围：**只出方案文档与台账登记，不改业务代码。**
>
> **对照源澄清（重要）**：`deepseek-harness`（DeepSeek 开源）是**通用 LLM Agent 运行时（编码智能体框架），不是审计工具**——
> 全仓库（packages/docs/website/.agents）grep `OWASP|IDOR|越权|CWE|broken access|CVSS` 零命中，无任何安全领域知识。
> 本方案借鉴的是它的**运行时形态**（自由检索工具面、多 Agent 编排与对抗验证、Ralph 式迭代 handoff、agent-injections
> 预注入——其中预注入模式已由 TODO-191 落地，见 `EntryPatrolPrompts.java:78-82` 注释）。结论：本平台领域方法论
> （控制存在性范式/分类型决策树/证据守门）已是优势，欠的是运行时形态与确定性全局结构。
>
> **权威源**（本方案引用的代码事实均出自以下文件，行号为 2026-11-09 工作区快照）：
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/AuditPromptBuilder.java`（L161-183 范式路由：控制缺失型七类切换控制存在性范式）
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/config/VulnerabilityDecisionTrees.java`（L18-103 分类型决策树；**L99-103 通用原则指令引用了主轨道工具箱中不存在的 `search_security_config`**——本方案 G1 缺口的直接证据）
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/agentloop/AuditAgentToolboxConfig.java`（L21-37 主轨道工具箱：仅 supplement_methods / expand_frontier / query_callers / verify_no_callers 四工具）
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/PatrolArchiveTools.java`（L26-33 安全配置检索 26 模式硬编码（PR-A 落地时实测修正：原清单实为 26 条而非早期报告的 33 条）；L35 每模式 6 命中；L96 总量 60 截断；注释自述「SKILL 化后可由技能包热替换（PR-G）」未落地）
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/EntryPatrolPrompts.java`（L16-69 巡检 system prompt；L111-115 工具指引含 run_sast_rules/get_finding）
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/EntryPatrolOrchestrator.java`（L92-96 skill-id 热绑定；L683-738 巡检证据护栏；L741-767 confirmed 落库 confidence 0.6 / CANDIDATE）
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/patrol/EntryPatrolDeepAuditPrompts.java` 与 `EntryPatrolDeepAuditService.java`（二段深审：输入组合矩阵 + 落空分支检查，单轮形态）
> - `AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/HitDefectAuditOrchestrator.java`（L4409-4461 selectCrosscheckTargets 默认 OFF；L3755-3971 强制复核判定；L4618-4671 候选三道过滤）
> - `AICodeaudit/docs/entry-patrol-track-dev-design.md`（前置方案；PR-A..G 已落地；遗留靶点：facts.routes 接线、SKILL 热替换模式库、中间件守门语义分派——本方案 PR-B/PR-C 分别收口前两项）
>
> **风格对齐**：`AICodeaudit/docs/entry-patrol-track-dev-design.md`（头部元信息 + 决议信息 + 中文序号章节 + 分阶段验收 + PR Plan）。

---

## 决议信息

| 议题 | 方案基线 | 红线（禁止事项） |
|---|---|---|
| 总体形态 | **不新建第三轨道**：全部增强挂在既有双轨道上——主轨道补工具面（条件注册）、巡检轨道补确定性事实注入与对抗/迭代 stage | 不动污点类漏洞的 SAST 首检地位；不改污点 16 字段 schema 语义；不替换巡检控制存在性 schema |
| 判定分工 | **可确定性计算的事实（拦截器路径覆盖、权限注解归属）由确定性计算器供给，LLM 只做有效性论证（control_effective）**；确定性不一致检测以新行级检测器形态走 SAST 通道产 finding，由主轨道控制范式复核 | 确定性产物只做「事实注入与候选供给」，**不得直接落「存在漏洞」确认态**；NOT_FOUND 证据仍须附检索明细 |
| 工具面 | 主轨道控制范式缺陷条件获得 `search_security_config` / `read_source_file`（与巡检同款实现复用）；模式库双层：内置默认 + 项目级增量，终态 SKILL 热替换 | 污点类缺陷不注册检索工具（防工具轮次浪费）；模式库外置不得降低守门标准 |
| 对抗与迭代 | confirmed 结论增加独立「反驳者」会话（adversarial recheck，输出 sustain/overturn/uncertain）；深审从单轮改 bounded 迭代循环（结构化 handoff） | 与 PoC 一致性门（证据完备性）正交互补，不得合并或互相替代；overturn 只降级复核，不直接删 finding |
| 灰度 | 全部行为开关 `ai.audit.*` 新增项默认关闭（纯事实产出面默认开的先例仅限 entry-inventory 同族） | 无开关的行为变更禁止；JDK 8 纪律（CI java-version 8）；合入即回写 TODO.md 台账 |
| 可行性 | P0 三片均为接线级（PR-A/B/C，估 1.5~2k LOC 含测试）；P1 四片为能力台阶（PR-D/E/F/G）；P2 三片为扩展（PR-H/I + 放量决策） | — |

---

## 一、方案概述

TODO-191 落地后，平台已具备「双轨道并行」的非 SAST 漏洞发现能力：轨道①命中缺陷审计（范式路由 + 决策树支持控制缺失型）、轨道②入口巡检（控制存在性论证 + 二段深审 + 证据护栏）。本方案针对对照 deepseek-harness 运行时形态后确认的 **8 项缺口（G1~G8，§2.2）**，做三层增强：

1. **P0 工具面接线**（PR-A/B/C）：闭合主轨道工具断层（G1）、模式库外置热替换（G2）、拦截器覆盖矩阵确定性事实（G3 前半，兼收 TODO-191 遗留 facts.routes 接线）；
2. **P1 确定性全局结构 + 对抗**（PR-D/E/F/G）：权限注解矩阵与跨入口不一致检测（G3 后半 + G7）、对抗复核（G4）、Ralph 式迭代深审（G5）、业务流清单（G6 前半）；
3. **P2 入口面与记忆扩展**（PR-H/I + 放量决策）：非 HTTP 入口提取（G6 后半）、已验证防护论证记忆复用、巡检放量决策与误报率护栏数据（G8）。

判定链三层不变：**确定性候选/事实 → LLM 论证 → 证据护栏裁决**。本方案只加强前两层与复核环，不触碰第三层守门语义。

## 二、背景与动机

### 2.1 对照源形态分析（deepseek-harness，2026-11-09 快照）

deepseek-harness 是通用 agent harness（Cordis 框架、「everything-is-a-plugin」），与本任务相关的四种运行时形态：

| 形态 | deepseek-harness 实现 | 本平台对应现状 |
|---|---|---|
| 自由检索工具面 | grep/glob（内置 ripgrep）/LSP（定义跳转、findReferences）/read_file，Agent 自由构造检索式 | 主轨道 4 工具无检索；巡检 4 工具中检索仅 26 硬编码模式子串匹配（G1/G2） |
| 多 Agent 对抗验证 | workflow 工具明示「adversarial verification of findings」编排场景；auto-review 实验包为 LLM 评审器先例 | 单 Agent 一审 + 规则守门；无反驳者视角（G4） |
| Ralph 迭代循环 | 每轮全新子 agent + bounded 结构化 handoff（`{status, summary, evidence[], nextSteps[], blocker}`） | 深审单轮；主轨道补码外循环有迭代但无跨会话 handoff（G5） |
| agent-injections 预注入 | 上下文预注入模式 | **已借鉴落地**（Service 预加载，TODO-191 基准评测 v2 差距修复） |

### 2.2 现状缺口盘点（G1~G8，均带代码证据）

**G1 · 主轨道工具面断层——决策树指令指向不存在的工具。**
`VulnerabilityDecisionTrees.java:99-103`（「需要跨文件上下文的（如拦截器是否覆盖本入口）→ 用 search_security_config / 补码工具获取」）与 `AuditPromptBuilder.java:181`（authz_present「注解/拦截器/过滤器/网关/无」）都要求检索能力，但主轨道工具箱（`AuditAgentToolboxConfig.java:26-36`）只有补码与图工具。范式路由已支持主轨道审 AUTH_BYPASS/IDOR 类 SAST hit，Agent 却查不了「拦截器是否覆盖本入口」→ 大量被迫「需要人工复核」（EVIDENCE_GAP 桶）。

**G2 · 安全配置检索是 26 模式硬编码子串匹配。**
`PatrolArchiveTools.java:26-33`：不支持正则、不分语言维度、不支持项目自定义框架（自研鉴权注解、非 Spring 系框架、Kotlin 全部盲区）；`MAX_HITS_PER_PATTERN=6`（L35）与总量 60 截断（L96）意味着大项目里真正生效的 `addInterceptors` 注册行可能被截掉——NOT_FOUND 证据本身不可靠。注释自述「SKILL 化后可由技能包热替换（PR-G）」，是 TODO-191 的既定遗留。

**G3 · 「拦截器是否覆盖该入口」靠 LLM 自证，无确定性计算。**
Spring `addInterceptors`/`@WebFilter urlPatterns`/web.xml `url-pattern` 与入口路由的 Ant 匹配是纯确定性可计算的，现完全交给 LLM 检索后语义判断（`EntryPatrolPrompts.java:24-25` 只强制「必须检索」）。同理缺 `@PreAuthorize → endpoint → roles` 权限矩阵：同资源不同入口鉴权标注不一致（GET 有注解、DELETE 没有）是最有价值的确定性越权信号，现在只能靠 LLM 自己撞见。

**G4 · 无对抗验证：确认结论没有反驳者。**
巡检 confirmed 直接落库（confidence 0.6 / CANDIDATE，`EntryPatrolOrchestrator.java:741-767`）。在做的 PoC 一致性门解决**证据完备性**（确认必须带复现步骤），不解决**结论正确性**（LLM 是否把安全实现误判为漏洞，如把有效拦截器覆盖误读为不覆盖）。两门正交，后者缺失。

**G5 · 深审是单轮，无迭代 handoff。**
`EntryPatrolDeepAuditPrompts` 的输入组合矩阵 + 落空分支检查一轮完成；长链路（网关→过滤器→拦截器→AOP→元注解→Service→DAO）一轮走不完，上下文堆积导致后半链论证质量下降。

**G6 · BUSINESS_LOGIC 缺「流程」审计单元；非 HTTP 入口缺位。**
入口清单是单入口粒度，无 flow/状态机聚合（订单创建→支付→发货）——「跳步」「检查与扣减非原子」在决策树里有判定标准（`VulnerabilityDecisionTrees.java:86-96`）但没有对应审计单元与确定性信号。MQ 消费者/定时任务/RPC 入口（无会话上下文直接执行=经典越权源）不在 entry_inventory 提取器覆盖内。

**G7 · 跨入口对照（contrast_ref）全靠 LLM 自己找。**
巡检 prompt 要求对照入口证据（`EntryPatrolPrompts.java:68-69`），但 Agent 只能 read_source_file 逐个碰运气；同资源前缀入口的鉴权层级标签若由 G3 矩阵注入，对照即证据、不一致即候选。

**G8 · 双轨道默认互不供电。**
`crosscheckMode=OFF` + `entry-patrol.enabled=false`：默认安装下非 SAST 漏洞发现能力≈0，行级检测器 `JavaWebAccessControlDetector`（正则启发式）独自兜底。技术已就绪，缺放量决策与分语言误报率护栏数据。

## 三、目标与非目标

### 3.1 目标

- **GA 主轨道工具闭合**：控制范式缺陷获得检索工具面，决策树 L99-103 指令立即生效（G1）。
- **GB 模式库热替换**：安全配置模式库外置（内置默认 + 项目级增量，终态 SKILL 承载），NOT_FOUND 证据附模式库版本（G2）。
- **GC 确定性控制矩阵**：拦截器/过滤器覆盖矩阵（三态 COVERED/EXCLUDED/UNKNOWN）+ 权限注解矩阵，作为事实注入双轨道 prompt，并驱动跨入口不一致检测（G3/G7，兼收 facts.routes 接线遗留）。
- **GD 对抗复核**：confirmed 结论独立反驳者会话，sustain/overturn/uncertain 三值（G4）。
- **GE 迭代深审**：深审 bounded 循环 + 结构化 handoff（G5）。
- **GF 流程审计单元**：业务流清单（状态字段 + 迁移入口聚合），BUSINESS_LOGIC 获得专用审计单元与确定性信号（G6 前半）。
- **GG 入口面与记忆扩展**：非 HTTP 入口提取；已验证防护论证项目级复用（G6 后半 + token 经济性）。
- **GH 放量依据**：分语言误报率护栏数据落档，支撑巡检默认开与 crosscheck 默认 HYBRID 的放量决策（G8）。

### 3.2 非目标（Non-Goals)

- 不做动态/运行时验证（纯静态 + LLM 语义推理）；
- 不修改证据护栏/PoC 一致性门/强制复核的既有语义（只新增上游事实与下游复核环）；
- 不在 P0 追求全框架覆盖：拦截器矩阵 P0 只做 Spring 系（WebMvcConfigurer/addInterceptors/@WebFilter/web.xml）+ 通用 `implements Filter`，其余框架归 UNKNOWN 三态兜底；
- 不新建独立台账表消费方（矩阵类产物随扫描产出，审计消费 + 前端呈现两用，复用 entry_inventory 的建表与覆盖式重建模式）；
- 不在本方案内解决 go worker JWT 守卫口径分叉、补码 basename 缺陷（TODO-190 靶点登记在案，另行编号）。

### 3.3 验收总闸

在 `authz-logic-stat` 33 例 golden（SAST P 1.0 / R 0.957；巡检 Java 轨 18/18 召回、safe 误报 0）之上：

- **零回退**：既有基准门禁（OWASP 198 / java-frameworks-stat / multilang-frameworks / LLM 三轨）全绿；全部新开关关闭时双轨道行为字节级等价；
- **扩样本语料 ≥40 例**（本方案新增形态，进 `benchmark/authz-logic-stat` 扩展集或独立 `authz-control-matrix-stat`）：拦截器通配覆盖类 ≥3（含 pattern 截断回归样本）、跨入口注解不一致 ≥3、业务流跳步/非原子 ≥3、非 HTTP 入口越权 ≥2、自研框架鉴权模式（模式库外置验收）≥2，各配 safe 对照；
- **每项增强开关 on/off 双跑对照落档**（召回/复核率（reviewReasonCode 分桶）/误报/token 成本四指标）——负结果同样落档（对齐 TODO-191 G5 Δ 纪律）。

## 四、系统设计

### 4.1 PR-A（TODO-213）主轨道控制范式工具接线

**目标**：闭合 G1——主轨道审控制缺失型 SAST hit（范式路由 `isControlParadigm` 命中的七类）时，具备与巡检同款的检索能力。

**设计**：
- `PatrolArchiveTools` 的 `searchSecurityConfig`/`readSourceFile` 从 package-private 提升为可复用（迁移至 `audit/ai/agentloop/tools/` 或公开工厂方法，巡检侧改为引用同一实现——一份实现双宿主，对齐 SupplementMethodsTool 先例）；
- `AuditAgentToolboxConfig` 新增条件装配：**按缺陷类型条件注册**——工具描述注入范式信号（如 `auditControlParadigmToolbox` Bean + 编排层按 `isControlParadigm`（与 `AuditPromptBuilder.java:164-172` 同一判定式，抽公共方法防漂移）选择工具箱实例）；污点类缺陷不注册检索工具，防浪费工具轮次；
- 归档会话（`ProjectArchiveSession`）生命周期对齐：主轨道审计已持有制品归档（补码通道同源），per-batch 构造、随批关闭；
- AgentGraphRunner 工具轮次预算：沿用 AUDIT 场景轮次钳（16 轮）不变，检索工具计入工具分发统计（`AiAuditLogService`）。

**验收**：范式路由七类 hit 的主轨道审计可调用 search_security_config/read_source_file（日志可见工具 trace）；authz-logic-stat 主轨道复核率下降（EVIDENCE_GAP/SUPPLEMENT_UNRESOLVED 桶对照落档）；污点类缺陷工具面不变（契约测试）。

### 4.2 PR-B（TODO-214）安全配置模式库外置热替换

**目标**：闭合 G2——模式库从 26 条硬编码升级为「内置默认 + 项目级增量」双层，终态 SKILL 热替换（收 TODO-191 PR-G 既定遗留）。

**设计**：
- 模式条目结构 `{pattern, language, isRegex, description}`；内置默认层 = 现 26 条语义平移（子串匹配标记 isRegex=false）+ 补充 sa-token/StpUtil/Shiro INI/Gateway predicate 常见形态；
- 存储形态两案（OQ-1 定夺）：**A（推荐）**：项目级增量入技能包（`config/skills/{id}/patterns/security-config.txt`，与 `ai.audit.entry-patrol.skill-id` 热绑定链路对齐，`EntryPatrolOrchestrator.java:92-96` 已就绪）；**B**：DB 表 `security_config_pattern`（scope=GLOBAL/PROJECT）。两案共同点：检索时并集生效、正则条目预编译 + 长度上限 + 匹配超时（ReDoS 防护）；
- 截断策略升级：按「模式 → 命中文件数」排序保留 Top-N 模式全量命中，注册类模式（addInterceptors/@WebFilter）不截断（精确制导比撒网重要）；NOT_FOUND 证据输出附「已检索模式库版本与条目数」；
- **守门不依赖模式库完备性**：证据护栏「仅 NOT_FOUND 时须有检索明细」语义不变——模式库再全，NOT_FOUND 仍是弱证据。

**验收**：不改代码为自研框架项目追加模式条目并命中；正则条目无 ReDoS（超时测试）；截断回归样本（同一拦截器注册行在大制品中不被截掉）进扩样本语料。

### 4.3 PR-C（TODO-215）拦截器/过滤器覆盖矩阵（确定性事实）

**目标**：闭合 G3 前半——把 AUTH_BYPASS 判定中最关键、最易错的一步（「拦截器是否覆盖本入口」）从 LLM 自证升级为确定性事实。兼收 TODO-191 遗留 **facts.routes 接线**。

**设计**：
- 新提取器 `scan/inventory/AuthzControlExtractor`（backend-scan-orch，与 `AnnotationRouteEntryExtractor` 同族同通道）：AST/配置解析产出控制注册表——Spring `addInterceptors` 的 `InterceptorRegistration.addPathPatterns/excludePathPatterns`、`@WebFilter urlPatterns`、`OncePerRequestFilter` + `FilterRegistrationBean`、web.xml `filter-mapping url-pattern`；P0 框架面=Spring 系+通用 Filter（§3.2）；
- 新计算器 `AuthzCoverageService`：`AntPathMatcher`（Spring 同款语义）对 `entry_inventory` 全量路由计算，产三态：**COVERED**（≥1 控制覆盖且未被 exclude）、**EXCLUDED**（被显式排除）、**UNKNOWN**（无注册证据——保留 LLM 检索路径，不硬判）；
- 产表 `authz_control_coverage`（§七），随扫描覆盖式重建（entry_inventory 同模式）；
- **消费注入**：巡检用户 prompt（`EntryPatrolPrompts.buildUserPrompt`）与主轨道范式路由段（`AuditPromptBuilder`）追加「控制覆盖事实」段：`COVERED: InterceptorX(patterns=[/api/**], exclude=[/api/public/**], ref=file:line)`——LLM 据此只论证 **control_effective**（控制是否可伪造/空转/放行顺序错误），不再自证覆盖存在性；UNKNOWN 态时退回现行为（强制检索）；facts.routes（Node/C#/PHP 既有路由产物）经同一注入面接线——遗留项闭环。

**验收**：authz-logic-stat Java 轨拦截器类样本覆盖判定 100% 正确（人工标注对照）；「通配符 pattern 覆盖」类样本由复核转确定性确认/否定；UNKNOWN 态比例在 Spring 系语料 <20%（提取器覆盖面抽查）。

### 4.4 PR-D（TODO-216）权限注解矩阵与跨入口不一致检测

**目标**：闭合 G3 后半 + G7——确定性产出「同资源不同入口鉴权不一致」候选与对照证据。

**设计**：
- `AuthzControlExtractor` 扩展产出 `authz_annotation_matrix`：`@PreAuthorize/@Secured/@RolesAllowed/@PermitAll` + sa-token `@SaCheckPermission/@SaCheckRole` + Shiro `@RequiresPermissions` 的注解表达式 → endpoint→roles/permissions 归属（表达式原样保留，roles 提取尽力而为）；
- **不一致检测器** `AuthzConsistencyDetector`（backend-scan-orch `audit/detector/`，与 `JavaWebAccessControlDetector` 同族——行级 SAST 检测器先例）：按「同 Controller / 同路由前缀 / 同资源名」分组比对，命中三类模式产 finding（vulnType=AUTH_BYPASS，algorithmVersion 标注 deterministic-consistency/1）：①同资源写操作无鉴权注解而读操作有；②同路由前缀下注解表达式不一致（如 GET `hasRole('USER')` vs DELETE 无）；③`@PermitAll` 与同类其余入口强鉴权并置。confidence 固定 CANDIDATE（0.45）——**走 SAST 通道**（discovery_source=SAST），由主轨道控制范式（PR-A 工具面 + PR-C 覆盖事实）复核，确认后与巡检同键 HYBRID 收敛；
- **对照证据注入**：巡检 prompt 的 contrast_ref 指令（`EntryPatrolPrompts.java:68-69`）获得结构化供给——同资源入口的鉴权层级标签清单直接注入，LLM 不再自己找对照。

**验收**：扩样本「注解不一致」≥3 例全命中且 safe 对照零误报；注入对照后巡检 contrast_ref 出现率提升（结构化证据计数）。

### 4.5 PR-E（TODO-217）对抗复核（adversarial recheck）

**目标**：闭合 G4——confirmed 结论获得独立「反驳者」视角，与 PoC 一致性门正交互补。

**设计**：
- 触发面：巡检 confirmed + 主轨道控制范式 confirmed（污点类 confirmed 暂不进——证据护栏 + PoC 门已覆盖主风险，成本可控性优先）；
- 反驳者会话：独立 Agent 会话（同模型、独立上下文——**只喂**结论 + evidence_refs + 覆盖矩阵事实 + 最小代码上下文（evidence 点名文件），system prompt 为反驳立场：「你的任务是推翻该结论——寻找被忽略的有效防护、误读的代码、覆盖矩阵反例」），输出结构化三值 `{verdict: sustain|overturn|uncertain, refutation_evidence, missed_control_ref}`；
- 裁决接线：overturn → 结论降级「需要人工复核」（review_reason_code 新增 `ADVERSARIAL_OVERTURN`，落 refutation_evidence 摘要）；sustain → 维持并附对抗通过标记（`adversarial_checked=true`，前端/报告可呈现）；uncertain → 维持原结论不动作（反驳者没找到证据不加分——防「沉默即通过」的假安心）；
- 成本闸：`ai.audit.entry-patrol.adversarial-recheck-enabled`（默认关）+ 仅 confirmed 桶 + 复用批次预算熔断；目标 token 增幅 ≤ 确认桶审计成本的 50%；
- 目标选择复用 `selectCrosscheckTargets` 骨架（独立会话/目标筛选先例）。

**验收**：扩样本 safe 对照中「LLM 一审误报」样本（构造：有效拦截器被误读）经反驳者纠回；authz-logic-stat 33 例召回零回退（对抗不杀真阳性——overturn 只降级复核不删 finding，人工可恢复）；成本数据落档。

### 4.6 PR-F（TODO-218）Ralph 式迭代深审

**目标**：闭合 G5——深审从单轮升级为 bounded 迭代循环，适配长鉴权链。

**设计**：
- `EntryPatrolDeepAuditService` 循环化：每轮会话结束输出结构化 handoff（新 JSON 字段，与结论 schema 并列）：

```
handoff {
  verified_layers: ["GATEWAY_CONFIG:file:line 已核", ...],   // 已论证到叶子的层
  unfinished_layers: ["INTERCEPTOR:AuthInterceptor#preHandle 未读到 DAO 叶"], 
  evidence_refs: [...],                                      // 本轮新增证据
  next_hops: ["read_source_file:UserDao.java#findById"],     // 下一轮动作
  status: complete | continue | blocked
}
```

- 每轮全新上下文（防堆积腐烂），仅携带 handoff + 原始结论——对齐 deepseek-harness Ralph 的「immutable objective + bounded structured handoff」；
- 循环闸：`ai.audit.entry-patrol.deep-audit.max-rounds`（默认 3）+ 批次 token 熔断（BatchBudgetBreaker 同款）双闸；status=complete 或闸断即出终局；
- 终局聚合：多轮 evidence_refs 合并进结论；未走完的层在结论中显式列 unfinished_layers（人工复核的聚焦材料）。

**验收**：构造「网关→过滤器→拦截器→Service→DAO 五层链」样本（单轮必然断链形态），迭代深审走满链并给出 PoC；轮次/ token 分布落档；现有单轮样本行为不回退。

### 4.7 PR-G（TODO-219）业务流清单与流程审计单元

**目标**：闭合 G6 前半——BUSINESS_LOGIC 获得专用审计单元（流程粒度）与确定性信号。

**设计**：
- 新提取器 `scan/inventory/EntryFlowExtractor`：保守起步——状态字段识别（`@Enumerated` 注解字段 / 名为 `status|state|step` 且赋值来自枚举/常量表）+ 写操作按资源名分组（路由/方法名的资源词提取），产 `entry_flow_inventory`：`{flow_key, state_field, steps: [{entry_logical_id, transition, guard_hint}]}`；
- 巡检轨道新增审计单元类型 `FLOW`（与 ENTRY 并列，`EntryPatrolOrchestrator.selectEntries` 扩展）：单元 prompt = 流程全步骤源码（预注入）+ 决策树 BUSINESS_LOGIC 段 + 确定性信号：①状态迁移无前置状态校验（step N 可从任意状态进入=跳步）；②check 与 update 非原子信号（同方法内「读-判-写」且无锁原语/版本号/事务注解）——信号仅排序与提示，判定仍走 Agent；
- 优先级：takesExternalId + writeOperation + 多步流加权。

**验收**：扩样本「跳步/非原子」≥3 例召回（现单入口粒度下为 0 或复核）；safe（有状态机校验/乐观锁版本号）零误报；流程提取噪声率（FLOW 单元中无状态语义的比例）<30%。

### 4.8 PR-H（TODO-220）非 HTTP 入口提取

**目标**：闭合 G6 后半——MQ 监听器/定时任务/RPC/GQL 入口进清单（无会话上下文入口=越权高危面）。

**设计**：`entry_inventory.entry_kind` 扩枚举 `MQ_LISTENER`（@RabbitListener/@KafkaListener/@JmsListener）、`SCHEDULED`（@Scheduled/Quartz Job/实现 Job 接口）、`RPC`（Dubbo @Service、gRPC ServiceImpl、Feign 服务端）、`GRAPHQL`（GraphQLResolver 实现方法）；`ParamProfile` 增 `noSessionContext=true` 标记（优先级加权 +2，prompt 注入「该入口无会话上下文——鉴权假设与数据属主须显式论证」）；框架面 P0 限注解形态（配置式如老 Dubbo XML 已由 FrameworkConfigEntryRegistry 覆盖）。

**验收**：扩样本非 HTTP 入口越权 ≥2 例召回；真实项目抽查提取噪声可控。

### 4.9 PR-I（TODO-221）已验证防护论证记忆复用

**目标**：token 经济性与同项目判定一致性——同一 SecurityConfig/拦截器的论证结论跨入口复用（deepseek-harness `session_search` 思路在审计域的落地）。

**设计**：
- 复用本地 RAG 索引（`/api/ai-audit/rag/local/*` 既有设施）：巡检结论落库时，防护有效论证（authz_present=是 + control_effective=是 + sustain）以「控制注册表条目（file:line + pattern 集）→ 论证摘要」对写入索引；
- 同批次/同项目后续入口命中同一控制条目（PR-C 覆盖矩阵已建立 entry↔control 关联）时，prompt 预注入「该控制已被入口 X 论证有效（evidence 摘要），你只需差量论证（本入口路由是否在 pattern 内 / 是否被 exclude）」；
- 失效纪律：控制条目源文件变更（指纹变化）即失效该记忆；记忆只加速不裁决——差量论证仍须 Agent 完成并引代码。

**验收**：同控制多入口项目 token 降 ≥20%；差量论证样本（pattern 内/外各半）判定正确。

### 4.10 配置开关（灰度纪律：行为开关默认关，事实产出面默认开）

| 开关 | 默认 | 语义 |
|---|---|---|
| `ai.audit.control-paradigm-tools.enabled` | false | 主轨道控制范式缺陷注册检索工具（PR-A） |
| `ai.audit.security-config-patterns.project-overrides-enabled` | false | 项目级模式库增量生效（PR-B） |
| `ai.audit.interceptor-coverage.enabled` | true | 覆盖矩阵生产（纯事实产出面，entry-inventory 先例） |
| `ai.audit.interceptor-coverage.facts-injection-enabled` | false | 巡检/主轨道 prompt 注入覆盖事实（PR-C 消费闸） |
| `ai.audit.authz-consistency-detector.enabled` | false | 不一致检测器（PR-D，SAST 通道） |
| `ai.audit.entry-patrol.adversarial-recheck-enabled` | false | 对抗复核（PR-E） |
| `ai.audit.entry-patrol.deep-audit.max-rounds` | 3（现行为=1） | 深审迭代轮上限（PR-F；设 1 即现行为） |
| `ai.audit.entry-flow-inventory.enabled` | false | 业务流清单与 FLOW 巡检单元（PR-G） |
| `ai.audit.non-http-entries.enabled` | false | 非 HTTP 入口提取（PR-H） |
| `ai.audit.patrol-memory.enabled` | false | 防护论证记忆复用（PR-I） |

## 五、需求与验收（分阶段）

### P0 接线级（PR-A/B/C，TODO-213/214/215）
- 三片各自独立可合入；authz-logic-stat 33 例 on/off 双跑零回退；扩样本语料包（拦截器通配覆盖 + 模式库外置样本）先行入库；
- 度量：主轨道控制范式 hit 复核率下降幅度、NOT_FOUND 证据版本化覆盖率。

### P1 能力台阶（PR-D/E/F/G，TODO-216/217/218/219）
- 四片分别验收（§4.4~4.7 各自验收条）；合流验收：authz 扩样本全量 ≥40 例，双轨并测召回/误报对照表落档 `outputs/benchmark/`；
- 度量：对抗复核 overturn 命中率（真误报纠回数/对抗总数）、迭代深审链走满率、FLOW 单元噪声率。

### P2 扩展与放量（PR-H/I + 放量决策，TODO-220/221 + 伞项收口）
- 非 HTTP 入口与记忆复用各自验收；**放量决策**：P0+P1 全量灰度数据（分语言误报率护栏）落档后，评审决定 `entry-patrol.enabled` 与 `crosscheckMode=HYBRID` 的默认值调整（独立评审，不随 PR 自动改默认）。

## 六、API / 接口变更

| 端点 | 方法 | 语义 |
|---|---|---|
| `/api/ai-audit/entry-patrol/coverage?projectId` | GET | 覆盖矩阵查询（分页/按 coverage 三态过滤；调试与前端呈现两用） |
| `/api/ai-audit/entry-patrol/authz-matrix?projectId` | GET | 权限注解矩阵查询 |
| `/api/ai-audit/entry-patrol/flows?projectId` | GET | 业务流清单查询（P1） |

对抗复核/迭代深审为批次内 stage，不新增触发端点（结果进 result_summary 与 finding 的复核字段）；模式库项目级增量若走方案 A（技能包）则无新端点，走方案 B 则增 `/api/admin/security-config-patterns`（OQ-1）。

## 七、数据模型与迁移

1. **新表 `authz_control_coverage`**：id/project_id/entry_logical_id/route/http_method/control_kind/control_pattern/origin_ref/coverage(COVERED|EXCLUDED|UNKNOWN)/scan_task_id/created_at；索引 (project_id, coverage)；随扫描覆盖式重建（entry_inventory 同模式）。
2. **新表 `authz_annotation_matrix`**：id/project_id/entry_logical_id/route/annotation/expression/roles_json/source_ref/scan_task_id/created_at。
3. **新表 `entry_flow_inventory`**（P1）：id/project_id/flow_key/state_field/steps_json/scan_task_id/created_at。
4. **`entry_inventory` 增列** `entry_kind` 扩枚举（P2，默认 HTTP 兼容存量）与 `no_session_context`（BIT）。
5. 模式库若走 DB 方案：`security_config_pattern`（scope/project_id/language/pattern/is_regex/enabled/description）——OQ-1 定夺后定稿。
6. DDL 走既有迁移机制（与 entry_inventory 同族建表脚本位置）。

## 八、实施切片

P0（PR-A→PR-B→PR-C，PR-C 依赖 PR-A 的注入面）→ P1（PR-D 依赖 PR-C 矩阵；PR-E/PR-F 相互独立；PR-G 独立）→ P2（PR-H 独立；PR-I 依赖 PR-C 的 entry↔control 关联）。每 PR 独立验收、独立开关、可单独回撤。

## 九、测试计划

| 层 | 用例 | 落点 |
|---|---|---|
| 工具接线 | 控制范式条件注册正反例（七类命中注册/污点类不注册）；检索工具 trace 落日志 | backend test |
| 模式库 | 内置+项目增量并集、正则超时（ReDoS）、截断排序回归、NOT_FOUND 版本化输出 | backend-scan-orch test |
| 覆盖矩阵 | Ant 匹配三态正反例（含 exclude 优先、通配、双星）；facts.routes 注入；UNKNOWN 兜底不硬判 | backend-scan-orch test |
| 不一致检测 | 三类模式正反例 + safe 零误报；discovery_source=SAST 契约 | backend-scan-orch test |
| 对抗复核 | overturn 降级/uncertain 不动作/sustain 标记；反驳者输入最小化（防结论泄漏进反驳上下文） | backend test |
| 迭代深审 | handoff schema 锁定；轮次/熔断双闸；五层链样本走满 | backend test |
| 业务流 | 状态字段保守提取正反例；跳步/非原子信号；FLOW 噪声率 | backend-scan-orch test |
| 回归 | 既有基准门禁零回退；全部新开关关时双轨道字节级等价；authz-logic-stat 33 例双轨数字不降 | CI |
| 语料 | 扩样本 ≥40 例入 benchmark（golden + gate） | benchmark |

## 十、风险登记与 rollout

| 风险 | 严重度 | 缓解 |
|---|---|---|
| 确定性提取器框架覆盖面不足（Spring 之外长尾） | 中 | 三态 UNKNOWN 兜底不硬判；P0 框架面白纸黑字（§3.2）；覆盖面比例进验收 |
| 对抗复核 token 成本（confirmed 桶 ×1.5） | 中 | 仅控制范式 confirmed；独立开关默认关；成本护栏进验收；uncertain 不加标记（防沉默假安心） |
| 反驳者被一审结论锚定（上下文泄漏） | 中 | 输入最小化纪律（只喂结论+证据引用，不喂一审思考过程）；测试用例锁定 |
| 迭代深审轮次失控 | 低 | max-rounds + BatchBudgetBreaker 双闸；handoff 有界 |
| 外置模式库被误配（条目错误→NOT_FOUND 失真） | 中 | NOT_FOUND 恒为弱证据（守门不依赖模式库完备性）；条目正则预编译+超时；版本化输出可追溯 |
| 业务流提取噪声（状态字段启发式 FP） | 中 | 保守提取（注解形态优先）；噪声率验收 <30%；FLOW 单元独立开关 |
| 不一致检测器误报（合理的设计差异被判不一致） | 中 | confidence 固定 CANDIDATE 走复核；safe 对照进语料；HYBRID 收敛呈现 |
| rollout | — | 全开关默认关 → 自有项目灰度（#98/#99 + 扩样本）→ 基准报告页对照数据 → 放量评审（独立决策不随 PR 自动改默认） |

## Key Decisions

- **KD1 不新建第三轨道**：全部增强挂既有双轨道——主轨道补工具面、巡检轨道补事实注入与对抗/迭代。双轨语义（SAST 首检 + Agent 巡检）已由 TODO-191 冻结，本方案是增强不是重构。
- **KD2 确定性事实只注入不裁决**：覆盖矩阵/注解矩阵产出事实与候选，最终裁决仍走 Agent 论证 + 证据护栏；确定性不一致检测走 SAST 通道（JavaWebAccessControlDetector 同族先例）产 CANDIDATE finding 交主轨道复核——判定链三层（确定性候选 → LLM 论证 → 护栏裁决）不变。
- **KD3 工具面条件注册**：检索工具仅对范式路由命中的控制缺失型缺陷开放（同一判定式抽公共方法），污点类缺陷工具面不变——防工具轮次浪费与行为漂移。
- **KD4 对抗复核与 PoC 一致性门正交**：一个管结论正确性（反驳者），一个管证据完备性（复现步骤必填）；overturn 只降级复核不删 finding，人工可恢复——对抗不得成为新的无证据否决权。
- **KD5 深审迭代 handoff 有界结构化**：对齐 Ralph 形态（每轮全新上下文 + immutable objective + bounded handoff），unfinished_layers 显式进结论——走不完的链是人工复核的聚焦材料，不是失败。
- **KD6 模式库双层终态 SKILL 承载**：内置默认保底 + 项目级增量热替换；NOT_FOUND 恒为弱证据——模式库完备性不进守门依赖（信任边界恒定，KD6 对齐 TODO-191 的「技能可调参不可关闸」）。
- **KD7 UNKNOWN 三态兜底**：确定性计算的不确定性显式建模——提取器覆盖面不足时退回 LLM 检索路径（现行为），绝不因「矩阵里没有」而硬判无防护。

## Open Questions

| # | 问题 | 状态 |
|---|---|---|
| OQ-1 | 模式库存储形态：技能包文件（方案 A，推荐——`skill-id` 热绑定链路已就绪）vs DB 表（方案 B——管理界面友好）vs 双层（A 为主 B 兜底） | 评审拍板；影响 PR-B 工作量 ±1 天 |
| OQ-2 | 覆盖矩阵 P0 框架面边界：sa-token 路由拦截器/Standalone FilterChain/自研网关插件是否进 P0 | 倾向 P0 只做 Spring 系+通用 Filter（§3.2），sa-token/Shiro P1 随 PR-D 注解矩阵一并收 |
| OQ-3 | 反驳者模型策略：同模型独立会话 vs 不同供应商模型（交叉验证更强但供应商矩阵复杂化） | P1 先同模型独立会话（成本与归因简单），P2 评估交叉模型 |
| OQ-4 | `AuthzConsistencyDetector` 的引擎归属：default 引擎内新检测器 vs 独立引擎码（影响引擎选择 UI 与基准轨道口径） | 倾向 default 引擎内检测器（与 JavaWebAccessControlDetector 同宿主），基准口径不变 |
| OQ-5 | 业务流提取的保守度：仅注解形态（@Enumerated）vs 含命名启发式（status/state 字段名） | P1 先注解形态+显式状态机库用法，命名启发式按噪声率数据再解冻 |
| OQ-6 | 放量节奏：巡检默认开的语言灰度顺序与护栏阈值（误报率上限多少才放量） | P2 放量评审定；需 P0+P1 灰度数据先行 |

## 附录：关键文件索引（新代码落点预览）

```
backend/src/main/java/com/codeaudit/code_audit_backend/
  audit/ai/agentloop/AuditAgentToolboxConfig.java        （PR-A 条件装配扩展）
  audit/ai/agentloop/tools/ArchiveSearchTools.java        （PR-A，PatrolArchiveTools 检索工具迁移双宿主）
backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/
  scan/inventory/AuthzControlExtractor.java               （PR-C/PR-D，控制注册表+注解矩阵提取）
  scan/inventory/AuthzCoverageService.java                （PR-C，Ant 匹配三态计算）
  audit/detector/AuthzConsistencyDetector.java            （PR-D，跨入口不一致检测器）
  scan/inventory/EntryFlowExtractor.java                  （PR-G，业务流提取）
backend/src/main/java/com/codeaudit/code_audit_backend/
  audit/patrol/AdversarialRecheckService.java             （PR-E，反驳者会话）
  audit/patrol/EntryPatrolDeepAuditService.java           （PR-F 循环化改造）
  audit/patrol/PatrolMemoryService.java                   （PR-I，防护论证记忆）
benchmark/authz-control-matrix-stat/                      （扩样本语料，P0 起建）
```

## References

- `docs/entry-patrol-track-dev-design.md`（前置方案 TODO-191；G1~G8 中 G2/G3 与其遗留靶点「facts.routes 接线」「SKILL 热替换模式库」直接对应）
- `docs/cross-engine-confidence-scoring-dev-design.md`（置信度刻度与验收风格）
- 对照源仓库 `/Users/ayahaoe/Documents/trae_projects/deepseek-harness`（通用 agent harness；workflow 工具 adversarial verification 场景、Ralph 循环 handoff schema、agent-injections 预注入——形态参考，无领域知识可引）
- TODO-190（authz-logic-stat 基准与浏览器战役）；TODO-191（入口巡检轨道）；主轨道 PoC 一致性门（2026-11 批次 #156 整改，未提交工作区）

## PR Plan

| PR | 标题 | 影响文件 | 依赖 | 简述 |
|---|---|---|---|---|
| PR-A | 主轨道控制范式工具接线（TODO-213） | AuditAgentToolboxConfig、PatrolArchiveTools 迁移、范式判定公共方法 | 无 | G1 闭合；决策树 L99-103 指令立即生效；纯增益零行为变更（开关默认关） |
| PR-B | 安全配置模式库外置热替换（TODO-214） | PatrolArchiveTools 模式源、技能包/DB、正则防护 | 无 | G2 闭合；收 TODO-191 PR-G 遗留；NOT_FOUND 证据版本化 |
| PR-C | 拦截器覆盖矩阵 + facts.routes 接线（TODO-215） | scan/inventory 新提取器与计算器、authz_control_coverage 表、双轨道 prompt 注入 | PR-A（注入面） | G3 前半闭合；覆盖判定确定性化；收 TODO-191 facts.routes 遗留 |
| PR-D | 权限注解矩阵 + 跨入口不一致检测（TODO-216） | AuthzControlExtractor 扩展、AuthzConsistencyDetector、authz_annotation_matrix 表、contrast_ref 注入 | PR-C | G3 后半 + G7 闭合；确定性候选走 SAST 通道交主轨道复核 |
| PR-E | 对抗复核 stage（TODO-217） | AdversarialRecheckService、复核目标选择、review_reason_code 增 ADVERSARIAL_OVERTURN | 无（消费 confirmed 桶） | G4 闭合；与 PoC 门正交；独立开关默认关 |
| PR-F | Ralph 式迭代深审（TODO-218） | EntryPatrolDeepAuditService 循环化、handoff schema | 无 | G5 闭合；max-rounds 默认 3（设 1 即现行为） |
| PR-G | 业务流清单与 FLOW 审计单元（TODO-219） | EntryFlowExtractor、entry_flow_inventory 表、selectEntries 扩展 | 无 | G6 前半闭合；BUSINESS_LOGIC 获流程粒度单元 |
| PR-H | 非 HTTP 入口提取（TODO-220） | entry_inventory 扩列、注解提取器（MQ/定时/RPC/GQL） | 无 | G6 后半闭合；无会话上下文入口加权 |
| PR-I | 防护论证记忆复用（TODO-221） | PatrolMemoryService、本地 RAG 索引接线、覆盖矩阵关联 | PR-C | token 经济性 + 同项目判定一致性 |
