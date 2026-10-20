# PHP 商业级代码审计引擎可执行建设方案

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP 商业级代码审计引擎可执行建设方案 |
| 适用系统 | AICodeaudit 内置 SAST、调用图、污点追踪、规则管理、AI 缺陷审计 |
| 设计版本 | V2（V1 发布于 2026-07-27；本次修订按代码库现状与 SOTA 上位设计全面校准） |
| 编写日期 | 2026-07-27 |
| 修订日期 | 2026-09-17（出厂 CLI / 解包边界 / callGraph 契约校准，见 §1.4） |
| 关联文档 | `docs/php-sast-sota-neo4j-design.md`（上位设计：分层铁律与污点引擎架构）<br>`docs/php-sast-contextual-call-chain-design.md`（缺陷页 relationship / Worker zip 解包，现行实现规格）<br>`docs/php-facts-schema-v1.json`（现有 facts 契约）<br>`docs/php-sast-mr2a-calls-edge-enhancement.md`（M-R2a CALLS 边增强实现规格）<br>`docs/go-deep-taint-tracking-v2-design.md`（五档 verdict 与置信度契约）<br>`docs/language-analysis-inspect-spi-design.md`（by-file 多语言 SPI） |
| 建设目标 | 对标商业 PHP 代码审计工具，形成高准确率、可解释、可扩展、可集成的 PHP SAST 能力 |
| 一期范围 | PHP 源码包扫描、AST 解析、跨文件符号索引、基础调用图、污点分析、Laravel/ThinkPHP 语义、漏洞报告落库 |

### 1.1 V2 修订说明

本版修订源于 2026-09-11 方案评审，核心变化：

1. **架构归属重划**：技术架构（图层/Worker 分工、污点引擎、值流证明）以 `php-sast-sota-neo4j-design.md` 为上位设计；本文档保留商业能力清单、规则体系、里程碑与验收口径。与上位设计冲突的图上值流设计（如 CALLS 边 `argumentMap`）已删除。
2. **三契约对齐**：规则模型对齐现有 `sast_rules` schema v2（废弃 V1 版 §9.1 提议的独立 taint_spec 列）；证据与置信度对齐 `finding_evidence` 与五档 verdict（PROVEN/CANDIDATE/SANITIZED/NOT_REACHABLE/INCONCLUSIVE）；Worker 传输形态对齐 Go 引擎的 HTTP worker 模式。
3. **落地红线固化为 CI 门禁**：「正则不得作为主扫描方案」「无值流路径不报 HIGH/PROVEN」「规则必须入库、禁止合成负数规则 ID」「禁止合成假调用图」（见 §10.1、§12.3）。
4. **里程碑重排**：插入最高优先级 M1.5「Worker 接线」，修复 facts 已产出但从未导入 Java 侧的断链；V1 排期作废。
5. **污点建模细化**：补 PHP 特有语言形态策略表（§6.5.1）、Sanitizer 白名单原则（§6.5.2）、Sink 清单修订（§6.5.3）。
6. **路径与口径更新**：模块路径全部更新为微服务拆分后的 `backend-scan-orch` 归属；性能指标补测量条件；验收指标统一口径。
7. **新增 §1.3 开发前系统契合须知**：动手开发前必须了解的系统现实（模块归属、引擎 SPI、逻辑签名约定、Worker 参照、构建环境、协作约定）。
8. **2026-09-17 口径校准（§1.4）**：纠正「HTTP 已是出厂主路径」「Java 先解包再调 Worker」、过期伪类名、以及 callGraph / 缺陷页消费契约。与本文冲突时以 §1.4 与 `php-sast-contextual-call-chain-design.md` 为准。§11.0 只作历史台账，不再当现行排期。

### 1.2 现状差距（2026-09-14 回写：对齐二期～M-G5 代码实面）

| 能力 | 现状 | 差距 |
|---|---|---|
| 项目识别 | `backend-scan-orch` `audit/php/PhpProjectDetector` 已实现 | 无 |
| AST Worker | `php-analysis-worker` 产出 `php-facts-v1`（symbols/routes/calls/findings/parseErrors；支持分片/规则包） | 无（污点在 Worker 内存完成；无独立 `flows` facts 段——架构选择，非断链） |
| Worker 接线 | `PhpStaticAnalysisEngine` 主链路：facts 导入 → 调用图（含语义层）→ findings 落库；**出厂 CLI**（`http-enabled=false`），HTTP 仅 overlay | 无（勿再按「HTTP 优先」排期） |
| 扫描主链路 | Worker 为主；不可用时正则降级（hit=false、severity≤medium、degraded=regex、不产图；§10.1 测试锁定） | 无 |
| 规则落库 | `PhpSastRuleConfigMigration` 幂等种子 **13** 条（含 `php-debug-enabled`）+ 外置规则包（TODO-030） | 规则**市场 UI**/运营面板（三期 M-Q3） |
| 调用图写入 | `PhpCallGraphPersistenceService` + `PhpCallGraphEdgeBuilder` + `PhpSemanticGraphPersistenceService`：Method/CALLS（`primary`/`targetsCount`/`aggregated`/polymorphic；扇出 20 真边+溢出聚合）+ PhpFile/PhpClass/PhpRoute；全量 graphBuild 隔离、增量子图替换、完整快照/diff；分层铁律无 argumentMap | M-G1～M-G4 + **M-R2a/TODO-043 已落地**；真实 Neo4j 等价性与性能基线见 M-R1 |
| 污点引擎 | 方法内流敏感 + 跨方法/返回值/闭包（含 byref 回写）+ 静态属性槽 + 路径敏感净化/NOT_REACHABLE + 数组下标敏感 + 四上下文 Sanitizer + 五档 verdict；五框架语义 + 多态多目标 may 传播 | `PhpGraphCandidateService` 已按启用规则收窄 sink 候选，Worker 负责最终值流验证；不接入 Java/Go 专用 `SastRuleNeo4jEngine` |
| AI 审计 / by-file | 语言槽位已注册；by-file `.php` 已接（callGraph tab + 查询参数化，§15.4）；关系图页已接 PHP 结构化查询 | 缺陷细节分析主链认 `callGraph.relationship` + `mapperCallerGraph.chains`（`entryReach` 只做邻域/侧栏，禁止第三套路径）；AST/跳转定义 tab 按能力位关闭 |

### 1.3 开发前系统契合须知（V2 新增，动手前必读）

本节是 2026-09-11 代码基线核验过的系统现实。开工前逐条确认，避免踩拆分、契约与环境的坑。

#### 1.3.1 模块归属与拆分现状

- **代码放哪**：分析引擎、扫描管线、Worker client、facts 导入全部放 `backend-scan-orch`；AI 审计编排仍在 `backend` 模块（经 Maven 依赖 `code-audit-backend-scan-orch` 引用共享类如 `LanguageCodes`、`CallChainFrame`）。新增类前先确认目标模块。
- backend 与 backend-scan-orch 双轨并存（M1 物理拆分进行中）：`backend/src/main/java/.../audit/php/` 是搬迁遗留空目录，禁止在其中新增；scan-orch 下存在一处畸形包路径 `com/codeaudit/code_audit_backend/com/codeaudit/...`（FindingBackfillRunner），属错误搬移产物，严禁复制该模式。
- 跨模块改动顺序：先 `backend-common` → `backend-scan-orch`（`mvn install`）→ `backend`；只跑 backend 单测可用本地 `.m2` 既有构件。

#### 1.3.2 引擎 SPI 与扫描管线契约

- 引擎实现 `StaticAnalysisEngine` 六方法（`capabilities/submit/query/collect/cancel/engineCode[s]`）；语言→引擎映射在 `AnalysisEngineLanguageSupport`（PHP 已映射 `PHP_SAST`），无需重复注册。
- 生命周期：`analysisRunService` 的 start/complete/fail 必须配对；当前 `submit` 同步执行、结果存 `ConcurrentHashMap`（单实例内存态），水平扩副本前需改造为可查询存储。
- 进度上报经 `ScanExecutionContext.getProgressReporter` + `ScanStage.SAST_SCAN`；capabilities 必须如实：`callGraph` / `flowSensitive` 随 Worker 可用性，**`contextSensitive=false`（不上 k-CFA）**。Worker 不可用（正则降级）时前端不得按有图展示。
- 扫描入口是 `ScanPipelineWorker`（方案 V1 提及的 `AuditTaskProcessor` 已不存在）；增量扫描计划经 `request.getIncrementalScanPlan()` 已在管线传递。
- `requiresSastPermit(true)` 参与扫描许可闸门，与 Go/Java 引擎口径一致。

#### 1.3.3 逻辑签名「四处一致」约定（最重要）

逻辑签名**主产出格式**为 `php:相对路径#符号名`（schema / Worker / Neo4j 一致；见 `php-facts-schema-v1.json`）。AI 槽位 `PhpMethodHintResolver` **兼容**可选行号后缀 `php:路径#符号#行号`。四处联动禁止漂移：

1. Worker facts 的 calls/symbols（`php-facts-schema-v1.json`）；
2. Neo4j `:Method.logicalId`（§6.4）；
3. finding 的 callGraph 证据字段（§9.2）；
4. AI 审计槽位：`PhpMethodHintResolver` 与 `SIGNATURE_SPEC_PHP`（`PhpMethodHintResolverTest` 锁定契约）。

唯一性补则（2026-09-12，评测集暴露）：**同文件存在同名符号**时，方法签名限定为 `php:相对路径#短类名::方法名`，函数保持原名——`SymbolIndexer` 与 `Taint\CallableCollector` 同规则。

#### 1.3.4 Worker 集成参照与配置

- **参照物**：`GoDeepWorkerClient`（HTTP + capabilities 协商 + 统一错误契约 + analysis-runs 轮询 + ast-dump 独立超时）与 `GoDeepCallGraphPersistenceService`。Go 引擎在 worker 不可用时有降级先例（finding 标注 `missing=call_graph,taint_propagation,sanitizer_semantics`），§10.1 的正则降级红线建议复用该标注模式。
- `PhpAnalysisWorkerClient` 双形态：**出厂 CLI**（`analysis.php.worker.enabled=true`，`http-enabled=false`）+ **HTTP overlay**（`docker-compose.php-deep.yml` 才把 `http-enabled` 翻 true）。配置前缀 `analysis.php.worker.*`：`enabled`（出厂 true；回退 `false` 或 env `PHP_ANALYSIS_WORKER_ENABLED=false`）、`httpEnabled`/`httpBaseUrl`、`command`/`scriptPath`/`framework`/`timeoutSeconds` 等。HTTP 失败且 CLI 可用时 `degraded=http_to_cli`；两者皆不可用且 `fallback-to-detector=true` 时按 §10.1 正则降级。
- **解包边界**：平台 / Java 始终传**原始制品路径**（`.zip` / `.phar` / 已是目录）。目录形态只出现在 Worker `ZipArtifactExtractor` 的单次 run 临时目录（`php-worker-artifact-*`），分析结束删除。Java **不得**预解包、不得创建该临时目录。任务 #229 根因是 CLI `is_dir` 误拒 zip，不是 HTTP 特例。
- `php-analysis-worker` 首次使用需 `composer install`；测试 `composer test`。HTTP 形态叠加 `docker-compose.php-deep.yml`（worker memory **1536m**，给 1GiB 解压帽留余量）。
- 部署：scan-orch 容器**不含 PHP 运行时**。CLI 须本机/独立 worker 可执行文件；HTTP 对齐 Go worker 容器（§9.3）。overlay 的 worker **只读挂载 uploads**，看不见 Java tmp——这是禁止 Java 侧解第二份的硬约束。

#### 1.3.5 规则与落库契约

- `sast_rules` schema v2 + 13 条 PHP 种子；规则启停/级别经 `applyRuleGating` 真实生效；外置规则包见 TODO-030。
- 多跳：`SastRuleNeo4jEngine` 仍只服务 Java/Go；PHP 已按推荐路径采用
  `PhpGraphCandidateService` 图候选 + Worker 验证（M-G3/TODO-039）。finding envelope 同时带 `entryReach`（结构可达证据）与 UI 消费的 `relationship` / `mapperCallerGraph.chains`（由 `entryReach.nodes` 投影，见 §9.2 / 调用链方案）。
- findings 落库走 `VulnerabilityService.addVulnerabilityReturnId`；证据进 `finding_evidence`；verdict 必须用 `FindingVerdict` 五档枚举。
- 既有 DTO 约定：`methodName` 为空时填 `php-file-scope`；`sourceLink` 形如 `entry://制品名!相对路径#行号`。

#### 1.3.6 AI 审计集成现状（2026-09-13 回写）

- 语言槽位已就绪（`SIGNATURE_SPEC_PHP` + `lang-php-rules.yml` v1.1.0 + `PhpMethodHintResolver`，注册序 Go→PHP→Java）。
- by-file SPI：`.php` **已接**（callGraph tab 开放；AST/跳转按能力位关闭）。M-G2 查询 API 已上线；
  RelationGraphQuery 已接 Class/Route/Method/File 语义节点、entry-chains、neighborhood、polymorphic 和 graph-diff。
- 缺陷页 / AI 主链：`relationship` + `mapperCallerGraph.chains`。`entryReach` 只做邻域摘要与漏洞列表侧栏，禁止再解析成第三套 pathVariants。`php:` / `#file-scope` 帧经 `loadScriptSourceResource`（整文件或 ±40 行），`codeSource=PROJECT`。

#### 1.3.7 构建与测试环境

- **Java 8**（backend `java.version=8`），禁用 Java 8 以上语法；仓库无 mvnw，用系统 Maven；本机默认 JDK 25 编不过本项目，跑测试用 `JAVA_HOME=$(/usr/libexec/java_home -v 1.8)`。
- 引擎侧新增测试放 `backend-scan-orch` 模块（`PhpProjectDetectorTest` 仍在 backend 旧位属搬迁遗留，勿仿效新增位置）。
- Java 侧 fixtures 按 §12.1 建 `backend/src/test/resources/php-fixtures/`（当前不存在）；Worker 侧测试在其 `tests/`。

#### 1.3.8 协作约定

- 任务台账：仓库根 `TODO.md`；提交格式 `feat(TODO-xxx)` / `docs(TODO-xxx)`。
- **待办完成即更新台账（强制）**：验收通过后必须在同一次提交（或紧随其后的提交）中回写根目录 `TODO.md`（改状态、写完成内容与验证结果、追加「提交记录」）。只合代码不回写台账视为未完成（参照 d9427b3）。
- 文档优先级：上位设计 `php-sast-sota-neo4j-design.md` > 本方案 §1.4 / §10.1 > 本方案其余章节。verdict/置信度以 `go-deep-taint-tracking-v2-design.md` 为准。缺陷页调用链与 zip 解包以 `php-sast-contextual-call-chain-design.md` 为准。
- 当前分支 `feature/microservice-m0` 上有大量未提交的拆分改动：PHP 开发提交应与拆分提交分离，避免混包评审。

### 1.4 现行契约校准（2026-09-17）

对照代码与 `docs/php-sast-contextual-call-chain-design.md`。**下文若与本节冲突，以本节为准。** §11.0 是按日变更日志，不是现行排期。

| 主题 | 曾写（易误导） | 现行 |
|---|---|---|
| Worker 主路径 | HTTP 优先、CLI 兜底 | **出厂 CLI**；HTTP 仅 overlay。`enabled=true`、`http-enabled=false` |
| 谁解包 | 扫描管线 / Java「解压源码包」再调 Worker | **只**在 Worker `ZipArtifactExtractor`；Java 传原始 zip/phar/dir |
| zip 当项目根 | CLI `is_dir` 拒绝文件 | CLI 接受 dir 或 zip/phar；缺失路径仍失败（exit 2） |
| Worker 进程失败 | 任务失败 | `fallback-to-detector=true` 时正则降级（§10.1）；不是硬失败 |
| 正则产物 callGraph | 留空并标 `pendingGraph` | **必须空**；**不**写 `pendingGraph`；**不**走 `PhpFindingPersistenceService` |
| 单节点 `php0` | 「禁止合成单节点假图」易被读成一律禁止 | 禁止**伪造入口链**。CANDIDATE / 空 `entryReach` 允许图上真实 sink 的单节点 `php0`。file-scope 一跳 PROVEN 合法，不要求 ≥2 hop |
| 缺陷页主链 | 展开面板渲染 `entryReach` | **`relationship` + `mapperCallerGraph.chains`**。无 relationship 的非空 JSON 与空 JSON 一样显示「暂无调用链数据」，不用「调用链数据解析失败」 |
| AI 帧路径 | 可从 `entryReach` 再拆一套 | 只消费 `relationship` / `chains`；`entryReach` 仅邻域摘要。`php:` / `#file-scope` 走整文件或 ±40 行，`codeSource=PROJECT` |
| `contextSensitive` | （未强调） | 保持 **false**。上下文调用链 ≠ k-CFA |
| overlay 内存 | （未写与 1GiB 解压帽的关系） | php-deep **1536m**；不把全局解压帽降到 512MiB |

伪类名（`PhpAuditPipeline` / `PhpCallGraphBuildService` / `PhpSastRuleEngine` / `PhpTaintTrackingCoordinator` / `ConfidenceScorer`）**不存在**，禁止按 §10 旧步骤表实现。

## 2. 背景与目标

当前 AICodeaudit 内置 SAST 以 Java 为主，已经具备任务管理、规则库、Neo4j 调用图、漏洞落库、AI 复核和前端展示能力。PHP 能力建设应优先复用现有平台链路，在分析引擎侧补齐 PHP 专属语法、框架语义和污点追踪能力。

本方案的目标不是做简单正则扫描，而是实现接近商业 SAST 的核心能力：

1. 能从 PHP 项目中识别入口、路由、控制器、服务、模型和模板。
2. 能构建跨文件、跨函数、跨类的调用图。
3. 能证明不可信输入从 Source 传播到 Sink。
4. 能识别上下文相关 Sanitizer，降低误报。
5. 能输出 Source、Propagation、Sink、调用链和修复建议。
6. 能以规则配置扩展漏洞类型、框架模型和净化模型。
7. 能进入现有漏洞管理、AI 审计和报告导出流程。

## 3. 对标商业能力清单

| 能力项 | 商业工具常见表现 | 本方案实现要求 |
|---|---|---|
| 语法解析 | AST/IR 建模 | 使用 PHP Parser 或 Tree-sitter PHP 生成统一 AST |
| 调用图 | 跨函数、跨类、框架入口 | 支持 Composer、命名空间、继承、trait、静态/实例调用 |
| 污点追踪 | Source 到 Sink 路径证明 | 方法内数据流 + 跨方法参数传递 + 返回值传播 |
| 框架理解 | Laravel、Symfony、ThinkPHP 等 | 一期 Laravel/ThinkPHP；二期已扩 Symfony/Yii/CodeIgniter（M-P2 ✅）；Yii URL 规则/CI3 路由配置等仍有已知限制 |
| 规则扩展 | 规则库、规则包、禁用启用 | YAML/JSON 规则入库，映射现有 `sast_rules` |
| 误报控制 | Sanitizer、可达性、置信度 | 引入上下文敏感 Sanitizer 和 Confidence 评分 |
| 报告解释 | 漏洞链路和修复建议 | 报告必须包含 source/sink/trace/fix |
| 工程集成 | CI/CD、增量、基线 | 复用现有扫描任务、漏洞快照和 CI 接口 |

## 4. 范围定义

### 4.1 一期必须实现

- PHP 文件发现和 Composer autoload 解析。
- PHP AST 解析和标准化节点模型。
- 函数、类、方法、trait、namespace 符号索引。
- 基础调用图构建并写入 Neo4j。
- Source/Sink/Sanitizer 规则模型。
- 单文件和跨方法污点传播。
- Laravel 和 ThinkPHP 的输入、路由、数据库、模板语义。
- SQL 注入、命令执行、代码执行、文件包含、文件读写、反序列化、XSS、SSRF、路径穿越。
- 漏洞落库、命中链路展示、AI 复核入口复用。

### 4.2 二期增强（2026-09-13 状态回写）

> 里程碑见 `docs/php-sast-phase2-execution-plan.md`；能力交付并入 TODO-025～030/032。

| 项 | 状态 |
|---|---|
| Symfony、Yii、CodeIgniter 语义 | ✅ M-P2 / TODO-026（Yii URL 规则、CI3 路由配置、annotation 等已知限制仍在） |
| 多态和接口实现更精确解析 | ✅ M-P1 / TODO-025（`$fn` 闭包赋值文档化跳过） |
| 动态调用、反射、服务容器启发式 | ✅ 大部（call_user_func/`$obj->$m`/`__call`/app()->make）；二阶动态滚动 |
| 路径敏感分析、白名单条件识别 | ✅ M-Q2 / TODO-032（整数守卫分支内清污等） |
| 增量扫描 + facts 分片 | ✅ 增量①② TODO-027；分片③ TODO-030；并发④归 M-Q4 |
| 规则外置与黄金样例 | ✅ TODO-030（M-P4）；**规则市场 UI** → 三期 M-Q3 |

### 4.3 非目标

- 不在一期实现完整 PHP 运行时模拟。
- 不在一期实现完整指针分析和对象堆建模。
- 不将 AI 判定作为静态分析准确性的唯一依据。
- 不依赖正则作为主扫描方案。

## 5. 总体架构

```mermaid
flowchart TD
    A["扫描任务创建"] --> B["识别语言: PHP"]
    B --> C["artifactPath = 原始 zip/phar/dir<br/>Java 不解包"]
    C --> D["Composer/框架识别（可扫归档）"]
    D --> E["Worker：ZipArtifactExtractor 仅此处物化目录"]
    E --> F["PHP AST 解析 / 符号表"]
    F --> G["入口识别: 路由/控制器/CLI"]
    G --> H["调用图构建（Neo4j 索引）"]
    H --> I["规则加载: Source/Sink/Sanitizer"]
    I --> J["候选 Sink 匹配"]
    J --> K["Worker 内存污点证明"]
    K --> L["置信度评分与误报过滤"]
    L --> M["落库 php-call-graph/v1<br/>entryReach 投影为 relationship"]
    M --> N["缺陷页 relationship / AI 帧"]
```

### 5.1 图层与 Worker 分工（分层铁律，上位设计约束）

本方案所有模块设计必须遵守 `php-sast-sota-neo4j-design.md` 的分层铁律：

```text
Neo4j  = 方法级调用图索引 + 多跳候选收窄 + UI / AI 取码锚点
Worker = 类型精化 + 值集分析 + 稀疏污点证明 + verdict/confidence/chains 产出
AI     = 对 PROVEN/CANDIDATE 做复核与利用合理性判断，不得替代污点证明
```

禁止事项：

- 禁止把赋值边、数据流边、参数映射等值流信息写入 Neo4j（Java 侧已验证 CALLS ≠ 值流，图膨胀且难增量）。
- 禁止仅凭 `CALLS*` 多跳判定漏洞（无值流证明，高误报）。
- 禁止仅用 LLM 扫 PHP（不可证明、不可回归）。

## 6. 模块拆分

### 6.1 语言识别模块

目标：在扫描任务开始时识别 PHP 项目，并切换到 PHP 分析链路。

输入：

- 上传源码包路径（zip/phar 文件或已解压目录；探测器可 `scanArchive`，不必 Java 先解包）。
- 文件清单（目录扫描或归档内条目）。
- 项目配置中的扫描语言。

识别规则：

| 条件 | 判定 |
|---|---|
| 存在 `composer.json` | PHP 项目 |
| `.php` 文件数量 >= 5 | PHP 项目 |
| 存在 `artisan`、`routes/web.php` | Laravel |
| 存在 `think`、`application/`、`app/` 且包含 ThinkPHP 特征 | ThinkPHP |
| 存在 `symfony.lock`、`bin/console` | Symfony |

模块位置（微服务拆分后归属 backend-scan-orch，V1 版的 `backend/` 路径已失效）：

```text
backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/php/PhpProjectDetector.java    # 已实现
backend-scan-orch/src/main/java/com/codeaudit/code_audit_backend/audit/php/PhpFrameworkProfile.java  # 已实现
```

验收标准：

- 给定 Laravel、ThinkPHP、普通 PHP 项目，能输出正确 `language=PHP` 和 `frameworkProfile`。
- 非 PHP 项目不进入 PHP 引擎。

### 6.2 PHP AST 解析模块

目标：将 PHP 源码解析为统一 AST，并保留文件、行号、列号、源码片段。

技术选型：

| 方案 | 优点 | 缺点 | 建议 |
|---|---|---|---|
| `nikic/php-parser` | PHP 生态成熟，语义贴近 PHP | 需要 PHP 运行时或独立 Worker | 推荐一期使用 |
| Tree-sitter PHP | 多语言统一，嵌入方便 | 语义层需自建 | 可作为后续补充 |
| 自研正则解析 | 快 | 不准确 | 禁止作为主方案 |

一期推荐架构：后端 Java 调用 PHP 分析 Worker。

```text
Spring Boot
  -> PhpAnalysisWorkerClient
  -> php-analysis-worker
       -> nikic/php-parser
       -> JSON AST / Symbol / Flow facts
```

目录现状（2026-09-13 回写；**已建成**，勿再按「待建」排期）：

```text
AICodeaudit/php-analysis-worker/
  composer.json / bin/php-analyze / bin/php-server
  src/CliApplication.php / AnalysisPipeline.php
  src/Ast/AstFactExtractor.php / CallArgs.php
  src/Symbol/SymbolIndexer.php / SymbolIndex.php   # PSR-4 + trait 合并 + 多态解析
  src/Taint/TaintEngine.php / TaintRules.php / CallableCollector.php
  src/Pattern/PatternDetector.php
  src/Rule/RulePack.php                            # 外置规则包
  src/Framework/ProjectDetector.php                # 五框架信号（无独立 LaravelModel 类——语义在 TaintRules）
  src/Scan/PathScanner.php / ExtractCache.php
  src/Server/* / FactsSharder.php / ZipArtifactExtractor.php
  src/Schema/FactsDocument.php
  tests/                                           # 含 fixtures + 黄金样例 + 门禁覆盖
```

> 历史「断链警示」（Client 无调用方）已于 M1.5 消除。值流在 Worker 内存完成，**不**单独产出 `FlowFactExtractor`/`flows` 段（分层铁律：图无值流）。

AST 输出最小结构：

```json
{
  "file": "app/Http/Controllers/UserController.php",
  "nodes": [
    {
      "id": "n1",
      "kind": "MethodCall",
      "name": "input",
      "receiver": "$request",
      "line": 18,
      "column": 15,
      "code": "$request->input('id')"
    }
  ]
}
```

验收标准：

- 语法错误文件不阻断全局扫描，记录 parse error。
- 每个 AST 节点必须包含 `file`、`line`、`kind`。
- 解析 1 万行 PHP 项目不出现 Worker 崩溃。

### 6.3 符号表模块

目标：建立跨文件索引，为调用图、污点传播和框架建模提供基础。

索引对象：

| 类型 | 字段 |
|---|---|
| Function | name、namespace、file、startLine、endLine、params、returnHints |
| Class | fqcn、namespace、parent、interfaces、traits、file |
| Method | fqcn、method、visibility、static、params、returnHints、startLine、endLine |
| Include | fromFile、targetExpr、resolvedTarget、line |
| Composer | psr4Prefix、basePath、filesAutoload |
| Route | method、uri、controller、action、middleware、file、line |

建议 Java 模型：

```text
PhpSymbolIndex
PhpFunctionSymbol
PhpClassSymbol
PhpMethodSymbol
PhpRouteEntry
PhpComposerAutoloadMap
```

验收标准：

- 能解析 Composer PSR-4 映射。
- 能解析 namespace 下的类与方法。
- 能解析 trait 方法并映射到使用类。
- 能解析 Laravel `Route::get('/user', [UserController::class, 'show'])`。

### 6.4 调用图模块

目标：生成 PHP 方法级调用关系，并写入现有 Neo4j 图模型。

调用类型：

| 调用形式 | 示例 | 一期策略 |
|---|---|---|
| 函数调用 | `foo($a)` | 精确解析函数名 |
| 静态方法 | `User::find($id)` | 解析 FQCN + method |
| 实例方法 | `$repo->find($id)` | 赋值点 + `new` 构造点 + 构造函数注入参数类型（Laravel/ThinkPHP 服务注入主形态）+ 参数类型声明与 PHPDoc `@var` 推断；全部失败降级 DYNAMIC |
| `$this` 调用 | `$this->service()` | 当前类解析 |
| trait 方法 | `$this->helper()` | trait 合并 |
| 动态调用 | `$obj->$method()` | 标记 dynamic，低置信度 |
| Laravel Facade | `DB::select()` | 框架模型映射 |
| ThinkPHP 助手 | `Db::query()` | 框架模型映射 |

Neo4j 节点建议复用现有 `:Method`，新增语言属性：

```text
language = "PHP"
framework = "LARAVEL" | "THINKPHP" | "NONE"
logicalId = "php:App\\Http\\Controllers\\UserController::show"
file = "app/Http/Controllers/UserController.php"
startLine = 12
endLine = 34
```

关系（V2：按分层铁律删除 `argumentMap`——参数映射属于值流证据，随 finding 契约输出，不入图）：

```text
(caller:Method)-[:CALLS {
  language: "PHP",
  callType: "STATIC|INSTANCE|FUNCTION|FACADE|DYNAMIC",
  line: 22,
  confidence: "HIGH|MEDIUM|LOW"
}]->(callee:Method)
```

验收标准：

- 100 个确定性调用样例召回率 >= 90%。
- 动态调用不能误标为高置信精确调用。
- 调用图写入必须带 `taskId` 或项目隔离字段，避免跨任务污染。

### 6.5 污点分析模块

目标：证明不可信输入是否流入危险 Sink。

基础概念：

```text
Source: 不可信输入
Propagation: 变量赋值、数组传递、字符串拼接、函数参数、返回值
Sanitizer: 净化或约束
Sink: 危险函数、危险方法、敏感输出
```

一期 Source：

| 分类 | Source |
|---|---|
| 超全局变量 | `$_GET`、`$_POST`、`$_REQUEST`、`$_COOKIE`、`$_FILES`、`$_SERVER` |
| 原始输入 | `php://input` |
| Laravel | `$request->input()`、`$request->get()`、`request()`、`Route` 参数 |
| ThinkPHP | `input()`、`request()->param()`、`$this->request->param()` |
| Symfony | `Request::get()`、`$request->query->get()` |

一期 Sink：

| 漏洞类型 | Sink |
|---|---|
| SQL 注入 | `mysqli_query`、`PDO::query`、`PDO::exec`、`DB::select`、`DB::raw`、`whereRaw`、`selectRaw`、`Db::query`、`Db::execute` |
| 命令执行 | `system`、`exec`、`shell_exec`、`passthru`、`popen`、`proc_open` |
| 代码执行 | `eval`、`preg_replace /e`（PHP<7）、`assert` 字符串形态（条件命中，见 §6.5.3）、`create_function`（仅 PHP<=7） |
| 文件包含 | `include`、`require`、`include_once`、`require_once` |
| 文件读写 | `file_get_contents`、`fopen`、`readfile`、`file_put_contents`、`unlink`、`move_uploaded_file` |
| 反序列化 | `unserialize` |
| XSS | `echo`、`print`（限业务代码目录，排除 Blade 编译视图 `storage/framework/views`）、Blade `{!! !!}`、模板原样输出 |
| SSRF | `curl_setopt(CURLOPT_URL)`、`curl_exec`、`file_get_contents` URL、`fsockopen`、Guzzle `Client::request/get/post` |
| XXE | `simplexml_load_string`、`DOMDocument::loadXML` |

Sanitizer 需要区分上下文：

| Sanitizer | 对 SQL | 对 XSS | 对命令执行 | 对路径 |
|---|---|---|---|---|
| `intval` | 数字上下文有效 | 无效 | 无效 | 无效 |
| `htmlspecialchars` | 无效 | HTML 文本上下文有效 | 无效 | 无效 |
| `mysqli_real_escape_string` | 不可信（字符集陷阱，V2 收紧，见 §6.5.2） | 无效 | 无效 | 无效 |
| PDO 参数绑定 | 有效 | 无效 | 无效 | 无效 |
| `escapeshellarg` | 无效 | 无效 | 参数上下文有效 | 无效 |
| `basename` | 无效 | 无效 | 无效 | 条件有效（仅固定目录基准，见 §6.5.2） |
| 白名单 `in_array(..., true)` | 依上下文有效 | 依上下文有效 | 依上下文有效 | 依上下文有效 |

传播规则：

```text
$a = $_GET['id'];              source -> $a
$b = trim($a);                 $a -> $b，trim 不是 sanitizer
$sql = "id=" . $b;             $b -> $sql
UserRepo::find($sql);          实参污染传入形参
return $sql;                   返回值污染传播到调用者
DB::select($sql);              tainted value reaches SQL sink
```

#### 6.5.1 PHP 特有语言形态策略（V2 新增）

真实项目召回率由以下形态决定。下表为 **2026-09-13 实面**（原「一期策略」列已过时处已改）：

| 语言形态 | 示例 | 现状策略 |
|---|---|---|
| 字符串插值 | `"id={$id}"`、`"a$b"` | 支持：插值表达式按拼接传播 |
| 数组元素 | `$_GET['a']['b']` | **下标敏感**（字面键分槽；动态键 `[*]` 保守） |
| 可变变量 | `$$name` | 降级：标记 dynamic，命中封顶 CANDIDATE（不入 PROVEN/HIGH） |
| `extract()/compact()` | `extract($_GET)` | `extract(超全局)` 视为当前作用域全量污染；`compact` 按变量污点反向取值 |
| `global $x` | 函数内引用全局 | 支持：按文件级符号表近似 |
| 闭包 `use` 捕获 | `function () use ($tainted)` | 捕获即传播 + ArrowFunction；**`use (&$x)` 回写**已实现（TODO-032 may-union） |
| list 解构 | `[$a, $b] = $arr;` | 支持：整体污点传播到每个绑定变量 |
| 静态属性 | `self::$cache` | **跨方法污点槽**（TODO-032，含读者重分析闭环） |
| 引用传参 | `function f(&$x)` | 支持：形参污点回写调用点实参 |
| `sprintf/vsprintf` | `sprintf('%d', $t)` | 仍按污点传播（格式符不是 sanitizer） |
| 魔术方法 | `__get/__call/__invoke` | `__call` 兜底入图+污点；`__get/__set` 属性槽；`__invoke` 入图（M-P1/Q2） |
| heredoc/nowdoc | `<<<SQL ... {$id}` | heredoc 按插值传播；nowdoc 安全 |

#### 6.5.2 Sanitizer 判定原则（V2 收紧）

一期只信任三类强约束，其余一律按「传播但不消除风险」处理：

1. **参数绑定**：PDO `prepare` + `bindValue/bindParam`、mysqli `bind_param`、Laravel/ThinkPHP Query Builder 参数绑定。
2. **整数化**：`intval`、`floatval`、`(int)/(float)` 强转、`filter_var(..., FILTER_VALIDATE_INT|FLOAT)`——仅在 SQL 数字上下文生效。
3. **严格白名单**：`in_array($x, [...], true)` 且后续以相等比较使用、枚举 map、`preg_match` 锚定全匹配白名单。

明确降级为不可信：

- `mysqli_real_escape_string`/`addslashes`：字符集陷阱（GBK 宽字节注入），任何上下文不作为有效 Sanitizer。
- `htmlspecialchars/htmlentities`：仅 HTML 文本上下文有效，对 SQL、命令、路径一律无效。
- `basename`：只清理尾段，`../../etc/passwd` 前缀穿越仍成立；仅当拼接基准为固定目录且结果不含 `..` 时视为有效。

Sanitizer 判定不收紧，「HIGH 误报率 <= 20%」没有可达路径。

#### 6.5.3 Sink 清单修订说明（V2）

- `assert`：PHP 7+ 默认不执行字符串参数（受 `zend.assertions` 控制），降级为条件命中（检测字符串形态 + 配置），不再默认列 P0 代码执行。
- `create_function`：PHP 8 已移除，仅对 PHP <= 7 项目报 LOW/INFO。
- XSS `echo/print`：限定业务代码目录，排除 `storage/framework/views`（Blade 编译产物），否则模板项目海量误报。
- XXE：V1 版 Sink 表有 XXE 但 §7.3 规则清单缺失，V2 补 `php-xxe` 规则对齐。

验收标准：

- Source 到 Sink 路径完整时输出 `hit=true`。
- 仅函数名匹配但无污点路径时输出 `hit=false` 或不报高危。
- 不同漏洞上下文使用不同 Sanitizer 判断。
- 报告中必须展示污点路径。

### 6.6 框架语义模块

#### Laravel 一期模型

入口：

- `routes/web.php`
- `routes/api.php`
- Controller public action
- FormRequest
- Middleware

输入：

- `$request->input()`
- `$request->get()`
- `$request->query()`
- `$request->post()`
- `request()->input()`
- 路由参数

数据库：

- `DB::raw`
- `DB::select`
- `DB::statement`
- `whereRaw`
- `orWhereRaw`
- `selectRaw`
- `orderByRaw`
- Eloquent `where` 参数绑定默认降低风险。

模板：

- `{{ $var }}` 默认视为转义输出。
- `{!! $var !!}` 视为原样输出 Sink。

权限：

- 识别 `auth` middleware。
- 权限缺失类问题二期实现。

#### ThinkPHP 一期模型

入口：

- `app/controller`
- `application/*/controller`
- 路由配置文件

输入：

- `input()`
- `request()->param()`
- `$this->request->param()`
- `Request::param()`

数据库：

- `Db::query`
- `Db::execute`
- `whereRaw`
- `whereExp`
- `table()->where()` 中原生表达式

模板：

- 原样输出标签按 XSS Sink 建模。

验收标准：

- Laravel SQL 注入样例召回率 >= 85%，高置信误报率 <= 20%。
- ThinkPHP SQL 注入样例召回率 >= 85%，高置信误报率 <= 20%。
- Blade 转义输出不应报高置信 XSS。

## 7. 规则体系设计

### 7.1 规则分类

| 类型 | 用途 |
|---|---|
| Pattern Rule | 直接匹配危险 API、弱加密、配置风险 |
| Taint Rule | Source 到 Sink 污点路径验证 |
| Framework Rule | 框架输入、ORM、模板、路由语义 |
| Config Rule | `.env`、配置文件、debug、密钥泄露 |
| Dependency Rule | `composer.lock` 依赖漏洞 |

### 7.2 规则 YAML 格式

```yaml
id: php-laravel-sql-injection-raw-query
language: php
name: Laravel Raw SQL Injection
category: SQL_INJECTION
severity: HIGH
confidence: HIGH
frameworks:
  - LARAVEL
sources:
  - kind: method
    pattern: "$request->input"
  - kind: function
    pattern: "request()->input"
sinks:
  - kind: static_method
    pattern: "Illuminate\\Support\\Facades\\DB::select"
  - kind: method
    pattern: "whereRaw"
sanitizers:
  - kind: cast
    pattern: "int"
    contexts:
      - sql_numeric
  - kind: api
    pattern: "prepared_statement"
    contexts:
      - sql
conditions:
  require_taint_flow: true
  max_call_depth: 8
message: "用户输入未经有效参数绑定进入原生 SQL 查询。"
fix: "使用参数绑定或 Query Builder 安全 API。"
```

规则 YAML 是平台无关的编写格式；入库时映射到现有 `sast_rules` schema v2 语义（见 §9.1），不建独立规则存储。

### 7.3 首批规则清单

| 优先级 | 规则 ID | 类型 | 置信要求 |
|---|---|---|---|
| P0 | php-sql-injection-raw-query | SQL 注入 | 必须污点命中 |
| P0 | php-command-injection | 命令执行 | 必须污点命中 |
| P0 | php-code-execution | 代码执行 | Sink 命中即报，污点命中升高置信度 |
| P0 | php-file-inclusion | 文件包含 | 必须污点命中 |
| P0 | php-unserialize-tainted | 反序列化 | 必须污点命中 |
| P1 | php-xss-raw-output | XSS | 必须上下文命中 |
| P1 | php-path-traversal-read | 任意文件读取 | 必须污点命中 |
| P1 | php-path-traversal-write | 任意文件写入 | 必须污点命中 |
| P1 | php-ssrf | SSRF | 必须污点命中 |
| P1 | php-xxe | XXE | 必须污点命中（V2 补齐，与 §6.5 Sink 表对齐） |
| P2 | php-weak-crypto | 弱加密 | Pattern 即可（已实现 2026-09-12：AST 口令语境 md5/sha1、ECB/DES/RC4、mcrypt 系） |
| P2 | php-hardcoded-secret | 硬编码密钥 | Pattern + 熵检测（已实现 2026-09-12：密钥名 + 长度 ≥16 + 香农熵 ≥3.5 + 占位/URL/模板排除） |
| P2 | php-debug-enabled | Debug 配置 | Config Rule（已实现 2026-09-12：根 `.env` APP_DEBUG=true/1/on/yes，CANDIDATE 0.45；.env.example/.env.testing 不报） |

## 8. 准确性与置信度设计

### 8.1 置信度与 Verdict 分级（V2 对齐平台契约）

与 Java/Go 引擎同构，采用五档 verdict（字符串枚举与后端 `FindingVerdict` 一致，前端徽章体系零改动生效）；V1 版四级 HIGH/MEDIUM/LOW/INFO 降级为 severity 展示映射：

| Verdict | 判定条件 | severity 映射 |
|---|---|---|
| PROVEN | Source 到 Sink 完整值流路径可证明，未发现有效 Sanitizer，调用链置信度高 | HIGH |
| CANDIDATE | 污点路径成立，但存在动态调用、类型推断不完整或 Sanitizer 效果不确定 | MEDIUM |
| SANITIZED | 全部链被有效 Sanitizer 切断（真否定，只落证据不报警） | LOW/INFO |
| NOT_REACHABLE | Sink 不在入口可达链路（真否定，只落证据） | LOW/INFO |
| INCONCLUSIVE | 证据不足（超时/深度截断/解析失败），封顶不报 HIGH | LOW |

置信度数值遵循 `contracts/worker-v1/confidence-scale-v1.json` 与 `go-deep-taint-tracking-v2-design.md` 层间一致规则：贯通且源可信钉死 1.0；sink 命中但非 PROVEN 封顶 0.9；全部链否定封顶 0.4。禁止「CANDIDATE·100%」「NOT_REACHABLE·90%」这类档位与分数矛盾。PHP worker 口径：贯通 **PROVEN=1.0**、**CANDIDATE=0.45（P2 模式规则与代码执行「Sink 命中即报」的静态兜底）**、SANITIZED=0.40、NOT_REACHABLE=0.40；CANDIDATE severity=medium（无值流不报 HIGH，§10.1 红线天然满足）。

### 8.2 降误报策略

1. `htmlspecialchars` 只对 HTML 输出上下文降级，不对 SQL、命令、文件路径降级。
2. `intval` 只在 SQL 数字上下文、数字 ID 场景降级。
3. PDO 参数绑定和 Laravel Query Builder 安全 API 降低 SQL 注入风险。
4. `in_array($x, [...], true)`、枚举 map、正则白名单可作为强约束。
5. Sink 不可达或不在路由入口可达链路中时降低置信度。
6. 动态 include、动态方法调用保留证据，但默认不报 HIGH。

### 8.3 指标要求

| 阶段 | 高危召回率 | 高危误报率 | 说明 |
|---|---:|---:|---|
| MVP | >= 75% | <= 35% | 覆盖 P0 规则 |
| 一期完成 | >= 85% | <= 20% | Laravel/ThinkPHP 主流场景 |
| 二期完成 | >= 90% | <= 15% | 增强框架与路径敏感 |

## 9. 数据模型与接口

### 9.1 规则模型（V2：沿用 schema v2，不另起炉灶）

`sast_rules` 已演进到 schema v2（`source_pattern`/`method_sink_pattern`/`sanitizer_pattern`/`source_code_pattern` 分列 + `rule_schema_version`），且已有 `java_deep_source/sink/sanitizer_patterns`、`java_deep_options_json` 引擎专属列先例。PHP 按同一路径扩展，V1 版提议的 `framework/rule_kind/taint_spec/sanitizer_spec/confidence_default` 独立列废弃（`language` 列已存在）：

```sql
ALTER TABLE sast_rules
  ADD COLUMN php_deep_source_patterns TEXT NULL,
  ADD COLUMN php_deep_sink_patterns TEXT NULL,
  ADD COLUMN php_deep_sanitizer_patterns TEXT NULL,
  ADD COLUMN php_deep_options_json TEXT NULL;
```

约束：

- PHP findings 禁止使用合成负数规则 ID（当前 -2101~-2199 的实现必须随 M1.5 废除），规则管理页启停/调级对 PHP 必须生效。
- framework 维度不新增列，写入 `php_deep_options_json`（如 `{"frameworks":["LARAVEL"]}`）。

### 9.2 漏洞证据字段（现行 envelope）

不新建表。Worker 主路径经 `PhpFindingPersistenceService.toFindingCallGraphJson` 写入 `vulnerability.call_graph`（MEDIUMTEXT），schema 为 **`php-call-graph/v1`**。权威形状与投影算法见 `php-sast-contextual-call-chain-design.md`。

现行字段（不是下方已废弃的 source/sink/trace 草案）：

| 字段 | 用途 |
|---|---|
| `schemaVersion` / `language=php` / `workerGraph` | 原始 nodes/edges（对象数组） |
| `entryReach` | Worker 给 PROVEN 的入口→sink 结构链（≤8）；侧栏/邻域摘要 |
| `relationship` + `php0`… | 缺陷细节分析主链；由 `entryReach.nodes` 投影，**不是** evidence `logicalId` 序列 |
| `mapperCallerGraph` | 仅 `{schemaVersion, chains, pathCount, limit, truncated}`；胜出链同时在根上与 `chains` 里（有意重复）。**不**填 `sink` / `directCallers` |
| `sanitizers` / `sanitizerStatus` | EFFECTIVE / INSUFFICIENT |
| 正则降级 | **不写**本 envelope；DTO `callGraph` 为空 |

方法内污点步仍在 `finding_evidence` 的 trace / `UnifiedFinding.evidence`。`mapperCallerGraph.chains` **不是** intra-procedural trace 的别名。

> 已废弃（V1 草案，禁止再实现）：独立 `source`/`sink`/`trace`/`sanitizersRejected` JSON、以及「无图时标注 `pendingGraph`」。`scoreBreakdown` 与前端 `enrichTaintPathStats` 徽章仍可消费证据侧统计，与缺陷页主链无关。

### 9.3 Worker 接口（V2：传输形态对齐 Go 引擎）

现状（2026-09-17 校准）：**出厂 CLI**（`--project` 可为目录或 `.zip`/`.phar`）；HTTP worker-v2（capabilities / analysis-runs / result / cancel / shards）由 `docker-compose.php-deep.yml` overlay 开启，不是默认主路径。规则匹配在 **Worker**（内置 TaintRules + 可选 RulePack overlay），Java 侧 `applyRuleGating` 做启停/级别治理。输出契约 `php-facts-v1`：`schemaVersion/project/symbols/routes/calls/findings/parseErrors`（+ 可选 `incremental` / 分片）；**无 `flows` 段**——值流证明在 Worker 内存完成，不入 facts（架构选择）。

```bash
php bin/php-analyze \
  --project /path/to/uploads/{uuid}.zip \
  --output /tmp/task-1001/php-facts.json \
  --framework auto        # auto|laravel|thinkphp|symfony|yii|none
```

```json
{
  "schemaVersion": "php-facts-v1",
  "project": { "language": "PHP", "framework": "LARAVEL" },
  "symbols": [],
  "routes": [],
  "calls": [],
  "parseErrors": []
}
```

生产部署：独立 PHP worker 镜像 + `docker-compose.php-deep.yml`；scan-orch 不内置 PHP 运行时。

Java 侧模块（归属 backend-scan-orch，**均已落地**）：

```text
PhpAnalysisWorkerClient           # 出厂 CLI；HTTP overlay 可选
PhpFactImportService              # facts 导入 + 统计
PhpCallGraphPersistenceService    # Method/CALLS + 挂接语义层
PhpSemanticGraphPersistenceService # PhpFile/PhpClass/PhpRoute
PhpFindingPersistenceService      # verdict 闸门 + php-call-graph/v1 envelope
PhpSastRuleConfigMigration        # 13 条种子
PhpGraphQueryService              # M-G2：entry-chains/paths/neighborhood（backend 模块）
# 污点证明在 Worker；无独立 PhpTaintTrackingCoordinator / PhpSastRuleEngine Java 类
```

## 10. 扫描执行流程

现行（与 `PhpStaticAnalysisEngine` / 调用链方案一致）。下列旧名**不存在**，禁止再实现：`PhpAuditPipeline`、`PhpCallGraphBuildService`、`PhpSastRuleEngine`、`PhpTaintTrackingCoordinator`、`ConfidenceScorer`。

```text
1. ScanPipelineWorker 接收扫描任务（backend-scan-orch）。
2. 语言判定为 PHP → PHP_SAST。
3. resolveArtifactPath：原样转发 uploads 下 zip/phar/dir，不创建 php-worker-artifact-*。
4. PhpProjectDetector.detect（目录或归档均可）。
5. 出厂：PhpAnalysisWorkerClient.analyze(CLI, --project 原始路径)。
   overlay 且 http-enabled：analyzeRemote；HTTP 失败可降 CLI（degraded=http_to_cli）。
6. Worker AnalysisPipeline.runExtracted：ZipArtifactExtractor 解压（仅此处）→ 剥壳 → 污点/符号 → finally remove。
7. PhpFactImportService 导入 php-facts-v1。
8. PhpCallGraphPersistenceService + 语义层写入 Neo4j（关系索引，无值流）。
9. PhpGraphCandidateService 可选收窄；值流证明已在 Worker 完成。
10. applyRuleGating + 基线过滤。
11. PhpFindingPersistenceService：entryReach 投影为 relationship / mapperCallerGraph.chains 后落库。
12. 命中进入缺陷审计 / AI 待审。
```

失败策略：

- Worker 单文件解析失败：记录 parse error，继续扫描。
- Worker 进程失败 / 解压失败（损坏 zip、超上限、无 Zip 扩展）：`fallback-to-detector=true` 时 `submitCompat` 正则降级（§10.1）；**不**合成调用图。关闭 fallback 则任务失败。
- Neo4j 写入失败：不生成 PHP 漏洞，任务标记失败。
- 污点分析超时：候选漏洞降级为 LOW/MEDIUM，不报 HIGH。

### 10.1 落地红线门禁（V2 新增，CI 可验证）

以下红线违反即构建/验收失败，用于防止当前实现中的问题再次回归：

1. 正则检测器（`PhpTaintPatternDetector` 等）只允许作为 Worker 不可用时的降级兜底；降级产物禁止 `hit=true`、禁止 HIGH severity，且 finding 需标注 `degraded=regex`。**禁止**为正则产物补 `relationship` / 调用图 envelope。
2. 全部 PHP findings 必须携带 `sast_rules` 真实规则 ID；出现合成负数 ID（-2101~-2199）即门禁失败。
3. HIGH/PROVEN 必须有 Source→Sink **值流**证据（Worker trace / verdict=PROVEN）。无 Worker 图（正则降级）时 `callGraph` **留空**，**不**标注 `pendingGraph`，**禁止**合成假图。允许：（a）file-scope 同方法一跳 PROVEN；（b）CANDIDATE / 空 `entryReach` 时落图上真实 sink 的单节点 `php0`（不编造路由/控制器入口）。禁止把「至少入口与 sink 两点」写成无条件门槛。

## 11. 里程碑与任务拆解

### 11.0 进度基线（2026-09-12 开发后更新）

> **读法：** 本节是历史收口日志（测试计数会过期）。现行契约以 §1.4 / §10 / 调用链方案为准，不要从本列表推断「HTTP 已是出厂主路径」或「Java 先解包」。

- M0 已完成：worker PoC、`php-facts-schema-v1`、Java 侧 CLI client。
- M1 已完成：项目识别、AST/符号 facts、findings 落库、schema v2 规则种子入库（`PhpSastRuleConfigMigration`）。
- M1.5 已完成（2026-09-12）：`PhpStaticAnalysisEngine` 接入 Worker 主链路（facts 导入/统计日志/规则 ruleCode 关联/假图清除/降级红线，测试锁定）。
- M2 核心已完成（2026-09-12）：Worker 内方法内流敏感污点 + 跨方法参数传播（PROVEN/SANITIZED + trace）、四上下文 Sanitizer 档位、`PhpCallGraphPersistenceService` 落 Neo4j、`PhpFindingPersistenceService` verdict 闸门 + php-call-graph/v1 证据 envelope。测试：Worker 16 用例 70 断言全绿；scan-orch 260 用例全绿。
- M2 已全部完成（2026-09-12）：Worker HTTP 化（`bin/php-server` 承载 worker-v2 契约：capabilities/analysis-runs 提交轮询/统一错误体，Java `PhpAnalysisWorkerClient` HTTP 形态优先于 CLI）、Neo4j 落图、方法内+跨方法污点、返回值传播、数组下标敏感、路径敏感 NOT_REACHABLE。worker 33 用例 151 断言全绿；scan-orch 269 例全绿。
- M4 主体完成（2026-09-12）：①置信度校准（php-taint-confidence-calibration/v1 逐 case verdict+score 断言，校准过程修复两处真实引擎缺陷）；②CI 门禁（`scripts/ci/php-sast-gate.sh`，§12.3）；③误报反馈（suppress/baseline）：`php_suppressed_findings` 基线表（ruleCode|file|line 指纹、reason 必填、revoked 撤销/复活、项目隔离），`PhpFindingBaselineService` 在 Worker 主链路落库前过滤命中项并产出 `PHP_BASELINE_SUPPRESSED` 提示，REST `/api/php/suppressions`（GET/POST/DELETE）管理入口；与漏洞状态 `false_positive` 互补（状态位=人工判定，基线=复扫不重复报）。
- 独立评测集已收口 → **TODO-020 [x]**（2026-09-12：210 个程序化带标注样例入库 + 测量命令/报告/`--strict` 达标判定；一期指标 P0 召回 100% / HIGH 误报 0% / 解析 100%；评测暴露并修复五个引擎缺陷，见 §12.3 补记——合成基准口径声明与真实项目验证边界同前）。真实项目实机验证 + 产品决策 → **TODO-021 [x]**（worker 服务化 + Laravel/ThinkPHP 全栈；决策见下一行「转默认启用」）。
- 产品形态（2026-09-17 校准）：`analysis.php.worker.enabled` 出厂 **true**。**出厂传输是 CLI**（`http-enabled=false`）；`docker-compose.php-deep.yml` overlay 才开 HTTP。HTTP 失败可降 CLI（`degraded=http_to_cli`）；两者皆不可用按 §10.1 红线降级正则（degraded=regex、severity≤medium、不报 HIGH、不写 callGraph）。回退 Worker：`analysis.php.worker.enabled=false` 或 env `PHP_ANALYSIS_WORKER_ENABLED=false`。
- M3 已按 M2 合并口径完成（2026-09-12 修正）：Laravel/ThinkPHP 输入与 Raw SQL 语义在 TaintRules 覆盖（fixture 验证）；路由→控制器可达性关联已由 `TaintEngine::routeEntryIds`（Controller@method → logicalId 解析进可达性入口集）在 M2 路径敏感 NOT_REACHABLE 中接入。
- M4 已完成（置信度校准 / CI 门禁 / 误报反馈，见上方「M4 主体完成」条目；2026-09-12 修正陈旧表述）。
- M4 性能优化已完成（2026-09-12）：①AST 单次解析共享（extractor/污点引擎复用，消除双重 parse）；②§14.4 资源限制（文件数默认 20000/单文件 2MB，env `PHP_WORKER_MAX_FILES`/`PHP_WORKER_MAX_FILE_BYTES` 可覆盖，超限降级 parseErrors→PARTIAL）；③§14.8 CLI 客户端并发排水（消除输出阻塞伪超时）+ 超限落盘诊断；④性能基线 `scripts/ci/php-sast-perf-baseline.sh`（CLI/HTTP 双形态，见 §13 基线表）。
- 规则完善 TODO-022（2026-09-12）：真实靶场实扫暴露并修复六处 Sink 缺陷——`@` 错误抑制符透传缺失（ssrf/xxe/fileinclude/traversal/unserialize 五目录 0 检出根因）、curl_setopt 选项参数位错位、Guzzle 静态键全名死键、DOMDocument 实例形态 `->loadXML` 缺失、file_get_contents 无 URL scheme 判别、isSourceExpr 不透传 Coalesce/拼接；11 个新 fixtures + 11 新用例 + 校准集 2 行锁定；靶场复扫 50 → 63 条 PROVEN 零回归（详见 §12.3 补记）。
- **方案收尾 TODO-023（2026-09-12，"进行中内容开发完"）**：①P2 Pattern 规则落地——`PatternDetector`（AST 口令语境弱哈希 / ECB/DES/RC4/mcrypt / 硬编码密钥熵检测），CANDIDATE 0.45 + medium；②CANDIDATE 场景扩展——php-code-execution「Sink 命中即报」（§7.3），finding severity 三档、dedup 档位排序、校准集层间规则修正（否定档才封顶 0.4）；③**TODO-021 实机验证收口**——真实 Laravel 13（8,116 文件）+ ThinkPHP（507 文件）composer 官方骨架经平台全栈扫描（uploads→PHP_SAST→HTTP worker→Neo4j/漏洞落库），框架识别 LARAVEL/THINKPHP 正确、vendor 排除生效（业务符号 25/14）、官方骨架 0 findings、注入漏洞后 PROVEN×2+CANDIDATE×1 落库、调用图 envelope php-call-graph/v1、误报基线抑制闭环（suppressed=1 + PHP_BASELINE_SUPPRESSED 提示）；④实机联调暴露并修复六处真实缺陷（见 §12.3 第七批）；⑤**产品决策：转默认启用**——`analysis.php.worker.enabled` 出厂 true（**CLI 为出厂主路径**、HTTP 为 overlay、降级红线不变），决策依据=TODO-021 前置条件（worker 服务 + 真实项目实机验证）全部达成。
- 二期三项提前收口 TODO-024（2026-09-12）：①闭包体污点（§6.5.1「捕获即传播」落地——use 白名单内联分析 + ArrowFunction 自动捕获 + 形参清污 + findings/callSites 共享，引用捕获回写仍忽略）；②Symfony request bag Source（`$request->query/attributes/cookies/server/headers->get()`，§6.5 一期 Source 表补全）；③php-debug-enabled Config Rule（根 `.env` APP_DEBUG，§7.3 首批清单 13/13 全实现，种子第 13 条）；worker 75 用例 376 断言全绿 + 门禁 PASS；Laravel 实机：闭包路由 `routes/web.php` SQL 注入 PROVEN + `.env` DEBUG_ENABLED CANDIDATE 双命中。
- 二期 M-P3 增量消费收口 TODO-027（2026-09-12 ①②；③分片/规则外置并入 TODO-030 `[x]`；④并发→M-Q4）：changedFiles 全链路（平台 INCREMENTAL 计划→HTTP 请求→worker 受影响闭包[变更∪反向调用方含多态备选]）；等价性 CI 锁定；污点阶段耗时 26.7%（<30% 达标）；平台缺口修复（isCodeEntry 纳入 php/go、模板收集排除 vendor）与拼接直传 Sink 的 trace 缺陷；Laravel 实机：增量×多态联动（变更实现带出姊妹实现 PROVEN）。
- 二期 M-P2 收口 TODO-026（2026-09-12）：框架语义全集——Symfony 属性路由/Doctrine Sink/Twig raw、Yii createCommand、CI3/CI4 Source 与路由、Laravel Schema::raw 与 Blade 模板通道（原样输出 CANDIDATE）、可达性框架集扩至五框架；三官方骨架实机验收（召回 3/3、误报 0）。
- 二期 M-P1 收口 TODO-025（2026-09-12）：多态/接口与动态调用解析——接口符号提取与 implements 闭包索引、多目标 CALLS 边（alternateCallees/polymorphic，v1.2）、实例类型推断三形态（new/形参/构造器提升）、call_user_func 三形态合成、`$obj->$m` 字面量/候选、`__call` 兜底与实参重定向、`$$name` CANDIDATE 降级、数组整组聚合；顺手修 CallableCollector 类上下文泄漏与接口符号缺失两个存量 bug；真实 Laravel 接口服务（Contracts+两实现+promoted 注入）双 sink PROVEN。
- 三期 M-G1 收口 TODO-037（2026-09-13）：语义分层图模型——:PhpFile/:PhpClass/:PhpRoute + 六关系边全验收（真实 Laravel IMPLEMENTS 闭包/ROUTES_TO/DECLARED_IN=24）+ 语义索引×5 + 两个实机根因修复（Interface_ 符号输出断链、className 展示字段误用）；多态边 polymorphic 透传。
- 三期 M-G 系列收口（2026-09-14）：Neo4j 图能力专项——`php-sast-neo4j-graph-iteration-plan.md`
  （M-G1 语义分层 ✅ / M-G2 查询三元组 ✅ / M-G3 图候选+Worker 验证 ✅ /
  M-G4 增量子图替换与 diff ✅ / M-G5 前端图工作区 ✅）。
- **M-G2～M-G5 收口（2026-09-14，TODO-038～041）**：除三查询外新增
  semantic-neighborhood、graph-diff、graph-stats、PHP 图候选+Worker 验证、`entryReach` 证据和前端
  Method/Class/Route/File 工作区；漏洞展开面板已按节点链展示 `entryReach`；
  定向与全量模块测试、前端 tsc/build 均通过。残余为真实 Neo4j 等价性/性能基线与真实项目截图。
- 三期 M-Q0 全量收口 TODO-030（2026-09-13 二批）：M-P3③ facts v2 分片全链路——worker-v2 协商/分片独立落盘（防轮询读写放大）/自适应单体回退/Java mergeShards 消费 + ExtractCache 磁盘缓存 + 输出增量瘦身（Java 增量 run 复用基线图）；10 万行实测 6 片可消费、增量 17KB；全局 <30% 架构归因（php -S 进程模型）落 M-Q4 常驻引擎首项。
- 三期 M-Q0 引擎侧收口 TODO-030（2026-09-13）：规则包外置全链路（RulePack 内置优先防降级/fail-closed/每 run 重置 + HTTP/CLI 下发 + GET /api/php/rule-pack 导出）+ 黄金样例 13/13 + eval-runner --rule；M-P3③④ 分片/并发环境受限后移（composer:2 无 pcntl、性能余量充足）。
- 三期 M-Q2 收口 TODO-032（2026-09-13）：路径敏感净化（整数守卫分支内清 sql 档）、闭包引用回写、静态属性跨方法槽（读者重分析）、app()/make 构造点、入口集扩展（Command/ShouldQueue/Listener）、__get/__set 验证——precision fixtures 7/7。
- 三期规划立项（2026-09-12）：`docs/php-sast-phase3-execution-plan.md`——M-Q0 二期收编 → M-Q1 SCA 联动收口（平台杠杆）→ M-Q2 精度深化 → M-Q3 规则市场 → M-Q4 规模化 50 万行 → M-Q5 AI 协同 → M-Q6 合规报告（≈80 人日）。
- 二期规划立项（2026-09-12）：`docs/php-sast-phase2-execution-plan.md`——M-P1 多态/动态调用解析（TODO-025，先行）→ M-P2 Symfony/Yii/CI 框架全集（026）→ M-P3 增量与 facts v2 分片（027）∥ M-P4 规则外置与黄金样例（028）→ M-P5 精度滚动（029）；启动条件=一期合入主干。
- V1 排期（2026-07 底启动、合计 53 人日）作废。

### 11.1 M0：技术预研（已完成）

| 任务 | 产出 | 验收 |
|---|---|---|
| 验证 `nikic/php-parser` | PoC Worker | 能解析函数、类、方法、调用表达式 |
| 验证 Java 调用 Worker | CLI 调用 Demo | Java 能读取 facts JSON |
| 选定 facts schema | `php-facts-schema-v1.json` | schema 通过样例验证 |

### 11.2 M1：PHP 基础扫描 MVP（部分完成，剩余并入 M1.5）

| 任务 | 产出 | 验收 |
|---|---|---|
| PHP 项目识别 | `PhpProjectDetector` | 能识别 PHP/Laravel/ThinkPHP |
| AST Worker | `php-analysis-worker` | 能输出 AST 和 parseErrors |
| 符号索引 | symbols facts | 类、方法、函数索引准确 |
| 基础 Sink 匹配 | P0 Pattern Rule | 能发现危险 API |
| 漏洞落库 | 复用现有漏洞表 | 前端可查看 PHP 漏洞 |

### 11.3 M1.5：Worker 接线（V2 新增，最高优先级，3 个工作日）

修复「facts 已产出但从未进入 Java 侧」的断链，本里程碑优先于一切新增分析能力：

| 任务 | 产出 | 验收 |
|---|---|---|
| 引擎调用 Worker | `PhpStaticAnalysisEngine` 接入 `PhpAnalysisWorkerClient` | 扫描日志含 facts 统计（symbols/calls/routes/parseErrors 计数） |
| facts 导入 | `PhpFactImportService` | 符号/路由/调用边进入索引，供调用图与污点阶段消费 |
| 规则 ID 落库 | 废除合成负数 ID | 全部 PHP findings 携带 `sast_rules` 真实 ID |
| 假图清除 | 正则降级不写 callGraph；禁止伪造入口链 | 无 Worker 图时留空（不写 pendingGraph）。真实 sink 单节点 `php0` 与 file-scope 一跳合法，见 §10.1 第 3 条 |

### 11.4 M2：调用图与跨方法污点，15 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| 调用边提取 | calls facts | 确定性调用召回率 >= 90% |
| Neo4j 写图 | PHP Method/CALLS | 关系图/候选收窄可用。**缺陷页主链不走 Neo4j CALLS**，走 finding `callGraph.relationship` |
| Worker HTTP 化 | capabilities/统一错误契约/analysis-runs | 对齐 GoDeepWorkerClient 调用形态 |
| 方法内污点 | flow facts | 单文件样例 P0 漏洞命中 |
| 跨方法污点 | taint coordinator | Controller -> Service -> Repository 链路命中 |
| Sanitizer 上下文 | sanitizer model | `htmlspecialchars` 不消除 SQL 风险 |

### 11.5 M3：Laravel/ThinkPHP 语义增强，15 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| Laravel 路由模型 | route facts | 能定位 route -> controller |
| Laravel DB/Blade 模型 | framework rules | Raw SQL/XSS 样例准确 |
| ThinkPHP 输入模型 | source rules | `input()`、`param()` 命中 |
| ThinkPHP DB 模型 | sink rules | `Db::query`、`whereRaw` 命中 |
| 框架测试集 | fixtures | 框架样例召回率 >= 85% |

### 11.6 M4：准确性与商业化体验，10 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| 置信度评分 | `ConfidenceScorer` | HIGH/MEDIUM/LOW 可解释 |
| 误报反馈 | suppress/baseline：`/api/php/suppressions` + `PhpFindingBaselineService`（已实现 2026-09-12） | 用户可忽略误报并保留原因，复扫/报告按基线过滤 |
| 报告增强 | source/sink/trace/fix | 漏洞详情完整展示 |
| 性能优化 | 缓存和并发 | 10 万行 PHP 项目可接受 |
| CI 验收 | GitLab/GitHub Demo | CI 可输出失败门禁 |

## 12. 测试集建设

### 12.1 目录结构

```text
AICodeaudit/backend/src/test/resources/php-fixtures/
  vanilla/
    sql-injection/
    command-injection/
    file-include/
  laravel/
    sql-raw/
    blade-xss/
    safe-query-builder/
  thinkphp/
    db-query/
    input-param/
  false-positive/
    escaped-html-not-sql/
    pdo-prepared/
    whitelist/
```

### 12.2 必须覆盖的用例

| 用例 | 预期 |
|---|---|
| `$_GET['id']` 拼接 SQL 后 `mysqli_query` | HIGH SQL 注入 |
| `$request->input('id')` 到 `DB::select` | HIGH SQL 注入 |
| `$request->input('cmd')` 到 `system` | HIGH 命令执行 |
| `htmlspecialchars($_GET['id'])` 到 SQL 拼接 | 仍报 SQL 注入 |
| `intval($_GET['id'])` 到数字 SQL | 不报 HIGH |
| PDO prepare + bind 参数 | 不报 SQL 注入 |
| Blade `{{ $name }}` | 不报 HIGH XSS |
| Blade `{!! $name !!}` | 报 XSS |
| `input('file')` 到 `include` | HIGH 文件包含 |
| `unserialize($_POST['data'])` | HIGH 反序列化 |

### 12.3 自动化验收

建议增加测试命令：

```bash
cd AICodeaudit
./mvnw -pl backend test -Dtest=Php*Test
cd php-analysis-worker
composer test
```

验收命令（V2 已固化为可执行 CI 门禁，2026-09-12）：

```bash
scripts/ci/php-sast-gate.sh          # worker 全量(docker composer:2, 含校准集) + scan-orch Php*Test(JDK8)
scripts/ci/php-sast-gate.sh --full   # 追加 scan-orch 模块全量回归
```

退出码非 0 即门禁失败。worker 侧校准集 `tests/TaintConfidenceCalibrationTest.php`
（php-taint-confidence-calibration/v1）逐 case 断言 verdict+score：
PROVEN=1.0（同函数贯通/跨 2 方法/返回值传播/动态下标保守）、SANITIZED=0.40（intval 数字上下文）、
NOT_REACHABLE=0.40（私有不可达）、安全形态 0 finding（PDO 绑定/白名单守卫），
并锁定层间一致（贯通 PROVEN 钉死 1.0、非 PROVEN 否定档封顶 0.4、跨方法链 trace source→param→sink）。

验收门槛（V2 统一口径，消除 V1 版「fixtures 0 误报」与「误报率 <= 35%」的矛盾）：

- P0 规则测试全部通过。
- fixtures 中 HIGH 漏报数为 0（自建回归集，保证不退化）。
- false-positive fixtures 不产生新增 PROVEN/HIGH 误报（回归口径，不等同于 §8.3 的统计误报率）。
- §8.3 的召回率/误报率在独立评测集上测量（规模 >= 200 个标注样例，覆盖 §6.5.1 全部语言形态与 §6.6 框架场景），测量命令进 CI；fixtures 只做回归，不作为统计指标来源。

独立评测集测量命令（2026-09-12 交付，标注规范见 `eval/php-sast/README.md`）：

```bash
scripts/ci/php-sast-eval-report.sh           # 产出 reports/latest.{json,md}：P0 召回/HIGH 误报/解析成功率
scripts/ci/php-sast-eval-report.sh --strict  # 样例 ≥200 且达标（召回≥85%/误报≤20%/解析≥95%）才退出 0
```

已接入 `php-sast-gate.sh --full`（INFO 不阻断）。**评测集已达标（2026-09-12，TODO-020 收口）**：`datasets/` 含 210 个计入口径样例（`bin/generate-datasets.php` 确定性生成——OWASP Benchmark/Juliet 式程序化带标注基准，8 类别 × vanilla/laravel/thinkphp × 贯通/安全对照/净化错档三形态，与回归 fixtures 不同源）+ 2 个链路自验 demo（不计口径）。一期指标：**P0 召回率 100% / HIGH 误报率 0% / 解析成功率 100%（--strict PASS）**。

诚实口径声明：该基准为程序化合成，类别与引擎规则集对齐——100% 表征引擎在已建模形态（框架变体/包装形态/净化错档/单文件多类碰撞等）上的泛化无缺口，不等同于真实项目召回率；真实项目验证归 TODO-021。评测过程暴露并修复了五个真实引擎缺陷（条件分支重赋值清污、ThinkPHP `param()` 缺 Source、`$_FILES['tmp_name']` 过污点、`strlen` 等标量变换透传误报、单文件多类同名方法 logicalId 碰撞），均已固化为 `tests/fixtures/vanilla/eval-gaps/` 回归。

真实靶场暴露第六批缺陷（2026-09-12，TODO-022）：对 65 文件漏洞靶场实扫发现 ssrf/xxe/fileinclude/traversal/unserialize 五目录 0 检出——①`@` 错误抑制符透传缺失（`evalExpr` 无 ErrorSuppress 分派，全部 @ 包裹 Sink 逃逸，根因）；②`curl_setopt` 选项参数位错位（检查 args[0] 字面量，真实形态 `CURLOPT_URL` 在 args[1] 常量）；③Guzzle 静态键全名死键（`staticClassName` 取短名，`guzzlehttp::client::request` 永不匹配）；④DOMDocument 实例形态 `$dom->loadXML()` 未建模；⑤`file_get_contents` 无 URL scheme 判别（新增 fgcScheme 过滤器：实参子树字面量 ∪ 来源链 trace 含 scheme 证据判 php-ssrf，否则路径读取）；⑥`isSourceExpr` 不透传 Coalesce/拼接（`$_GET['x'] ?? '默认值'` 数据起点误标 propagation）。六项均固化为 `tests/fixtures/vanilla/{error-suppress,ssrf,xxe,path-traversal}/` 回归（worker 59 用例 296 断言全绿）；靶场复扫 50 → 63 条 PROVEN 零回归。

**真实项目 HTTP 全栈联调暴露第七批缺陷（2026-09-12，TODO-023/TODO-021 实机验证）**：Laravel 13 + ThinkPHP 官方骨架经平台 uploads→PHP_SAST→HTTP worker 链路实扫，暴露并修复六处跨服务/真实形态缺陷——①**runId 契约断链**：Java client 提交平台 runId `taskId:ENGINE:revision` 含冒号，违反 worker-v2 白名单 `[A-Za-z0-9._-]`（此前容器级 E2E 用合规 runId 未覆盖），`submitRemote` 提交侧合规化 + 单测锁定；②**zip 制品契约缺口**：worker 只收目录而平台 artifactPath 为 .zip（Go worker 自带解压），新增 `ZipArtifactExtractor` 安全解压（Zip Slip 跳过 + 条目/总大小上限 + 单顶层包裹目录剥壳 + finally 清理）；③**一等公民可调用断言崩溃**：`foo(...)` 形态触发 php-parser `getArgs()` 断言致整 run FAILED，新增 `CallArgs::of()` 替换全部 12 处调用点；④**包裹目录使 vendor 排除失效**：PathScanner 根级 vendor 匹配在 `laravel-app/vendor` 下失效致 8k vendor 文件全进扫描（574 条 CANDIDATE 噪声），单段排除项改任意路径段匹配；⑤**增量清单对 PHP/Go 源码盲视**：制品清单只收 .java/.class/依赖清单，PHP 内容变化对 scope 指纹不可见 → 误判 IDENTICAL 复用旧结果（漏扫），清单纳入 `.php`/`.go`；⑥**call_graph 列溢出**：vendor 级 finding 证据 envelope 超 TEXT 64KB 报 Data truncation，实体 TEXT→MEDIUMTEXT + 启动幂等 ALTER（`VulnerabilityCallGraphColumnMigration`，沿 FindingEvidenceJsonColumnMigration 先例）。全部修复后真实项目扫描：Laravel（剥壳+vendor 排除后 30 业务文件）1.8s 引擎耗时、框架识别正确、注入漏洞 PROVEN×2 + CANDIDATE×1 落库、误报基线抑制闭环。

## 13. 性能要求

| 项目规模 | 目标耗时 |
|---|---:|
| 1 万行 PHP | <= 60 秒 |
| 10 万行 PHP | <= 8 分钟 |
| 50 万行 PHP | <= 30 分钟 |

测量条件（V2 补充，缺基线的性能目标不可验收）：4C8G 单容器、Worker 并发解析数 = CPU 核数、含 facts 导入与 Neo4j 批量写入、vendor 已排除；CLI 与 HTTP 两种传输形态分别出基线。`php-facts-v1` 尚无分片契约，10 万行以上项目先以「按文件组分段输出多个 facts 文件」过渡，schema v2 再正式化。

基线实测（2026-09-12，`scripts/ci/php-sast-perf-baseline.sh`，docker composer:2 单容器、串行解析——AST 单次解析共享后单线程已达标，并发解析留作 schema v2 分片时的进一步项；口径为 worker 全管线（检测→解析→符号→污点），不含 Java 侧 facts 导入与 Neo4j 写入，含 vendor 噪声排除与坏文件 parseErrors）：

| 规模 | 文件数 | CLI 秒 | HTTP 秒 | 目标秒 | 判定 |
|---:|---:|---:|---:|---:|---|
| 1 万行 | 51 | 0.45 | 0.50 | 60 | PASS |
| 10 万行 | 501 | 7.65 | 7.99 | 480 | PASS |

实测环境：macOS Docker Desktop（composer:2 容器，宿主 4C 上限），2026-09-12。基线过程修复一处真实缺陷：`php -S`（cli-server SAPI）默认 128M memory_limit 在 10 万行级 OOM Fatal 且 run 永滞 RUNNING——已修（`bin/php-server` 显式 `memory_limit=2048M`，env `PHP_WORKER_MEMORY_LIMIT` 可覆盖；`ServerRouter` shutdown 钩子把异常终止的 run 落为 FAILED，防轮询空转）。上表数值以当次运行 `php-sast-perf-baseline.sh` 输出为准；脚本是可复现的测量命令，不作为 CI 门禁。

优化策略：

- AST Worker 按文件并发解析。
- facts JSON 支持分片输出，避免单文件过大。
- 调用图写入批量提交。
- 规则先筛 Sink，再做污点追踪。
- 污点追踪设置最大调用深度和超时。
- Composer vendor 默认不做业务漏洞扫描，只做 SCA。

## 14. 安全与稳定性要求

1. Worker 分析源码时禁止执行被审计 PHP 代码。
2. 仅解析 AST，不 include 项目文件。
3. 解压路径必须防 Zip Slip。
4. 单文件大小、总文件数、最大递归深度需要限制。
5. Worker 超时必须可配置。
6. 规则导入需要校验 schema，避免恶意正则导致 ReDoS。
7. 漏洞证据中的源码片段需要限制长度。
8. Java 侧读取 Worker stdout/stderr 必须设大小上限（当前 `readProcessOutput` 无上限，异常输出可致 OOM），超限截断并落盘诊断。
9. `composer.json/composer.lock` 解析失败必须降级（跳过 SCA 并记录 warning），不得阻断符号索引。
10. Worker 侧 PCRE 关注 `pcre.backtrack_limit` 静默截断导致的判定失真，规则匹配超限按 INCONCLUSIVE 处理。

## 15. 前端与产品交互

### 15.1 扫描任务页

> 已完成（2026-09-12）：PHP worker 主链路填充 `AnalysisMetrics`（failedFileCount + stageMetrics：框架/PHP 文件数/解析失败/verdict 置信分档），经 `ScanPipelineResult` → 任务 `resultSummary.analysis.metrics` 透出，`AuditTasks.tsx` 任务摘要行渲染「框架 / PHP 文件 / 解析失败 / 基线抑制 / 高置信 / 中低置信」；降级路径透出框架+degraded 标记。

新增展示字段：

- 语言：PHP
- 框架：Laravel/ThinkPHP/None
- PHP 文件数
- 解析失败文件数
- 高置信漏洞数
- 中低置信漏洞数

### 15.2 漏洞详情页

PHP 漏洞必须展示：

```text
Source 位置
Sink 位置
污点传播路径（evidence trace）
调用链（缺陷细节分析：callGraph.relationship；多路径：mapperCallerGraph.chains）
Sanitizer 判断
置信度原因
修复建议
```

> 主链与空链文案（2026-09-17）：缺陷细节分析只认 `relationship`。空/`""` 的 `callGraph`，以及非空 JSON 但无 `relationship`，一律「暂无调用链数据」；不再用「调用链数据解析失败」表示空链。`entryReach` 供项目漏洞列表侧栏与 AI 邻域摘要，**不是**缺陷页主链。
>
> Sanitizer 判断已完成（2026-09-12）：worker 记录链上 Sanitizer 函数名（`finding.sanitizers`，跨方法传播保留），`UnifiedFinding.sanitizers` 随证据 JSON 落库，php-call-graph/v1 envelope 增加 `sanitizers` + `sanitizerStatus`（SANITIZED=EFFECTIVE 生效名单；其余 verdict=INSUFFICIENT 未覆盖名单），漏洞列表行展开渲染「Sanitizer 判断」标签面板。

### 15.3 规则管理页

新增筛选：

- 语言：PHP
- 框架：Laravel、ThinkPHP
- 规则类型：Pattern、Taint、Framework、Config
- 是否需要污点验证

### 15.4 AI 审计与 by-file 适配（V2 新增）

- ~~PHP 注册多语言 AI 审计语言槽位~~（已完成 2026-09-11：`SIGNATURE_SPEC_PHP` 签名规范、`lang-php-rules.yml` v1.1.0 框架语义增强、`PhpMethodHintResolver` 补码解析 SPI，注册序 Go→PHP→Java；原文见《多语言 Dify 审计 DSL 设计》§6.4，该文档已随 Dify 拆除删除）。
- ~~by-file 查看接 `language-analysis-inspect` SPI（现仅 go/java），`.php` 文件可按文件回看符号与发现~~（已完成 2026-09-12：`LanguageInspectService` php 分支开放 `callGraph` tab（by-file 图读）；`Neo4jController` by-file 查询语言参数化（go/php 共用，含 basename 回退与 hasGraph 探测）；前端 `CodeAuditPage` 识别 `.php`（预览/图标/语言判定/兜底 tabs）——AST/跳转定义等 Worker 交互 tab 仍按能力位关闭）。

### 15.5 前端 PHP 管理接入状态（2026-09-12 补充）

| 项 | 状态 | 说明 |
|---|---|---|
| 通用证据链/verdict 展示 | ✅ 自动覆盖 | 五档 verdict 徽章（`verdictDisplay`）、污点路径（`taintPathStatus`）。缺陷页主链：`relationship`；多路径列表：`extractCallGraphPaths` 只认 `mapperCallerGraph.chains`。`entryReach` 仅侧栏/邻域，禁止第三套 pathVariants |
| 规则管理页 PHP（§15.3） | ✅ 已完成 | `SastRules.tsx` 新增「PHP 规则」tab：列表（规则名/类型/级别/Sink 摘要/描述/启停）、轻量维护弹窗（级别/描述）、删除；引擎侧规则治理真实生效（停用过滤+级别覆盖，见 §10.1/§9.1） |
| by-file `.php`（§15.4） | ✅ 已完成 | 见 §15.4 第二条 |
| 项目配置页/批量扫描 PHP 入口 | ✅ 已完成（2026-09-12） | `analysisEngine.ts` 补 `LANGUAGE_PHP`/`ENGINE_PHP_SAST` 与语言-引擎矩阵（对齐后端 `AnalysisEngineLanguageSupport`：PHP 仅 PHP 内置引擎+AI 技能引擎，无 CodeQL）；`ProjectConfig.tsx` 语言下拉新增「PHP」；`SystemManagement.tsx` 批量扫描模板语言项+引擎分支同步——PHP 项目自此可在 UI 建档并触发 PHP_SAST 扫描 |
| 扫描任务页 PHP 统计字段（§15.1） | ✅ 已完成（2026-09-12） | 引擎填 metrics/stageMetrics → 任务摘要行渲染框架/文件数/解析失败/置信分档（见 §15.1 补记） |
| Sanitizer 判断专属面板（§15.2） | ✅ 已完成（2026-09-12） | worker 名单（sanitizers 字段）→ UnifiedFinding → envelope `sanitizers`/`sanitizerStatus` → 漏洞行展开面板（EFFECTIVE/INSUFFICIENT 双态，见 §15.2 补记） |

## 16. 验收标准

### 16.1 功能验收

- 能上传 PHP ZIP 包并完成扫描：平台传**原始 zip 路径**；出厂 CLI Worker 接受 zip/phar/dir，仅在 Worker 内解压并在 run 结束删除；缺失路径失败；解压/Worker 失败走 §10.1 正则且无调用链。
- 能识别 Laravel 和 ThinkPHP。
- 能输出 PHP 调用图。
- 能发现 P0 漏洞类型。
- 能展示 Source -> Sink 证据链。
- 能进入 AI 缺陷审计流程。

### 16.2 准确性验收

| 指标 | 一期目标 |
|---|---:|
| P0 规则召回率 | >= 85% |
| HIGH 误报率 | <= 20% |
| Source/Sink 定位准确率 | >= 90% |
| 框架入口识别准确率 | >= 85% |
| 解析成功率 | >= 95% |

测量口径（V2）：在 >= 200 个标注样例的独立评测集上执行（见 §12.3），测量命令与数据集随仓库入库，CI 门禁输出指标报告；禁止用自建 fixtures 充当统计口径。

### 16.3 工程验收

- PHP Worker 有单元测试。
- Java 集成测试覆盖 PHP pipeline。
- 规则 schema 有校验。
- 失败任务有明确错误信息。
- 日志中包含 taskId、projectId、framework、parseErrorCount。

## 17. 风险与应对

| 风险 | 影响 | 应对 |
|---|---|---|
| PHP 动态特性导致调用图不准 | 漏报/误报 | 动态调用降级置信度，引入启发式和 AI 复核 |
| 框架封装多样 | 漏报 | 优先覆盖 Laravel/ThinkPHP 高频 API，持续扩展规则 |
| Worker 与 Java 集成复杂 | 稳定性风险 | CLI facts 文件解耦；出厂走 CLI，HTTP 为 overlay；失败可诊断 |
| 规则误报高 | 用户不信任 | 强制 HIGH 必须有污点路径和上下文判断 |
| 大项目性能差 | 扫描超时 | Sink 预筛、并发解析、调用深度限制、vendor 排除 |
| 正则兜底长期滞留为主方案 | 精度天花板，违反本方案红线 | M1.5 接线后设过渡截止时间，正则仅降级兜底且禁止 HIGH（§10.1） |
| 契约漂移（facts/规则/verdict 与 Java/Go 不一致） | 前端与 AI 复用成本翻倍 | 五档 verdict、finding_evidence、sast_rules schema v2 三契约变更走评审（§1.1） |

## 18. 推荐实施顺序

1. 开工前置：通读 §1.3 与 **§1.4**；确认 §1.3.3 逻辑签名四处一致；确认出厂 `enabled=true` 且 **`http-enabled=false`（CLI 主路径）**；Java 不解包。worker `composer install`。调用链/zip 契约以 `php-sast-contextual-call-chain-design.md` 为准。
2. ~~先建设 `php-analysis-worker`，跑通 AST 和符号提取。~~（已完成）
3. ~~M1.5 接线：Worker facts 进入 Java 引擎，废除合成规则 ID 与假调用图——当前最优先。~~（已完成 2026-09-12）
4. ~~规则入库映射 `sast_rules` schema v2，正则检测器降级为兜底（§10.1 红线生效）。~~（已完成 2026-09-12）
5. ~~构建调用图与跨方法污点~~（已完成 2026-09-12：Neo4j 关系索引 + Worker 内值流证明 + 五档 verdict + Worker HTTP 化 + 返回值传播 + 路径敏感 NOT_REACHABLE）。
6. ~~补 Laravel/ThinkPHP 语义，优先 SQL 注入和命令执行~~（已完成 2026-09-12：输入/Raw SQL 语义进 TaintRules（fixture 验证）；路由可达性经 `routeEntryIds` 接入入口集）。
7. ~~做置信度校准、误报反馈、报告体验和 CI 门禁（M4）~~（已完成 2026-09-12：校准集 + suppress/baseline + §15 前端 + php-sast-gate.sh；性能优化与基线见 §13 基线表）。

## 19. 一期完成定义

当以下条件全部满足时，一期视为完成：

1. ~~真实 Laravel 项目和 ThinkPHP 项目可完整扫描。~~（✅ 2026-09-12 TODO-021：Laravel 13 + ThinkPHP 官方骨架经平台全栈扫描成功。当时验证走 HTTP overlay；**出厂默认仍是 CLI**，zip 制品须走 Worker 解压管线，见 §1.4 / 任务 #229）
2. ~~P0 漏洞类型具备 Source 到 Sink 证据链。~~（✅ 评测集+真实项目注入验证均含完整 trace）
3. ~~高置信漏洞可解释、可复现、可修复。~~（✅ trace/fix/sanitizers 全链展示，§15.2）
4. ~~fixtures 自动化测试通过。~~（✅ worker 69 用例 348 断言全绿）
5. ~~HIGH 误报率不超过 20%（独立评测集口径，见 §12.3/§16.2）。~~（✅ 0.0%，--strict PASS）
6. ~~漏洞结果进入现有漏洞管理、AI 审计和报告导出流程。~~（✅ 漏洞落库+verdict 徽章+AI 语言槽位；报告导出走平台通用导出）
7. ~~三契约对齐验收（V2）~~（✅ verdict 五档（含 CANDIDATE 0.45）与 `finding_evidence` 零适配消费；规则走 `sast_rules` 真实 ID；无合成负数 ID 与假调用图残留（§10.1 门禁全绿））

**一期于 2026-09-12 达成完成定义（TODO-023 收口）**。二期引擎项（多态/五框架/增量/分片/规则外置/精度）已于 TODO-025～030/032 收口——详见 §4.2 状态表。
三期 Neo4j M-G1～M-G5 已完成代码与模块测试收口；后续真缺口为运营面（M-Q1/Q3～Q6）、
真实 Neo4j 等价性与性能基线，以及真实项目截图和更深的 finding 交互增强。
