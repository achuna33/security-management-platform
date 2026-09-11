# PHP 商业级代码审计引擎可执行建设方案

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP 商业级代码审计引擎可执行建设方案 |
| 适用系统 | AICodeaudit 内置 SAST、调用图、污点追踪、规则管理、AI 缺陷审计 |
| 设计版本 | V2（V1 发布于 2026-07-27；本次修订按代码库现状与 SOTA 上位设计全面校准） |
| 编写日期 | 2026-07-27 |
| 修订日期 | 2026-09-11 |
| 关联文档 | `docs/php-sast-sota-neo4j-design.md`（上位设计：分层铁律与污点引擎架构）<br>`docs/php-facts-schema-v1.json`（现有 facts 契约）<br>`docs/go-deep-taint-tracking-v2-design.md`（五档 verdict 与置信度契约）<br>`docs/language-analysis-inspect-spi-design.md`（by-file 多语言 SPI） |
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

### 1.2 现状差距（2026-09-11 基线）

| 能力 | 现状 | 差距 |
|---|---|---|
| 项目识别 | `backend-scan-orch` `audit/php/PhpProjectDetector` 已实现 | 无 |
| AST Worker | `php-analysis-worker` 已产出 `php-facts-v1`（symbols/routes/calls/parseErrors） | `flows` 尚无契约；SymbolIndexer 跨文件合并、FlowFactExtractor、Laravel/ThinkPhp 模型待建 |
| Worker 接线 | `PhpAnalysisWorkerClient` 已存在但**无任何调用方** | facts 从未进入 Java 侧；PhpFactImportService 等导入链路全部缺失（M1.5 解决） |
| 扫描主链路 | `PhpStaticAnalysisEngine` 走 `ArtifactSimpleDetectorScanService` + `PhpTaintPatternDetector` 逐行正则 | 违反 §4.3「正则不作主方案」；正则命中无条件 `hit=true` 且直接报 high，违反 §6.5 验收；capabilities 声明 `incremental=true` 与 §4.2 增量二期口径不一致 |
| 规则落库 | findings 使用合成负数规则 ID（-2101~-2199） | 绕过 `sast_rules`，规则管理页启停/调级对 PHP 无效，违反 §7 |
| 调用图 | capabilities `callGraph=false`；callGraph 字段为合成单节点假图 | 未写 Neo4j；假图误导前端调用链展示 |
| AI 审计 / by-file | 语言槽位已注册（2026-09-11：`SIGNATURE_SPEC_PHP` + `lang-php-rules.yml` v1.1.0 + `PhpMethodHintResolver`，注册序 Go→PHP→Java）；by-file SPI 现仅 go/java | by-file `language=php` / `.php` 适配仍待接（§15.4） |

### 1.3 开发前系统契合须知（V2 新增，动手前必读）

本节是 2026-09-11 代码基线核验过的系统现实。开工前逐条确认，避免踩拆分、契约与环境的坑。

#### 1.3.1 模块归属与拆分现状

- **代码放哪**：分析引擎、扫描管线、Worker client、facts 导入全部放 `backend-scan-orch`；AI 审计编排仍在 `backend` 模块（经 Maven 依赖 `code-audit-backend-scan-orch` 引用共享类如 `LanguageCodes`、`CallChainFrame`）。新增类前先确认目标模块。
- backend 与 backend-scan-orch 双轨并存（M1 物理拆分进行中）：`backend/src/main/java/.../audit/php/` 是搬迁遗留空目录，禁止在其中新增；scan-orch 下存在一处畸形包路径 `com/codeaudit/code_audit_backend/com/codeaudit/...`（FindingBackfillRunner），属错误搬移产物，严禁复制该模式。
- 跨模块改动顺序：先 `backend-common` → `backend-scan-orch`（`mvn install`）→ `backend`；只跑 backend 单测可用本地 `.m2` 既有构件。

#### 1.3.2 引擎 SPI 与扫描管线契约

- 引擎实现 `StaticAnalysisEngine` 六方法（`capabilities/submit/query/collect/cancel/engineCode[s]`）；语言→引擎映射在 `AnalysisEngineLanguageSupport`（PHP 已映射 `PHP_SAST`），无需重复注册。
- 生命周期：`analysisRunService` 的 start/complete/fail 必须配对；当前 `submit` 同步执行、结果存 `ConcurrentHashMap`（单实例内存态），水平扩副本前需改造为可查询存储。
- 进度上报经 `ScanExecutionContext.getProgressReporter` + `ScanStage.SAST_SCAN`；capabilities 声明必须如实（`callGraph=false` 期间前端不得按有图展示）。
- 扫描入口是 `ScanPipelineWorker`（方案 V1 提及的 `AuditTaskProcessor` 已不存在）；增量扫描计划经 `request.getIncrementalScanPlan()` 已在管线传递。
- `requiresSastPermit(true)` 参与扫描许可闸门，与 Go/Java 引擎口径一致。

#### 1.3.3 逻辑签名「四处一致」约定（最重要）

逻辑签名格式 `php:相对路径#方法或函数名#行号` 同时出现在四处，开发前定稿、开发中禁止漂移，改动必须四处联动并同步测试：

1. Worker facts 的 calls/symbols（`php-facts-schema-v1.json`）；
2. Neo4j `:Method.logicalId`（§6.4）；
3. finding 的 callGraph 证据字段（§9.2）；
4. AI 审计槽位：`PhpMethodHintResolver` 与 `SIGNATURE_SPEC_PHP`（2026-09-11 已按此格式实现，`PhpMethodHintResolverTest` 16 例锁定该契约）。

#### 1.3.4 Worker 集成参照与配置

- **参照物**：`GoDeepWorkerClient`（HTTP + capabilities 协商 + 统一错误契约 + analysis-runs 轮询 + ast-dump 独立超时）与 `GoDeepCallGraphPersistenceService`。Go 引擎在 worker 不可用时有降级先例（finding 标注 `missing=call_graph,taint_propagation,sanitizer_semantics`），§10.1 的正则降级红线建议复用该标注模式。
- 现有 `PhpAnalysisWorkerClient` 为 CLI 进程模式；配置前缀 `analysis.php.worker.*`：`enabled`（**默认 false**）、`command`（php）、`scriptPath`、`framework`（auto）、`timeoutSeconds`（300）。M1.5 联调前必须显式开启，否则 `localAvailable()` 恒为 false、worker 静默不参与。
- `php-analysis-worker` 首次使用需 `composer install`；测试 `composer test`（已有 laravel-demo fixture）。
- 部署：scan-orch 容器**不含 PHP 运行时**。CLI 形态必须独立 worker 镜像；HTTP 形态对齐 Go worker 容器（§9.3）。

#### 1.3.5 规则与落库契约

- `sast_rules` schema v2 列已存在（§9.1）；多跳规则引擎 `SastRuleNeo4jEngine` 现只服务 java/go，PHP 在 M2 接入时二选一：图候选 + Worker 验证（推荐）或纯 Worker 发现后反写证据。
- findings 落库走 `VulnerabilityService.addVulnerabilityReturnId`；证据进 `finding_evidence`（`scoreBreakdown.totalChains/sinkConfirmedChains` 已有前端消费）；verdict 必须用 `FindingVerdict` 五档枚举，禁止自造字符串。
- 既有 DTO 约定：`methodName` 为空时填 `php-file-scope`；`sourceLink` 形如 `entry://制品名!相对路径#行号`。

#### 1.3.6 AI 审计集成现状（2026-09-11）

- 语言槽位已就绪（`SIGNATURE_SPEC_PHP` + `lang-php-rules.yml` v1.1.0 + `PhpMethodHintResolver`，注册序 Go→PHP→Java）。灰度生效需配三处：`ai.audit.language-spec-in-inputs=true` + 项目白名单 `ai.audit.language-slot-project-ids` + 语言覆盖 `ai.audit.language-overrides`（格式 `projectId:lang`，如 `34:php`）。
- by-file SPI（`language-analysis-inspect`）现仅 go/java，`.php` 适配排期在 M2+。

#### 1.3.7 构建与测试环境

- **Java 8**（backend `java.version=8`），禁用 Java 8 以上语法；仓库无 mvnw，用系统 Maven；本机默认 JDK 25 编不过本项目，跑测试用 `JAVA_HOME=$(/usr/libexec/java_home -v 1.8)`。
- 引擎侧新增测试放 `backend-scan-orch` 模块（`PhpProjectDetectorTest` 仍在 backend 旧位属搬迁遗留，勿仿效新增位置）。
- Java 侧 fixtures 按 §12.1 建 `backend/src/test/resources/php-fixtures/`（当前不存在）；Worker 侧测试在其 `tests/`。

#### 1.3.8 协作约定

- 任务台账：仓库根 `TODO.md`；提交格式 `feat(TODO-xxx)` / `docs(TODO-xxx)`，完成后回填台账（参照 d9427b3）。
- 文档优先级：上位设计 `php-sast-sota-neo4j-design.md` > 本方案；verdict/置信度契约以 `go-deep-taint-tracking-v2-design.md` 为准。
- 当前分支 `feature/microservice-m0` 上有大量未提交的拆分改动：PHP 开发提交应与拆分提交分离，避免混包评审。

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
| 框架理解 | Laravel、Symfony、ThinkPHP 等 | 一期重点 Laravel、ThinkPHP；二期扩展 Symfony、Yii |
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

### 4.2 二期增强

- Symfony、Yii、CodeIgniter 语义。
- 多态和接口实现更精确解析。
- 动态调用、反射、服务容器的启发式解析。
- 路径敏感分析、白名单条件识别。
- 增量扫描适配 PHP manifest。
- 规则市场和规则测试集。

### 4.3 非目标

- 不在一期实现完整 PHP 运行时模拟。
- 不在一期实现完整指针分析和对象堆建模。
- 不将 AI 判定作为静态分析准确性的唯一依据。
- 不依赖正则作为主扫描方案。

## 5. 总体架构

```mermaid
flowchart TD
    A["扫描任务创建"] --> B["识别语言: PHP"]
    B --> C["解压源码包并构建文件清单"]
    C --> D["Composer/框架识别"]
    D --> E["PHP AST 解析"]
    E --> F["符号表与类型索引"]
    F --> G["入口识别: 路由/控制器/CLI"]
    G --> H["调用图构建"]
    H --> I["规则加载: Source/Sink/Sanitizer"]
    I --> J["候选 Sink 匹配"]
    J --> K["污点追踪验证"]
    K --> L["置信度评分与误报过滤"]
    L --> M["漏洞落库与调用链保存"]
    M --> N["AI 缺陷审计和报告展示"]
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

- 上传源码包路径。
- 解压后的文件清单。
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

目录现状（已建成与待建分列）：

```text
AICodeaudit/php-analysis-worker/
  composer.json                        # 已有
  bin/php-analyze                      # 已有
  src/CliApplication.php               # 已有：CLI 入口
  src/Ast/AstFactExtractor.php         # 已有：AST + symbols + calls + include 提取
  src/Framework/ProjectDetector.php    # 已有：框架识别（laravel/thinkphp/symfony/yii）
  src/Scan/PathScanner.php             # 已有
  src/Schema/FactsDocument.php         # 已有
  src/Symbol/SymbolIndexer.php         # 待建：Composer PSR-4 解析 + 跨文件符号合并 + trait 方法映射
  src/Flow/FlowFactExtractor.php       # 待建：方法内数据流 facts（schema 需扩 flows 段）
  src/Framework/LaravelModel.php       # 待建
  src/Framework/ThinkPhpModel.php      # 待建
  tests/                               # 已有 CliApplicationTest + laravel-demo fixture
```

**断链警示**：`PhpAnalysisWorkerClient` 已存在但当前无任何调用方，facts 从未导入 Java 侧。接线（M1.5）优先级高于一切新增分析能力。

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

真实项目召回率由以下形态决定，逐项标注一期策略；未列出形态默认 IGNORE 并记录 parseHint，不得静默当作安全：

| 语言形态 | 示例 | 一期策略 |
|---|---|---|
| 字符串插值 | `"id={$id}"`、`"a$b"` | 支持：插值表达式按拼接传播 |
| 数组元素 | `$_GET['a']['b']` | 一期数组粗粒度（任一元素污点污染整个数组），二期下标敏感 |
| 可变变量 | `$$name` | 降级：标记 dynamic，不入 HIGH/PROVEN |
| `extract()/compact()` | `extract($_GET)` | `extract(超全局)` 视为当前作用域全量污染；`compact` 按变量污点反向取值 |
| `global $x` | 函数内引用全局 | 支持：按文件级符号表近似 |
| 闭包 `use` 捕获 | `function () use ($tainted)` | 支持：捕获即传播 |
| list 解构 | `[$a, $b] = $arr;` | 支持：整体污点传播到每个绑定变量 |
| 静态属性 | `self::$cache` | 一期忽略，记录 parseHint |
| 引用传参 | `function f(&$x)` | 支持：形参污点回写调用点实参 |
| `sprintf/vsprintf` | `sprintf('%d', $t)` | 仍按污点传播（格式符不是 sanitizer） |
| 魔术方法 | `__get/__call/__invoke` | 二期（Artemis 隐式调用路线）；一期标记 dynamic |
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
| P2 | php-weak-crypto | 弱加密 | Pattern 即可 |
| P2 | php-hardcoded-secret | 硬编码密钥 | Pattern + 熵检测 |
| P2 | php-debug-enabled | Debug 配置 | Config Rule |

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

置信度数值遵循 `go-deep-taint-tracking-v2-design.md` 层间一致规则：贯通且源可信钉死 1.0；sink 命中但非 PROVEN 封顶 0.9；全部链否定封顶 0.4。禁止「CANDIDATE·100%」「NOT_REACHABLE·90%」这类档位与分数矛盾。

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

### 9.2 漏洞证据字段建议

建议在漏洞详情或扩展表中保存：

```json
{
  "language": "PHP",
  "framework": "LARAVEL",
  "confidence": "HIGH",
  "source": {
    "file": "app/Http/Controllers/UserController.php",
    "line": 18,
    "code": "$request->input('id')"
  },
  "sink": {
    "file": "app/Repositories/UserRepository.php",
    "line": 42,
    "code": "DB::select(\"select * from users where id = $id\")"
  },
  "trace": [
    {
      "file": "app/Http/Controllers/UserController.php",
      "line": 18,
      "expr": "$id = $request->input('id')"
    },
    {
      "file": "app/Services/UserService.php",
      "line": 27,
      "expr": "$repo->find($id)"
    }
  ],
  "sanitizersRejected": [
    {
      "name": "htmlspecialchars",
      "reason": "not valid for sql context"
    }
  ]
}
```

落库映射（V2）：以上字段不新建表，复用 `finding_evidence` 体系——`trace` 对应 `chains`，`scoreBreakdown.totalChains/sinkConfirmedChains` 已有消费方（前端 `enrichTaintPathStats` 徽章体系），`verdict/confidence` 走统一 finding 契约；`sanitizersRejected` 作为 evidence kind 扩展写入。

### 9.3 Worker 接口（V2：传输形态对齐 Go 引擎）

现状：CLI 文件接口已可用（V1 版示例中的 `--rules` 参数尚未实现，规则匹配先在 Java 侧完成），输出契约 `php-facts-v1` 顶层为 `schemaVersion/project/symbols/routes/calls/parseErrors`——**无 `flows` 段**，待 FlowFactExtractor 落地时以 schema v2 扩展：

```bash
php bin/php-analyze \
  --project /tmp/task-1001/source \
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

目标形态（自 M2 起）：对齐 `GoDeepWorkerClient` 的 HTTP worker 契约——capabilities 能力协商、统一错误契约、analysis-runs 提交与轮询、ast-dump 轻量端点。CLI 模式仅作本地开发兜底；生产部署若保留 CLI，必须以独立 worker 镜像提供 PHP 运行时（scan-orch 容器不内置 PHP），并在 §13 基线中单独测量。

Java 侧模块（归属 backend-scan-orch，命名对齐 Go 引擎既有服务）：

```text
PhpAnalysisWorkerClient         # 已存在，待接线（M1.5）
PhpFactImportService            # 待建（M1.5）
PhpCallGraphPersistenceService  # 待建（M2，对齐 GoDeepCallGraphPersistenceService）
PhpTaintTrackingCoordinator     # 待建（M2，具体职责随上位设计可下沉 Worker）
PhpSastRuleEngine               # 待建（M2，走 sast_rules schema v2）
```

## 10. 扫描执行流程

```text
1. ScanPipelineWorker 接收扫描任务（微服务拆分后由 backend-scan-orch 承载）。
2. LanguageDetector 判断是否为 PHP。
3. PHP 项目进入 PhpAuditPipeline。
4. 解压源码并构建文件清单。
5. PhpAnalysisWorkerClient 调用 Worker 生成 facts。
6. PhpFactImportService 导入符号、路由、调用边。
7. PhpCallGraphBuildService 写入 Neo4j。
8. PhpSastRuleEngine 加载 PHP 规则并匹配候选 Sink。
9. PhpTaintTrackingCoordinator 对候选链做污点验证。
10. ConfidenceScorer 输出置信度。
11. Findings 写入现有漏洞表。
12. 命中结果进入 AI 缺陷审计待审集合。
```

失败策略：

- Worker 单文件解析失败：记录 parse error，继续扫描。
- Worker 进程失败：任务失败并保存 stderr。
- Neo4j 写入失败：不生成 PHP 漏洞，任务标记失败。
- 污点分析超时：候选漏洞降级为 LOW/MEDIUM，不报 HIGH。

### 10.1 落地红线门禁（V2 新增，CI 可验证）

以下红线违反即构建/验收失败，用于防止当前实现中的问题再次回归：

1. 正则检测器（`PhpTaintPatternDetector` 等）只允许作为 Worker 不可用时的降级兜底；降级产物禁止 `hit=true`、禁止 HIGH severity，且 finding 需标注 `degraded=regex`。
2. 全部 PHP findings 必须携带 `sast_rules` 真实规则 ID；出现合成负数 ID（-2101~-2199）即门禁失败。
3. HIGH/PROVEN 必须有 Source→Sink 值流证据链；无图时 callGraph 字段留空并标注 pendingGraph，禁止合成单节点假图。

## 11. 里程碑与任务拆解

### 11.0 进度基线（2026-09-11，V2 重排）

- M0 已完成：worker PoC、`php-facts-schema-v1`、Java 侧 CLI client（未接线）。
- M1 约完成一半：项目识别、AST/符号 facts、正则兜底、findings 落库已有；schema v2 规则入库映射未做。
- 自 M1.5 起为本版重排；V1 排期（2026-07 底启动、合计 53 人日）作废。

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
| 假图清除 | callGraph 字段停用合成单节点图 | 无 Neo4j 图时留空并标注 pendingGraph |

### 11.4 M2：调用图与跨方法污点，15 个工作日

| 任务 | 产出 | 验收 |
|---|---|---|
| 调用边提取 | calls facts | 确定性调用召回率 >= 90% |
| Neo4j 写图 | PHP Method/CALLS | 前端可展示调用链 |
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
| 误报反馈 | suppress/baseline | 用户可忽略误报并保留原因 |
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

验收门槛（V2 统一口径，消除 V1 版「fixtures 0 误报」与「误报率 <= 35%」的矛盾）：

- P0 规则测试全部通过。
- fixtures 中 HIGH 漏报数为 0（自建回归集，保证不退化）。
- false-positive fixtures 不产生新增 PROVEN/HIGH 误报（回归口径，不等同于 §8.3 的统计误报率）。
- §8.3 的召回率/误报率在独立评测集上测量（规模 >= 200 个标注样例，覆盖 §6.5.1 全部语言形态与 §6.6 框架场景），测量命令进 CI；fixtures 只做回归，不作为统计指标来源。

## 13. 性能要求

| 项目规模 | 目标耗时 |
|---|---:|
| 1 万行 PHP | <= 60 秒 |
| 10 万行 PHP | <= 8 分钟 |
| 50 万行 PHP | <= 30 分钟 |

测量条件（V2 补充，缺基线的性能目标不可验收）：4C8G 单容器、Worker 并发解析数 = CPU 核数、含 facts 导入与 Neo4j 批量写入、vendor 已排除；CLI 与 HTTP 两种传输形态分别出基线。`php-facts-v1` 尚无分片契约，10 万行以上项目先以「按文件组分段输出多个 facts 文件」过渡，schema v2 再正式化。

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
污点传播路径
调用链
Sanitizer 判断
置信度原因
修复建议
```

### 15.3 规则管理页

新增筛选：

- 语言：PHP
- 框架：Laravel、ThinkPHP
- 规则类型：Pattern、Taint、Framework、Config
- 是否需要污点验证

### 15.4 AI 审计与 by-file 适配（V2 新增）

- ~~PHP 注册多语言 AI 审计语言槽位~~（已完成 2026-09-11：`SIGNATURE_SPEC_PHP` 签名规范、`lang-php-rules.yml` v1.1.0 框架语义增强、`PhpMethodHintResolver` 补码解析 SPI，注册序 Go→PHP→Java，见 `multi-language-dify-audit-dsl-design.md` §6.4）。
- by-file 查看接 `language-analysis-inspect` SPI（现仅 go/java），`.php` 文件可按文件回看符号与发现。

## 16. 验收标准

### 16.1 功能验收

- 能上传 PHP ZIP 包并完成扫描。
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
| Worker 与 Java 集成复杂 | 稳定性风险 | CLI facts 文件解耦，失败可诊断 |
| 规则误报高 | 用户不信任 | 强制 HIGH 必须有污点路径和上下文判断 |
| 大项目性能差 | 扫描超时 | Sink 预筛、并发解析、调用深度限制、vendor 排除 |
| 正则兜底长期滞留为主方案 | 精度天花板，违反本方案红线 | M1.5 接线后设过渡截止时间，正则仅降级兜底且禁止 HIGH（§10.1） |
| 契约漂移（facts/规则/verdict 与 Java/Go 不一致） | 前端与 AI 复用成本翻倍 | 五档 verdict、finding_evidence、sast_rules schema v2 三契约变更走评审（§1.1） |

## 18. 推荐实施顺序

1. 开工前置：通读 §1.3 系统契合须知；确认 §1.3.3 逻辑签名四处一致约定；本地开启 `analysis.php.worker.enabled=true` 并完成 `composer install`。
2. ~~先建设 `php-analysis-worker`，跑通 AST 和符号提取。~~（已完成）
3. M1.5 接线：Worker facts 进入 Java 引擎，废除合成规则 ID 与假调用图——当前最优先。
4. 规则入库映射 `sast_rules` schema v2，正则检测器降级为兜底（§10.1 红线生效）。
5. 构建调用图（Neo4j 只存关系索引）和跨方法污点（Worker 内值流证明，五档 verdict）。
6. 补 Laravel/ThinkPHP 语义，优先 SQL 注入和命令执行。
7. 做置信度校准、误报反馈、报告体验和 CI 门禁。

## 19. 一期完成定义

当以下条件全部满足时，一期视为完成：

1. 真实 Laravel 项目和 ThinkPHP 项目可完整扫描。
2. P0 漏洞类型具备 Source 到 Sink 证据链。
3. 高置信漏洞可解释、可复现、可修复。
4. fixtures 自动化测试通过。
5. HIGH 误报率不超过 20%（独立评测集口径，见 §12.3/§16.2）。
6. 漏洞结果进入现有漏洞管理、AI 审计和报告导出流程。
7. 三契约对齐验收（V2）：verdict 五档与 `finding_evidence` 零适配消费；规则走 `sast_rules` 真实 ID；无合成负数 ID 与假调用图残留（§10.1 门禁全绿）。
