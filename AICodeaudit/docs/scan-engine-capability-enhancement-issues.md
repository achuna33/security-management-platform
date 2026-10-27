# 扫描引擎专项能力增强：问题台账

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时记录留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | 扫描引擎专项能力增强：问题台账 |
| 适用系统 | AICodeaudit 内置/外置扫描引擎（INTERNAL_FAST、JAVA_DEEP、GO_DEEP、PHP_SAST、NODE_SAST、CSHARP_SAST、CODEQL）、代码审计 Inspect、scan-orch 编排 |
| 编写日期 | 2026-09-20 |
| 对照基线 | 工作区代码（含未提交 inspect 改动）+ 根目录 `TODO.md` 2026-09-19 核实摘要 |
| 状态 | 现状快照；**可执行任务入口以根目录 `TODO.md` 为准** |
| 台账编号 | TODO-030（专项增强；本文件是问题与切片依据，不是完成证明） |

**一句话**：各语言已经能路由、能出 finding；专项增强要先钉死「引擎到底会什么」，再加深污点/框架/基准。当前最大缺口是 **能力声明与 UI 检视不一致**、**Java 默认引擎仍无完整数据流**、**多语言 worker 出厂不走 HTTP 主路径**。

---

## 2. 使用规则

1. 本文件登记**对照代码仍成立**的问题；过期设计文档中的「无引擎码 / 无 bean」类判断不得直接当缺口（C# / Node 引擎码已存在）。
2. 认领与状态只改根目录 `TODO.md`。关闭一条问题时：在本文件对应行改为「已关闭」并指向 TODO 编号；同一次提交回写 `TODO.md`。
3. 不要把 Java S1–S7（TODO-020～026）已交付子集重新立项；只跟踪其**开放残留**。
4. 不要与 TODO-029（系统日志迁移）混在同一提交里改业务代码。
5. 完成定义：失败前可复现样例 + 修复后自动化测试 + 能力位/UI 与实现一致 + 降级对用户可见。禁止「代码已合并」当作完成。

---

## 3. 总体判断

| 层面 | 状态 | 说明 |
|---|---|---|
| Java 默认引擎 P0 可信度（规则隔离、完整性、Finding 判定、v1 基线） | ✅ 已交付 | TODO-020～026 子集；见 `default-engine-hardening-todo.md` P0 |
| Java 默认引擎 P1 语义（points-to、完整 CFG 支配、断点续扫、框架扩包） | ⚠️ 部分 | 全参回退不得 PROVEN、截断可见、生命周期有界缓存已做；其余开放 |
| JAVA_DEEP / GO_DEEP | ⚠️ 可跑、能力诚实度不齐 | Deep 无 SSA/points-to；Go 自标 `AST_HEURISTIC` |
| PHP_SAST | ⚠️ 内核近可用 | 缺 Neo4j 生产认证与出厂 HTTP |
| NODE_SAST / CSHARP_SAST | ⚠️ 已接入编排 | 分析深度与 Inspect 未对齐；C# 双污点引擎并行 |
| 代码审计 Inspect SPI | ❌ 契约未落地 | 设计文档空文件；前端只消费 Go/PHP 的 Server 能力 |
| CodeQL 运维 | ❌ 未按 development-goals 收口 | 清理/队列/并发闸门仍开放 |
| 语言 worker 出厂形态 | ⚠️ fail-soft | php/node/csharp/java-deep HTTP 默认关闭 |

推荐主路径（本专项）：

```text
先对齐 Inspect 契约与能力位（用户可见、可测）
  → 再切一条分析正确性切片（Java 污点 / 单语言加深）
  → 最后才做基准扩包与生产认证压测
```

---

## 4. 范围与非范围

**范围内**

- 各 `StaticAnalysisEngine.capabilities()` 与真实分析级别是否一致。
- 代码审计页 Tab（结构树 / 语法树 / 属性图 / 调用链路 / 跳转定义）的语言对齐与降级语义。
- Java 默认引擎开放残留：污点语义、非 Web Source、框架模型扩包、截断后续扫。
- PHP / Go / Node / C# / CodeQL 内核与编排上**仍会误导用户或造成假阳/假阴**的缺口。

**范围外（不在本专项重复建设）**

- 审计 UX 术语整改、系统日志迁移（TODO-029）。
- SCA 多语言组件识别（见 `component-multi-language-capability-report.md`）。
- Dify / RAG / 缺陷审计目录树。
- Security Agent JWT nbf 等已关闭项（TODO-027/028）；其残留（nonce、更多 JWT 库）另立编号。

---

## 5. 问题总表

| 编号 | 优先级 | 类别 | 问题 | 建议切片 | 状态 |
|---|---|---|---|---|---|
| E-01 | P0 | 契约 | Inspect SPI 设计文档为空 | S1 | 已关闭 TODO-030 |
| E-02 | P0 | UI | 前端只把 Go/PHP 的 `supportedTabs` 当真 | S1 | 已关闭 TODO-030 |
| E-03 | P0 | UI | PHP 扩展名兜底仍宣称 AST 未开放 | S1 | 已关闭 TODO-030 |
| E-04 | P0 | 架构 | Java 交互分析仍在 Server JVM 门面 | S1 | 部分：TODO-045～050 worker inspect；扫描 enabled 出厂关、`.class` 语法树（明确延期） |
| E-05 | P0 | 漏能力 | 归档内 `.java` 无 CPG 路径 | S1 | 已关闭 TODO-051（worker 可达才拉 CPG） |
| E-06 | P0 | 缺口 | Go 无语法树/CPG inspect；JS/C# 无 worker inspect | S1 | 已关闭（Tab false；不补端点） |
| E-07 | P0 | 诚实度 | C#/Node `frameworkModels=true` 相对 JAVA_DEEP 过宣称 | S1 | 已关闭 TODO-051（frameworkModels=false；Node AST_HEURISTIC） |
| J-01 | P0 | 正确性 | 无 SSA/points-to；DEFAULT-P1-03 未完成 | S2 | 部分：假 PROVEN 封顶+字段别名 CANDIDATE；完整 SSA 明确延期 |
| J-02 | P0 | 正确性 | 未识别入口仍假定源，不能 PROVEN | S2 | 已关闭 TODO-031（包命中/WebFlux/JPA/Security 不再 ASSUMED） |
| J-03 | P1 | 规模 | 截断可见已做，断点续扫没有 | S2 | 已关闭 TODO-052（进程内游标续扫；PARTIAL 非零风险） |
| J-04 | P1 | 召回 | 框架模型无 JPA / WebFlux / Spring Security | S2 | 已关闭 TODO-031（包 1.3.0）；扩包一 TODO-175~178（包 1.4.0：JAX-RS/Servlet/Struts2/JAX-WS）；扩包二 TODO-181（包 1.5.0：Netty/Vert.x/Solon/JFinal/老Spring XML/Dubbo XML），J-04 收口——余量为模板 EL 层与 Dubbo XML 实现类分类档（已登记边界） |
| J-05 | P1 | 诚实度 | 附加检测器语言范围 ≠ 主引擎污点 | S2 | 已关闭 TODO-042 |
| L-JAVA-DEEP | P1 | 深度 | 无 points-to/增量/字节码混合；worker 默认关 | S3 | 开放（完整 SSA/points-to 明确延期） |
| L-GO | P1 | 深度 | AST 启发式；无增量/框架模型；可回退正则 detector | S3 | 已关闭诚实度（TODO-040）；SSA/go/types 明确延期 |
| L-PHP | P1 | 认证 | M-R1 图等价/性能脚本未入库；HTTP 默认关 | S3 | 部分：TODO-035 脚本入库；live 10万 p95/Laravel 明确延期 |
| L-NODE | P1 | 深度 | 中间件跨函数 `req`、gadget、inspect 未做 | S3 | 部分：TODO-034 req.prop；动态 gadget/inspect 端点明确延期 |
| L-CSHARP | P0 | 正确性 | `CompilationTaintEngine` 与行级 `TaintEngine` 双跑 | S3 | 已关闭 TODO-032（源码只留编译器；行级仅 IL；同 sink 去重） |
| L-CODEQL | P2 | 运维 | 只声明 java/go；无平台调用图；清理/队列未做 | S3 | 部分：TODO-036～039；队列压测/取消实验性明确延期 |
| O-01 | P1 | 部署 | 语言 worker HTTP 出厂全关 | S3 | 已关闭 TODO-041（出厂关+overlay 开/关/回滚即关闭条件） |
| O-02 | P2 | 债务 | Inspect 与 Neo4jController 复制 Cypher | S1 | 已关闭 TODO-043 |
| O-03 | P1 | 生命周期 | 取消未覆盖每条 Neo4j 调用；JAVA_DEEP 缓存不在项内 | S2 | 已关闭 TODO-044（探针+Deep TTL；续扫归 J-03） |
| O-04 | P2 | 质量 | 外部基准未接 OWASP Benchmark / Juliet 全量 | S2 | 开放（另立合同，明确延期） |

---

## 6. P0：能力诚实度与交互检视（E）

### E-01 Inspect SPI 设计文档为空

- **证据**：`docs/language-analysis-inspect-spi-design.md` 0 字节；`LanguageInspectService` 类注释仍指向该文件。
- **后果**：没有「语言 × Tab × 降级码」契约，后续语言会各写一套。
- **关闭条件**：文档写明每语言 Tab 来源（worker / JVM 门面 / Neo4j 图读）、不可用时 200+降级文本而非 500、与 `LanguageInspectServiceTest` 一一对应。

### E-02 前端只消费 Go/PHP 的 Server inspect

- **证据**：`frontend/src/pages/CodeAuditPage.tsx` 中 `resolveSupportedTabs`：仅 `isGoSourceFile(path) || isPhpSourceFile(path)` 时读取 `inspect.supportedTabs`；Java/JS/C# 走 `fallbackSupportedTabs`。
- **后果**：`LanguageInspectService` 对 Java 家族声明的 antlr/cpg 被前端丢掉；`.java` 兜底为 `antlr:false, cpg:false`，`.class` 兜底全开，和 Server 声明相反。
- **关闭条件**：所有语言优先 `supportedTabs`；无 inspect 响应才兜底；兜底不得宽于 Server 声明。

### E-03 PHP 兜底与 worker 四端点相反

- **证据**：
  - 兜底注释仍写「AST/跳转定义等交互能力暂未开放」，`ast:false`。
  - `php-analysis-worker/.../ServerRouter.php` 已提供 `POST /worker/v2/inspect/{ast,syntax-tree,call-graph,cpg}`。
- **后果**：inspect 请求失败或未拉取时，PHP 四个 Tab 全灭，即使用户 worker 已启动。
- **关闭条件**：兜底与 `LanguageInspectService` 在 worker 不可达时的声明一致（调用图 by-file 可真，AST 依赖 worker）。

### E-04 Java 交互分析仍在 Server JVM 门面

- **证据**：`EngineInspectService`：php → worker；go ast → 既有 ast-dump；java → `FileUploadController` / ASM / JavaParser / CFR。注释写明后续迁入 `java-analysis-worker`。
- **后果**：scan-orch 独立部署后，代码审计 Tab 打到错误进程或空结果。
- **关闭条件**：Java Tab 明确标注 `source=server-jvm-facade`（过渡）或迁到 worker；独立 orch 有回归说明。TODO-045～047：`.java` 三 Tab 优先 worker；`.class` CPG 仍门面。

### E-05 归档内 `.java` 没有 CPG 路径

- **证据**：`EngineInspectService.javaCpg`：`.class` 走字节码 CPG；上传路径以 `.java` 结尾才解析源码；注释写明「归档内 .java 无独立 CPG 路径」。
- **后果**：最常见的「上传 zip 点源码看属性图」失败或失败被包装成可读空图，用户以为引擎不会 Java 源码。
- **关闭条件**：要么实现归档内源码 CPG，要么 `supportedTabs.cpg=false` 且文案说明「仅 .class / 单文件 .java」。禁止 200 空成功冒充已分析。

### E-06 Go / JS / C# inspect 不对齐

- **证据**：
  - Go worker：`ast.dump` / `symbol.at`，无 `inspect.syntax_tree` / `inspect.cpg`。
  - `node-analysis-worker` / `csharp-analysis-worker` HTTP 无 `inspect.*`。
  - `LanguageInspectService` 对 javascript / csharp 只加 `callgraph.file.read`。
- **后果**：代码审计页多语言停在「能扫不能看图」。
- **关闭条件**：缺端点则 Tab 为 false + 原因；补端点后 capabilities 与前端同时打开。不允许前端硬编码 `goToDefinition: true` 而 worker 无 `symbol.at`。

### E-07 C# / Node 能力位相对 JAVA_DEEP 过宣称

- **证据**（`backend-scan-orch/.../analysis/*StaticAnalysisEngine.java`）：

| 引擎 | 关键声明 |
|---|---|
| INTERNAL_FAST | `callGraph/incremental/evidencePath/cancellation`；`frameworkModels` 跟随包健康检查 |
| JAVA_DEEP | `pointsTo=false`，`contextSensitive=false`，`incremental=false`，`frameworkModels=false`，`bytecodeAnalysis=false` |
| GO_DEEP | `analysisLevel=AST_HEURISTIC`，`pointsTo/fieldSensitive=false` |
| PHP_SAST | `pointsTo/fieldSensitive/contextSensitive=false`；`frameworkModels=true` |
| NODE_SAST | `frameworkModels=true`，`incremental=true`（无 analysisLevel） |
| CSHARP_SAST | `analysisLevel=TYPE_AWARE`，`bytecodeAnalysis=true`，`frameworkModels=true` |
| CODEQL | `pointsTo/contextSensitive/fieldSensitive=true`，`callGraph=false`，语言仅 java/go |

- **后果**：设置页/任务详情会把 C#/Node 显示成比 Java 深度引擎「更完整」。
- **关闭条件**：`frameworkModels` 必须由实际启用且健康的模型包/规格决定（对齐 JAVA 默认引擎 DEFAULT-P2-01 原则）；未实现的分析级别不得省略 `analysisLevel`。

---

## 7. P0/P1：Java 默认引擎（J）

对照 `default-engine-hardening-todo.md`。P0 条目已勾完；下列是 **2026-09-20 仍开放** 且与专项增强相关的项。

### J-01 无 SSA / points-to；P1-03 只交付了子集

- **已交付（勿重开）**：调用上下文键、全参回退不得权威阴性、sanitizer 行号早于 sink 才 SANITIZED、多调用点 `incompleteTaintBinding`（TODO-022）。
- **仍开放**：对象/字段/数组/Map key/返回值/builder 别名；CFG 支配与 kill；异常边、finally、lambda 捕获、异步边、多态不确定性。
- **证据**：`TaintEvidenceVerdictPolicy`；hardening `DEFAULT-P1-03` 仍为未勾选；TODO-022 残留「无完整 CFG 支配/points-to」。
- **关闭条件**：不同对象、不同调用上下文、错误 sanitizer、全参回退反例不再错误 `PROVEN`；有 fixture。

### J-02 非 Web 入口分类已有，假定源仍不能 PROVEN

- **已交付**：`SourceClassifier` 分档 WEB / FILE_UPLOAD / RPC / MQ / SCHEDULED / DESERIALIZATION；已识别不可信入口允许权威结论（`isIdentifiedUntrustedEntry`）。
- **仍开放**：未命中标记时 `ASSUMED_ALL_PARAMS` / `UNKNOWN` 经 `TaintEvidenceVerdictPolicy` 封顶 CANDIDATE。
- **证据**：`SourceClassifier.java`；`TaintEvidenceVerdictPolicyTest.assumedSourceCannotProduceProven`。
- **关闭条件**：至少一类真实 MQ/RPC/定时/反序列化端到端 PROVEN；假定源继续不得 PROVEN。

### J-03 截断可见，无断点续扫

- **已交付**：Sink 分页、`TAINT_QUERY_TRUNCATED` / `TAINT_QUERY_TIMEOUT`、前端展示已分析/未分析（TODO-020）。
- **仍开放**：hardening `DEFAULT-P1-04` 稳定游标分页未全部勾选；高基数规则分片与断点续扫。
- **关闭条件**：超限 fixture 报告未分析数量；续扫从游标恢复且不把 PARTIAL 标成完整零风险。TODO-052：`TaintResumeStore` 按项目+sink 保存 skip。

### J-04 框架模型仅 Java 首包

- **已交付**：`java-framework-models-v1.json`（Spring MVC / Kafka·Rabbit / MyBatis `${}` / ObjectInputStream）；合成 CALLS 带模型身份；capabilities 跟随健康检查（TODO-023）。JPA/WebFlux/Spring Security 入包 1.3.0（TODO-031）。
- **多框架扩包一（TODO-175~178，包 1.4.0）**：JAX-RS（@Path/动词/参数绑定）、Servlet 注解（@WebServlet/@WebFilter）、JAX-WS（@WebService→RPC）、Struts2（ActionSupport/@Action/ActionContext）入包；配套 `WebFrameworkTaintSourceCollector` JAX-RS/Struts 分支、`SourceClassifier` 内置 WEB 回落标记、JAVA_DEEP worker 注解表对齐、web.xml/struts.xml 解析器（`scan/config/`）与 `benchmark/java-frameworks` 门禁语料。
- **多框架扩包二（TODO-181/J04 收口，包 1.5.0）**：Netty（SimpleChannelInboundHandler/channelRead 消息标污）、Vert.x（RoutingContext 载体 + getParam/getFormAttribute 读取）、Solon（@Controller/@Mapping/@Param/@Body，MyBatis@Param/MapStruct@Mapping/Retrofit@Body 同名 FQN+通配 import 双防护）、JFinal（extends Controller + getPara 系）、老 Spring XML 配置式（SimpleFormController/handleRequestInternal/onSubmit command 绑定 + `SpringXmlEntryParser` 解析 *-servlet.xml SimpleUrlHandlerMapping/view-controller）、Dubbo XML（`<dubbo:service>` 实现 bean → registry/全局上下文）入包与识别层；Quarkus REST 走 JAX-RS 同名注解天然覆盖。门禁语料扩至 13 例（含 MyBatis @Param 同名防护反例）。三个 XML 解析器统一禁用外部 DTD 拉取（struts DTD 在慢网环境会解析超时）。
- **仍开放**：Solon/JFinal 的 EL/模板表达式层（Beetl/enjoy）注入面；Dubbo XML 声明的实现类在 CPG 链上仍按 ASSUMED 档分类（实现类无注解信号，registry 未接入分类器——登记边界而非静默漏报）。
- **关闭条件**：新模型有 fixture + 合成边 `modelId/version`；包不健康时不得宣称 `frameworkModels`。

### J-05 附加检测器范围 ≠ 主引擎

- **证据**：hardening P1-05 边界：JS/TS/Python 执行范围 = 已注册附加检测器，不代表 Neo4j/V2 主引擎支持这些语言。
- **关闭条件**：任务结果/UI 区分「轻量文本检测」与「调用图污点」；禁止用附加检测器零命中宣传「该语言 SAST 已完成」。TODO-042：`ARTIFACT_DETECTOR_LIGHTWEIGHT` / `NOT_MAIN_ENGINE_TAINT`；Python/JS 在 INTERNAL 上零命中 → PARTIAL。

---

## 8. P1：各语言内核（L）

### L-JAVA-DEEP

- `JavaDeepStaticAnalysisEngine.capabilities()`：`pointsTo=false`，`contextSensitive=false`，`incremental=false`，`bytecodeAnalysis=false`，`mixedArtifactAnalysis=false`。
- 出厂 `analysis.java-deep.worker.enabled=false`；远程不可用且允许兼容时回退 INTERNAL（`legacyNeo4jTaint` 随回退变化）。
- **关闭条件**：能力位与 worker 一致；降级不得显示成 JAVA_DEEP 成功（TODO-026 已做展示收口，回归时复查）。

### L-GO

- 自标 `analysisLevel=AST_HEURISTIC`（无 go/types / SSA / 指针）。
- `incremental=false`，`frameworkModels=false`。
- Worker 不可用且允许时回退 Go detector（行级正则，与 V2 污点不互通）。
- Inspect 仅 ast-dump + 可选 symbol.at。
- **关闭条件**：未升级 SSA 前保持 AST_HEURISTIC；detector 回退必须 `degradedReason` 可见。TODO-040 单测已钉死。

### L-PHP

- 内核与 CALLS 边（含 M-R2a 多态元数据）代码已落地；详见 `php-engine-open-issues.md`。
- **本专项只跟踪会变成「假完成」的项**：
  - M-R1：脚本已入库（TODO-035）；10 万行 p95 与 Laravel 抽查仍待 live Neo4j。
  - 出厂 `analysis.php.worker.http-enabled=false`。
  - 无 points-to / field-sensitive。
- **关闭条件**：M-R1 脚本可复现且数字回写 PHP 问题清单；HTTP 作为独立部署默认路径或文档明确「出厂 CLI」。

### L-NODE

- 引擎码 `NODE_SAST`、JS 默认路由已存在（设计文档「无引擎码」已过期，勿再用）。
- 仍开放（`node-sast-m1-plus-execution-plan.md` 与代码交叉）：原型污染 gadget 确认层（动态）；无 inspect 端点。Express 中间件 `req.prop` 跨函数已由 TODO-034 覆盖。
- 出厂 `analysis.node.worker.http-enabled=false`。
- **关闭条件**：能力位不宣称未做的过程间 sanitizer；缺 inspect 则 Tab 关闭。

### L-CSHARP

- 引擎码 `CSHARP_SAST` 与 `CsharpStaticAnalysisEngine` 已存在（设计文档「无引擎码」已过期）。
- **源码路径（TODO-032）**：只跑 `CompilationTaintEngine`；行级 `TaintEngine` 仅 IL 反编译 `OptionalDecompiler`。`DedupFindings` 按 ruleCode|file|line 留最高档。
- 无 inspect 端点；出厂 HTTP 关闭；`frameworkModels=false`（无版本化框架包，TODO-030 ENG-8）。
- **关闭条件**：同一 sink 不得因双引擎重复 PROVEN — 源码已不再双跑；行级仅 IL；`frameworkModels` 保持 false 直至有版本化包。

### L-CODEQL

- `CodeQlStaticAnalysisEngine.capabilities()`：语言 `java, go`；`callGraph=false`；TODO-036 起 `pointsTo/frameworkModels=false`。
- CQL-1：`CodeQlWorkDirs` 关闭 `Files.walk` 并删除嵌套 workDir。
- CQL-2：submit 入 `SAST_RULE` 线程池，query=RUNNING，collect 等待。
- CQL-3：同 projectId 互斥；`requiresSastPermit=true`。
- CQL-4：`CODEQL_CONFIG_INVALID`（mode/cli/语言）；`autoFallback.enabled` 默认 false。
- UI 已标「实验性」，且不是 PHP/JS/C# 默认引擎。
- **关闭条件**：要么保持实验性口径，要么完成异步队列/并发闸门并有压测证据。

---

## 9. P1：运行与编排（O）

### O-01 语言 worker HTTP 出厂关闭

- **证据**（`backend/src/main/resources/application.properties` 及 scan-orch 对应键）：`analysis.java-deep.worker.enabled=false`；`analysis.php/node/csharp.worker.http-enabled=false`。
- **后果**：专项能力在单机 CLI 或降级路径上演示，不在「分布式扫描」主路径上。
- **关闭条件**：独立部署 overlay 文档写明开/关/回滚；出厂值与「生产默认」叙事一致。TODO-041：`docs/worker-http-factory-defaults.md` + 出厂键单测。

### O-02 Inspect Cypher 双份

- **证据**：`EngineInspectService` 注释：`FILE_CALL_GRAPH_BY_FILE_CYPHER` 等与 `Neo4jController.callGraphByFile` 同口径并存，待 java 引擎化收口。
- **关闭条件**：单一查询实现；另一处改为委托。TODO-043：`CallGraphByFileQueries`；Inspect 与 `Neo4jController` 委托。

### O-03 取消与缓存残留

- TODO-021 已做：`completedResults` TTL、取消登记、SAST 检查点。
- 残留：断点续扫；全链路每个 Neo4j 调用的中断；JAVA_DEEP 进程内缓存不在该项。
- **关闭条件**：取消后约定时间内停止写库；Deep 缓存有界或声明「不在默认引擎生命周期范围」。TODO-044：`Neo4jCancellationGuard` + JAVA_DEEP `AnalysisResultRetentionCache`。断点续扫归 J-03。

### O-04 外部基准偏窄

- TODO-025：`InternalFastBenchmarkGate` 8 条 Juliet 风格样例，P/R 快照，不与 JAVA_DEEP/AI 混算。
- 残留：未接完整 OWASP Benchmark zip；PATH 子集用 `Runtime.exec` 代理。
- **关闭条件**：DEFAULT-P2-03 或明确「v1 合同仅 8 样例，外部靶场另立」。

---

## 10. 已完成、禁止重复立项

| 编号 | 主题 | 本专项如何对待残留 |
|---|---|---|
| TODO-020 | 截断可见 + `TAINT_QUERY_TIMEOUT` | 只做断点续扫（J-03） |
| TODO-021 | 生命周期 TTL/取消 | 只做 Neo4j 全链路中断与 Deep 缓存（O-03） |
| TODO-022 | 全参不得 PROVEN、sanitizer 行序 | 只做 CFG 支配/别名（J-01） |
| TODO-023 | Java 框架首包 + 合成 CALLS | 只做扩包（J-04） |
| TODO-024 | 增量五条验收 | `removedCount` 落库另议，非本专项 P0 |
| TODO-025 | INTERNAL_FAST 分账门禁 | 扩外部基准走 O-04 |
| TODO-026 | JAVA_DEEP fieldSensitive 对齐 | 无 SSA 走 L-JAVA-DEEP |
| TODO-027/028 | Security Agent exp/nbf/nimbus | 不纳入本专项 |

PHP 一期/二期/M-G 图能力、NODE M0 路由、C# 编排接线：**不要**按 2026-09-17/18 设计文草稿里的「还没有引擎码」重做。

---

## 11. 建议实施顺序

```text
S1  Inspect 契约对齐（E-01～E-07，附带 O-02 查询去重）
S2  Java 默认引擎正确性残留（J-01～J-04，O-03/O-04 按需）
S3  单语言加深（一次只选 PHP 认证 / Go SSA / Node 中间件 / C# 去双引擎 / CodeQL 治理）
```

一次只认领一个切片。S1 可独立验收，且能立刻去掉假 Tab / 假能力位。

### S1 验收草稿（待认领后写入 TODO-030 验收标准）

- [ ] `language-analysis-inspect-spi-design.md` 非空，矩阵覆盖 java/go/php/js/csharp。
- [ ] `CodeAuditPage` 对所有语言优先 `supportedTabs`。
- [ ] PHP 兜底不再写「AST 未开放」而与 worker 可达性矛盾。
- [ ] 归档 zip 内 `.java`：有 CPG 或明确 `cpg=false` + 原因，无空成功。
- [ ] JS/C#/Go 缺 inspect 时 Tab 为 false。
- [ ] C#/Node `frameworkModels` 与真实模型/规格健康检查一致，或改为 false。
- [ ] 相关单测：`LanguageInspectServiceTest` 扩展 Java/JS/C#；前端或契约测试钉死 Tab 合成。

---

## 12. 关联文档

| 文档 | 关系 |
|---|---|
| 根目录 `TODO.md` | 可执行入口；本专项 TODO-030 |
| `language-analysis-inspect-spi-design.md` | 应为 Inspect 契约，当前空（E-01） |
| `default-engine-hardening-todo.md` | Java 默认引擎 P0–P2；本文件只跟踪未勾选与已交付残留 |
| `taint-tracking-current-issues-audit.md` | TT 历史审计；部分条目已过时，关闭前须对照代码 |
| `php-engine-open-issues.md` | PHP 认证与运营面明细 |
| `node-sast-m1-plus-execution-plan.md` | Node M1+；设计稿 `node-sast-engine-design.md` 背景节已部分过期 |
| `csharp-sast-engine-design.md` | C# 接入方案；「无引擎码」背景已过期 |
| `development-goals.md` §4 | 2026-09-20 已按本台账重写：ENG-3a～3d、ENG-4～14、CQL-5；可执行入口仍是 TODO-030 |
| `docs/代码审计系统缺口待办-2026-09-10.md` | 平台级缺口；增量/编排条目可能已关闭，须交叉 TODO |

---

## 13. 更新规则

1. 代码变更使某编号关闭时，改本文件状态并指向提交/测试命令。
2. 新发现问题用新编号（E/J/L/O 序列续编），不要改写已关闭行的含义。
3. 对照日期超过 30 天且无人认领时，实现前须重新 grep 能力位与 Inspect 路由，避免再引用过期设计稿。
