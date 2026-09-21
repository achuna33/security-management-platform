# 默认引擎能力强化待办

> 任务：LOCALF07A693-3
>
> 基线日期：2026-08-04
>
> 范围：Java 默认引擎 `INTERNAL` / `INTERNAL_FAST`，不包含 CodeQL 和 JAVA_DEEP 语义引擎
>
> 状态：实施中（P0 已完成；`DEFAULT-P1-01`、`DEFAULT-P1-05` 已于 2026-08-20 完成）

## 1. 当前基线

默认引擎当前执行链路为：

```text
扫描任务
  -> Java 源码/字节码/混合制品调用图
  -> Neo4j Sink 调用链查询
  -> V2 逐跳污点确认
  -> 附加制品安全检测器
  -> vulnerability / finding 台账
```

已经完成且不应在本待办中重复建设的能力：

- 源码默认使用 AST 调用图，混合制品支持字节码补边；
- 接口/Spring 实现类、lambda/Stream/异步回调和有限反射补边；
- 调用链 limit/maxDepth 截断诊断和逐跳污点诊断；
- V2 跨跳参数下标传递、Web Source 补充和中间跳保守回退；
- 制品哈希、增量影响面、调用图增量替换和基线结果合并；
- 附加安全检测器的方法作用域、跨行语句、参数化查询、多漏洞类型和多语言常见 API 识别。

当前默认引擎仍属于“调用图候选 + 轻量逐跳验证”模型，不具备完整 points-to、上下文敏感、对象敏感或统一证据判定能力。以下待办优先解决结果可信度，再扩展召回和性能。

## 2. 代码证据摘要

| 现状 | 代码证据 | 直接影响 |
|---|---|---|
| 已修复：Java 默认扫描按语言和 enabled 选择规则 | `SastRuleNeo4jEngine` 调用 `getEnabledRulesForLanguage()`；仓储查询同时约束 `enabled = true` 和兼容语言集合 | Java 扫描排除 Go/PHP/禁用规则，保留显式 `all` 规则，并记录实际执行统计 |
| 默认规则与 Neo4j Sink 规则语义不一致 | `initializeDefaultRules()` 写入 SQL/XSS 源码正则；`normalizeSinkPattern()` 却把 `pattern` 当方法 `logicalId` 正则 | 新环境默认 SQL/XSS 规则无法按预期工作，命令执行规则也可能被截断为错误模式 |
| 已修复：单节点 Sink 进入规则结果并执行方法内证明 | variable-length Cypher 使用 `CALLS*0..N`，iterative 回退单独合并 `relationship=a`；V1/V2 共用规则级本地 Sink 分析 | 同一方法内 Source 到已知 Sink 可输出 `PROVEN/SANITIZED/NOT_REACHABLE/INCONCLUSIVE`，多跳路径优先去重 |
| 已修复：附加检测器存在 64 KiB、编码和 class-only 覆盖盲区 | 生产候选不再依赖 SQL 前缀启发式；按 `SimpleAuditEngine` 语言能力扫描完整源码，class-only 进入反编译；详细结果输出编码、范围、跳过原因和 warning | 文件后半段 Source/Sink、UTF-8 BOM/GB18030 和 class-only 制品均有明确结果，无法解码/反编译不再伪装为零漏洞 |
| 部分失败仍可被标记为成功 | 调用图逐文件异常只计数；规则异常被 `collectRuleResult()` 吞掉；漏洞落库异常被整体捕获；附加检测器忙/超时返回空结果 | 用户无法区分“零漏洞”和“未完整扫描” |
| 不完整调用图仍写入复用指纹 | `ScanPipelineWorker` 在解析后无条件调用 `markCallGraphBuilt()` | 后续扫描可能持续复用缺边图，形成稳定漏报 |
| 结果只有 `hit=true/false/null` | `TaintTrackingCoordinator` 返回 `Map<String, Boolean>`，落库统一 `status=open` | 无法表达候选、已证明、已净化、不可达和分析失败 |
| 统一证据表没有写入路径 | `FindingEvidenceRepository` 仅声明查询；默认引擎仍直接写 `VulnerabilityDTO` | 污点路径、断点、置信度和分析降级不能结构化查询 |
| 分析指标高估持久化结果 | `AnalysisResult.completed()` 将 `persistedFindingCount` 直接设为候选数 | 落库失败或部分失败时指标仍显示全部成功 |
| 调用图缓存键缺少分析语义版本 | `CallGraphCacheService` 只纳入制品哈希、解包深度和少量项目配置 | 切换 AST 算法、反射配置或升级解析器后可能复用旧图 |
| 进程内完成结果无清理策略 | `InternalFastStaticAnalysisEngine.completedResults` 为无 TTL/容量上限的 Map | 长期运行内存持续增长，`cancel()` 也不是真正取消分析 |

## 3. P0：先保证结果可信

### DEFAULT-P0-01 按语言和引擎隔离规则

- [x] 默认引擎只加载 `java`、Java 家族别名和明确声明为 `all` 的启用规则。
- [x] 在服务层增加“语言 + enabled”查询，禁止扫描入口自行加载全量规则后过滤。
- [x] 将项目语言、规则语言、规则版本写入分析运行指标。
- [x] 增加 Java 项目混入 Go/PHP 规则、`all` 规则和禁用规则的回归测试。

验收：Java 默认扫描中跨语言规则执行数为 0；`all` 规则按约定执行；规则统计与实际查询一一对应。

### DEFAULT-P0-02 统一默认规则 Schema 并迁移存量规则

- [x] 区分 `methodSinkPattern`、`sourcePattern`、`sanitizerPattern` 和源码文本规则，禁止继续复用一个 `pattern` 字段承载多种语义。
- [x] 修复默认规则包：SQL/XSS 源码正则不得直接送入方法 `logicalId` 查询；命令执行、文件上传等规则使用可验证的方法签名。
- [x] 创建/更新/导入规则时执行严格校验，非法正则、空 Sink、无法解释的旧规则必须拒绝或禁用，不得静默运行。
- [x] 提供存量规则 dry-run 迁移报告，列出 `MIGRATED`、`MANUAL_ACTION`、`DISABLED` 和预计命中变化。
- [x] 为每条发布规则绑定最小真阳性/真阴性 fixture。

验收：全新数据库的默认 Java 规则均可在对应 fixture 命中；安全 fixture 不产生高置信结果；存量规则迁移无静默语义变化。

### DEFAULT-P0-03 建立扫描完整性状态，禁止静默部分成功

- [x] 为调用图、规则查询、污点追踪、附加检测器和漏洞持久化统一输出结构化 warning/error。
- [x] 分析结果增加 `COMPLETE`、`PARTIAL`、`FAILED` 完整性状态，并记录失败文件、失败规则、超时、截断和落库计数。
- [x] 任何调用图失败文件、写库失败或阶段超时都不得写入“可复用调用图”标记。
- [x] 核心阶段失败按策略使任务失败；允许降级的阶段必须把降级原因显示在任务结果和 UI，而不只是日志。
- [x] 修正 `candidateFindingCount`、`persistedFindingCount` 和失败计数，使用实际结果而非候选数推导。

验收：注入单文件解析失败、单规则异常、Neo4j 超时、附加检测器超时和第 N 条漏洞落库失败时，任务状态、warning、计数及缓存行为均符合预期。

### DEFAULT-P0-04 统一 Finding 判定与证据持久化

- [x] 用结构化判定替代 Boolean `hit`：至少支持 `PROVEN`、`CANDIDATE`、`SANITIZED`、`NOT_REACHABLE`、`INCONCLUSIVE`。
- [x] 漏洞主位置指向 Sink 语句；入口方法、Source 和每一跳作为 evidence 保存，不再把调用链根节点当漏洞位置。
- [x] 默认引擎输出 `UnifiedFinding`，并写入 `finding_evidence`：规则版本、引擎/算法版本、Source、传播步骤、Sink、污点断点、降级原因和置信度。
- [x] CI 门禁默认只使用 `PROVEN`；候选和分析不完整结果必须可单独过滤。
- [x] 为同一扫描内重复路径和多引擎合并定义稳定指纹，不能仅依赖易漂移行号。

验收：一个已证明、一个已净化、一个调用图缺失样例可在 API/数据库中明确区分，并能重放完整证据。

### DEFAULT-P0-05 固化默认引擎质量基线

- [x] 建立版本化的 Java 真阳性/真阴性语料，首批覆盖 SQL 注入、命令注入、路径遍历、任意文件写入和不安全反序列化。
- [x] 同时覆盖源码、class、JAR/WAR、Spring Boot 嵌套 JAR 和源码/字节码混合制品。
- [x] 固化单方法、多跳、重载、多态、字段/集合、sanitizer、异常流和框架入口反例。
- [x] 每次规则包或分析器变更输出每规则 TP/FP/FN、Precision、Recall、耗时和相对基线变化。

`LOCALF07A693-25` 继续阶段后，当前 v1 基线 22 个 fixture 已全部实测，`uncovered=0`、`regressions=[]`，SQL 注入、命令注入、路径遍历、任意文件写入和不安全反序列化的 Precision/Recall 均为 `1.0`，报告 `passed=true`。这表示当前轻量默认引擎已覆盖 v1 基线合同；外部真实靶场仍需后续框架模型、真实非源码制品 runner 和更高精度污点语义继续扩展。

验收：默认引擎变更不能只以单元测试通过为准；P0 规则必须有可重复的 Precision/Recall 报告和明确回归阈值。

## 4. P1：补齐主要召回、精度和运行能力

### DEFAULT-P1-01 支持单方法和零边 Sink 分析

- [x] Sink 查询同时返回 `CALLS*0..N`；iterative 回退单独合并单节点 Sink，避免只分析至少一条调用边的路径。
- [x] 对单节点结果执行方法内 Source、传播、常量覆盖和 sanitizer 验证；未知危险槽位、缺代码或绑定不完整输出 `INCONCLUSIVE`。
- [x] 单节点与多跳结果使用同一 `TaintTrackingReport`、Finding/evidence 模型并去重，存在 caller 路径时优先保留更深链。

2026-08-20 实施说明：规则查询把 `methodSinkPattern/sanitizerPattern` 作为内部分析元数据传入 V1/V2，`TaintSinkSpec` 只允许规则匹配且危险参数槽位已知的调用升级为 `PROVEN`；普通同名调用不会被当作 Sink。危险槽位同时支持参数和 receiver（如 `ProcessBuilder.start()`、`ObjectInputStream.readObject()`）。单方法结果在 evidence 中记录 `localMethodAnalysis`、本地 verdict/reason、Sink 行和危险槽位策略。当前危险槽位目录覆盖默认规则的 SQL、命令、路径/文件和反序列化类常见 Sink；任意自定义 Sink 未声明槽位时保守为 `INCONCLUSIVE`。

边界：本阶段没有完成异常/finally 全路径、static/singleton 堆、完整动态目标、任意对象 points-to 或用户可配置危险参数槽位 Schema，这些仍归 `DEFAULT-P1-03` 和 P2。

验收：Controller、定时任务、消息消费者或普通方法内直接形成的 Source 到 Sink 均可发现；安全常量和参数化调用不报高置信漏洞。

### DEFAULT-P1-02 修正调用图缓存与增量失效

- [x] 缓存指纹纳入调用图算法、解析器版本、图 Schema 版本、反射/框架模型配置、classpath/依赖范围和全局/项目黑名单；旧指纹和缺元数据缓存一次性失效。
- [x] 解析质量和完整性作为 `call_graph_cache_metadata_json` 元数据，只有 `success + complete + failedFiles=0` 且 Neo4j 存在方法节点的图可复用。
- [x] 增量结果范围纳入规则集版本、分析模型版本和调用图语义版本；规则/模型/图语义变化退出 identical/incremental Finding 复用，但可继续复用语义一致的调用图。
- [x] 依赖清单、框架/反射配置以及代码新增/删除直接回退全量，覆盖 classpath、继承层级、重载集合和动态目标集合变化；普通已存在代码修改继续使用 CALLS 上下游影响面。
- [x] 增加“相同制品、不同算法/解析器/Schema/反射/黑名单”“旧/缺失/部分元数据”“规则/模型变化”“依赖和框架配置变化”的失效测试。

验收：任何会改变节点、边或分派结果的配置/版本变化都触发重建或全量结果扫描；部分图永不进入复用路径。

边界：本阶段没有实现任意继承图/points-to 的精细反向失效，也没有对已存在类的签名变化做字节码级结构比较；为避免漏报，新增/删除代码和依赖/框架配置采用全量回退。异常流、static/singleton 堆、完整动态分派仍属于后续 P1/P2。

### DEFAULT-P1-03 提升 V2 污点语义并减少全参回退

- [ ] 引入稳定的方法摘要和调用上下文键，避免同一 callee 的不同调用互相污染。
- [ ] 补齐对象实例、字段、数组、Map/集合 key、返回值和常见 builder 的别名传播。
- [ ] sanitizer/validator 必须作用于具体值和程序点，支持支配关系与 kill 语义。
- [ ] 将“全参污染”回退显式标记为 `INCONCLUSIVE` 或低置信候选，不得等同已证明。
- [ ] 覆盖异常边、finally、lambda 捕获、异步边和多态目标的不确定性传播。

验收：不同对象、不同调用上下文、安全覆盖、错误 sanitizer 和全参回退反例不再产生错误 `PROVEN`。

### DEFAULT-P1-04 消除查询截断导致的不可见漏报

- [ ] 将 sink 和路径按稳定游标分页，不以固定前 50 个 sink、前 100 条路径作为最终结果。
- [x] 先行缓解：`rawPathCount/sinkScanLimit` 命中上限时自动扩容重查，扩到硬上限仍不完整才报告截断。
- [ ] limit/maxDepth/timeout 触发时写入分析 warning 和完整性状态，而不只记录日志。
- [ ] 对高基数规则支持预算、分片和断点续扫；展示未分析数量。
- [ ] 避免每条规则重复执行全图计数和等价路径查询，复用 Sink 索引与批量查询结果。

验收：超过 50 个 Sink、100 条路径和 12 跳的压力 fixture 能准确报告已分析/未分析数量，且不会被误标为完整零风险扫描。

### DEFAULT-P1-05 修复附加检测器的覆盖边界

- [x] 快速预筛不得只检查文件前 64 KiB；改为分块扫描或建立无假阴性的轻量索引。
- [x] 文件编码检测支持 UTF-8 BOM 和常见企业 Java 编码；无法解码时输出 warning。
- [x] 明确源码、反编译 class 和依赖包的检测范围，并把跳过原因计入指标。
- [x] 将当前“附加 SQL 注入扫描”扩展点改为通用检测器调度，按语言/规则能力选择，避免能力声明与实际执行范围不一致。

2026-08-20 实施说明：生产候选收集不再调用 `quickSqlScanHint()`，而是由
`SimpleAuditEngine.supportsArtifactSecurityRules()` 先按语言能力调度，再由各检测器执行规则级能力判断。
Java/Go/PHP/JavaScript/TypeScript/Python 源码在既有条目与总量预算内扫描完整内容；XML 仅在
`XmlSqlScanDecider` 确认为 MyBatis/SQL mapper 时进入现有 XML 检测器。兼容保留的
`quickSqlScanHint()` 也已改为检查完整字节数组，不再截断到 64 KiB。

文本按 UTF-8 BOM、UTF-16LE/BE BOM、严格 UTF-8、严格 GB18030 的顺序解码，GBK 内容由
GB18030 兼容覆盖；不使用会吞掉任意字节的 ISO-8859-1 宽松兜底。解码失败生成
`ARTIFACT_SOURCE_DECODE_FAILED` warning。存在同名源码时跳过 class，class-only 条目进入
`ClassDecompileCacheService`；反编译失败生成 `ARTIFACT_CLASS_DECOMPILE_FAILED` warning。
依赖归档仍服从“组件漏洞扫描是否开启”、解包深度和黑名单策略。

新增兼容的 `ArtifactDetectorScanResult`；旧 `scanAndCollect()` 继续返回 finding 数。详细结果记录
总条目、已加载、候选、实际扫描、源码、反编译 class、依赖条目、解码字符集及
`blacklisted/dependencyDisabled/unsupportedExtension/oversizedEntry/maxArchiveDepth/
classShadowedBySource/outsideIncrementalScope/decodeFailed/decompileFailed` 等跳过原因。
`ScanPipelineWorker` 将其合并到 `AnalysisMetrics.stageMetrics.artifactDetector`；解码/反编译失败同时
进入任务 warning，使结果为 `PARTIAL`，预期的范围过滤只计指标、不误报为阶段失败。

边界：本阶段仍是有条目/总字节预算的轻量文本检测，不提供自动字符集统计推断；无 BOM 的
UTF-16、Big5/Shift-JIS 等未声明编码会保守失败或需后续显式配置。反编译结果受字节码有效性和
反编译器能力限制，不等同保留全部源码语义。JavaScript/TypeScript/Python 的执行范围仅等于当前
已注册附加检测器能力，不代表默认 Java Neo4j/V2 主引擎已支持这些语言。

验收：Source/Sink 位于 64 KiB 后、非 UTF-8 源码和 class-only 制品均有明确、可验证的处理结果。

### DEFAULT-P1-06 完成任务生命周期、取消和内存治理

- [ ] 删除无界 `completedResults`，或增加容量、TTL、完成后清理和运行指标；查询优先使用 `analysis_runs` 持久化状态。
- [ ] 任务取消/超时向调用图、Neo4j 查询、规则并行任务、污点链和附加检测器传播中断信号。
- [ ] 取消后不得继续写漏洞、缓存指纹或完成状态。
- [ ] 增加长时间运行、队列饱和、重复取消和进程重启恢复测试。

验收：连续运行大量扫描后内存中分析结果数量有界；取消任务在约定时间内停止，且数据库状态一致。

## 5. P2：企业 Java 覆盖与持续运营

### DEFAULT-P2-01 版本化框架模型包

- [ ] 为 Spring MVC/Security、MyBatis XML、JPA/Hibernate、WebFlux、RPC、MQ、调度器和常见序列化库建立显式 Source/Sink/propagator/sanitizer 模型。
- [ ] 每条合成调用边记录模型 ID、版本、置信度和生成原因。
- [ ] `frameworkModels` 能力必须由实际启用且通过健康检查的模型包决定，不能静态写死。

### DEFAULT-P2-02 建立默认引擎可观测性和质量门禁

- [ ] 输出各阶段耗时、文件/类/方法/边数量、规则命中、候选/证明/不确定数、截断、回退、失败和缓存命中指标。
- [ ] 支持按规则版本查看 Precision/Recall、人工推翻率和新增漏报样本。
- [ ] 定义大/中/小项目 SLO、资源预算和超限行为，建立灰度双跑与回滚开关。

### DEFAULT-P2-03 外部基准与真实项目回归

- [ ] 接入 OWASP Benchmark、NIST Juliet 和脱敏真实项目集。
- [ ] 对默认引擎单独报告，不与 JAVA_DEEP 或 AI 复核结果混算。
- [ ] 规则/解析器/模型包发布前执行差异报告，超过阈值阻止发布。

## 6. 建议实施顺序

1. `DEFAULT-P0-01` + `DEFAULT-P0-02`：先确保执行的是正确规则。
2. `DEFAULT-P0-03` + `DEFAULT-P0-04`：让“扫描完整”和“漏洞已证明”成为可验证事实。
3. `DEFAULT-P0-05`：固定当前基线，后续所有增强以数据验收。
4. `DEFAULT-P1-01` + `DEFAULT-P1-05`：修复明确的单方法、64 KiB 和编码漏报边界。
5. `DEFAULT-P1-02` + `DEFAULT-P1-04`：修正复用、增量和大项目截断风险。
6. `DEFAULT-P1-03`：逐步替换全参回退和弱上下文污点语义。
7. `DEFAULT-P1-06`：完成长期运行与取消语义。
8. P2 框架模型、可观测性和外部基准持续迭代。

## 7. 完成定义

本待办不能以“代码已合并”作为完成标准。可执行任务入口以仓库根目录 `TODO.md` 为准；**待办完成即更新该台账（强制）**——改状态、写验证结果、追加提交记录，只合代码不回写视为未完成。每个条目必须同时满足：

- 有失败前可复现样例和修复后自动化测试；
- 有结构化运行指标或 evidence 证明能力实际生效；
- 有兼容/迁移说明，存量规则与历史 Finding 不被静默改义；
- 有性能与内存回归结果；
- 发生降级、截断或部分失败时，API/UI 对用户可见。
