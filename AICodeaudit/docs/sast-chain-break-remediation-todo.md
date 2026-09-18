# SAST 断链整改待办

> 状态：已完成
> 创建日期：2026-07-06
> 目标：减少内置 SAST 在调用图、规则查询、污点跨跳中的断链和假断链，提升漏洞召回与结果可解释性。

## 背景

当前内置 SAST 链路为：

```text
制品解包 -> 调用图生成 -> Neo4j CALLS* 查询 -> 污点逐跳验证 -> 漏洞落库 / hit 判定
```

断链通常不是单点问题，而是以下几类问题叠加：

- 调用图没有生成必要的 `CALLS` 边。
- 方法 `logicalId` 在源码、字节码、Neo4j、污点解析之间未对齐。
- Neo4j 查询受 `limit/maxDepth` 截断，形成假断链。
- 污点跨跳无法识别下一跳调用实参，导致 `hit=false`。
- 增量扫描影响面过滤误删候选链。

## P0：先修可诊断性与明显缺陷

### SAST-BREAK-P0-01 固定源码调用图算法基线

- 状态：DONE
- 目标：确认并固定源码扫描默认使用 `AST` 算法，避免回退到旧 `JavaParser` 算法导致重载/链式调用断链。
- 涉及代码：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/config/CallGraphSettingsDefaults.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/scan/CallGraphParseService.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/service/CallGraphSettingsService.java`
- 任务：
  - [x] 启动时记录实际生效的 `JavaSource_graph`。
  - [x] 系统设置页/环境变量中对非法值统一回退 `AST`。
  - [x] 对 `JavaSource_graph=JavaParser` 增加风险提示日志。
  - [x] 增加测试覆盖默认算法和非法值回退。
- 验收：
  - 默认配置下源码调用图使用 `AST`。
  - 非法配置不会静默切到旧算法。

### SAST-BREAK-P0-02 修复增量影响面 caller/callee 方向

- 状态：DONE
- 目标：避免增量扫描过滤掉真实受影响调用链。
- 涉及代码：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/scan/incremental/IncrementalImpactService.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/scan/incremental/IncrementalSastFilter.java`
- 当前风险：
  - `(m)-[:CALLS]->(seed)` 是 seed 的调用者方向。
  - `(seed)-[:CALLS]->(m)` 是 seed 的被调用者方向。
  - 当前配置名与查询变量存在语义反向风险。
- 任务：
  - [x] 明确 `impact-caller-depth` 与 `impact-callee-depth` 的方向定义。
  - [x] 修正 Cypher 中 depth 变量使用。
  - [x] 增加 caller/callee 双向影响面单元测试。
  - [x] 影响面日志输出 callerDepth / calleeDepth。
- 验收：
  - 改动 sink 时，上游 caller 链不会被误过滤。
  - 改动入口方法时，下游 callee 链仍能覆盖。

### SAST-BREAK-P0-03 增加 SAST 查询截断诊断

- 状态：DONE
- 目标：区分“图真的断了”和“查询被 limit/maxDepth 截断”。
- 涉及代码：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/audit/SastCallChainQueryService.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/audit/SastScanProperties.java`
- 任务：
  - [x] 查询前统计匹配 sink 总数。
  - [x] 日志输出 `sinkCount/rawPathCount/returnedPathCount/limited/maxDepth`。
  - [x] 当 `sinkCount > sinkScanLimit` 或 `rawPathCount >= limit` 时标记疑似截断。
  - [x] 支持按规则覆盖 `callChainLimit`。
  - [x] 命中路径或 sink 扫描上限后自动扩容重查，扩到硬上限仍不完整才保留截断告警。
- 验收：
  - 大项目规则未命中时能判断是否因为 limit 截断。
  - 日志足够定位具体 ruleId、pattern、projectId。

## P1：补齐高频断链边

### SAST-BREAK-P1-01 混编制品改为源码主图 + 字节码补边

- 状态：DONE
- 目标：避免源码优先时丢掉 Lombok、匿名类、lambda、桥接方法、编译器生成调用。
- 涉及代码：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/scan/CallGraphArtifactSplit.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/scan/CallGraphParseService.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/neo4j/service/CallGraphProjectAccumulator.java`
- 任务：
  - [x] 不再直接跳过同类 `.class`，改为解析后只补源码图缺失边。
  - [x] 为补边增加来源标记：`SOURCE / BYTECODE / SYNTHETIC`。
  - [x] 对同一 caller/callee 去重。
  - [x] 增加混编 golden test。
- 验收：
  - 同一类存在 `.java` 和 `.class` 时，节点不重复，边可合并。
  - Lombok/匿名类/lambda 相关边召回提升。

### SAST-BREAK-P1-02 接口、抽象类、Spring Bean 实现类补边

- 状态：DONE
- 目标：修补接口调用只连到接口方法，未连到实现类方法的问题。
- 详细说明：见 [controller-service-interface-impl-callgraph-fix.md](./controller-service-interface-impl-callgraph-fix.md)
- 涉及代码：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/utils/callgraph`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/neo4j/service/MethodCallGraphService.java`
- 任务：
  - [x] 预扫描类型继承关系：`implements / extends`。
  - [x] 识别 `@Service/@Component/@Repository/@Mapper`。
  - [x] 字段注入、构造注入、setter 注入类型为接口时补实现类边。
  - [x] 对接口方法调用补 `interface.method -> impl.method`。
  - [x] 加上最大实现数限制，防止误连爆炸。
- 验收：
  - `Controller -> Service interface -> ServiceImpl -> sink` 能成链。
  - 多实现时可解释、可限制、可配置。

### SAST-BREAK-P1-03 lambda / 方法引用 / Stream / 异步回调补链

- 状态：DONE
- 目标：修补 lambda 闭包和回调导致的调用图与污点断链。
- 涉及代码：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/utils/callgraph/AstInstructionMethodCallGraphGenerator.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/audit/parser/DefaultCodeParser.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/CPGFlowService.java`
- 任务：
  - [x] 为 lambda 建立伪方法节点：`lambda$line$n`。
  - [x] 建立 `caller -> lambda$line$n -> body calls`。
  - [x] 捕获变量作为 lambda 伪方法入参。
  - [x] 支持 `stream().map/filter/forEach/flatMap/ifPresent` 污点传播。
  - [x] 支持 `Thread/Runnable/Callable/Executor/CompletableFuture` 回调传播。
- 验收：
  - `input -> stream.map(x -> ...) -> sink(x)` 可追踪。
  - `input -> supplyAsync(() -> sink(input))` 可追踪。

## P2：增强复杂动态场景与工具化

### SAST-BREAK-P2-01 反射动态回退增强

- 状态：DONE
- 目标：在常量反射补边之外，有限支持动态方法名和类名。
- 涉及代码：
  - `backend/src/main/java/com/codeaudit/code_audit_backend/utils/callgraph/ReflectionCallGraphEnhancer.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/utils/callgraph/ReflectionBytecodeCallGraphEnhancer.java`
  - `backend/src/main/java/com/codeaudit/code_audit_backend/utils/callgraph/ReflectionTargetResolver.java`
- 任务：
  - [x] 类名已知、方法名未知：按参数数补候选方法，限制数量。
  - [x] 方法名已知、类名未知：按包前缀/上下文缩小全项目同名回退。
  - [x] 支持 `Map<String, Method>`、枚举方法名、静态配置常量传播。
  - [x] 为动态补边标记 `syntheticReason=reflection-dynamic-fallback`。
- 验收：
  - 常见反射注册表场景可召回。
  - 误连数量受配置上限控制。

### SAST-BREAK-P2-02 断链诊断 API / 页面

- 状态：DONE
- 目标：给研发和审计人员快速定位断链原因。
- 建议接口：
  - `GET /api/sast/chain-diagnostics?projectId=&from=&sinkPattern=`
- 输出字段：
  - [x] 最近可达节点。
  - [x] 缺失候选边。
  - [x] sink 匹配数量。
  - [x] 是否触发 limit/maxDepth。
  - [x] 是否被增量影响面过滤。
  - [x] 输出链级污点诊断状态。
  - [x] 是否污点断在某跳。
  - [x] 前端页面接入诊断结果。
- 验收：
  - 用户可以判断是调用图缺边、查询截断，还是污点跨跳失败。

### SAST-BREAK-P2-03 golden tests 覆盖断链矩阵

- 状态：DONE
- 目标：把断链场景固化为可回归测试。
- 测试矩阵：
  - [x] 重载方法。
  - [x] 接口到实现类。
  - [x] Spring 注入。
  - [x] lambda / Stream。
  - [x] CompletableFuture / Executor。
  - [x] 反射常量。
  - [x] 反射动态回退。
  - [x] 混编源码 + 字节码补边。
  - [x] 增量影响面 caller/callee。
  - [x] Neo4j 查询 limit 截断诊断。
- 验收：
  - 每个修复项都有至少一个单元测试或集成测试。

## 建议开发顺序

1. `SAST-BREAK-P0-02`：先修增量影响面方向，避免过滤误杀。
2. `SAST-BREAK-P0-03`：加查询截断诊断，建立判断依据。
3. `SAST-BREAK-P0-01`：固定 AST 算法基线，减少已知源码解析断链。
4. `SAST-BREAK-P1-01`：做混编字节码补边，提升召回。
5. `SAST-BREAK-P1-02`：做接口/Spring Bean 实现类补边。
6. `SAST-BREAK-P1-03`：做 lambda/Stream/异步回调补链。
7. `SAST-BREAK-P2-01`：增强动态反射。
8. `SAST-BREAK-P2-02`：做诊断 API / 页面。
9. `SAST-BREAK-P2-03`：持续补 golden tests。

## 变更记录

- 2026-07-06：创建整改待办，基于当前 SAST 断链分析拆分 P0/P1/P2。
- 2026-07-06：完成 `SAST-BREAK-P0-02`，修正增量影响面 caller/callee 深度方向并补充单元测试。
- 2026-07-06：推进 `SAST-BREAK-P0-03`，增加 sink 数量、路径数、截断标记诊断日志，并补充单元测试。
- 2026-07-06：完成 `SAST-BREAK-P0-01`，运行时统一归一 `JavaSource_graph`，非法值回退 `AST`，并对旧 `JavaParser` 算法输出风险日志。
- 2026-07-06：完成 `SAST-BREAK-P0-03`，规则新增可空 `callChainLimit` 覆盖值，查询日志输出有效 limit 和覆盖来源。
- 2026-07-06：推进 `SAST-BREAK-P1-01`，混编同类 `.class` 不再被分流阶段丢弃，CALLS 边记录 `SOURCE/BYTECODE/SYNTHETIC` 来源并按 caller/callee 去重合并。
- 2026-07-06：完成 `SAST-BREAK-P1-01`，补充混编 golden test，覆盖源码主图、同类字节码保留、匿名内部类字节码补边和来源标记。
- 2026-07-06：推进 `SAST-BREAK-P1-02`，预扫描记录接口/父类到实现类关系与 Spring stereotype，AST 调用接口方法时按上限补实现类方法边。
- 2026-07-06：完成 `SAST-BREAK-P1-02`，补充接口字段调用到单实现类方法的回归测试，并验证多实现超过上限时不补边。
- 2026-07-06：推进 `SAST-BREAK-P1-03`，AST 调用图为 lambda 建立 `caller -> lambda$line$n -> body calls` 伪方法链，并把捕获变量纳入伪方法参数。
- 2026-07-06：完成 `SAST-BREAK-P1-03`，DefaultCodeParser 递归分析 lambda body，使 stream/CompletableFuture 回调中的 sink 调用能生成捕获变量到实参的数据流关系。
- 2026-07-06：完成 `SAST-BREAK-P2-01`，动态反射回退支持已知类按参数数、未知类按包前缀、`Map<String, Method>` 注册表、枚举/静态配置方法名常量，并在写库 payload/Neo4j 关系上标记 `syntheticReason=reflection-dynamic-fallback`。
- 2026-07-06：推进 `SAST-BREAK-P2-02`，新增 `GET /api/sast/chain-diagnostics` 后端诊断 API，返回 sink 数、raw/returned path 数、limit 截断判断、指定入口直达情况、最近可达节点和缺失候选边提示。
- 2026-07-06：推进 `SAST-BREAK-P2-02`，诊断 API 支持可选 `changedFile` 影响面计算，返回增量过滤风险与链级污点诊断状态；前端 SAST 设置页接入断链诊断表单和结果展示。
- 2026-07-06：完成 `SAST-BREAK-P2-02`，诊断 API 支持 `taint=true` 对精确样本链执行 V2 污点逐跳诊断，返回每跳 PASS/TAINT_BREAK/MISSING_CLASS_SOURCE、污染实参索引和中断跳下标；前端展示污点 hops 表。
- 2026-07-06：完成 `SAST-BREAK-P2-03`，补充重载方法 AST golden test，并将接口/Spring、lambda/Stream、CompletableFuture、反射、混编、增量、Neo4j limit 截断等已落地回归测试纳入矩阵。
- 2026-07-06：补充逐跳污点诊断协调器单元测试，覆盖 V1 不支持返回与 V2 诊断委托，防止诊断入口回归。
- 2026-08-10：补充调用链查询自动扩容，`rawPathCount` 命中 limit 时按阶梯重查到 `scan.sast.call-chain-auto-expand-max-limit`，并使用 `limit + 1` 哨兵行区分刚好等于 limit 和真实截断。
- **2026-08-27：本文档记录的修复方式（每发现一个断链场景就补一个局部 patch）已被架构重构取代，详见 [`sast-chain-break-architecture-redesign.md`](./sast-chain-break-architecture-redesign.md)。该重构从根本上统一方法签名/描述符模型和 Neo4j 查询逻辑，避免同类 bug 在多处独立实现里反复冒出。**
