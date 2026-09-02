# Java 轻量检测器质量基线

当前基线版本为 `lightweight-detector-quality/v1`，引擎版本为
`lightweight-detector/simple-audit-engine/1`。它只衡量 `SimpleAuditEngine` 对源码文本
fixture 的检测结果，**不是 Java 默认 SAST 生产流水线的端到端质量报告**。

报告中的机器可读边界为：

- `runnerKind=lightweight-detector`；
- `stagesExecuted=[fixture-text-read, SimpleAuditEngine.auditArtifactSecurityRules]`；
- `productionEquivalent=false`。

因此，即使报告中的 Precision/Recall 为 `1.0`、`passed=true`，也只能说明轻量检测器通过
当前 22 个文本样本，不能用于宣称默认引擎生产精度、跨方法污点正确性，或 CLASS/JAR/WAR
等非源码制品已被真实执行。

## 运行方式

后端要求 JDK 8：

```bash
JAVA_HOME=/path/to/jdk8 ./scripts/run-default-engine-quality-baseline.sh
```

默认输出为 `backend/target/default-engine-quality-report.json`，也可以把输出路径作为第一个参数。
脚本使用 Surefire 同进程模式，以兼容 JDK 8 在中文工作目录下的子进程路径编码问题。

## 报告内容

- 基线、引擎和 runner 身份；
- 实际执行阶段与是否等价于生产流水线；
- 每规则 TP、FP、FN、TN、Precision、Recall 与耗时；
- `regressions` 和 `uncoveredCaseIds`；
- 相对参考快照的 `relativeRuleDeltas`；
- `passed`，仅代表本轻量 runner 的语料和阈值通过。

缺失观测进入 `uncovered`，不计算为 TN 或“安全”。

## 语料标签边界

manifest 包含 SOURCE、CLASS、JAR、WAR、Spring Boot nested JAR 和 MIXED 等
`artifactKind` 标签，也包含多跳、重载、多态、字段、集合、sanitizer、异常流和框架入口等
语义标签。当前 runner 对所有 case 执行的仍然是：读取 `fixturePath` 为 UTF-8 文本，再调用
`SimpleAuditEngine.auditArtifactSecurityRules`。这些标签用于组织未来语料，不能视为对应制品阶段已执行。

## 当前阈值

- 每条规则最低 Precision：`0.85`；
- 每条规则最低 Recall：`0.80`；
- 任一 fixture 未执行：轻量基线失败；
- 任一规则没有实际分析样本：轻量基线失败。

## 仍缺少的发布门禁

已增加两条不冒充生产 E2E 的中间契约：

- `JavaDeepSemanticArtifactPipelineTest`：对真实 Spring Boot JAR 执行解包、class/source 索引、
  classpath 完整性检查、Worker 语义证明，并校验 Source provenance、Sink 危险槽位，以及
  ASM 调用点的 owner/name/JVM descriptor 和 `targetSetComplete`；
- `JavaDeepEvidenceAiContractTest`：校验 Worker 值流经 `UnifiedFinding/FindingEvidence` 落库后，
  AI context 仍能读取 proof status、`VALUE_FLOW_PARTIAL`、Source provenance、Sink slots、
  `resolvedTargets/targetSetComplete/targetResolutionReason`，以及 CFG/SSA、phi、过滤支配和降级字段。

`java-analysis-worker-0.15.0` 另增加源码-only 绑定、方法内路径、局部抽象堆、受约束 DTO/Builder、递归摘要、List 跨容器视图、Map 常量键、Optional、二维数组和 arraycopy 摘要回归：同 owner 重载交换声明顺序仍为
`INCONCLUSIVE`，接口双实现且 receiver 未收窄时保留两个目标并标记不完整，唯一 receiver/实参
类型才允许 descriptor 绑定支持 `PROVEN`。List/一维数组 allocation-site points-to 已覆盖同实例别名、
不同实例隔离、变量重绑、分支多目标、唯一强更新和多目标弱更新；未知方法逃逸会保留污点并记录
`dataflow_heap/HAVOC`。数组另覆盖安全/污点/未知常量下标、强覆盖和未知调用逃逸。历史 JVM Sink descriptor 迁移也会保留并校验 `expectedSinkDescriptor`，
不匹配重载不会进入候选；部分分支过滤、提前返回支配、循环零次执行、try/catch 异常边和 CFG 预算耗尽均有回归。DTO/Builder 仅在单参数显式写入本类字段且返回约束可见时识别 `setXxx`、`withXxx` 和字段同名 fluent 方法；`return this.field` 按实际 receiver 读取同一 allocation-site field cell。递归/互递归使用 SCC 有界迭代，参数返回在每个调用点重新绑定实参；未知 fluent API 不会被隐式当作透传或 clean。

本轮还覆盖有限的 List 跨容器摘要：`subList(from,to)` 在边界和 receiver 唯一可知时复用底层 allocation-site 并记录 offset/length，
`iterator().next()` 记录底层 allocation-site 与 cursor，`toArray()` 将已知 List cell 复制到新的数组 allocation-site；视图边界未知、多目标 iterator 或未知结构分别写入
`COLLECTION_VIEW_INCOMPLETE`、`ITERATOR_STATE_INCOMPLETE` 或 `HEAP_POINTS_TO_INCOMPLETE`，最终不得升级为确定 `PROVEN`。

AI 代码补充流程已增加结构化按需请求合同：模型可返回 `need_more_information=true`、
`information_request_reason` 和 `requested_methods`（一个或多个完整 JVM/JNI 方法签名）；后端仅从当前 finding 的
调用链/值依赖证据闭包中解析并提供方法体，未知或歧义方法返回不可提供说明，不做全项目任意方法名搜索。
旧的 `status=processing + method` 单方法协议继续兼容。分段模式下，模型明确点名方法会优先触发补发，不等待普通批次耗尽。

缺陷审计前端已同步支持这套多轮协议：首轮 SSE `prompt` 补全“提问 #1”，后续 prompt 独立显示为
“提问 #2/#3”；补码摘要列出方法完整签名，完整代码保存在该轮原始发送内容中。审计结束后无条件按
`messageTime + id` 回读 `defect_audit:{defectId}` 的完整 `prompt/response` 历史，避免首轮已有原文时跳过后续消息。
前端生产构建已通过；真实 Dify 多轮 UI 自动化仍应纳入 `production-pipeline-e2e` 门禁。

这两条契约已分别保护 semantic-worker 和后端证据交界，但尚未在同一 runner 中启动
真实 Neo4j/MySQL，也没有执行确定性 fake model，因此 `productionEquivalent` 仍不成立。

默认 Java 引擎发布前仍需新增独立的 `production-pipeline-e2e` runner，真实执行：

```text
制品上传/解包 -> 调用图 -> 候选查询 -> 污点证明
-> FindingEvidence 落库 -> AI context 构建 -> 确定性 fake model 断言
```

该 runner 必须使用真实 CLASS/JAR/WAR/嵌套 JAR，验证 `proofStatus`、降级原因、值流步骤、
证据完整性、调用目标集和 AI 上下文；任何必需阶段未执行时必须 `passed=false`。在该 runner 落地前，
本文件描述的轻量基线不得更名或对外表述为“默认引擎质量基线”。

## 2026-08-17 P1 调用绑定验证

- Java Worker 全量：65 tests，0 failures，0 errors；
- 后端规则迁移、证据持久化和 AI context 范围回归：27 tests，0 failures，0 errors；
- 后端在中文工作目录中使用 JDK 8 和 `-DforkCount=0`；
- 本轮 Worker 语义版本为 `java-analysis-worker-0.5.0` / `java-deep-semantic/3`；方法内 CFG/SSA
  证据不会把整体 envelope 升级为 complete，异常近似、堆/容器和动态目标仍写入降级边界；
- 上述结果仍是 Worker/合同测试，不包含真实 Neo4j/MySQL 和 deterministic fake model，
  因而不改变 `productionEquivalent=false` 的结论。

## 2026-08-18 P1 List/调用返回语义验证

- Java Worker 全量：74 tests，0 failures，0 errors；新增 List `remove` 位移、常量 `get(0)/get(1)`、未知索引降级和 benchmark 风格跨方法返回回归；
- `valuesList.remove(0); return valuesList.get(1)` 不再把被移位后的安全常量证明为污点；`get(0)` 仍可证明污点到达；未知索引写入 `COLLECTION_INDEX_INCOMPLETE` 并最高降为 `INCONCLUSIVE`；
- 普通方法调用赋值不再把调用实参当作返回值，返回传播必须来自方法摘要/显式建模；这修复了 `new Test().doSomething(request, param)` 对安全返回值的二次误染污；
- 语义版本升级为 `java-analysis-worker-0.6.0` / `java-deep-semantic/4`；后端 FindingEvidence/AI 合同测试同步升级；
- 该轮仍未执行真实 Neo4j/MySQL production-pipeline E2E，`productionEquivalent=false` 结论不变。

## 2026-08-18 P2 局部抽象堆验证

- Java Worker 全量：83 tests，0 failures，0 errors；新增同实例 List 别名、别名清空、不同实例隔离、变量重绑、分支多目标读取、污点条件不污染安全元素、多目标弱更新、未知方法接收 List 逃逸和未知方法返回 List 回归；
- List 状态已由“变量名 -> ListState”升级为“变量 points-to 集 -> allocation-site heap state”。唯一 allocation target 执行强更新，多目标执行旧/新状态弱合并；分支 points-to 取并集；新 allocation site 不污染旧对象；
- 未知调用接收或返回 List 时执行 heap `HAVOC`，保留已有污点 cell 或未知摘要。Sink 证据携带 `dataflow_heap`，并以 `HEAP_ESCAPE_UNKNOWN` 降级；多目标读取/弱更新以 `HEAP_POINTS_TO_INCOMPLETE` 降级；
- `TaintEvidence.incompleteReason` 已替代单一布尔值，`COLLECTION_INDEX_INCOMPLETE`、`HEAP_POINTS_TO_INCOMPLETE`、`HEAP_ESCAPE_UNKNOWN` 和 `VALUE_FLOW_INCOMPLETE` 可分别落入 `controlFlowDegradationReasons`；
- 语义版本升级为 `java-analysis-worker-0.7.0` / `java-deep-semantic/5`；后端持久化合同验证 `dataflow_heap` attributes 不丢失；
- 该轮仍未执行真实 Neo4j/MySQL production-pipeline E2E，也未完成跨方法对象摘要、数组/iterator/subList 和完整动态目标闭包，`productionEquivalent=false` 结论不变。

## 2026-08-18 P2 一维数组抽象堆验证

- Java Worker 全量：91 tests，0 failures，0 errors；`JavaDeepAnalyzerTest` 为 69 tests；
- 新增一维数组字面量初始化、常量下标安全读取、污点读取、未知下标读写、别名、常量下标强覆盖和未知方法逃逸回归；
- 数组变量复用 allocation-site points-to/heap 状态，引用赋值保留别名，唯一目标强更新，多目标在 CFG 合流后弱更新；
- 未知数组下标保留可能污点并写入 `ARRAY_INDEX_INCOMPLETE`；数组进入未知方法执行 heap `HAVOC`，证据写入 `dataflow_heap/HEAP_ESCAPE_UNKNOWN`；
- 数组读取使用 `dataflow_container(operation=array_read)`，后端现有证据持久化合同无需引入不兼容 schema；
- receiver-sensitive 字段摘要第一阶段已完成：同实例 setter/getter、局部对象别名、不同实例隔离、字段强/弱更新，以及 `STRONG_FIELD_WRITE`、`WEAK_FIELD_WRITE`、`FIELD_READ` 的 `dataflow_heap` 证据；源码-only 别名调用会从唯一 allocation-site 回推具体类型，保持唯一 setter/getter 目标的 `PROVEN`；
- 同类多实例字段回归验证 receiver 歧义会写入 `HEAP_POINTS_TO_INCOMPLETE` 并降为 `INCONCLUSIVE`，不同实例不会串污；
- 语义版本升级为 `java-analysis-worker-0.8.0` / `java-deep-semantic/6`；后端 FindingEvidence/AI 合同同步校验新版本；
- 本轮仍未完成跨方法对象参数/返回、static/singleton 字段、多维数组、`System.arraycopy`、iterator/subList、完整动态目标闭包和真实 Neo4j/MySQL production-pipeline E2E，`productionEquivalent=false` 结论不变。

## 2026-08-18 P2 receiver-sensitive 字段摘要验证

- Java Worker 全量：93 tests，0 failures，0 errors；`JavaDeepAnalyzerTest` 为 71 tests；
- 新增同实例 setter/getter 字段读写、同实例局部别名和不同实例隔离回归；唯一 receiver 生成 `STRONG_FIELD_WRITE` 与 `FIELD_READ`，多 receiver 生成 `WEAK_FIELD_WRITE` 并保留 `HEAP_POINTS_TO_INCOMPLETE`；
- 源码-only 调用绑定会从唯一 allocation-site 回推别名的具体类型，修复 `alias.setPending(...)` 被错误标记为 `TARGET_SET_INCOMPLETE` 的降级；多个不同运行时类型不会被错误收窄；
- Worker 语义版本保持 `java-analysis-worker-0.8.0` / `java-deep-semantic/6`；后端三项证据/AI 合同测试通过，`dataflow_heap` 字段证据未丢失；
- receiver-sensitive 字段摘要仍限于调用方局部 allocation-site；跨方法对象参数/返回、DTO/Builder heap effect、static/singleton 状态和真实 Neo4j/MySQL production-pipeline E2E 仍未完成，`productionEquivalent=false` 结论不变。

## 2026-08-19 P2 跨方法对象参数/返回摘要验证

- Java Worker `JavaDeepAnalyzerTest` 语义测试：74 tests，0 failures，0 errors；
- `java-analysis-worker-0.11.0` / `java-deep-semantic/9` 在唯一调用目标且 points-to 可确定时，将 caller allocation-site 绑定到 callee 对象参数；callee 内 setter/getter 以及受约束 fluent Builder 的 `STRONG_FIELD_WRITE`、`WEAK_FIELD_WRITE`、`FIELD_READ` 继续落到同一 `allocationSite#field`，`build()` 的 `return this.field` 可重放为 `FIELD_READ`；递归/互递归组件使用最多 8 轮 SCC 传播，参数依赖返回会按调用点重新检查实参，避免跨调用点串污；
- callee 直接返回对象参数或已知对象 allocation-site 时，caller 接收变量继承 points-to；新增跨方法参数、对象返回和多实例未知参数回归；
- 多 allocation-site、多个运行时类型、未知目标仍保留 `CALL_TARGET_SET_INCOMPLETE`/`INCONCLUSIVE`，不会伪造 `PROVEN`；
- 后端三项证据/AI 合同测试通过；全量 Worker 的 HTTP Controller 测试在受限环境因随机端口绑定被系统拒绝，语义测试和非 HTTP 测试通过；真实 Neo4j/MySQL production-pipeline E2E 仍未执行，`productionEquivalent=false` 结论不变。

## 2026-08-19 P2 DTO/Builder 摘要验证

- Java Worker `JavaDeepAnalyzerTest`：79 tests，覆盖 `withXxx`、字段同名 fluent setter、`build()` 的 `return this.field`、未知 fluent API、不同 Builder 实例及条件表达式合流；
- `java-analysis-worker-0.11.0` / `java-deep-semantic/9` 仅在单参数、显式字段写入和 fluent 返回约束均满足时建立 Builder field effect，唯一 receiver 写入为 `STRONG_FIELD_WRITE`，`build()` 读取为 `FIELD_READ`；递归预算耗尽或参数无法重绑定时保持 `INCONCLUSIVE`；
- 不同 allocation site 的 Builder 状态隔离；多 receiver 合流使用 `WEAK_FIELD_WRITE` 并写入 `HEAP_POINTS_TO_INCOMPLETE`，最终 verdict 为 `INCONCLUSIVE`；名称相似但无明确写入的 fluent API 不会被伪造成透传；
- 后端沿用 `dataflow_heap` 证据 schema，仅将持久化算法版本升级为 `java-deep-semantic/9`。真实 Neo4j/MySQL production-pipeline E2E 仍未执行，`productionEquivalent=false` 结论不变。

## 2026-08-19 P2 递归 SCC 摘要验证

- Java Worker `JavaDeepAnalyzerTest`：82 tests，新增自递归、互递归和同一递归 helper 不同调用点参数隔离回归；
- `java-analysis-worker-0.11.0` / `java-deep-semantic/9` 使用 Tarjan SCC 识别递归组件，最多 8 轮单调传播；递归值流附加 `RECURSIVE_SUMMARY_INCOMPLETE`，不得输出确定 `PROVEN`；
- 参数依赖返回会按当前调用点重新绑定实参，避免 `normalize(request)` 的污点污染 `normalize("fixed")`；预算或绑定不完整时保留 `INCONCLUSIVE`；
- 后端三项证据/AI 合同测试通过，算法版本已同步为 `java-deep-semantic/9`。真实 Neo4j/MySQL production-pipeline E2E 仍未执行，`productionEquivalent=false` 结论不变。

## 2026-08-19 P2 List 视图与跨容器摘要验证

- Java Worker `JavaDeepAnalyzerTest`：86 tests，0 failures，0 errors；新增 `subList` 污点读取、`iterator().next()` 污点读取、`toArray()` 跨容器传播和未知视图边界降级回归；
- `java-analysis-worker-0.12.0` / `java-deep-semantic/10` 在唯一 List allocation-site 且边界可确定时复用底层 ListState，视图 mutation 通过 offset/length 映射到底层；iterator 使用底层 cursor，`toArray()` 复制已知 cell 后可继续进行数组常量下标读取；
- 未知视图边界写入 `COLLECTION_VIEW_INCOMPLETE`，多 receiver 或 iterator 状态不可确定写入 `ITERATOR_STATE_INCOMPLETE`/`HEAP_POINTS_TO_INCOMPLETE`，后端三项证据/AI 合同测试校验版本和 `dataflow_container`/`dataflow_heap` 字段不丢失；
- 本轮仍未执行真实 Neo4j/MySQL production-pipeline E2E；Map/Optional 仅完成 Worker 局部摘要，长度区间、多维数组、`System.arraycopy`、完整库效果和任意对象 alias graph 仍未完成，`productionEquivalent=false` 结论不变。

## 2026-08-19 P2 Map 常量键摘要验证

- Java Worker `JavaDeepAnalyzerTest`：93 tests，0 failures，0 errors；新增 Map 常量键污点读取、键隔离、同实例别名、不同 allocation-site 隔离、同键安全覆盖、未知键降级和未知方法逃逸回归；
- `java-analysis-worker-0.13.0` / `java-deep-semantic/11` 以 allocation-site points-to 保存 Map 状态，`put/get/remove/clear` 在常量键上执行 entry 级强更新；多目标合流执行弱合并，未知 key 写入 `MAP_KEY_INCOMPLETE`，未知方法逃逸写入 `HEAP_ESCAPE_UNKNOWN`，均保持 `INCONCLUSIVE` 护栏；
- Map 读取证据使用 `dataflow_container(operation=map_get)`，沿用现有 `dataflow_heap`/`dataflow_container` 合同；后端持久化和 AI 合同测试已同步版本为 worker `0.13.0`、算法 `java-deep-semantic/11`；
- 本轮仍未执行真实 Neo4j/MySQL production-pipeline E2E；Optional 仅完成局部摘要，长度区间、多维数组、`System.arraycopy`、完整库效果和任意对象 alias graph 仍未完成，`productionEquivalent=false` 结论不变。

## 2026-08-19 P2 Optional 摘要验证

- Java Worker `JavaDeepAnalyzerTest`：99 tests，0 failures，0 errors；新增 Optional `of/get`、present safe fallback、empty fallback、`ofNullable` unknown presence、alias/不同 allocation-site 隔离和未知 mapper 回归。
- `java-analysis-worker-0.14.0` / `java-deep-semantic/12` 以 allocation-site points-to 保存 Optional 状态：`PRESENT/EMPTY/UNKNOWN` presence 和 contained `ListCell` 同步进入 CFG `FlowState`；`ofNullable`、分支合流、多目标 alias 保留 `OPTIONAL_STATE_INCOMPLETE` 或 `HEAP_POINTS_TO_INCOMPLETE`。
- `get()` 与 `orElse(default)` 生成 `dataflow_container(operation=optional_get|optional_orElse)`；`map/flatMap` 的未知 lambda、`filter` 的未知 predicate 不建立 clean 摘要，最终最高为 `INCONCLUSIVE`。后端持久化和 AI 合同测试已同步 worker `0.14.0`、算法 `java-deep-semantic/12`。
- Worker compile、JavaDeep 全量回归和后端三项合同测试通过；本轮仍未执行真实 Neo4j/MySQL production-pipeline E2E，长度区间、多维数组、`System.arraycopy`、完整库效果和任意对象 alias graph 仍未完成，`productionEquivalent=false` 结论不变。

## 2026-08-19 P2 数组长度、多维数组与 arraycopy 摘要验证

- Java Worker `JavaDeepAnalyzerTest`：102 tests，0 failures，0 errors；新增二维数组常量下标、`System.arraycopy` 精确复制和未知复制长度降级回归。
- `java-analysis-worker-0.15.0` / `java-deep-semantic/13` 为数组状态增加 `lengthMin/lengthMax`，支持固定长度初始化、二维 row heap 和常量二维读写；未知维度/长度写入 `ARRAY_LENGTH_INCOMPLETE` 或 `ARRAY_INDEX_INCOMPLETE`。
- `System.arraycopy` 在源/目标 allocation-site、起点和长度均为常量时逐 cell 复制并记录 `dataflow_container(operation=array_copy)`；未知参数写入 `ARRAY_COPY_INCOMPLETE`，不升级为 `PROVEN`。
- Worker 全量回归、compile、后端三项证据/AI 合同测试通过；真实 Neo4j/MySQL production-pipeline E2E 仍未执行，更多数组形状、完整库效果和任意对象 alias graph 仍未完成，`productionEquivalent=false` 结论不变。
