# Java Analysis Worker

`java-analysis-worker` 是 `JAVA_DEEP` 引擎的独立 JDK 17+ Sidecar。主后端仍保持 JDK 8，
通过 HTTP 协议提交分析任务、查询状态、取消任务并拉取统一结果。

当前版本已经落地 Worker 协议和轻量语义分析：读取源码/配置文本，按 rulePack 中的
source、sink、sanitizer 模式建立方法内数据流，并支持同文件跨方法参数传播和跨文件
receiver 直接调用传播。Worker 会识别字段/局部变量类型和 `implements`，可将接口 receiver
保守分派到实现类方法，并为“方法形参可流入 sink”的过程建立方法摘要。Worker 也会跟踪
明确的 `this.field = tainted`、可解析的 `field = tainted` 字段流，并支持显式 `return tainted`
返回到调用方赋值，还会对 `setXxx/getXxx` JavaBean 访问器和 `add/put/offer/set`
这类容器写入建立变量级污点。结果会区分
`PROVEN` 与 `CANDIDATE`。后续在本服务内接入 SootUp/WALA、类型推导、别名分析、
上下文敏感数据流和框架模型，不需要再修改项目配置里的引擎编码。

Worker 任务是异步执行的。`POST /worker/v1/analysis-runs` 返回后，状态会在
`QUEUED`、`RUNNING`、`COMPLETED`、`FAILED`、`CANCELLED` 之间流转。状态响应会带上
`submittedAt`、`startedAt`、`completedAt`、`queueDepth` 和 `activeCount`。

## 规则来源

主后端提交 `JAVA_DEEP` 分析任务时，会把当前启用的 `sast_rules` 转换为
`analyzerOptions.rulePack`：

- `kind=SINK_TAINT` 表示污点规则；
- `sourceKinds` 表示默认来源类型，例如 `web.request`；
- `sourcePatterns` 表示源码层 source 模式，例如 `getParameter`、`@RequestParam`；
- `sinkPatterns` 来自现有 SAST 规则的 `pattern`；
- `sanitizerPatterns` 表示净化/参数化模式，例如 `escapeHtml`、`PreparedStatement`；
- `version` 是规则包指纹，用于缓存失效和结果追溯。

规则管理页面也支持 JavaDeep 高级配置：

- `javaDeepSourcePatterns`：覆盖默认 sourcePatterns，支持 JSON 数组、换行或逗号分隔；
- `javaDeepSinkPatterns`：覆盖默认 sinkPatterns，支持多个 sink；
- `javaDeepSanitizerPatterns`：覆盖默认 sanitizerPatterns；
- `javaDeepOptionsJson`：合并到 rulePack 的 `options`，例如 `{"maxHits": 20}`。

上述字段为空时保持兼容模式：source/sanitizer 使用后端默认模型，sink 使用原有 `pattern`。
主后端会在创建、更新和导入规则时校验 `javaDeepOptionsJson` 必须是 JSON 对象。
Pattern 字段保持宽松解析，支持 JSON 数组、普通正则、换行或逗号分隔文本。
更新规则时只会去除 `pattern` 首尾空白，不会删除表达式内部空格。

规则管理弹窗提供 JavaDeep 试跑入口。前端会把当前规则表单和一段样例代码提交到主后端
`POST /api/sast-rules/java-deep/preview`，主后端再调用 Worker `POST /worker/v1/rule-preview`。
试跑只使用内联样例代码和临时 rulePack，不会创建扫描任务，也不会写入漏洞结果。

当前 Worker 的规则执行流程：

1. 为规则匹配构建去除注释、字符串和字符字面量内容的代码视图，避免样例文本或注释误触发 source/sink；
2. 对纯单词字面量 pattern 使用词边界匹配，避免 `exec` 命中 `execute`、`getParameter` 命中 `getParameterCount`；
3. 识别方法边界和 Spring MVC / Servlet 请求入口；
4. 将 source 赋值给局部变量时标记为 tainted；
5. 在方法内传播 `a = b`、字符串拼接、Builder 风格调用中的弱别名；
6. 对同文件直接方法调用执行固定点参数传播，传播前同样使用代码视图解析调用，并跳过方法声明行里的伪调用；调用实参数量必须与形参数量一致，若实参类型可推断，还会过滤明显不兼容的同名重载；
7. 对跨文件 `receiver.method(taintedArg)` 执行保守参数传播，receiver 解析也基于代码视图，并过滤同名不同参数个数或明显不同参数类型的重载方法；
8. 若 receiver 能解析到接口、父类或具体类，优先传播到匹配类/实现类/子类方法，并支持项目内 `extends` / `implements` 的递归类型关系；当变量声明为父类/接口但初始化为 `new Concrete()` 时，receiver 分派优先使用具体初始化类型；
9. 为每个方法建立参数到 sink 的轻量摘要；
10. 调用方传入 tainted 实参、调用签名兼容且命中 callee 摘要时，生成摘要证据，并可把同一 sink 的 `CANDIDATE` 提升为 `PROVEN`；
11. 跟踪明确 `this.field` 和未被局部变量遮蔽的同名字段写入/读取，支持跨方法字段污点证明；
12. 对 `lhs = callee()` 这类调用赋值，若调用签名兼容且 callee 存在 tainted return，则把返回值传播到 lhs；
13. 对 `collection.add/offer/set(tainted)` 建立容器变量级污点；对 `map.put("key", tainted)` 建立常量 key 级污点，只有 `map.get("key")` 命中相同 key 时才继续传播；
14. 对 `setXxx(tainted)` 和 `lhs = getXxx()` 建立 JavaBean 字段访问器传播；
15. 命中 sanitizer 后停止证明；
16. sink 语句命中后优先解析 sink 调用参数，只有 sink 参数表达式引用 tainted 变量时输出
    `PROVEN`、数据流证据和 `n0->...->x` 关系链；
17. sink 命中但未证明 tainted 变量时保留 `CANDIDATE`。

`stageMetrics` 会返回 `provenFindingCount`、`candidateOnlyFindingCount`、
`interproceduralFindingCount`、`semanticMethodCount`、`crossFilePropagationCount`、
`typedReceiverPropagationCount`、`interproceduralPropagationCount`、`fieldTaintPropagationCount`、
`returnTaintPropagationCount`、`collectionTaintPropagationCount`、`accessorTaintPropagationCount`、
`methodSummaryCount` 和 `summaryBasedFindingCount`，用于评估规则质量和后续基准集对比。

## API

### 权限与业务流程调查图

自 `java-analysis-worker-0.16.0` 起（当前 `0.17.0`），在分析结果的 `callGraph` 导出
`java-source-call-graph/1`：源码声明、带类型/参数个数约束的候选调用边，以及
`discoveryDebts`。该图不替换既有规则分析，`completeness` 固定为 `PARTIAL`；
调用边不证明运行时可达、资源身份、鉴权覆盖或执行顺序。

声明 `sourceBoundary` 使用原始 UTF-8 文件字节 SHA-256 与字节范围，支持 BOM、
CRLF、tab 和 Unicode。inline 预览/按行重建、截断、嵌套归档、坏编码、解析失败
或暂不支持的 Unicode escape 不生成完整原始源码边界。重载、虚分派、继承、
构造器链及延迟 callable 的未解析范围保留中性债务，不默认为安全。

调查限额为 512 个 Java 源文件、32 MiB 源码、50000 个声明、100000 条边/调用点、
1000000 次目标匹配、单调用 32 个候选；超限返回债务。backend 继续通过现有扫描
清单冻结 facts，保留图债务，使用原源码工具及最终输入回执进行后续审计。

提取阶段仅为完整、可寻址的 Java 源码额外保留原字节，累计最多 32 MiB。
可用 `java-analysis-worker.max-retained-source-bytes` 降低此限额（值钳制为 0—32 MiB）；
超限仅丢弃额外的原字节副本，仍保留既有规则行视图，并导出
`JAVA_SOURCE_BYTES_RETENTION_LIMIT` 债务。不为配置文件重复保留原字节。

跨 JDK 验证可在运行 `JavaSourceCallGraphExporterTest` 时传入
`-Dauthz.java.worker.fixtureDir=/absolute/temporary/path` 生成实际 worker JSON 和源码 ZIP，
再以相同属性在 JDK8 backend 运行 `AuditFlowExecutionDatabaseTest`，覆盖冻结计划、
Native 取码/独立复核、cap 和恢复。默认未传此属性时，跨 JVM 用例明确跳过，不能据
普通单测通过声称已完成这项验收。具体运行记录及当前常规 worker 测试入口的既有
心跳测试编译阻断见仓库 `docs/Agent权限与业务逻辑审计整改开发进度-2026-11-17.md` §3.7。

`0.17.0` 另在结果顶层输出独立的 `businessRelationFacts`，schema 为
`business-relation-graph/1`，adapter 为 `java-business-relations/1`。当前支持显式
`jakarta.persistence` / `javax.persistence` Entity/Table/字段 Id/EmbeddedId 声明，
以及通过明确 import 绑定的 JpaRepository/CrudRepository/ListCrudRepository
实体泛型与直接字段接收者调用。导出实体/键声明、repository 声明和调用点的原字节来源；
不同 repository 显式指向同一实体可进入同一候选 FLOW，不再只依赖 receiver 拼写。

该关系图恒为 `PARTIAL`。连接、对象键实例、主体/租户/政策、参数数据流、动态执行、
事务和幂等关系仍未证明；方法名只作操作候选，不证明真实副作用。通配 import、
重复类型、自定义覆盖、泛型继承、属性访问键和延迟 callable 不猜测绑定。
上限为 512 文件、32 MiB 原始源码、4096 顶层类型、10000 操作、单实体 32 个键、
单调用 16 参数（每个 256 字符）、500 条含汇总的债务；触限明确留债。
backend 继续绑定制品摘要并核对每个来源的文件摘要、字节/行列范围和独立方法归属。
元信息读取不登记模型送达；当前实体候选 FLOW 的连接/键/政策债务强制保持 OPEN，
即使脚本模型对全部源码 claims 回 SATISFIED 也不能冒充关系已证明。

运行 `JavaBusinessRelationExporterTest` 时可传
`-Dauthz.java.business.fixtureDir=/absolute/temporary/path` 生成真实资源事实制品，
随后在 JDK8 backend 用同一属性运行 `AuditBusinessRelationGraphTest` 和
`AuditFlowExecutionDatabaseTest`，分别验证生产清单冻结，以及 H2/Native/独立复核/cap/恢复。
这两项跨 JVM 用例默认明确跳过；不能把手工契约数据或未开启的测试当作真实 worker 验收。

```http
POST /worker/v1/analysis-runs
GET  /worker/v1/analysis-runs/{analysisRunId}
POST /worker/v1/analysis-runs/{analysisRunId}/cancel
GET  /worker/v1/analysis-runs/{analysisRunId}/result
POST /worker/v1/rule-preview
GET  /worker/v1/capabilities
```

取消请求会优先设置取消标记，再中断运行中的任务；分析器在文本提取、源点发现和规则匹配
阶段都会检查取消信号。结果接口仅在任务完成后返回数据，未完成时会返回 `409`。

鉴权使用可选请求头：

```http
X-Worker-Token: <JAVA_ANALYSIS_WORKER_ADMIN_TOKEN>
```

## 独立 CLI 扫描模式（--cli）

不部署平台、不启动 Spring 容器，`java -jar` 直接对 Java 源码目录或 jar/war/zip 制品执行
一次静态扫描并输出报告（GitHub Release 的 `aicodeaudit-java-engine-cli-*.tar.gz` 即此形态，
包内 jar 名为 `java-scan-cli.jar`）。分析器与 HTTP worker 完全同体（`JavaDeepAnalyzer`），
无需数据库、Redis 或 LLM API key。

```bash
# 基本用法（内置 31 条出厂规则，等同平台 sast_rules 默认目录）
java -jar java-scan-cli.jar --cli --source /path/to/project

# 指定输出与格式（默认 both，生成 <out>.json 与 <out>.md）
java -jar java-scan-cli.jar --cli --source /path/to/project --out report --format both

# 自定义规则包（复制包内 default-rulepack.json 修改后使用）
java -jar java-scan-cli.jar --cli --source /path/to/project --rulepack my-rules.json

# 查看帮助
java -jar java-scan-cli.jar --cli --help
```

- **JSON 报告**：与 worker-v1 结果契约同构（findings/metrics/warnings/callGraph 等），便于 CI 集成。
- **Markdown 报告**：人读摘要——严重度分布、发现列表（规则/位置/证明状态/置信度/证据链）。
- **退出码**：`0` 无发现，`1` 存在发现（扫描器惯例，可在 CI 中按需忽略），`2` 参数或执行错误。
- **内置默认规则包**：`src/main/resources/cli-default-rulepack.json`，由 backend-scan-orch 的
  `DefaultSastRuleCatalog` 经生产映射导出，sink 模式额外并入文本级 `sourceCodePattern`
  （worker 按源码行文本匹配）。漂移由 `DefaultJavaDeepRulePackSyncTest` 门禁，变更后重新生成：
  `mvn -pl backend-scan-orch test -Dtest=DefaultJavaDeepRulePackSyncTest -Dcli.rulepack.regen=true`。

要求：JDK 17+。

## 本地启动

```bash
cd java-analysis-worker
mvn spring-boot:run
```

主后端本地配置：

```properties
analysis.java-deep.worker.enabled=true
analysis.java-deep.worker.endpoint=http://127.0.0.1:18083
analysis.java-deep.worker.api-key=
analysis.java-deep.worker.fallback-to-compat=true
```

如果 Worker 关闭或执行失败，且 `fallback-to-compat=true`，主后端会自动回落到兼容模式，
复用现有内置 SAST 执行与落库路径。

## 引擎心跳

空 `ENGINE_HEARTBEAT_SERVER_URL` 时不启动心跳（一条 INFO）。compose 默认指向 `http://backend:8082`，token 与 backend `engine.registry.heartbeat-token` 相同（`ENGINE_HEARTBEAT_TOKEN`）。失败不影响扫描。
