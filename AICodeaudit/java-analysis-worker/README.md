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
