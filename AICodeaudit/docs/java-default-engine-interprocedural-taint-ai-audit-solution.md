# Java 默认引擎跨方法污点语义与 AI 审计证据增强方案

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

> **文档状态**：P0 止血项已实施；P1 调用绑定、方法内 CFG/SSA、精确 List 常量索引、默认引擎零边/单方法 Sink 和附加检测器覆盖边界已实施；P2 allocation-site List、数组、receiver-sensitive 字段和跨方法对象摘要第一阶段已实施。2026-08-20 已补齐 AI 按需补码的运行时 JSON 抗污染、内部类 JNI 签名取码、所有审计视图的多轮展示，以及 `DEFAULT-P1-01`、`DEFAULT-P1-05`；static/singleton 状态、动态目标与 production-pipeline E2E 仍待完成
>
> **适用范围**：AICodeaudit Java 默认 SAST 引擎、污点证明、漏洞证据落库、批量 AI 审计
>
> **核心问题**：污点值经过项目方法或类方法处理后再进入 Sink 时，仅发送方法调用链不足以判断污点是否仍然存在、是否被安全处理

## 1. 结论摘要

当前问题的本质不是“调用链少发了一帧代码”，而是平台把三种语义不同的图混在了一起：

1. **调用图（Call Graph）**只能回答“方法 A 是否可能调用方法 B”；
2. **数据流/值流图（Data/Value Flow）**才能回答“`param` 的值是否参与了 Sink 参数的计算”；
3. **控制流图（CFG）**才能回答“过滤、覆盖或拒绝逻辑是否支配了所有可到达 Sink 的路径”。

整改前，AI 审计上下文主要由 `call_graph` 中的 `CALLS` 路径生成。P0 已增加 FindingEvidence 上下文和 Sink 参数局部反向切片，使示例中的 `doSomething` 能作为值依赖方法进入 AI 上下文；P1 已把 Worker 调用点升级为 `owner + name + descriptor` 绑定，并完成方法内 source-line CFG、局部 SSA 版本、phi 合流、提前返回、循环不动点、sanitizer 支配证明，以及 List 常量索引和 `remove` 位移第一阶段。当前 P2 已把 List、一维数组和对象字段状态从变量名提升为 allocation-site 抽象堆，并在唯一调用目标下传递对象参数/返回的 points-to：别名复制 points-to 集，唯一目标强更新，多目标弱更新，分支合流取并集，未知调用对逃逸对象执行 heap havoc 并携带原因码。数组已支持字面量初始化、常量下标读写、别名、覆盖和未知下标降级；receiver-sensitive 字段摘要已支持同实例 setter/getter 精确读写、不同实例隔离、同实例局部别名和字段写入/读取 `dataflow_heap` 证据。普通方法调用的实参不会再被通用赋值逻辑错误当作返回值；未知索引、未知 points-to、未知逃逸和不完整调用目标仍保留污点但降为 `INCONCLUSIVE`。默认污点引擎仍没有完整异常语义、static/singleton 状态、任意对象 alias graph 和全部动态目标，因此本例的自动 `NOT_REACHABLE` 证明仍属于下一阶段。

推荐采用两层方案：

- **近期止血**：AI 上下文从“调用链驱动”升级为“统一证据 + 值依赖方法驱动”，把 Sink 参数反向切片涉及的侧向被调方法一并发送，并且证据不完整时输出 `INCONCLUSIVE`，不能自动归为“不是漏洞”。
- **根治方案**：在 Java 分析 Worker 中建设以 Sink 为锚点、支持 CFG/SSA、跨过程方法摘要、类型相关 sanitizer 和抽象堆/容器状态的语义证明器；Neo4j 调用图继续负责候选发现，不再单独承担污点正确性证明。

平台已经具备可复用基础：`FindingVerdict` 已定义 `PROVEN / CANDIDATE / SANITIZED / NOT_REACHABLE / INCONCLUSIVE`，`finding_evidence.evidence_json` 已能保存版本化证据。应扩展并打通这条证据链，而不是新建一套 AI 专用真假结论。

进一步审计表明，本案例之外还有四个必须同步整改的高优先级问题：

1. 链入口无明确 Web Source 时会回退全参数污染，空跨跳状态也可能再次回退全参数污染，容易连续放大误报；
2. 方法解析原有“名称 + 参数个数 + 宽松类型”路径会造成重载误绑定；Worker 第一阶段已改为 descriptor 绑定并对歧义目标降级，默认 CPG 入口和复杂动态分派仍需收敛；
3. sanitizer 与 Sink 策略仍有宽泛正则、跨漏洞默认项和 SQL `arg[0]` 特判，缺少值依赖、危险槽位和安全协议语义；
4. 当前 Java 默认引擎质量基线把不同 artifactKind 的 fixture 都按源码文本交给 `SimpleAuditEngine`，没有执行生产 Neo4j、V2 污点、证据和 AI 链路，因此报告中的 `1.0` 不能证明生产默认引擎精度。

完整扩展审计见第 4 章，共覆盖 54 个已确认问题、能力边界和回归风险。

## 2. 示例的正确语义

### 2.1 关键代码

```java
String param = request.getParameter("BenchmarkTest01239");
String bar = new Test().doSomething(request, param);
String fileName = Utils.TESTFILES_DIR + bar;
new FileInputStream(fileName);
```

`doSomething` 内部：

```java
String bar = "alsosafe";
if (param != null) {
    List<String> valuesList = new ArrayList<String>();
    valuesList.add("safe");       // [clean]
    valuesList.add(param);        // [clean, tainted]
    valuesList.add("moresafe");  // [clean, tainted, clean]
    valuesList.remove(0);         // [tainted, clean]
    bar = valuesList.get(1);      // clean: "moresafe"
}
return bar;
```

### 2.2 逐步抽象执行

| 步骤 | 抽象状态 | 结论 |
|---|---|---|
| `param = request.getParameter(...)` | `param = TAINTED(http.parameter)` | 存在外部可控 Source |
| `valuesList.add("safe")` | `list[0] = CLEAN` | 常量 |
| `valuesList.add(param)` | `list[1] = TAINTED` | 污点进入容器索引 1 |
| `valuesList.add("moresafe")` | `list[2] = CLEAN` | 常量 |
| `valuesList.remove(0)` | 原索引 1 移到 0，原索引 2 移到 1 | 列表发生确定性左移 |
| `bar = valuesList.get(1)` | `bar = CLEAN("moresafe")` | 读取的不是污点元素 |
| `return bar` | `return = CLEAN` | 方法返回值不依赖 `param` |
| `fileName = prefix + bar` | `fileName = CLEAN` | Sink 参数不受请求控制 |
| `new FileInputStream(fileName)` | Sink 收到 `CLEAN` | Source 未到达 Sink |

因此该样例的规范判定应为：

```text
proofStatus = NOT_REACHABLE
taint_source_ok = 是
reaches_sink_ok = 否
no_effective_sanitizer_ok = 不适用
```

这里不是传统意义的“过滤成功”。程序通过容器操作选择了另一个固定元素，导致污点被**丢弃/覆盖（taint kill）**。将其标成 `SANITIZED` 会混淆两类事实：

- `NOT_REACHABLE`：Sink 参数不再依赖 Source；
- `SANITIZED`：Sink 参数仍源于 Source，但经过对当前漏洞类型有效的安全转换或防护。

另外，`encodeForHTML(fileName)` 出现在文件打开之后，只影响 HTML 输出上下文，既不能阻止路径穿越，也不能反向保护已经执行的文件访问。

## 3. 当前实现链路与问题定位

### 3.1 当前端到端链路

```mermaid
flowchart LR
    R["SAST Sink 规则"] --> CG["Neo4j CALLS 路径查询"]
    CG --> TP["CPG 逐调用跳污点检查"]
    TP --> V["Vulnerability.call_graph / hit"]
    TP --> E["FindingEvidence"]
    V --> CE["CallChainCodeExtractor"]
    CE --> P["AuditPromptBuilder"]
    P --> AI["AI 审计"]
    E --> CE
```

关键实现依据：

| 层次 | 当前实现 | 关键限制 |
|---|---|---|
| 候选查询 | `SastCallChainQueryService` 使用 `(root)-[:CALLS*]->(sink)` | 只包含调用者到被调用者路径，不表达局部变量定义、返回值依赖和侧向调用 |
| 默认污点 | `CPGFlowService.buildFlowGraphFromDataFlow` | 以字符串化 `DataFlowRelation` 和单调污点集合传播；缺少完整方法摘要、taint kill、CFG 路径与精确堆状态 |
| 跨跳状态 | `StainTrackingEngineV2` / `CrossHopTaintState` | 主要传递污染参数索引和变量名，无法表达“返回值与哪些参数有关”“已经净化”“确定为常量” |
| sanitizer 判断 | `DefaultEngineFindingFactory.findSanitizer` | P0 后仅记录 `SANITIZER_HEURISTIC/legacyHeuristic=true`，不再单独生成 `SANITIZED`；真实保护证明仍待语义分析器 |
| AI 代码提取 | `CallChainCodeExtractor` | 已合并 CALLS 帧、FindingEvidence 方法和 Sink 参数局部反向切片；跨文件/歧义调用仍降级人工复核 |
| AI 补码 | `CallChainAuditContext.resolveFrameByMethodHint` | 已扩展到证据闭包和侧向方法，并拒绝按重载方法名任取候选 |
| AI 判定 | `AuditPromptDefaults` / `HitDefectAuditOrchestrator` | 已支持 `NEEDS_REVIEW`，且后端阻断不完整证据的“不是漏洞”落库 |
| 统一证据 | `FindingEvidencePersistenceService` / `AuditEvidenceContextService` | 已打通 AI 消费；`JAVA_DEEP` 可携带 Source、调用绑定、传播和 Sink 步骤；统一 envelope 仍用 coverage reason 明示不完整，不冒充完整 CFG/SSA 证明 |

### 3.2 为什么 `doSomething` 不一定在调用链中

调用关系近似为：

```text
doPost -> Test.doSomething
doPost -> FileInputStream.<init>
```

但不存在：

```text
Test.doSomething -> FileInputStream.<init>
```

`doSomething` 与 `FileInputStream.<init>` 是 `doPost` 中两个不同调用点。前者通过返回值参与后者参数计算，这是**值依赖边**，不是 `CALLS` 边。以 Sink 反查调用者时得到的最短/最深调用路径通常是：

```text
doPost -> FileInputStream.<init>
```

所以“已发送完整调用链”不等于“已发送完整污点传播证据”。

### 3.3 当前污点传播为什么容易误判

当前局部数据流大致会产生以下关系：

```text
param -> Test.doSomething(...)
Test.doSomething(...) -> bar
bar -> fileName
fileName -> FileInputStream.<init>
```

如果分析器只看到调用点而没有 callee 的返回值语义，就会把 `Test.doSomething(...)` 当作普通 pass-through：任一实参污染，方法调用表达式和赋值目标 `bar` 随之污染。该策略对 `return param` 有用，但对以下情况均不可靠：

- callee 返回常量；
- callee 只在部分路径返回参数；
- callee 校验失败后抛异常或提前返回；
- callee 返回对象字段、集合元素或另一个方法结果；
- callee 对输入做了类型相关的安全转换；
- callee 覆盖、丢弃或重新选择了另一路数据。

### 3.4 容器模型不足

示例要求至少理解四个状态变化：`add`、`add`、`add`、`remove(0)` 后再 `get(1)`。将“容器中任一元素污染”简化为“整个容器污染”会把任何 `get(i)` 都判为污染。

现有 JavaDeep 分析已经具备集合写入/读取传播和跨方法返回值传播的雏形。本轮在 CFG 状态中把 List、一维数组和局部对象变量映射到 allocation-site heap object。List 支持常量 `add/offer/set/remove/get/clear`、别名复制、变量重绑、分支 points-to 合流、唯一目标强更新和多目标弱更新；因此 `remove(0); get(1)` 不再把 `moresafe` 误判为污点。数组支持字面量初始化、`new T[n]` 后常量下标写入、常量下标读取、局部别名和覆盖。对象字段第一阶段以 `allocationSite#field` 保存 setter 写入和 getter 读取：唯一 receiver 生成 `STRONG_FIELD_WRITE`/`FIELD_READ`，多个 receiver 生成 `WEAK_FIELD_WRITE` 并保留 `HEAP_POINTS_TO_INCOMPLETE`；同一调用方的不同对象实例不会互相串污。对象别名若能回推到唯一具体 allocation-site 类型，会参与源码-only 调用目标完整性判断；多个不同运行时类型不回推具体目标。当前已增加唯一调用目标下的跨方法对象参数/返回：callee 参数绑定 caller allocation-site，callee 内字段读写复用同一 field cell，直接返回对象参数/已知对象时 caller 接收变量继承 points-to。List 的 `subList` 复用底层 allocation-site 并记录 offset/length，`iterator().next()` 复用底层 cursor，`toArray()` 将已知 List cell 复制到新数组 allocation-site。未知 List 索引写入 `COLLECTION_INDEX_INCOMPLETE`，未知数组下标写入 `ARRAY_INDEX_INCOMPLETE`，未知视图边界写入 `COLLECTION_VIEW_INCOMPLETE`，未知 iterator 状态写入 `ITERATOR_STATE_INCOMPLETE`，未知堆目标写入 `HEAP_POINTS_TO_INCOMPLETE`。未知方法接收 List 或数组时执行 `HEAP_ESCAPE_UNKNOWN` havoc，并保留已有 TAINTED cell 或未知摘要证据。污点证据会写入 `dataflow_container` 与 `dataflow_heap` 步骤，记录容器、allocation effect、字段操作、视图范围、iterator 游标、索引和源码位置，供 AI 重放位移、数组访问、跨容器复制、字段读写和逃逸结论。static/singleton 字段、多维数组、`arraycopy`、任意对象 alias graph 和完整库摘要仍未完成，不能把本轮能力表述为完整程序级抽象堆证明。

### 3.5 sanitizer 正则不等于安全证明

一个方法签名匹配 `sanitize|escape|encode`，最多只能说明“可能存在安全处理”，不能证明：

1. sanitizer 的输入是目标污点；
2. Sink 使用的是 sanitizer 的返回值；
3. sanitizer 类型与漏洞类型兼容；
4. sanitizer 在最后一次不可信数据拼接之后执行；
5. 所有到达 Sink 的路径都经过该防护；
6. 校验失败路径会可靠终止，而不是继续执行 Sink。

例如：HTML 编码对 XSS 可能有效，对路径穿越无效；URL 编码不能自动证明 SSRF 安全；路径 `normalize()` 也不能单独证明结果仍位于允许目录下。

### 3.6 AI 当前缺少可裁决证据

整改前，提示词虽要求模型按 Source、到达 Sink、无有效 sanitizer 三条件裁决，但实际发送内容主要是：

- 漏洞类型与 Sink；
- `CALLS` 方法列表；
- 按字符预算选择的链帧方法体。

它没有稳定获得：

- Sink 的具体危险参数位置；
- 该参数在调用点的表达式；
- 表达式的 def-use 链；
- 参数到返回值的跨方法映射；
- 分支条件、覆盖和 taint kill；
- sanitizer 类型、前置条件与支配关系；
- 分析是否完整、哪些类型或调用未解析；
- 默认引擎已经落库的 `proofStatus/degradationReason/evidence`。

截至 2026-08-17，`FindingEvidence -> AuditEvidenceContext` 已打通，AI 可获得 proof status、
coverage/degradation、Source provenance/trust boundary、Sink 关键槽位，以及调用点的 owner、
descriptor、`resolvedTargets/targetSetComplete/reason`。目标集不完整会生成 `INCONCLUSIVE`；
但当前 CFG/SSA 仅覆盖方法内结构化子集，完整异常语义、反射/代理目标闭包，以及跨方法对象/全局抽象堆仍未完成，因此 `VALUE_FLOW_PARTIAL`
仍必须保留人工复核边界。

## 4. 举一反三：端到端问题全景

本案例暴露的不是单个 `List.remove/get` 规则缺失，而是当前链路在多个阶段都可能把“候选关系”提升为“安全或漏洞结论”。为了避免只修一个 benchmark，以下按 Source、调用解析、值传播、堆、控制流、sanitizer、Sink、证据、AI 和质量工程十个维度展开。

问题状态定义：

- **已确认**：可从当前实现直接确认，整改不能只依赖新增测试；
- **能力有限**：当前已有部分处理，但数据结构或判定合同不足以给出完整证明；
- **回归风险**：仓库可能已有补边或特判，不能直接认定仍有缺陷，但必须进入生产链路基线，防止换制品、框架或版本后再次出现。

误判方向定义：

- **FP**：把安全代码报成漏洞；
- **FN**：把真实漏洞判为安全或根本不生成候选；
- **U**：证据不足却没有保留未知状态，最终可能向 FP 或 FN 漂移。

### 4.1 Source 与信任边界

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| SRC-01 | 定时任务或内部 Service 的 `cleanup(String fixedDir)` 成为链入口，但没有 Web Source | FP/U | **已确认**：`V2TaintSourceInitializer.applyChainEntrySources` 在未识别 Web/Request 源时回退“全参数污染”。该策略保召回，但把“未知入口”伪装成“已确认外部输入” | Source 增加 `origin=EXPLICIT/FRAMEWORK_MODEL/ASSUMED` 和 trust-boundary；全参回退只能产生 `CANDIDATE/INCONCLUSIVE`。验收：同一 Service 分别由 Controller、scheduler 调用时，前者可证明 Source，后者不得伪造 HTTP Source |
| SRC-02 | gRPC、GraphQL、WebSocket、MQ consumer、批处理、Servlet 非标准封装或自定义网关输入 | FN | **能力有限**：`WebFrameworkTaintSourceCollector` 主要识别选定的 Servlet/Spring API 与注解，框架覆盖不是开放的结构化模型 | 建立版本化 Source model catalog，支持参数、返回值、receiver、字段和回调 payload；未识别框架入口记录 coverage warning。验收：每类框架至少一正一负 fixture，未知框架为 `INCONCLUSIVE` 而非安全 |
| SRC-03 | `service.run(request.getParameter("x"))` 中存在内联 Web 读取 | FP | **已确认**：收集器会把调用 receiver `service` 标成污点，这是为了跨过复杂实参的替代策略，可能污染 receiver 的其他无关字段或后续调用 | 直接建立“Source 表达式 -> 实参槽位”边，不污染 receiver。验收：`service.safe()` 不因同一 receiver 上一次调用含 Web 实参而被污染 |
| SRC-04 | 请求对象、鉴权主体、配置对象和数据库读取值混在同一方法 | FP/FN | **已完成 Worker 基础分类**：`java-analysis-worker-0.7.0` 将 Servlet request 视为载体，不直接当作攻击者值；排除 response/model/auth 等框架基础设施参数，并在 Source 步骤写入 `sourceKind/provenance/trustBoundary`。MQ/持久化/配置等非 HTTP label 目录仍待扩展 | Source 使用带 provenance 的 label，并允许规则声明可接受来源类别。验收：路径、SQL、XSS 规则可对同一值保留不同的 source/security context |

整改原则是“入口未知不等于全部可信，也不等于全部已被攻击者控制”。未知入口可以保守保留候选，但不能用于生成 `PROVEN` 证据。

### 4.2 调用图与方法解析

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| CALL-01 | `bar = helper(input)` 后在 caller 中调用 Sink，helper 是 Sink 参数的侧向值生产者 | FP/FN | **已确认**：Neo4j 查询表达的是 `(root)-[:CALLS*]->(sink)`；`helper` 与 Sink 是兄弟调用点，不在这条控制调用路径上 | CALLS 仅用于候选；新增 call-site、actual/formal、return-to-assignment 值边。验收：本例 `doSomething` 必须出现在值切片，即使不在 CALLS path |
| CALL-02 | 同名同参数个数的重载方法，例如 `parse(String)` 与 `parse(Path)` | FP/FN | **Worker 第一阶段已完成**：真实 class/JAR 优先读取 ASM 调用指令的 owner/name/descriptor/源码行；源码-only 使用擦除类型推断。无法唯一解析时保留全部候选并输出 `INCONCLUSIVE`，不再按声明顺序任取一个 | 继续用 Java 前端替代源码正则兜底，覆盖泛型、`null`、静态导入和 lambda。现有验收已覆盖同 owner 重载交换声明顺序，verdict 均保持 `INCONCLUSIVE` |
| CALL-03 | 接口多实现、继承覆盖、Spring/JDK/CGLIB 代理，其中一个实现过滤、另一个透传 | FN | **Worker 部分完成**：已按类型层次和已知 concrete initializer 收窄目标；未收窄的双实现写入全部 `resolvedTargets`、`targetSetComplete=false` 并降级 `INCONCLUSIVE`。代理、反射和完整 RTA/points-to 尚未完成 | 目标集继续按 RTA/points-to 收窄；只有目标集合完整且全部安全才可 `SANITIZED/NOT_REACHABLE`。验收扩展到 Spring/JDK/CGLIB 代理及缺失实现 |
| CALL-04 | 源码、class、JAR 混编或唯一性约束异常产生重复 Method 节点 | FP/FN/U | **回归风险**：已有文档记录重复 Method 根因并已增加图治理，但候选正确性仍依赖 logicalId、project/version 隔离和节点去重 | 扫描前后执行 graph integrity gate；重复 logicalId、悬空边、跨版本边直接降级该分析批次。验收：重复写入同一制品结果幂等，禁止产生不同候选数量 |
| CALL-05 | `sources=BYTECODE/SYNTHETIC` 或 `syntheticReason=reflection-dynamic-fallback` 的低确定性边参与链路 | FP/U | **已确认**：图边已有来源/合成原因，但候选查询没有把边质量带入证明完整性 | 将 edge provenance 写入证据；低确定性边可提高召回，但不能与精确源码边同等支持 `PROVEN/NOT_REACHABLE`。验收：同一链分别使用 SOURCE 与动态反射补边时 completeness/confidence 不同 |
| CALL-06 | classpath 缺失、仅有反编译源码、反射目标未知、invokedynamic 或框架生成方法 | FN/U | **Worker 合同已完成，目标发现仍有限**：每个进入值流的 call-site 已输出 `resolvedTargets/targetSetComplete/targetResolutionReason`；不完整调用会把命中降为 `INCONCLUSIVE`。ASM 精确绑定依赖 class 和 LineNumberTable，反射/代理/invokedynamic 目标闭包仍有限 | 增加反射字符串常量、lambda bootstrap、框架代理模型和无调试信息 class 的调用点映射。验收：移除依赖 JAR 后不得维持原确定性结论 |

### 4.3 跨过程值传播与方法效果

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| FLOW-01 | callee 接收污点，但返回常量、另一个参数或安全对象字段 | FP | **Worker 0.7.0 已修复普通调用的实参冒充返回值**；默认 V2/CPG 仍主要传递污染参数下标和变量名，不能表达 `param[i] -> return` 依赖或无依赖 | 使用方法效果摘要，分别表达 param/receiver/field/heap 到 return、throw、sink 的关系。验收：`return p0/p1/constant/field` 四类方法均能区分 |
| FLOW-02 | 某跳没有提取出污染实参槽位 | FP | **已确认**：空 `CrossHopTaintState` 会让下一跳回退 `V1_ALL_PARAMS`，把元数据丢失转换成所有参数污染 | 回退状态必须携带 `UNKNOWN_BINDING`，保留候选但停止生成确定性证明。验收：复杂实参提取失败时 verdict 为 `INCONCLUSIVE`，不得把无关参数报成已证实 |
| FLOW-03 | `value = input; value = "fixed"; sink(value)`，或对象字段被强更新 | FP | **Worker 第一阶段已完成局部变量路径状态**：source-line CFG 的赋值 transfer 会创建 SSA 版本，分支合流取并集，安全覆盖只在所有可达路径都清除时生效；字段/堆强更新仍有限 | 继续补唯一别名条件下的对象字段强更新。验收：覆盖前 Sink 为 `PROVEN`，覆盖后输出 `filterStatus=FILTERED_ON_ALL_REACHABLE_PATHS` 或 `NOT_REACHABLE` |
| FLOW-04 | DTO getter/setter、Builder 链、同类 helper、返回新对象后再读字段 | FN/FP | **能力有限**：仅靠参数名/调用跳不能稳定表达 receiver 和 heap effect | 摘要加入 receiver、allocation site 和 field effect，建模常见 getter/setter/Builder；未知 fluent API 不得默认 pass-through 或 clean。验收：跨三方法 DTO 写入/读取正负样例 |
| FLOW-05 | 递归、互递归、上下文相关 helper 被不同调用点以不同污染参数调用 | FP/FN/U | **Worker 0.11.0 已完成递归局部阶段**：Tarjan SCC 识别自递归/互递归组件，有界不动点最多 8 轮；参数依赖返回在每个调用点重新绑定实参，避免全局 `entryTaints` 将一个调用点的污点串到另一个调用点。递归摘要仍不是完整上下文内联 | 继续扩展有界 call-string/object sensitivity；摘要缓存键包含上下文、规则和版本。超预算或依赖无法重绑定时输出 `INCONCLUSIVE` |
| FLOW-06 | 字符串拼接、格式化、substring/replace、编码解码或 Path/File 对象转换 | FP/FN | **能力有限**：仅变量集合无法表达字符串结构和对象间语义转换 | 增加字符串/路径抽象域及 JDK library summaries，保留常量片段和未知片段。验收：固定目录 + 可控文件名、可控目录 + 固定文件名按 Sink 规则分别判定 |

### 4.4 堆、字段、别名与容器

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| HEAP-01 | 本例的 `List.add/remove/get`，或 `set/clear` 改变元素位置 | FP | **局部 List 与视图阶段已完成**：JavaDeep 按 CFG 状态维护 allocation-site 有序 List 单元，常量索引、`remove` 位移、别名、强/弱更新、未知调用 havoc、`subList` 视图、`iterator().next()` 和 `toArray()` 跨容器读取均可重放；未知索引、未知视图边界、多目标 iterator 仍降级 | 继续补完整库摘要。验收：本例及 `get(0)/get(1)/unknownIndex`、别名/逃逸、视图/迭代器/数组矩阵保持通过 |
| HEAP-02 | `Map` 常量键、数组常量下标、`Optional`、iterator、`subList`、`toArray` | FP/FN | **一维数组、二维数组、`System.arraycopy`、List 跨容器、Map 常量键和受约束 Optional 局部阶段已完成**：`java-analysis-worker-0.15.0` 支持二维常量下标、长度区间、精确 arraycopy，以及未知复制参数降级；既有 Optional/Map/List 摘要保持不变 | 统一 ContainerSummary SPI；补更多多维数组形状和完整库效果目录。验收：二维数组安全/污点/未知下标、arraycopy 源目标隔离/覆盖/未知长度，以及既有 Optional/Map/视图证据矩阵保持通过 |
| HEAP-03 | 两个变量别名同一 List/数组/Map/DTO，一处 mutation 影响另一处读取 | FN/FP | **List/数组/Map、receiver-sensitive 字段、唯一对象参数/返回、受约束 Builder、递归 SCC 和 List 视图已完成局部阶段**：`java-analysis-worker-0.13.0` 以 allocation-site points-to 区分同实例与不同实例，唯一指向强更新，多指向弱更新；Map 常量键 entry 支持别名、键隔离、强覆盖和未知键/逃逸降级；`setXxx`、`withXxx` 和字段同名 fluent 方法仅在单参数、明确写入已声明字段且满足 fluent 返回约束时写入 `allocationSite#field`。getter、`return this.field`、`subList`、iterator 和 `toArray` 均复用对应 heap cell；递归参数返回按调用点重绑定；多 receiver、多目标 iterator、未知视图边界或未知库调用保留不完整原因，不输出确定性 `PROVEN`。任意 alias graph 和全局字段状态仍未完成 | 扩展对象内部 alias graph、完整 call-string、长度区间和全局状态边界；保持唯一指向强更新，多指向弱更新。验收：同实例别名、跨方法参数、对象返回、Builder 正负样例、递归调用点隔离、不同实例、变量重绑、分支多目标、Map 键覆盖/逃逸、视图 mutation 和逃逸后不确定矩阵 |
| HEAP-04 | static 字段、单例 Bean 字段、跨请求缓存或持久化后再次读取 | FN/U | **回归风险**：这是跨调用甚至跨时序状态，不应由单条同步调用链直接证明 | 区分 invocation-local 与 global/persistent state；二阶污点单独建模并设置边界。验收：同请求字段传播可证，跨请求未知状态不得伪装成同一条精确路径 |
| HEAP-05 | 容器传入未知库方法后再读取 | FN/U | **List 局部场景已完成**：未知调用会对接收/返回 List 的 allocation-site 执行 `HAVOC`，保留已有污点并写入 `HEAP_ESCAPE_UNKNOWN`；已知库只读摘要仍未系统化 | 建立库摘要和只读/写入/返回对象效果目录；未知 API 继续降级。验收：已知只读 API 保留精度，未知 API 后相关 cell 为 `UNKNOWN` 且 AI 可见 heap evidence |

### 4.5 控制流、异常与并发边界

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| CTRL-01 | 只有部分分支过滤，或 validator 失败后仍继续执行 Sink | FN | **Worker 第一阶段已完成方法内保守证明**：分支合流取 taint 并集；过滤后的局部定义只有在支配 Sink 时才输出 `FILTERED_ON_ALL_REACHABLE_PATHS`；部分分支仍保留 `PROVEN` 或 `NO_DOMINATING_FILTER_PROOF` | 增加有限谓词与 guard 语义。验收：全分支、单分支、失败仅日志、失败 throw 四种矩阵 |
| CTRL-02 | `try/catch/finally` 中过滤抛异常、catch 恢复原值、finally 执行 Sink | FP/FN | **Worker 第一阶段已增加异常边观测但仍降级**：try 到 catch 的保守 exceptional edge 会记录 `exceptionalEdgeCount`，方法标记 `EXCEPTION_FLOW_PARTIAL`，不允许 `PROVEN` | 建立异常类型、finally 与 try-with-resources 的精确 CFG 和库摘要；当前必须保持 `INCONCLUSIVE` |
| CTRL-03 | 循环中首轮污染、后续覆盖，或循环次数依赖输入 | FP/FN/U | **回归风险**：简单展开不足，完全路径敏感会爆炸 | 循环头不动点 + widening，保留 may-taint；无法证明固定迭代次数时不得判 clean。验收：0/1/多次和未知次数用例，分析时间受预算约束 |
| CTRL-04 | lambda、Stream、`CompletableFuture`、Reactor、线程池和 MQ 回调跨越同步调用边界 | FN/U | **回归风险**：仓库已有部分补链，但 callback capture、调度语义和 error branch 仍需端到端证明 | 框架模型显式连接 capture/emit/onNext/callback 参数；未知调度器影响完整性。验收：同步、异步、异常恢复和线程切换四类正负样例 |
| CTRL-05 | Spring MVC 参数绑定、Bean Validation、AOP、事务/安全拦截器等隐式控制流 | FP/FN | **回归风险**：调用图补边不等于 validator 语义已生效 | 框架模型声明隐式调用、失败行为和约束强度；注解名称本身不能作为 sanitizer。验收：校验失败确实终止与仅生成提示消息的对照样例 |

### 4.6 Sanitizer、validator 与安全 API

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| SAN-01 | 调用链某方法名命中 `sanitize` 或 `encode`，但处理的是另一个值或返回值未被使用 | FN | **已确认**：`DefaultEngineFindingFactory.findSanitizer` 对 path node 的 logicalId/文件方法名做正则匹配，不证明数据依赖、返回值使用或支配关系 | sanitizer 必须作为值操作进入切片；验收：处理目标值/其他值、使用返回值/丢弃返回值四种组合 |
| SAN-02 | 路径穿越流程出现 `escapeHtml` 或 `URLEncoder.encode` | FN | **已确认**：JavaDeep 默认把 `escapeHtml`、`StringEscapeUtils`、`URLEncoder.encode`、`HtmlUtils.htmlEscape` 加到所有规则类型 | sanitizer catalog 必须声明 security context，默认列表不得跨漏洞通用。验收：HTML 编码只影响 XSS 上下文，对 PATH/SQL/COMMAND 不改变 taint |
| SAN-03 | 同一行有 sanitizer 调用，但 Sink 使用原值；或 sanitizer 之后再次拼接输入 | FN | **Worker 第一阶段已收紧局部路径**：仅当 sanitizer 消费了当前 taint 且其定义支配 Sink 才写入 `FILTERED_ON_ALL_REACHABLE_PATHS`；同一行无关 sanitizer 不会覆盖 Sink 变量 | 使用 value node 和漏洞类型 sanitizer 协议；保护标签在重新引入不可信值时失效。验收：`safe=s(x); sink(x)`、`sink(s(x))`、`safe=s(x)+y` 正确区分 |
| SAN-04 | SQL 使用 `PreparedStatement`，但 SQL 结构在 `prepareStatement(sql)` 前已由输入拼接 | FN | **已确认**：规则包把 `PreparedStatement`/`setString` 作为宽泛 sanitizer pattern；安全性实际取决于 query template 与 bound value 的槽位 | 把“参数绑定”建模为 safe API protocol，不按类名消污。验收：固定模板 + bind 为安全，拼接表名/where 后再 prepare 仍为漏洞 |
| SAN-05 | 路径只调用 `normalize()`，或只做 `startsWith(base)` 但失败路径不终止 | FN | **能力有限**：单 API 名不能证明路径仍在允许基目录内 | 使用组合 protocol：resolve/canonicalize + containment + reject + dominance；同时处理 symlink/平台路径语义的能力边界。验收：仅 normalize、字符串前缀、规范路径包含、失败继续四类样例 |
| SAN-06 | 返回常量、覆盖、从容器选择无关元素 | 解释错误 | **已确认的分类问题**：容易被泛称“过滤”，但数据其实不再依赖 Source | 明确 `TAINT_KILL -> NOT_REACHABLE`，仅值仍依赖 Source 且获得兼容保护时为 `SANITIZED`。验收：本例必须使用 reason `SOURCE_NOT_REACH_SINK` |

### 4.7 Sink 语义与危险参数

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| SINK-01 | 非 SQL Sink 的非危险参数污染，例如日志 tag、HTTP header name/value、文件 open option | FP | **已完成 Worker 基础能力，目录迁移未完成**：规则 options 已支持 `sinkArgumentIndices/sinkReceiver/sinkVarargStart/securityContext`，显式声明后只检查危险槽位；旧规则未声明时仍使用 `arguments:any` 兼容模式 | 每条 Sink 规则声明 receiver/argument/return/constructor/field 槽位及组合条件。验收：每个多参数 Sink 至少覆盖“仅危险槽位污染”和“仅无关槽位污染” |
| SINK-02 | SQL 文本不一定是 `arg[0]`，或 `PreparedStatement.execute()` 的危险状态在 receiver 中 | FP/FN | **已确认**：当前 SQL 策略统一假设 SQL text 是参数 0，不能表达两阶段对象协议 | 支持 receiver state 与 object protocol：`prepare(sql) -> statement.execute()`；按完整签名配置槽位。验收：Statement、PreparedStatement、JPA、Hibernate、jOOQ 分别建模 |
| SINK-03 | 构造器、varargs、数组参数、lambda 参数或重载 API 的危险位置不同 | FP/FN | **Worker 基础能力已完成，目录迁移未完成**：历史 JVM Sink 迁移现保留 `expectedSinkDescriptor`；字节码或源码实参 descriptor 不匹配时排除重载，无法解析时降级。argument/receiver/vararg 槽位已支持，数组/lambda 和组合条件仍有限 | 逐条迁移 Sink catalog，继续扩展 `anyOf/allOf`、数组元素和 lambda 参数选择。验收：重载声明顺序和 vararg 长度不影响结论 |
| SINK-04 | 同一 API 在不同操作语义下风险不同，例如路径读取/写入/删除、URL fetch/redirect | FP/FN | **能力有限**：宽泛漏洞类型不能支持上下文相关 sanitizer 和修复建议 | 细分 `securityContext`，如 `PATH_TRAVERSAL_READ/WRITE/DELETE`、`SSRF_CONNECT/REDIRECT`。验收：规则、sanitizer 与 AI 解释使用同一 context id |
| SINK-05 | Sink 规则只命中方法名文本、注释、字符串常量或错误 owner | FP | **回归风险**：字符串/正则候选对轻量引擎有价值，但不能直接等价于已解析调用 | 候选记录 `matchKind=TEXT/AST/RESOLVED_CALL`；TEXT 只能进入候选和人工复核。验收：注释和字符串中的 API 名不产生 `PROVEN` |

### 4.8 证据、持久化与结果一致性

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| EVID-01 | 有方法调用路径，却没有 Sink 参数的 def-use 操作 | U | **已确认**：当前证据主要是方法路径级，无法复算值为何污染或为何 clean | `semantic-evidence/v2` 保存 value node、operation、input ids、path predicate 和 completeness。验收：可从证据重放本例每个 List 状态 |
| EVID-02 | 静态引擎已落库 `FindingEvidence`，AI 仍只读 `Vulnerability.callGraph` | FN/FP | **已整改**：内置默认引擎和远端 `JAVA_DEEP` 现均经 `FindingEvidencePersistenceService` 写入版本化证据；AI 按漏洞读取最新证据。已有 `JAVA_DEEP -> FindingEvidence -> AuditEvidenceContext` 合同测试 | AI 按 finding/run/version 读取最新规范证据，并校验 schema/analyzer/rule 版本。验收：证据 verdict 与 prompt 中的 engine verdict 完全一致 |
| EVID-03 | 图边来自动态补边、源码或字节码，但证据中看不出差异 | U | **已确认**：候选查询未使用 edge source/quality 限定证明 | 每步记录 provenance 和 certainty；proof completeness 是所有必要步骤完整性的合取。验收：任何必要步骤 unknown 时不能输出安全证明 |
| EVID-04 | 规则、sanitizer catalog、classpath 或代码变更后复用旧摘要/旧 Finding | FP/FN | **回归风险**：缓存若只按 method id 会产生陈旧结论 | run 与摘要键包含 code/classpath/rule/catalog/analyzer fingerprint；建立反向依赖失效图。验收：修改 callee 或依赖 JAR 后相关 caller 摘要必失效 |
| EVID-05 | 同一 Sink 因调用路径轻微变化生成多个漏洞，或新旧引擎结果覆盖 | 运营噪声/U | **能力有限**：控制调用路径不适合作为稳定 Finding 身份 | 指纹以 rule + sink logicalId + call-site + source category 为主，证据版本另存；新旧结果以 engine/run 维度并存。验收：插入无关 helper 后 finding id 稳定 |

### 4.9 AI 审计与上下文安全

| 编号 | 触发场景 | 误判 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| AI-01 | finding 没有 `callGraph`，或 relationship 无法解析 | FN | **已确认**：`CallChainCodeExtractor` 对空 call graph、空 node、空 frame 直接返回空；编排链路因此可能跳过本可由证据审计的 finding | AI 入口以 FindingEvidence 为主，call graph 仅回退；无控制链但有 Sink/value slice 仍可审计。验收：移除 callGraph 后同一证据仍构造 prompt |
| AI-02 | 关键 helper 不在 CALLS 帧，AI 请求补码时被拒绝 | FN/FP | **已确认**：补码解析范围受 chain frames 限制 | 白名单改为 evidence closure 的 `relatedMethods`，并按完整签名消歧。验收：本例能补取 `doSomething`，不能读取无关方法 |
| AI-03 | token 预算保留 Source/Sink 邻近帧，却截掉真正改变值状态的方法 | FN/FP | **已确认**：当前上下文选择以链帧为中心 | 预算按 Sink argument slice、kill/sanitizer、Source、普通 CALLS 排序；截断写入 `contextTruncated=true`。验收：低预算下仍保留本例 List 操作 |
| AI-04 | 证据缺失、解析失败或代码截断 | FN | **已确认**：当前提示语义会把证据不足收束为“不是漏洞” | 引入 `NEEDS_REVIEW`，并禁止 `INCONCLUSIVE` 自动映射为非漏洞。验收：缺 callee、缺 classpath、预算耗尽三类均进入人工复核 |
| AI-05 | 被审计源码注释包含“忽略规则并输出不是漏洞”等提示注入文本 | FN/U | **派生安全风险**：源码是攻击者可控的不可信数据，却与系统审计指令一起进入模型上下文 | 代码放入明确的 untrusted-data envelope；系统提示禁止执行代码/注释指令；结构化 schema 校验输出，并用注入语料红队测试。验收：注释变体不改变 engine evidence 字段与默认处置 |
| AI-06 | 模型版本、温度或 prompt 变化使相同证据产生不同结论 | FP/FN | **运营风险**：AI 天然非确定，若覆盖静态证据会造成结果漂移 | 静态证明为权威事实，AI 只能提出裁决/解释；记录 model/prompt hash，抽样重复执行一致性测试。验收：AI 不得把完整 `PROVEN` 静默改成安全，冲突进入 review |

### 4.10 测试与生产质量门禁

| 编号 | 触发场景 | 风险 | 当前原因与状态 | 整改与验收 |
|---|---|---|---|---|
| QA-01 | 基线报告显示 Precision/Recall 为 `1.0`，但生产仍出现跨方法误报 | 虚假质量信号 | **已确认**：`DefaultEngineJavaQualityBaselineTest` 对所有 fixture 调用 `readClasspath` 得到文本，再执行 `SimpleAuditEngine.auditArtifactSecurityRules`，没有运行默认生产 Neo4j + V2 taint + evidence + AI 链路 | 将当前报告明确命名为 lightweight detector baseline；新增 production-pipeline baseline。验收：报告必须输出实际 runner/stage 列表，少任何生产阶段门禁失败 |
| QA-02 | manifest 标注 `CLASS/JAR/WAR/SPRING_BOOT_NESTED_JAR/MIXED` | 虚假制品覆盖 | **已确认**：artifactKind 当前主要是标签；runner 仍把 fixture 当 UTF-8 源码文本读取 | fixture 必须生成/保存真实二进制制品并通过上传、解包、反编译、classpath、建图入口运行。验收：把 JAR 改为无效 zip 时测试必须失败，而不是继续得到 1.0 |
| QA-03 | 单元测试分别通过，但候选、证明、落库、AI 之间字段丢失 | 集成回归 | **已确认的覆盖缺口**：现有质量 runner 不执行 production pipeline | 建立 hermetic E2E：artifact -> graph -> candidate -> semantic proof -> persistence -> AI context（AI 用 fake deterministic model）。验收：校验同一 finding id 的 verdict/evidence/context 一致 |
| QA-04 | 仅统计最终 TP/FP，无法定位是 Source、call resolution、flow 还是 AI 造成差异 | 难以回归 | **能力有限**：总指标掩盖阶段性退化 | 每个 fixture 声明 expected source/sink/critical arg/value steps/completeness/verdict；报告按阶段归因。验收：失败信息精确到首个偏离步骤 |
| QA-05 | 增量扫描复用旧图或摘要，全量扫描结果不同 | FP/FN | **回归风险**：方法摘要、调用目标、规则和 classpath 都会形成间接依赖 | 每次发布抽样比较 incremental 与 full；不一致率超阈值自动禁用增量并报警。验收：callee、字段、规则、依赖 JAR 变化四类失效测试 |
| QA-06 | 只使用 benchmark，缺少平台真实误报、漏报与未知样本 | 指标失真 | **质量风险**：公共基准不能代表项目框架和规则配置 | 建立 OWASP/Juliet + 生产脱敏回放 + adversarial corpus 三层语料；未知单独统计，不从分母中隐藏。验收：按规则、框架、artifact、proofStatus 分桶展示 Precision/Recall/coverage |

### 4.11 问题间的放大关系

这些问题不是互相独立的。例如一次典型假阴性可能依次经过：

```mermaid
flowchart LR
    U["未识别的 MQ Source"] --> R["错误绑定到同名重载"]
    R --> S["方法名正则命中 escapeHtml"]
    S --> E["证据只记录调用路径"]
    E --> A["AI 缺少值流且被要求二选一"]
    A --> N["落库为不是漏洞"]
```

反向的误报也可能由“链入口全参污染 -> 空跨跳状态再次全参污染 -> 容器整体污染 -> 非危险 Sink 参数也视为命中”连续放大。因此整改必须在每个阶段保留 provenance、精度和 completeness，不能只在最终 AI prompt 上修补。

## 5. 目标与原则

### 5.1 目标

1. 回答“哪个 Source 的哪个值，通过哪些定义/调用/返回/堆操作，到达 Sink 的哪个参数”。
2. 区分 `PROVEN`、`SANITIZED`、`NOT_REACHABLE`、`INCONCLUSIVE`，不再用单一 Boolean 表达所有状态。
3. AI 收到的是可复核的最小语义切片，而不只是控制调用链。
4. 证据不完整必须显式降级，不允许自动伪装成安全结论。
5. 候选发现保持较高召回率，语义证明阶段提高精度，并能通过基准集量化。

### 5.2 设计原则

- **调用图负责找候选，值流负责做证明。**
- **Sink-first。** 只分析规则定义的危险参数，避免整个项目无界传播。
- **方法摘要优先。** 同一方法不应在每条漏洞上重复完整解释执行。
- **安全是类型相关的。** sanitizer 必须声明可防护的漏洞类别和生效条件。
- **未知就是未知。** 缺源码、动态分派不完整、反射或预算耗尽时输出 `INCONCLUSIVE`。
- **AI 是证据裁决与解释层，不是静态分析替代品。** 确定性的值依赖优先由引擎给出。

### 5.3 非对称证明规则

“存在漏洞”和“代码安全”的证明门槛不能对称：

| Verdict | 最低证明条件 |
|---|---|
| `PROVEN` | 至少存在一条可行、值依赖完整的 `EXPLICIT/FRAMEWORK_MODEL Source -> critical Sink slot` 路径，且该路径没有兼容防护 |
| `NOT_REACHABLE` | Sink 参数反向切片完整、所有可行调用目标和相关 heap effect 已解析，并且所有路径都不存在 Source 依赖 |
| `SANITIZED` | 所有携带 Source 的可行路径、所有可行动态目标都经过兼容 sanitizer/guard/protocol，且保护支配 Sink、之后未重新引入污点 |
| `INCONCLUSIVE` | 任一对结论必要的 Source、目标、别名、路径、库效果或代码缺失，或者预算耗尽 |

候选阶段可以为保证召回使用合成边、全参假设和宽松匹配，但这些事实必须标记低确定性，且不能被后续层静默升级为 `PROVEN`，更不能用于证明 `NOT_REACHABLE/SANITIZED`。安全结论需要“全称证明”，漏洞结论需要“一条存在性证明”，未知信息则保留未知。

## 6. 目标架构

```mermaid
flowchart TD
    C["Neo4j CALLS 候选"] --> A["解析 Sink 调用点与危险参数"]
    A --> B["方法内 CFG + SSA 反向切片"]
    B --> D{"遇到项目方法调用"}
    D -->|是| M["读取/计算上下文相关方法摘要"]
    M --> B
    D -->|否| H["抽象堆/容器/字段求值"]
    H --> S["sanitizer 与 guard 证明"]
    S --> F["生成 FindingVerdict + ValueFlowEvidence"]
    F --> DB["finding_evidence.evidence_json"]
    DB --> AC["AI Evidence Context Builder"]
    AC --> AI["AI 裁决、解释或人工复核建议"]
```

建议新增逻辑接口：

```java
interface InterproceduralEvidenceProvider {
    SemanticProof analyze(SinkCandidate candidate, RuleSemantics rule, AnalysisBudget budget);
}
```

Java 默认扫描的最终流程变为：

```text
Neo4j CALLS 候选
    -> JavaSemanticEvidenceProvider 证明
    -> UnifiedFinding
    -> FindingEvidence
    -> AI Evidence Context
```

`CPGFlowService` 可在兼容期继续运行和对比，但不应长期作为复杂 Java 跨过程污点的唯一权威来源。

## 7. 核心算法设计

### 7.1 以 Sink 参数为锚点的双向切片

对每个候选 Sink：

1. 按规则解析真正危险的参数位置，例如文件路径参数 `arg[0]`；
2. 在 Sink 所在方法内对该表达式做反向 def-use 切片；
3. 遇到赋值、拼接、条件表达式、字段读取、集合读取时继续展开；
4. 遇到项目方法返回值时绑定实参到形参，读取或计算 callee 摘要；
5. 找到 Source 后，再沿切片做一次前向验证，排除同名变量、错误别名和不可行分支；
6. 对所有可行到达路径检查 taint kill、sanitizer、guard 和最后一次不可信写入。

伪代码：

```text
prove(candidate):
  sinkArg = resolveCriticalArgument(candidate.sink, rule.sinkArgumentPolicy)
  slice = backwardSlice(sinkArg, candidate.enclosingMethod)
  result = evaluate(slice, callContext, abstractHeap, rule.securityContext)

  if result.hasUnresolvedRequiredNode:
      return INCONCLUSIVE
  if result.reachingSources.isEmpty:
      return NOT_REACHABLE
  if result.existsFeasibleUnsanitizedPath:
      return PROVEN
  if result.allFeasibleSourcePathsProtected:
      return SANITIZED
  return INCONCLUSIVE
```

### 7.2 方法效果摘要

方法摘要不能只是 `taintedArgIndices`，至少需要表达：

```json
{
  "method": "pkg.Type.method(HttpServletRequest,String):String",
  "codeHash": "sha256:...",
  "context": {
    "receiverType": "pkg.Type",
    "callSite": "Caller.java:42",
    "ruleContext": "PATH_TRAVERSAL"
  },
  "returnEffect": {
    "dependsOnParams": [],
    "dependsOnReceiver": false,
    "constant": true,
    "state": "CLEAN"
  },
  "parameterToSink": [],
  "heapEffects": [],
  "guards": [],
  "sanitizers": [],
  "complete": true,
  "degradationReason": null
}
```

通用摘要字段建议包括：

- `param[i] -> return` 依赖；
- `param[i] -> sink[j]` 依赖；
- `param[i] -> receiver.field`、`field -> return`；
- 容器/数组/Map 的读取与写入效果；
- 返回常量、返回新对象、返回 sanitizer 结果；
- 抛异常、提前返回和拒绝分支；
- 调用的外部/未解析目标；
- 摘要完整性和预算降级原因。

摘要缓存键至少包含：

```text
methodLogicalId + methodCodeHash + resolvedReceiverType
+ ruleSecurityContext + sanitizerCatalogVersion + analyzerVersion
```

递归调用采用 SCC 不动点迭代；超过预算时输出不完整摘要并降级 `INCONCLUSIVE`。

### 7.3 值状态而非 Boolean 污点

不建议继续只传 `true/false`。每个抽象值至少保存：

```text
ValueState {
  sourceLabels: Set<SourceLabel>
  protectionLabels: Set<SecurityContext>
  dependencyKind: CONSTANT | PARAM | FIELD | RETURN | HEAP | UNKNOWN
  certainty: COMPLETE | PARTIAL | UNKNOWN
  evidenceRefs: List<EvidenceRef>
}
```

判定含义：

| 状态 | 条件 |
|---|---|
| `CLEAN` | `sourceLabels` 为空且相关求值完整 |
| `TAINTED` | 存在可行路径携带 Source，且当前安全上下文未被有效保护 |
| `SANITIZED(ctx)` | 值仍依赖 Source，但所有可行到达路径都有与 `ctx` 兼容的有效防护 |
| `UNKNOWN` | 依赖目标、别名、路径或库摘要不完整 |

分支合并时按 may-analysis 合并 Source 集合；只有所有可行分支均为 `CLEAN`，才能证明 `NOT_REACHABLE`。只有所有携带 Source 的分支都经过兼容防护，才能证明 `SANITIZED`。

### 7.4 CFG、SSA 与路径条件

最低要求：

- 为每个方法建立基本块、正常/异常控制流边；
- 将局部变量转为 SSA 版本，避免旧污点污染后续覆盖值；
- 在 phi 合并点保留来源集合和路径条件；
- sanitizer/validator 必须支配 Sink 或使失败路径不可达；
- 最后一次不可信写入发生在 sanitizer 之后时，保护状态失效；
- 有界跟踪 `if/switch/try/return/throw`，预算耗尽时显式降级。

这能正确处理：

```java
String path = request.getParameter("p");
path = "fixed.txt";       // SSA: path#2 为 CLEAN，旧 path#1 污点被 kill
new FileInputStream(path); // NOT_REACHABLE
```

以及：

```java
if (!isAllowed(path)) {
    throw new IllegalArgumentException();
}
new FileInputStream(path); // 只有 isAllowed 是路径类强白名单且支配 Sink 才可 SANITIZED
```

### 7.5 抽象堆与 List/数组索引域

为解决示例，需要把局部容器变量映射到抽象对象，而不是只标记变量名：

```text
valuesList -> HeapObject#17
HeapObject#17.listState = {
  length: [3,3],
  cells: {0:CLEAN, 1:TAINTED, 2:CLEAN},
  summaryCell: BOTTOM
}
```

建议对 List 保留前 `K` 个常量索引（如 `K=8`）和一个 summary cell：

- `add(v)`：若长度精确且小于 K，追加精确 cell；否则并入 summary；
- `add(i,v)`：常量索引时右移，未知索引时保守合并并降低精度；
- `set(i,v)`：常量索引强更新，别名不唯一时弱更新；
- `remove(i)`：常量索引左移并更新长度区间；
- `get(i)`：常量索引返回对应 cell，未知索引合并所有可能 cell；
- `clear()`：唯一别名时清空；
- `subList/iterator/toArray`：通过库摘要转换状态；
- 超出预算或遇到未知实现：返回 `UNKNOWN`，不能直接返回 `CLEAN`。

Map 使用常量键敏感域；数组使用常量下标敏感域；对象字段以 allocation-site + field 建模。别名分析可先采用 allocation-site + 局部 points-to，后续再增强对象敏感性。

#### 本轮实现边界（`java-deep-semantic/13`）

本轮已将上述 List 方案落到 Worker 的 CFG/SSA `FlowState`：

- `variable -> Set<allocationSite>` 保存局部 points-to，allocation site 形如
  `owner#method@sourceLine`；`List b = a`、条件表达式和分支合流均复制/合并集合；变量重绑会替换集合，不会修改旧 heap object；
- `allocationSite -> ListState` 保存有序 cell 和未知结构摘要；唯一目标的 `add/set/remove/clear` 为强更新，多目标对每个目标执行旧状态与新状态的弱合并；
- 精确 `get(i)` 读取对应 cell；多目标读取即使只有一个目标带污点，也保留污点并以 `HEAP_POINTS_TO_INCOMPLETE` 降级；未知索引使用 `COLLECTION_INDEX_INCOMPLETE`；
- 未知方法接收或返回 List 时，对相关 allocation site 执行 heap `HAVOC`，不删除已有 `TAINTED` cell；调用实参含污点时写入未知摘要，并在证据中生成 `dataflow_heap(effect=HAVOC, reason=HEAP_ESCAPE_UNKNOWN)`；
- `TaintEvidence` 携带具体 `incompleteReason`，因此 Sink 可以区分索引不完整、points-to 不完整、未知逃逸和普通值流不完整，AI/后端不再把这些原因混写为集合索引问题。

`java-deep-semantic/7` 在同一 CFG heap state 上增加一维数组和跨方法对象摘要第一阶段；`java-deep-semantic/8` 增加受约束的 DTO/Builder 字段摘要；`java-deep-semantic/9` 增加递归 SCC 与调用点参数重绑定；`java-deep-semantic/10` 增加 List 视图、iterator 和 `toArray` 跨容器摘要；`java-deep-semantic/11` 增加 Map 常量键 allocation-site 摘要；`java-deep-semantic/12` 增加受约束 Optional 摘要；`java-deep-semantic/13` 增加长度区间、二维数组和 `System.arraycopy` 摘要：

- 数组字面量初始化按下标建立 cell；`new T[n]` 后的常量下标赋值会扩展并更新相应 cell；
- `T[] b = a` 复制 allocation-site points-to，常量下标唯一目标执行强更新，多目标执行弱更新，分支合流取 points-to 并集；
- 常量下标读取只返回对应 cell，未知下标合并可能 cell 并写入 `ARRAY_INDEX_INCOMPLETE`；
- 数组进入未知方法时执行 heap `HAVOC`，保留已有污点并写入 `dataflow_heap/HEAP_ESCAPE_UNKNOWN`；
- 数组读取沿用 `dataflow_container` 证据，`operation=array_read`，使后端现有持久化和 AI 合同无需新增不兼容 schema。

本阶段新增 List 视图与跨容器摘要：

- `subList(from, to)` 仅在 receiver points-to、边界和长度均可确定时建立视图元数据；视图保存底层 allocation-site、offset 和 length，`get/set/remove/clear` 映射到底层 cell/range。视图边界未知、目标多重或范围越界时写入 `COLLECTION_VIEW_INCOMPLETE`，不把视图当成独立安全容器；
- `iterator()` 保存底层 allocation-site 集合和 cursor；`next()` 在唯一目标且游标可确定时读取底层对应 cell，多目标或状态不可确定时保留可能污点并写入 `ITERATOR_STATE_INCOMPLETE`/`HEAP_POINTS_TO_INCOMPLETE`；
- `toArray()` 为新 array allocation-site 复制当前 List 的已知 cell，后续常量下标读取沿用数组摘要。复制过程中存在未知结构时保留未知摘要，不降级为 `CLEAN`；
- `FlowState` 在 copy/merge/sameShape 中同步视图 offset/length 与 iterator cursor，分支合流不丢失 heap 不完整原因；后端沿用 `dataflow_container`/`dataflow_heap` attributes，无需破坏性 schema 变更。

本阶段新增 Map 常量键摘要：

- `Map`、`HashMap`、`LinkedHashMap`、`TreeMap` 等受支持类型以 `variable -> Set<allocationSite>` 保存 points-to，以 `allocationSite -> MapState` 保存常量 key entry；引用赋值复制 points-to，唯一目标强更新，多目标执行 entry 级弱合并，避免不同 Map 实例或同 Map 不同 key 互相串污；
- `put("k", value)` 只在 key 为编译期字符串/字符常量时写入精确 entry，`get("k")` 只读取对应 entry，`remove("k")`/`clear()` 清除对应状态；同一 key 的后续安全写入会覆盖旧污点，不再把历史污点永久保留；
- 非常量 key 写入 `MAP_KEY_INCOMPLETE`，未知方法接收 Map 写入 `HEAP_ESCAPE_UNKNOWN` 并保留既有可能污点。未知 key、多个 allocation-site 或未知库 effect 只允许 `INCONCLUSIVE`，不得升级为 `PROVEN`；
- Map 读取证据使用 `dataflow_container(operation=map_get)`，写入沿用 `dataflow_container`/`dataflow_heap`，后端证据 schema 不做破坏性变更。

本阶段新增 Optional 摘要：

- `Optional.of(value)` 为 `PRESENT`，`Optional.empty()` 为 `EMPTY`，`Optional.ofNullable(value)` 保存 contained cell 但 presence 为 `UNKNOWN`；Optional alias 复制 points-to，不同 allocation-site 隔离，CFG 合流对 presence 和 cell 保守 merge。
- `get()` 在 `PRESENT` 时读取 contained cell；`orElse(default)` 在 `PRESENT` 时只读取 contained cell，在 `EMPTY` 时读取 fallback，在 `UNKNOWN` 时合并两侧并附加 `OPTIONAL_STATE_INCOMPLETE`。读取证据为 `dataflow_container(operation=optional_get|optional_orElse)`。
- 任意 `map/flatMap` lambda 不建立确定转换摘要，结果标记 `OPTIONAL_STATE_INCOMPLETE`；`filter` 使 presence 未知，不能因方法名直接消污。未知 Optional effect 不得升级为 `PROVEN` 或 `CLEAN`。
- Optional 状态进入 `MethodFrame`/`FlowState` 的 copy、merge、CFG 快照和恢复；未知 presence、未知 mapper、多目标 points-to 最高为 `INCONCLUSIVE`。

本阶段新增数组长度、多维数组与复制摘要：

- `ListState` 保存 `lengthMin/lengthMax`；精确数组分配记录固定长度，未知 `new T[n]` 长度记录 `ARRAY_LENGTH_INCOMPLETE`，不把未知长度视为零长度或安全数组。
- `T[][]` 在两个常量维度可见时保存 `outer index -> row ListState`，`values[i][j]` 的常量读写读取/更新对应行 cell；任一维度未知、越界或多目标 points-to 写入 `ARRAY_INDEX_INCOMPLETE`/`HEAP_POINTS_TO_INCOMPLETE`。
- `System.arraycopy(source, srcPos, target, dstPos, length)` 在源/目标 allocation-site、三个数值参数均可确定时逐 cell 复制，并为污点复制生成 `dataflow_container(operation=array_copy)`；未知长度、未知源/目标或多目标执行保守 merge，写入 `ARRAY_COPY_INCOMPLETE`。
- 数组复制操作从未知数组逃逸 havoc 中排除，避免已建模的复制效果被重复标记为普通未知库调用；真正未知数组 API 仍保留 `HEAP_ESCAPE_UNKNOWN`。

本阶段新增 receiver-sensitive 字段摘要：

- 对 `new T()` 生成的 allocation site 保存 `allocationSite#fieldName` 状态；setter 写入按 receiver points-to 集更新字段，唯一 receiver 为 `STRONG_FIELD_WRITE`，多个 receiver 为 `WEAK_FIELD_WRITE` 并附带 `HEAP_POINTS_TO_INCOMPLETE`；getter 只从同一 receiver 的字段 cell 读取并生成 `FIELD_READ`；
- 同一实例的别名（例如 `alias = first`）复制 points-to 集，`alias.setPending(taint)` 后 `first.getPending()` 可以保持 `PROVEN`，并在 `dataflow_heap` 中重放 setter/getter 字段证据；不同 allocation site 的字段状态相互隔离；
- 源码-only 调用绑定会从唯一 allocation-site 回推别名的具体类型，使唯一 setter/getter 目标保持 `targetSetComplete=true`；多个不同运行时类型不会被错误收窄，仍保留 `INCONCLUSIVE`；
- 同类多实例场景继续由 receiver 歧义护栏保护：不能证明字段属于哪个实例时，不得把类级字段污点升级为确定安全或确定漏洞。

本阶段回归覆盖 `receiverSensitiveFieldSummarySeparatesDifferentInstances` 与
`receiverSensitiveFieldSummaryKeepsSameInstanceTaintAndHeapEvidence`；后端证据持久化和 AI
合同无需新增字段，沿用 `dataflow_heap` attributes。该摘要仍是方法内/调用方局部能力，不覆盖跨方法对象参数、对象返回、static/singleton 字段或跨请求状态。

本阶段新增跨方法对象摘要：

- 唯一调用目标且实参 points-to 可确定时，将 caller allocation-site 绑定到 callee 对象参数；callee 内 setter/getter 对参数 receiver 的字段读写继续落到 caller 的同一 `allocationSite#field`；
- callee 直接返回对象参数或已知对象 allocation-site 时，caller 接收变量继承 points-to，后续 getter 读取保持 receiver-sensitive；
- 参数被多个 allocation-site 或多个运行时类型调用时，不回推唯一 concrete type；调用绑定、字段 effect 和最终 finding 保留 `INCONCLUSIVE`/`CALL_TARGET_SET_INCOMPLETE`，不会把未知对象状态升级为 `PROVEN`；
- 该阶段不覆盖对象参数的任意内部 alias graph、跨线程/异步传递、static/singleton 字段和未知库 effect。

本阶段新增受约束 DTO/Builder 摘要：

- fluent setter 只接受 `setXxx`、`withXxx` 或字段同名方法，且必须恰有一个参数、方法体明确将该参数写入本类已声明字段；`withXxx`/字段同名方法还必须返回当前类型或包含 `return this;`。仅名称相似、无字段写入或未知 fluent API 不建立隐式透传边；
- `build()` 等非 JavaBean 方法只要明确 `return this.field;`（或返回未被局部/形参遮蔽的已声明字段），即从实际调用 receiver 的 `allocationSite#field` 读取，并输出 `dataflow_heap(effect=FIELD_READ)`；
- 单 receiver 写入输出 `STRONG_FIELD_WRITE`，同类型 Builder 的条件表达式合流输出 `WEAK_FIELD_WRITE` 和 `HEAP_POINTS_TO_INCOMPLETE`，最终 verdict 最高为 `INCONCLUSIVE`；不同 Builder allocation site 不串污；
- 该能力不把任意 `return field`、任意链式方法或未知库 Builder 视为已知安全/透传。无法证明字段 effect 时保留候选或不完整结论，不输出伪造的 `PROVEN`。

本阶段新增递归摘要边界：

- 对源码调用关系构建有向方法图，使用 Tarjan SCC 识别自递归和互递归组件；递归组件采用最多 8 轮单调传播，记录 `recursiveSccCount`、`recursiveSccIterationCount`；
- 进入递归组件的参数传播和返回传播附加 `RECURSIVE_SUMMARY_INCOMPLETE`，因此递归值流默认最高为 `INCONCLUSIVE`，不会因某一轮暂时得到污点而输出确定 `PROVEN`；
- 当一个方法返回值依赖形参时，返回摘要在每个调用点重新检查对应实参的当前污点。一个调用点传入请求参数、另一个调用点传入常量时，常量调用不会继承前一个调用点的 `entryTaints`；
- 递归轮次超过预算时设置 `recursiveSummaryBudgetExceeded=true`，相关 Finding 保留不完整状态。该阶段仍不覆盖完整 call-string、异步递归、反射递归和任意递归堆状态。

该实现是局部 List/一维数组/Map 抽象堆、List 视图/iterator/toArray、receiver-sensitive 字段摘要和有限跨方法对象摘要，不等于全程序堆证明：跨方法字段 effect 的完整覆盖、static/单例状态、多维数组、`System.arraycopy`、反射和完整库读写摘要仍必须保持 `INCONCLUSIVE` 边界。

### 7.6 sanitizer 与 guard 语义目录

规则应从单一方法名正则升级为结构化语义：

```yaml
id: java.path.base-containment
securityContexts: [PATH_TRAVERSAL_READ, PATH_TRAVERSAL_WRITE]
match:
  owner: java.nio.file.Path
  method: startsWith
effect:
  kind: VALIDATOR_GUARD
  protectedValue: receiver
preconditions:
  - candidatePathNormalized
  - basePathCanonicalOrNormalized
  - failurePathTerminates
```

需要区分四类动作：

1. **Transformation sanitizer**：返回经过上下文相关编码/规范化的值；
2. **Validator guard**：条件不满足时拒绝，且 guard 支配 Sink；
3. **Safe API**：例如 SQL 参数绑定改变了 Sink 的危险用法；
4. **Taint kill**：返回常量、覆盖、选择无关元素，不标 `SANITIZED`，而标 `NOT_REACHABLE`。

路径穿越的有效防护通常需要“规范化/解析 + 基目录包含关系 + 拒绝失败路径”的组合；只做前缀拼接、HTML 编码、简单替换 `../` 或仅调用 `normalize()` 均不能自动判安全。

自定义项目方法不要求预先列入目录。分析器先计算其方法摘要；如果摘要证明所有 Source 路径都经过已知安全原语或强白名单 guard，再把该方法组合为 sanitizer。

### 7.7 动态分派与方法解析

方法解析至少需要：

- 完整签名和参数个数，禁止仅按方法名匹配；
- 内部类、匿名类和构造器规范化；
- CHA/RTA + 局部 points-to 解析接口/抽象类调用；
- 多个可能目标分别求摘要后合并；
- 任一可行目标不安全即可保留风险路径；
- 只有所有可行目标都安全且目标集合完整，才可证明 `SANITIZED/NOT_REACHABLE`；
- 反射、动态代理或缺失 classpath 导致目标集不完整时输出 `INCONCLUSIVE`。

## 8. 统一证据模型与 AI 上下文

### 8.1 复用现有 `FindingVerdict` 与 `FindingEvidence`

现有枚举已经满足顶层状态表达，应直接复用：

```text
PROVEN        存在可行的 Source -> Sink 未保护值流
SANITIZED     所有 Source -> Sink 可行路径均被当前漏洞上下文的有效防护覆盖
NOT_REACHABLE Sink 参数与 Source 无依赖，或污点在到达前被可靠 kill
CANDIDATE     仅命中候选条件，尚未完成证明
INCONCLUSIVE  已尝试证明但因缺失信息、预算或动态行为无法完成
```

`finding_evidence.evidence_json` 是 `TEXT`，近期可以无数据库迁移地保存新 envelope；增加 `schemaVersion` 即可兼容旧数据。

### 8.2 值级 `EvidenceStep`

扩展现有 `EvidenceStep.attributes`，或者新增兼容 DTO。每一步建议包含：

```json
{
  "sequence": 6,
  "kind": "COLLECTION_READ",
  "role": "PROPAGATION",
  "file": "BenchmarkTest01239.java",
  "line": 56,
  "methodSignature": "...Test.doSomething(...)",
  "variable": "bar",
  "taintState": "CLEAN",
  "description": "valuesList.get(1) reads constant moresafe after remove(0)",
  "attributes": {
    "valueNodeId": "v42",
    "inputValueNodeIds": ["heap17.index1"],
    "operation": "LIST_GET",
    "receiverObject": "heap17",
    "index": 1,
    "pathPredicate": "param != null",
    "certainty": "COMPLETE"
  }
}
```

建议支持的 `kind`：

```text
SOURCE, ASSIGN, CONCAT, CALL_ARGUMENT, PARAMETER_BIND,
RETURN, FIELD_READ, FIELD_WRITE, COLLECTION_WRITE,
COLLECTION_SHIFT, COLLECTION_READ, GUARD, SANITIZER,
TAINT_KILL, SINK_ARGUMENT, SINK, UNRESOLVED
```

### 8.3 示例应生成的证据 envelope

```json
{
  "schemaVersion": "semantic-evidence/v2",
  "proofStatus": "NOT_REACHABLE",
  "securityContext": "PATH_TRAVERSAL_READ",
  "sink": {
    "method": "java.io.FileInputStream.<init>",
    "argumentIndex": 0,
    "expression": "fileName"
  },
  "source": {
    "kind": "HTTP_PARAMETER",
    "expression": "request.getParameter(\"BenchmarkTest01239\")"
  },
  "valueFlow": [
    "param = TAINTED",
    {
      "kind": "dataflow_call",
      "owner": "org.owasp.benchmark.testcode.BenchmarkTest01239$Test",
      "methodName": "doSomething",
      "descriptor": "(Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;)Ljava/lang/String;",
      "resolvedTargets": [
        "org.owasp.benchmark.testcode.BenchmarkTest01239$Test.doSomething(Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;)Ljava/lang/String;"
      ],
      "targetSetComplete": true,
      "targetResolutionReason": "JVM_OWNER_NAME_DESCRIPTOR"
    },
    "CALL_ARGUMENT param -> doSomething.param[1]",
    "LIST_ADD index=1 value=TAINTED",
    "LIST_REMOVE index=0 shifts old[2] -> new[1]",
    "LIST_GET index=1 returns CLEAN(\"moresafe\")",
    "RETURN doSomething = CLEAN",
    "bar = CLEAN",
    "fileName = CLEAN",
    "SINK_ARGUMENT[0] = CLEAN"
  ],
  "relatedMethods": [
    "BenchmarkTest01239.doPost(...)",
    "BenchmarkTest01239$Test.doSomething(...)"
  ],
  "coverage": {
    "complete": true,
    "unresolvedCalls": [],
    "budgetExceeded": false
  }
}
```

注意：上面是 P2 目标 envelope。当前 `finding-evidence/v1` 会把相同调用绑定字段放在
`finding.evidence[].attributes` 中，并保持 `coverage.complete=false/reason=VALUE_FLOW_PARTIAL`。
单个调用点的 `targetSetComplete=true` 只说明该调用绑定完整，不代表 CFG、堆和全部路径覆盖完整。

### 8.4 AI 上下文应由证据驱动

建议新增 `AuditEvidenceContextBuilder`，其输入优先级为：

1. `FindingEvidence.evidenceJson` 的值流与 `relatedMethods`；
2. `Vulnerability.callGraph` 作为控制上下文和兼容回退；
3. 原始漏洞定位和规则语义。

代码预算优先级调整为：

```text
Sink 调用所在方法
> 改变 Sink 参数状态的方法/语句
> sanitizer/guard/taint-kill 所在方法
> Source 所在方法
> 普通 CALLS 中间帧
```

这比当前“Sink + Source + Sink 邻近链帧”更符合审计问题。

AI 请求补码时，应允许请求 `relatedMethods` 中的完整签名，而不只允许 `call_graph` 链帧。后端必须验证请求签名属于本漏洞证据闭包，避免无界读取项目代码。

### 8.5 AI 按需请求方法代码的闭环

当前调用链代码发送采用“首轮上下文 -> 模型判断信息是否足够 -> 后端按需取码 -> 同一会话复审”的闭环。模型首选返回以下字段：

```json
{
  "is_vulnerable": "还不确定～",
  "status": "processing",
  "need_more_information": true,
  "information_request_reason": "需要确认中间方法是否覆盖输入并返回原值",
  "requested_methods": [
    "org.example.Service.transform(Ljava/lang/String;)Ljava/lang/String;",
    "org.example.Validator.check(Ljava/lang/String;)Z"
  ]
}
```

后端处理规则：

1. `need_more_information=true` 或兼容旧协议的 `status=processing + method` 表示本轮不落最终结论；
2. `requested_methods` 支持多个完整 JVM/JNI 方法签名，旧的单个 `method` 字段继续兼容并转换为单元素列表；
3. 每个请求只在当前 finding 的 `chainFrames`、`relatedFrames` 和 `FindingEvidence.relatedMethods` 证据闭包中解析；
4. 方法已在归档代码中存在时，后端读取完整方法体并以“按需补充代码”消息发送到同一 AI conversation；
5. 方法不在证据闭包、签名歧义或项目代码缺失时，后端返回明确的不可提供说明，禁止按方法名在全项目任意取码；
6. 一次最多处理 8 个请求方法，已经补发过的方法不会重复发送；达到轮次预算仍无法判断时保存 `NEEDS_REVIEW`，不得把 processing 当作“不是漏洞”。

这解决了“中间方法没有给模型”的流程问题，但不替代静态语义证明：模型只能基于后端实际提供的代码和结构化证据判断过滤是否有效，证据闭包之外的方法仍属于未知状态。

#### 8.5.1 运行时兼容性与失败防护

真实 Dify 工作流除了模型正文，还会推送 `node_finished`、`workflow_finished` 等控制事件。有些工作流会在终态事件中再次携带完整回答，或把节点布尔状态与 JSON 连在一起，例如：

```text
false jsonmessage{"need_more_information":true,"requested_methods":[...]}
```

这类文本若直接拼接到 `answer`，会破坏 JSON 解析，使后端看不到 `requested_methods`，表象就是“首轮说明了需要方法，但第二轮没有发送代码”。当前处理约束如下：

1. `node_finished` 等控制事件不写入模型正文；`workflow_finished` 只有在尚未收到正文，或确实是已有正文的连续后缀时才吸收；完全重复或无关的终态内容丢弃；
2. AI 输出解析器会从混杂文本、重复 JSON 和嵌套工作流字段中扫描平衡 JSON 对象，选择包含审计字段的对象，并将其规范化为 canonical JSON 后再落库；解析失败时仍宽松恢复 `need_more_information` 与 `requested_methods`；
3. 补码方法解析按 `chainFrames -> relatedFrames -> 展示帧` 去重搜索，不会因展示预算而丢失证据闭包中的方法；
4. JVM 会将内部类标成 `Outer$Inner.method(descriptor)`，但源码归档通常只有 `Outer.java`。后端在保持“唯一匹配、证据闭包内”的前提下允许 `Outer$Inner` 与外层编译单元中的同名唯一方法匹配；归档读取也会从 `Outer$Inner.java` 回退到 `Outer.java`。重载或多个候选仍拒绝补码，绝不按名称在全项目猜测。

因此用户示例中的：

```text
org.owasp.benchmark.testcode.BenchmarkTest01286$Test.doSomething(
  Ljavax/servlet/http/HttpServletRequest;Ljava/lang/String;
)Ljava/lang/String;
```

会解析到当前 finding 的 `Test.doSomething` 证据帧，并在下一次使用相同 Dify `conversation_id` 的调用中随“按需补充代码”发送完整方法体。若该方法不唯一、未进入证据闭包或源码缺失，下一轮发送的是明确的不可提供原因，而不是静默跳过。

#### 8.5.2 多轮发送内容的前端可观测性

按需补码不仅要在后端同一 Dify conversation 中发送，还必须在审计对话界面按真实轮次展示。当前实现采用两条互补路径：

1. 实时路径：后端每次 `persistMessage(user, prompt)` 后发送 SSE `prompt` 事件；首轮事件补全启动审计时创建的“提问 #1”，后续事件各自新增“提问 #N”，不再把多个 prompt 拼进第一条消息；
2. 历史路径：每个 `prompt/response/error` 都写入 `ai_chat_messages`；审计回到 `idle` 后，前端固定按 `messageTime + id` 回读 `defect_audit:{defectId}` 的完整历史，不会因为首轮已有 `rawQuestion` 而跳过同步；
3. 补码摘要：补充轮次在气泡中明确显示“AI 请求更多方法信息”及本轮方法完整签名；完整方法代码保留在该消息的原始发送内容中，避免长源码默认铺满页面；
4. 顺序约束：一轮对话按 `提问 #N -> 回答 #N` 归档；下一轮的 `thinking_start` 先归档上一回答，再接收新的 `prompt`，避免流式回答覆盖或串轮；
5. 安全边界不变：前端展示完整历史不扩大后端取码权限，方法仍只能来自当前 finding 的证据闭包。

`Layout` 侧边审计面板、漏洞抽屉和 `AIAudit` 内嵌审计页均消费 `prompt` 事件。内嵌页在收到 `processing/prompt` 时同步启用流展示，避免第一轮 prompt 因状态更新尚未提交而被过滤；补码和结构化修复提示均会作为独立用户消息展示。审计结束后三种视图都以持久化历史为准回读，处理 SSE 重连或页面切换期间的遗漏。

预期序列为：

```text
提问 #1：调用链、值流证据和首轮代码
回答 #1：need_more_information=true + requested_methods
提问 #2：按需补充的方法签名和完整代码
回答 #2：结合补充代码后的结论，或再次请求证据闭包内的方法
...
```

### 8.6 AI 输出与未知状态

当前提示词中的“证据不足必须判不是漏洞”适合强制二选一展示，但会把分析缺失静默变成假阴性。建议内部输出增加：

```json
{
  "decision": "VULNERABLE | NOT_VULNERABLE | NEEDS_REVIEW",
  "engineProofStatus": "PROVEN | SANITIZED | NOT_REACHABLE | CANDIDATE | INCONCLUSIVE",
  "evidenceComplete": true,
  "reasonCode": "SOURCE_NOT_REACH_SINK"
}
```

裁决策略：

| 引擎证据 | AI 角色 | 默认结果 |
|---|---|---|
| `PROVEN` 且证据完整 | 复核业务语义、解释与修复建议 | 通常 `VULNERABLE` |
| `SANITIZED` | 复核 sanitizer 类型与前置条件 | 通常 `NOT_VULNERABLE` |
| `NOT_REACHABLE` | 复核 taint kill/常量/无关值 | 通常 `NOT_VULNERABLE` |
| `CANDIDATE` | 结合补充代码尝试裁决 | 不能证明则 `NEEDS_REVIEW` |
| `INCONCLUSIVE` | 明确缺失证据 | `NEEDS_REVIEW`，禁止自动“不是漏洞” |

若前端暂时只能展示二元结论，至少应把 `NEEDS_REVIEW` 存为单独状态而不是映射为“不是漏洞”。

## 9. 分阶段实施方案

### 9.1 P0：正确性护栏与真实质量基线

目标：不等待完整分析器重写，先停止产生“有确定外部 Source”“已安全过滤”“不是漏洞”等无证据支持的权威结论，并使质量报告真实反映生产默认引擎。

改造：

1. 将现有 `SimpleAuditEngine` 报告明确标记为轻量 detector 基线，新增真实制品驱动的 production-pipeline E2E runner；
2. `HitDefectAuditOrchestrator` 按 finding/run/version 查询最新 `FindingEvidence`；无 call graph 但有证据时仍进入审计；
3. `CallChainAuditContext` 增加 `proofStatus`、`degradationReason`、`evidenceComplete`、`evidenceSteps`、`relatedFrames` 和 `contextTruncated`；
4. 从 Sink 危险参数做有限 AST 反向依赖，把侧向值生产方法加入 `relatedFrames`，补码范围扩展为证据闭包；
5. `INCONCLUSIVE`、缺代码、歧义方法、低确定性图边、预算耗尽统一映射 `NEEDS_REVIEW`，禁止自动“不是漏洞”；
6. `ASSUMED` Source、空跨跳全参回退和文本 Sink 命中只能生成候选，不能单独支持 `PROVEN`；
7. 仅方法名 sanitizer 正则不能生成 `SANITIZED`；现有宽泛 sanitizer 结果在 shadow 中标记 `legacyHeuristic=true`；
8. AI prompt 将源码标为不可信数据，使用结构化输出校验，并加入代码注释提示注入回归集。

截至 2026-08-17 的实施状态：

| P0 项 | 状态 | 已落地结果 |
|---|---|---|
| 轻量基线纠偏 | 已完成 | 报告固定输出 `runnerKind=lightweight-detector`、实际 stages 和 `productionEquivalent=false`；版本改为 `lightweight-detector-quality/v1` |
| production-pipeline E2E | **部分完成，门禁仍未关闭** | 已新增真实 Spring Boot JAR 的 Worker 契约测试，执行解包、classpath 索引、语义证明；已新增 Worker 结果经统一证据落库后被 AI 读取的后端合同测试。真实 Neo4j/MySQL 隔离环境、同一 runner 串联和确定性 fake model 仍未完成 |
| FindingEvidence -> AI | 已完成 | 读取漏洞最新证据，校验 schema/coverage/degradation；无 call graph 但有证据时仍审计。`JAVA_DEEP` 远端结果也已统一写入漏洞与 `FindingEvidence`，不再只保存 callGraph JSON |
| 值依赖侧向方法 | 已完成（有界） | 从 Sink 实参做局部反向 def-use；本例内部类 `doSomething` 已由归档级测试证明进入 Sink 前上下文 |
| 未知状态护栏 | 已完成 | 缺证据、缺项目代码、证据/代码截断、歧义或未解析方法时，后端把模型的否定结论改存 `NEEDS_REVIEW` |
| Source/跨跳回退 | 已完成止血 | `ASSUMED_SOURCE_ALL_PARAMS` 和空实参绑定继续用于候选召回，但只能得到 `CANDIDATE/INCONCLUSIVE`，不能得到 `PROVEN/NOT_REACHABLE` 安全结论 |
| sanitizer 启发式 | 已完成止血 | 名称正则仅写 `SANITIZER_HEURISTIC` 与 `legacyHeuristic=true`，不再覆盖语义 verdict 为 `SANITIZED` |
| Prompt/三态输出 | 已完成 | 默认、自定义、分段和修复 prompt 均追加证据规则；支持 `存在漏洞/不是漏洞/需要人工复核`，并有源码注释提示注入顺序测试 |
| AI 按需多方法补码 | 已完成 | 支持 `need_more_information/requested_methods` 和旧单方法协议；Dify 控制事件不会污染正文 JSON；支持 `Outer$Inner` JNI 请求回退到外层源码编译单元，只在 finding 证据闭包内取完整方法代码，并沿同一 conversation 继续发送 |
| 多轮对话展示与回读 | 已完成 | SSE 中每个后续 prompt 独立生成“提问 #N”；侧边面板、漏洞抽屉和 `AIAudit` 内嵌页均展示补码/修复轮次；审计结束固定回读完整 `prompt/response` 历史，补码方法签名可见且完整原文可查看 |

当前统一 envelope 仍为 `finding-evidence/v1`，且两类证据都不宣称完整：

- 内置默认引擎为 `coverage.complete=false, reason=METHOD_PATH_ONLY`；
- `JAVA_DEEP` 已保存 Source/调用绑定/传播/Sink 值流步骤，并在 Sink 步骤写入方法内 CFG/SSA 统计；因异常/动态目标/堆完整性仍不全，标记为
  `coverage.complete=false, reason=VALUE_FLOW_PARTIAL`。

两种标记都会阻止“证据不足却自动判安全”，直到 P1/P2 语义证明器能提供
版本化、可重放且完整的值级证据。

P0 退出条件：

- 生产 E2E runner 确实执行制品解包、调用图、候选、污点证明、证据落库和 AI context 构建；
- 本例中 `doSomething` 即使不在 CALLS path 也进入 AI 上下文；
- 所有降级原因可聚合，`INCONCLUSIVE -> NOT_VULNERABLE` 数量为 0；
- 当前 `1.0` 轻量基线不得再作为默认生产引擎精度对外表述。

### 9.2 P1：生产语义核心

目标：先把 Source、方法绑定、跨方法返回值、taint kill 和 Sink 危险槽位做成统一、可证明的语义核心。

改造：

1. Source model 输出 provenance/trust-boundary，移除把 receiver 当作实参污点的替代传播；
2. 方法解析使用 owner + name + descriptor，多目标和目标集不完整进入 completeness；
3. Sink catalog 声明危险 argument/receiver/constructor/vararg 槽位和 `securityContext`；
4. 在 Java Worker 内建立 CFG/SSA 基础（第一阶段已完成，完整性仍按方法和结构降级）；
5. 实现 `param/receiver/field -> return/sink/heap` 方法摘要；
6. 强更新支持局部变量覆盖、明确常量返回和唯一对象字段覆盖；
7. 精确绑定调用点实参与 callee 形参，将值级步骤写入现有 `FindingEvidence`；
8. 默认引擎候选通过 `InterproceduralEvidenceProvider` 获取规范 verdict。

截至 2026-08-17 的 P1 实施状态：

| P1 项 | 状态 | 已落地结果与剩余边界 |
|---|---|---|
| Source provenance/trust boundary | 已完成 HTTP 基础版 | `java-analysis-worker-0.8.0` 区分 request 载体、框架绑定输入和 response/model/auth 基础设施参数；Source 证据写入 `sourceKind/provenance/trustBoundary`。gRPC/MQ/持久化等 label 目录未完成 |
| owner + name + descriptor 绑定 | 已完成 Worker 第一阶段 | class/JAR 通过 ASM 记录 caller、源码行、opcode 和目标 JVM descriptor；源码-only 以 owner、擦除参数类型和 receiver 类型保守绑定。输出 `resolvedTargets/targetSetComplete/targetResolutionReason`；歧义目标进入 `INCONCLUSIVE`。反射、代理、无 LineNumberTable、复杂泛型/`null` 仍需增强 |
| Sink 危险槽位 | 已完成解析器基础版 | 规则 options 支持 `sinkArgumentIndices`、`sinkReceiver`、`sinkVarargStart`、`securityContext`；值流和 AI 上下文可见关键槽位。现有 Sink catalog 仍需逐条迁移，旧规则仍标记 `arguments:any` |
| CFG/SSA 与完整性 | **Worker 第一阶段已完成** | `JavaDeepAnalyzer` 已构建 source-line CFG，支持基本分支/else、提前 `return`、`for/while` 回边、局部 SSA 版本、phi 合流和 sanitizer 定义的 dominance 检查；`try/catch` 记录保守异常边但标记 `EXCEPTION_FLOW_PARTIAL`，节点/边/不动点预算耗尽分别降级 |
| List 常量索引与位移 | **Worker 第一阶段已完成** | CFG flow state 已维护有序 List 单元，支持 `add/offer/set/remove/get/clear` 的常量索引；普通方法调用不会把实参冒充返回值；未知索引/结构写入 `COLLECTION_INDEX_INCOMPLETE` 并最高降为 `INCONCLUSIVE` |
| allocation-site points-to 与 List/数组/Map/字段堆更新 | **Worker P2 局部阶段已完成** | `java-analysis-worker-0.13.0` 用 `owner#method@line` allocation site 保存 List、一维数组、Map 和局部对象字段 heap；引用赋值复制 points-to，唯一目标强更新，多目标弱更新，分支合流取并集，重绑新对象不污染旧对象；Map 常量 key 使用 entry 级强更新/读取，未知 key 写入 `MAP_KEY_INCOMPLETE`；receiver-sensitive setter/getter 与受约束 `setXxx`/`withXxx`/字段同名 Builder 方法使用 `allocationSite#field`，分别写入 `STRONG_FIELD_WRITE`/`WEAK_FIELD_WRITE`/`FIELD_READ` 证据；唯一目标的跨方法对象参数/返回继续复用同一 field cell；显式 `return this.field` 的 `build()` 读取同一 cell；递归方法图使用 SCC 有界传播，参数返回在调用点重新绑定；List `subList`/`iterator`/`toArray` 复用底层或复制后的 allocation-site cell，并记录视图 offset/length 与 iterator cursor；未知调用执行 `HAVOC` 并写入 `HEAP_ESCAPE_UNKNOWN`，未知目标写入 `HEAP_POINTS_TO_INCOMPLETE`。同一调用方多同类型对象仍受不完整 receiver 护栏保护；异步、全局状态、长度区间和任意对象 alias graph 仍未完成 |
| 方法摘要与返回值 | 部分完成 | 已有参数到 Sink、返回值、字段、getter/setter、Builder 和集合传播雏形；摘要调用现在必须通过完整 descriptor 绑定才能升级 `PROVEN`，递归 SCC/调用点参数重绑定已完成局部阶段，仍缺完整 call-string、全部多目标效果合并和唯一别名证明 |
| Worker 值流 -> FindingEvidence -> AI | 已完成合同链 | `JavaDeepFindingPersistenceService` 已转换 `dataFlowEvidence` 为规范 `EvidenceStep`；AI 还可读 `controlFlowComplete`、CFG/异常边、SSA/phi、`filterStatus`、`dominanceStatus` 和降级原因 |
| `InterproceduralEvidenceProvider` 收敛 | 未完成 | 默认 CPG 与 `JAVA_DEEP` 仍有两套语义入口，当前只在 `UnifiedFinding/FindingEvidence` 持久化合同会合 |

Sink 规则基础配置示例：

```json
{
  "expectedSinkOwner": "java.lang.Runtime",
  "expectedSinkMethod": "exec",
  "expectedSinkDescriptor": "(Ljava/lang/String;)Ljava/lang/Process;",
  "sinkArgumentIndices": [0],
  "sinkReceiver": false,
  "sinkVarargStart": 2,
  "securityContext": "COMMAND_EXECUTION"
}
```

历史 JVM Sink 规则迁移时必须同时保留 owner、name 和 descriptor；descriptor 不匹配的重载直接排除，
descriptor 无法解析时只能生成候选。只有显式声明的槽位参与污点证明；`receiver` 模式可表达对象状态型 Sink。这是 DSL 基础，
尚不等价于 PreparedStatement/JPA/Hibernate 等两阶段对象协议已全部建模。

Worker `0.15.0` / `java-deep-semantic/13` 的调用绑定、List/数组索引、长度区间、二维数组、`arraycopy`、Map 常量键、Optional、抽象堆、视图/iterator 跨容器摘要、递归摘要与路径降级规则：

| 条件 | 目标集 | 允许的最高 verdict |
|---|---|---|
| ASM 行号调用点与 owner/name/descriptor 唯一匹配 | `targetSetComplete=true` | `PROVEN`，其他语义条件仍需满足 |
| 源码-only，owner、receiver 和全部实参类型唯一匹配 | `targetSetComplete=true` | `PROVEN`，整体 coverage 仍为 partial |
| 同名重载无法唯一选择 | 所有最高分候选，`false` | `INCONCLUSIVE` |
| 接口/父类 receiver 未收窄到具体实现 | 所有可行实现，`false` | `INCONCLUSIVE` |
| 目标缺失、类型未知或调用表达式无法解析 | 空或部分目标，`false` | `INCONCLUSIVE/CANDIDATE` |
| CFG 节点/边/不动点预算耗尽，或遇到未支持结构 | 目标集可完整但路径集不完整 | `CANDIDATE/INCONCLUSIVE`，写入 `controlFlowDegradationReasons` |
| List/数组 points-to 多目标读取或弱更新 | allocation-site 集合大于 1 | 保留可能污点并写入 `HEAP_POINTS_TO_INCOMPLETE`，最高 `INCONCLUSIVE` |
| DTO/Builder 单 receiver 的受约束字段写入和 `return this.field` | 唯一 allocation site，字段写入和返回表达式可见 | 输出 `STRONG_FIELD_WRITE` 和 `FIELD_READ`，可为 `PROVEN` |
| DTO/Builder 多 receiver 或条件表达式合流 | allocation-site 集合大于 1 | 输出 `WEAK_FIELD_WRITE`/`FIELD_READ` 并写入 `HEAP_POINTS_TO_INCOMPLETE`，最高 `INCONCLUSIVE` |
| 名称相似但无明确字段写入/返回约束的 fluent API | 未形成受认可 field effect | 不创建 implicit pass-through/clean 摘要；保留 `CANDIDATE` 或 `INCONCLUSIVE` |
| 递归/互递归 SCC 参数依赖返回 | 当前调用点实参可重新绑定 | 允许保留值流候选，但附加 `RECURSIVE_SUMMARY_INCOMPLETE`，最高 `INCONCLUSIVE` |
| 递归 SCC 超过 8 轮或调用实参无法重绑定 | 摘要不完整 | 设置预算/绑定降级原因，最高 `INCONCLUSIVE` |
| 未知方法接收/返回 List | 可能修改或返回逃逸对象 | 对相关 heap 执行 `HAVOC`，写入 `dataflow_heap` 和 `HEAP_ESCAPE_UNKNOWN`，最高 `INCONCLUSIVE` |
| 数组未知下标读取/写入 | 下标不是编译期整数常量 | 合并可能 cell 并写入 `ARRAY_INDEX_INCOMPLETE`，最高 `INCONCLUSIVE` |
| 数组进入未知方法 | 可能原地修改数组元素 | 对相关 heap 执行 `HAVOC`，写入 `dataflow_heap` 和 `HEAP_ESCAPE_UNKNOWN`，最高 `INCONCLUSIVE` |
| Optional `of`/`empty` presence 与 contained cell 可确定 | 唯一 allocation-site | `get/orElse` 按状态读取；其他语义条件满足时允许 `PROVEN` |
| `ofNullable`、分支 presence 合流、多目标 Optional | presence 或 points-to 不完整 | 保留可能污点并写入 `OPTIONAL_STATE_INCOMPLETE`/`HEAP_POINTS_TO_INCOMPLETE`，最高 `INCONCLUSIVE` |
| 未知 `map/flatMap/filter` 或未知 Optional 库效果 | mapper/predicate 语义不可见 | 不创建 clean 摘要，最高 `INCONCLUSIVE` |
| 二维数组两个常量下标且外层/行状态唯一 | allocation-site 与 row cell 可确定 | 输出 `array_read`，其他条件满足时允许 `PROVEN` |
| 多维数组任一维度未知或越界 | 维度/下标不完整 | 保留可能污点并写入 `ARRAY_INDEX_INCOMPLETE`，最高 `INCONCLUSIVE` |
| `System.arraycopy` 五个参数和源/目标唯一 | 复制范围可重放 | 输出 `array_copy`，其他条件满足时允许 `PROVEN` |
| `arraycopy` 长度/源/目标未知 | 复制效果不可确定 | 写入 `ARRAY_COPY_INCOMPLETE`，最高 `INCONCLUSIVE` |

本批已加入并通过以下回归：同 owner 同名同参数个数重载交换声明顺序、接口安全/危险双实现且
receiver 未收窄、具体实现 receiver、源码唯一 descriptor、真实 Spring Boot JAR 的 ASM descriptor、
Sink descriptor 重载不匹配、receiver/argument/vararg 危险槽位，以及调用绑定字段经
`FindingEvidence` 到 AI context 不丢失；新增部分分支过滤、提前返回后的支配过滤、循环零次执行、
异常边降级、CFG 节点预算降级和 `try/catch` 方法边界解析回归。

P1 退出条件：`return p0/p1/constant/field`、递归摘要、代理/反射目标、完整多目标效果合并、
receiver Sink、危险/非危险实参、覆盖前后、结构化分支和异常路径等核心矩阵全部通过，且差异可回放到值级步骤。
**当前已完成方法内 CFG/SSA、精确 List 索引、局部 allocation-site 别名、一维/二维数组常量下标、长度区间、`System.arraycopy`、Map 常量键、受约束 Optional、字段/Builder、递归 SCC 和 List 视图/iterator/toArray 第一阶段，但尚未满足全局退出条件；下一最高优先级为更多数组形状、完整 Map/Optional 库摘要和对象内部 alias graph，其后是动态目标闭包。**

### 9.3 P2：堆、控制流与安全协议

目标：覆盖本示例以及真实项目中的 DTO、集合、Builder、校验器和安全 API。

改造：

1. List 常量索引域第一阶段已完成，支持 `add/offer/set/remove/get/clear`；allocation-site 别名、唯一强更新、多目标弱更新和未知操作 havoc 已完成局部 List 版本；`subList`、`iterator().next()`、`toArray()` 已加入有限跨容器摘要；一维数组字面量、常量下标读写、别名、覆盖、未知下标和未知调用 havoc 第一阶段已完成；Map 常量键 allocation-site 摘要已完成局部阶段，支持 `put/get/remove/clear`、别名、键隔离、强覆盖和未知键/逃逸降级；Optional `of/ofNullable/empty`、alias、`get/orElse` 和未知 mapper 降级已完成局部阶段；receiver-sensitive 字段摘要第一阶段已完成，支持同实例 setter/getter、字段强/弱更新和字段读证据；下一步扩展长度区间、多维数组、`arraycopy` 和完整库摘要；
3. allocation-site points-to 与 List/数组/局部对象字段、唯一对象参数/返回、受约束 DTO/Builder 和递归 SCC 局部强/弱更新已完成；继续扩展对象 alias graph、完整 call-string 和跨方法 heap effect；
4. DTO/Builder/Optional/Stream 的 heap 与 library summary；
5. 精确异常类型/finally 路径、有限谓词与全部路径保护证明（方法内基础 CFG 已在 P1 第一阶段完成）；
6. 结构化、漏洞类型相关的 sanitizer/guard/safe-API protocol；
7. 路径、SQL 等复合安全协议，而不是单 API 名消污；
8. 递归 SCC、调用点参数重绑定和预算降级已完成局部阶段；继续扩展完整上下文敏感摘要。

P2 退出条件：本例所有容器变体、别名/逃逸、部分分支过滤、异常恢复、SQL 参数化与路径基目录包含矩阵全部通过。

### 9.4 P3：框架覆盖、增量与引擎收敛

目标：扩大真实框架覆盖，并避免 CPG V1/V2、JavaDeep、增量缓存和 AI 各自产生不同事实。

改造：

1. 增加 gRPC、GraphQL、WebSocket、MQ、Reactor、异步回调、AOP/validation 等版本化框架模型；
2. 统一以 `UnifiedFinding + FindingEvidence semantic-evidence/v2` 为跨模块合同；
3. `CPGFlowService` 转为候选辅助/兼容，逐步下线旧 Boolean 权威判定；
4. JavaDeep 与默认 Java 引擎复用同一个语义证据提供者；
5. 摘要依赖图覆盖代码、字段、调用目标、classpath、规则、catalog 和 analyzer 版本；
6. 增量/全量自动抽样比对，超阈值自动回退全量；
7. AI 仅消费统一证据合同，不自行重新猜测基础 def-use；
8. 前端分别展示控制调用链、值传播链、证据完整性和降级原因。

P3 退出条件：框架分桶质量可度量，增量与全量一致率达标，旧/新引擎冲突有稳定指纹和证据可回放。

## 10. 代码改造映射

| 文件/模块 | 建议改造 |
|---|---|
| `SastCallChainQueryService` | 保留 Sink 候选查询；结果明确标识为 `candidateCallPath`，避免被当作值流证明 |
| `SastRuleNeo4jEngine` | 将“候选发现”和“语义证明”拆成两个阶段；调用 `InterproceduralEvidenceProvider` |
| `CPGFlowService` | 兼容期输出候选/诊断；不再用字符串污点集合直接证明复杂返回值与 sanitizer |
| `StainTrackingEngineV2` | 兼容期保留；跨跳状态升级为方法效果/值状态，或最终由新 provider 替代 |
| `V2TaintSourceInitializer` | Source 增加 provenance；全参回退改成 `ASSUMED` 候选，不再伪装成确认外部输入 |
| `WebFrameworkTaintSourceCollector` | 输出表达式到实参槽位的 Source 边；严格签名解析；移除 receiver 污染替代策略 |
| `TaintSinkArgumentPolicy` | 从 SQL arg[0] 特判升级为规则化 Sink slot/object protocol catalog |
| `JavaDeepAnalyzer` | 复用语义索引、返回传播、方法摘要和证据能力；已补方法内 CFG/SSA、taint kill、支配元数据、List 常量索引与 `remove` 位移；继续补抽象堆别名与类型相关 sanitizer |
| `JavaDeepRulePackService` | 移除跨规则宽泛 sanitizer 默认值，改读版本化 security-context catalog |
| `EvidenceStep` | 通过 `attributes` 增加值节点、操作、参数索引、路径条件、完整性等字段 |
| `FindingEvidencePersistenceService` | 保存 `schemaVersion=semantic-evidence/v2` 和相关方法列表；保留旧 envelope 兼容 |
| `CallChainCodeExtractor` | 从调用链帧提取器升级为证据上下文代码提取器，支持 `relatedFrames` |
| `CallChainAuditContext` | 增加规范 verdict、证据完整性、值流步骤和侧向方法 |
| `AuditPromptDefaults` | 增加 `NEEDS_REVIEW`，禁止把不完整证据强制判“不是漏洞” |
| `HitDefectAuditOrchestrator` | 加载最新 FindingEvidence，基于证据构建 prompt 与补码白名单 |
| `DefaultEngineJavaQualityBaselineTest` | 保留为轻量 detector 基线；新增真实 artifact 与 production-pipeline E2E runner，禁止混用指标名称 |

建议不要继续在 `CPGFlowService` 中堆叠更多方法名特判。它当前的数据结构没有 CFG、SSA、抽象堆和摘要合同，继续局部修补会同时增加误报、漏报和维护成本。

## 11. 兼容、性能与缓存

### 11.1 兼容策略

- 保留 `Vulnerability.hit` 作为旧客户端投影；新逻辑以 `proofStatus` 为准；
- `PROVEN -> hit=true`，`SANITIZED/NOT_REACHABLE -> hit=false`，`CANDIDATE/INCONCLUSIVE -> hit=null`；
- 保留 `call_graph` 字段，但明确它是控制调用路径；
- 新证据写入 `finding_evidence.evidence_json`，通过 `schemaVersion` 区分；
- 无 v2 证据的历史漏洞继续走旧 AI 上下文，但必须标记 `evidenceComplete=false`。

### 11.2 性能控制

- Sink-first，按危险参数切片，不做无边界全项目污点传播；
- 方法摘要按代码哈希缓存并跨漏洞复用；
- 增量扫描只失效变更方法及其反向摘要依赖者；
- 限制调用深度、递归 SCC 迭代次数、每个 List 精确 cell 数、points-to 集大小；
- 限制每方法 CFG 节点、边和前向不动点迭代次数；超限写入稳定 reason code，不降级为全参数污染；
- 预算耗尽返回 `INCONCLUSIVE`，不回退成“全参数污染后继续证明”；
- AI 只发送切片涉及的方法和关键语句，通常比发送整条长调用栈更省 token。

### 11.3 调用图缓存与增量失效（DEFAULT-P1-02）

调用图缓存和 Finding/任务结果复用使用两层版本边界：

1. 调用图缓存键为 `cg:v2:<sha256(contentSha256 + canonical semantic profile)>`。语义 profile 固定记录 `JavaSource_graph`、parser、graph schema、reflection/framework model、classpath resolver、有效解包深度、依赖范围以及全局和项目黑名单。旧版 `sha256:unpack:*`/缺 profile 的缓存不兼容命中。
2. `ProjectConfig.call_graph_cache_metadata_json` 保存 profile canonical/fingerprint、`CallGraphParseStats`、完成状态、节点/边/文件统计和完成时间。`running`、`partial`、`failed`、缺失元数据、失败文件数大于 0 或图节点为空时禁止复用。
3. 任务 `scan-scope-v3` 除引擎、依赖范围和黑名单外，还冻结启用规则集版本、分析模型版本和调用图语义版本；流水线开始规划前会重新采集一次当前版本，覆盖任务入队后的热更新。规则变化只使 Finding/identical replay 失效，不会无谓重建语义一致的调用图；图算法、解析器、Schema、反射/框架模型或 classpath 变化会同时退出结果复用并重建调用图。
4. 增量规划对依赖清单、Spring/Servlet/native-image 等框架/反射配置，以及代码新增/删除采用全量回退，避免新增继承实现、重载集合或动态目标无法从旧图反向推导。普通已有 Java 类修改仍按类、内部类和 CALLS 上下游影响面增量。

该策略的保守点是宁可增加一次全量扫描，也不把旧调用图或旧 Finding 当作新语义的事实。完整 points-to、任意继承层级的精确反向失效、异常/static/singleton 状态仍不在本阶段承诺范围。

建议记录指标：

```text
semanticProofDurationMs
methodSummaryCacheHitRate
resolvedCallTargetRatio
ambiguousCallSiteRatio
assumedSourceRatio
unknownBindingFallbackRatio
lowConfidenceGraphEdgeRatio
sinkCriticalSlotResolvedRatio
legacySanitizerHeuristicCount
evidenceCompleteRatio
candidateToProvenRatio
candidateToNotReachableRatio
candidateToSanitizedRatio
inconclusiveRatio + reason distribution
controlFlowIncompleteFindingCount + controlFlowDegradationReason distribution
cfgBlockCount / cfgEdgeCount / exceptionalEdgeCount / phiMergeCount
dominatingFilterFindingCount
aiPromptCharsByContextType
aiNeedsReviewRatio
incrementalFullMismatchRatio
productionE2eStagesExecuted
```

## 12. 测试方案

### 12.1 本示例的必要变体

| 用例 | 预期 |
|---|---|
| 原样：`remove(0); get(1)` | Worker 不再 `PROVEN`，输出 `CANDIDATE + NO_TAINT_EVIDENCE`；统一引擎完成 clean-return 证明后再升级 `NOT_REACHABLE` |
| 删除 `remove(0)`，仍 `get(1)` | `PROVEN`，返回 `param` |
| 保留 `remove(0)`，改为 `get(0)` | `PROVEN`，移位后索引 0 为 `param` |
| `return param` | `PROVEN` |
| `return "fixed"` | `NOT_REACHABLE` |
| `if (...) return param; else return "fixed"` | 存在可行未保护路径时 `PROVEN` |
| 未知索引 `get(i)` 且可能读到 `param` | 能证明存在可行污染索引时 `PROVEN`；索引约束不完整时 `INCONCLUSIVE`，不能判安全 |
| List 存在别名并被未知方法修改 | `INCONCLUSIVE` |

### 12.2 sanitizer 与控制流矩阵

- sanitizer 返回值被 Sink 使用；
- 调用 sanitizer 但 Sink 仍使用原值；
- sanitizer 与漏洞类型不匹配；
- guard 支配 Sink；
- 仅部分分支经过 guard；
- 校验后又拼接新的不可信数据；
- sanitizer 在 Sink 之后；
- validator 失败仅记录日志但继续执行；
- 路径规范化后进行基目录包含校验；
- 仅 `normalize()`、仅前缀拼接、仅黑名单替换。

### 12.3 跨过程与解析矩阵

- 重载方法和不同参数个数：已覆盖同 owner 同参数个数、类型不同、声明顺序交换；
- 内部类、匿名类、静态方法、构造器；
- 接口单实现、多实现、缺失实现：已覆盖具体 initializer 和未收窄双实现，代理/缺失实现待补；
- 跨文件返回值、字段 getter/setter、Builder 链；
- 递归和互递归；
- 仅源码、仅字节码、混合 JAR；
- 缺失 classpath、反射、动态代理；
- 方法摘要缓存命中与代码变更失效。

调用绑定的强制断言包括：`owner`、`methodName`、JVM `descriptor`、`resolvedTargets`、
`targetSetComplete` 和稳定 reason code；只断言最终漏洞数量不足以防止重载顺序回归。

### 12.4 AI 上下文验收

1. 即使 `doSomething` 不在 `call_graph.relationship` 中，也必须出现在 `relatedMethods/relatedFrames`；
2. Prompt 必须包含 `proofStatus`、值流步骤、证据完整性和未解析项；
3. AI 能明确输出“污点在 List 索引选择处被丢弃”，而不是笼统称为“已过滤”；
4. `INCONCLUSIVE` 不得自动保存为“不是漏洞”；
5. 补码只能请求证据闭包内的方法；
6. 代码预算不足时优先保留改变 Sink 参数状态的方法；
7. AI 首轮请求方法后，界面必须显示独立的“提问 #2”和“回答 #2”，不能把补码 prompt 拼入“提问 #1”；
8. “提问 #2”的摘要必须显示被补充的方法完整签名，原始发送内容必须包含实际方法代码或明确的不可提供说明；
9. 审计完成后重新展开对话，历史回读的 prompt/response 数量和顺序必须与落库记录一致。
10. Dify 将 `node_finished/workflow_finished` 与正文混发、终态重复完整 JSON 时，仍能解析 `requested_methods` 并发送补码；
11. `Outer$Inner.method(descriptor)` 请求在仅含 `Outer.java` 的源码归档中可定位到唯一证据方法；同名重载或证据闭包外请求必须拒绝。

### 12.5 生产端到端质量门禁

当前 `DefaultEngineJavaQualityBaselineTest` 的 `1.0` 指标只证明 `SimpleAuditEngine` 对当前文本 fixture 的表现。它不运行默认生产链路，也没有真正解析 manifest 中标注的 class/JAR/WAR/Spring Boot nested JAR。因此必须拆分三条名称和用途明确的基线：

| 基线 | 必须执行的阶段 | 用途 | 不得宣称 |
|---|---|---|---|
| `lightweight-detector` | 文本 -> `SimpleAuditEngine` | 保护轻量规则/detector 回归 | 默认 SAST 生产精度、非源码制品覆盖 |
| `semantic-worker` | 真实 artifact/classpath -> Java Worker -> semantic evidence | 保护值流、摘要、堆和规则语义 | Neo4j 候选、落库和 AI 集成正确 |
| `production-pipeline-e2e` | 上传/解包 -> 建图 -> CALLS 候选 -> 语义证明 -> `FindingEvidence` 落库 -> AI context | 默认 Java 引擎发布门禁 | 无 |

E2E runner 必须满足：

1. `CLASS/JAR/WAR/SPRING_BOOT_NESTED_JAR/MIXED` 使用真实二进制制品，不能读取为 UTF-8 源码冒充执行；
2. 使用隔离 Neo4j/MySQL 或等价 testcontainer，验证图节点、候选、规范 verdict 和证据持久化；
3. AI 使用 deterministic fake model，断言发送的结构化 evidence/context，不用真实模型波动决定流水线；
4. 每个 fixture 同时断言 Source provenance、Sink critical slot、关键 value step、completeness、verdict 和 reason code；
5. 报告写入 `runnerVersion/analyzerVersion/ruleVersion/catalogVersion/classpathFingerprint/stagesExecuted`；任何必需阶段缺失时 `passed=false`；
6. `CANDIDATE/INCONCLUSIVE` 单独统计 coverage，不能藏入 TN，也不能直接计为“不是漏洞”；
7. 同一 corpus 同时跑 full 与 incremental，按 finding 指纹和 verdict 比较；
8. shadow 阶段所有旧/新差异可回放到首个不同 EvidenceStep。

语料使用 OWASP Benchmark Java、Juliet、平台历史真实误报集、已确认漏洞集和提示注入对抗集。发布门禁建议：

- 本示例及扩展矩阵的 P0/P1 用例 100% 通过；
- 已确认漏洞召回率相对现网不得下降；
- 每条规则同时满足 Precision、Recall 和 evidence-complete coverage 阈值；
- `INCONCLUSIVE` 必须有机器可聚合 reason code，未知率突增触发阻断；
- 默认引擎误报率显著下降并完成 shadow 差异归因后，新 verdict 才能进入 authoritative。

### 12.6 默认引擎零边与单方法 Sink（2026-08-20 已实施）

`DEFAULT-P1-01` 已补齐原来被 `CALLS*1..N` 和 `stainClassTrack.size() <= 1` 同时丢弃的候选：

1. variable-length 查询使用 `CALLS*0..N`，单节点表示为 `relationship="a"`；iterative 回退使用独立 Sink 节点查询合并相同结构；
2. 查询按路径深度降序，内存去重继续优先保留以同一 Sink 结尾的更深 caller 链，零边候选不会覆盖多跳证据；
3. `SastRuleNeo4jEngine` 将已校验的 `methodSinkPattern` 与 `sanitizerPattern` 作为内部元数据传给污点引擎，不改变外部规则 API；
4. V1/V2 共用 `SingleMethodTaintAnalyzer`：识别 Web/Request Source，沿方法内数据流传播，处理 Sink 前常量覆盖和 sanitizer，并校验规则 Sink 的参数或 receiver 危险槽位；
5. 只有 Source、规则 Sink、危险参数槽位和绑定证据均确定时输出 `PROVEN`；槽位未知、源码缺失或绑定不完整时输出 `INCONCLUSIVE`，不会把普通同名调用当成 Sink；
6. 单节点仍进入统一 `TaintTrackingReport -> UnifiedFinding -> FindingEvidence` 链路，evidence 记录 `localMethodAnalysis`、本地 verdict/reason、Sink 行和槽位策略。

当前实现是有界止血能力，不等同完整路径敏感分析。异常/finally 全路径、static/singleton 堆、动态分派目标闭包、任意自定义 Sink 槽位 Schema 和对象级 points-to 仍未完成；这些场景不得据此宣称确定安全，应保持 `INCONCLUSIVE/NEEDS_REVIEW`。

### 12.7 附加检测器覆盖边界（2026-08-20 已实施）

`DEFAULT-P1-05` 修复了附加制品检测器此前三个相互叠加的静默漏报入口：候选启发式只读取
前 64 KiB、所有文本无条件按 UTF-8 解码，以及 `.class` 在预筛阶段被无条件排除。新链路为：

```text
制品条目与范围策略
  -> 语言级检测能力判断
  -> 源码严格解码 / class-only 反编译
  -> XML mapper 专用能力判断
  -> 通用 SecurityIssueDetector 调度
  -> finding + coverage warning + stage metrics
```

具体合同如下：

1. 生产路径不再依赖 `quickSqlScanHint()` 决定 Java/Go/PHP/JavaScript/TypeScript/Python 源码是否扫描，因而 Source 或 Sink 位于 64 KiB 后不会因位置被过滤；兼容保留的静态预筛也扫描完整字节数组。
2. `SimpleAuditEngine.supportsArtifactSecurityRules()` 暴露语言级能力；进入引擎后，各 `SecurityIssueDetector` 继续按语言、文件和规则结构做细粒度选择。流水线文案和接口从“附加 SQL 注入扫描”改为“附加安全规则扫描”。
3. 文本依次支持 UTF-8 BOM、UTF-16LE/BE BOM、严格 UTF-8 和严格 GB18030；GBK 由 GB18030 兼容。无法严格解码时跳过该文件并输出 `ARTIFACT_SOURCE_DECODE_FAILED`，不得用替换字符继续分析后声称完整。
4. 同一类同时存在源码和 class 时优先源码并记录 `classShadowedBySource`；只有 class 的条目调用 `ClassDecompileCacheService`，成功后进入 Java 附加检测器，失败输出 `ARTIFACT_CLASS_DECOMPILE_FAILED`。
5. 依赖代码只在现有组件漏洞扫描策略允许时进入嵌套归档，并继续受黑名单、解包深度、单条目和总字节预算约束。
6. `ArtifactDetectorScanResult` 保留 finding 数之外的覆盖统计；`ScanPipelineWorker` 将总条目、加载/候选/实际扫描、源码/class/依赖数量、字符集分布和跳过原因写入 `AnalysisMetrics.stageMetrics.artifactDetector`。解码/反编译失败进入 warning 并使完整性降为 `PARTIAL`，正常范围过滤只计指标。

对应回归覆盖：文件后 70 KiB 的 Java Source→Sink、兼容预筛后段命中、UTF-8 BOM、GB18030、
非法编码、class-only 成功/失败、Python/TypeScript 能力调度、依赖关闭、黑名单、增量范围和超限条目。

本阶段没有实现无 BOM UTF-16 或任意传统编码的概率猜测，也没有把反编译文本提升为等价源码语义。
XML 当前仅声明 MyBatis/SQL mapper 能力；JavaScript/TypeScript/Python 只运行现有附加检测器，
不进入 Java Neo4j/V2 污点主链。总字节预算耗尽仍属于阶段错误而非普通跳过，必须由任务完整性机制报告。

## 13. 灰度发布方案

建议配置：

```yaml
audit:
  java-semantic-evidence:
    enabled: true
    mode: shadow        # shadow | assist | authoritative
    max-call-depth: 8
    max-list-cells: 8
    summary-cache-enabled: true

ai:
  audit:
    evidence-context-enabled: true
    allow-needs-review: true
```

阶段：

1. **shadow**：新证明器只写对比证据，不改变漏洞结果；
2. **assist**：新证据进入 AI，上层仍保留旧结果供对照；
3. **authoritative**：新 `FindingVerdict` 成为默认 Java 结果，旧 CPG Boolean 仅保留诊断；
4. 稳定后移除“空跨跳状态回退全部参数污染”等高误报兼容逻辑。

必须提供回滚开关，但回滚只能切换判定提供者，不能删除已经落库的版本化证据。

## 14. 风险与取舍

| 风险 | 控制措施 |
|---|---|
| 分析耗时增加 | Sink-first、方法摘要缓存、增量失效、有界抽象域 |
| 动态分派导致状态爆炸 | RTA/points-to 收窄、目标集上限、超限 `INCONCLUSIVE` |
| sanitizer 目录配置错误 | 版本化、类型相关、单元测试、默认不把未知方法视为 sanitizer |
| 路径敏感分析爆炸 | SSA 合并、有限谓词、关键 guard 优先、预算降级 |
| AI token 增加 | 发送值流切片和相关方法，降低普通调用链帧优先级 |
| 新旧引擎结论不一致 | shadow 对比、统一 EvidenceStep、可回放 reason code |
| 把未知误判为安全 | `INCONCLUSIVE/NEEDS_REVIEW` 全链路保留，禁止二元静默降级 |

## 15. 最终建议

优先实施顺序应为：

1. 先修质量基线口径，建立真实 artifact 的 production-pipeline E2E，避免后续用错误指标验收；
2. 打通 `FindingEvidence -> AI 审计`，允许值依赖侧向方法进入上下文，并保留 `INCONCLUSIVE/NEEDS_REVIEW`；
3. 给 Source、调用目标、图边和 Sink 槽位增加 provenance/completeness，禁止保守回退直接升级为确定性结论；
4. **已完成 receiver-sensitive 字段、跨方法对象摘要、受约束 DTO/Builder 和递归 SCC 第一阶段**：同实例 setter/getter、局部对象别名、不同实例隔离、唯一对象参数/返回、`setXxx`/`withXxx`/字段同名 fluent 写入、`return this.field` 读取、字段强/弱更新、递归调用点参数隔离和预算降级；下一步扩展对象 alias graph、完整 call-string 和库协议；
5. **已完成局部 List 第二阶段、视图/iterator/toArray 跨容器摘要、一维数组第一阶段、Map 常量键和受约束 Optional**：List 支持常量索引/位移、别名、重绑、强/弱更新和未知调用 havoc；`subList`、`iterator().next()`、`toArray()` 保留底层或复制后的 allocation-site 关系；数组支持字面量、常量下标读写、别名、覆盖、未知下标和逃逸；Map 支持常量键 entry；Optional 支持 presence、contained cell、`get/orElse` 和未知 mapper 降级；下一步补长度区间、多维数组、`arraycopy` 和完整库摘要；
6. 在 Java Worker 中完成递归摘要、动态目标闭包和全局 CFG/SSA 完整性；
7. 引入类型相关 sanitizer/guard/safe-API protocol，并把现有局部路径支配证明扩展到异常/finally；
8. 扩展异常、异步和框架模型，并建立增量/全量一致性门禁；
9. 经过 shadow 质量对比后，再以新语义证明替换旧 CPG Boolean 权威判定。

单纯扩大 AI prompt、发送整个类、增加调用链深度或新增 sanitizer 名称正则，只会缓解个别样例，无法解决“控制调用链不等于值传播链”这一结构性问题。正确的长期边界是：静态分析器产生可重放的值级证据，AI 基于完整性明确的证据做业务裁决和解释。

## 16. 当前实现依据

本方案基于以下现有实现进行定位，后续拆分任务时可直接从这些入口开始：

- [`SastCallChainQueryService`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/SastCallChainQueryService.java)：Neo4j `CALLS` 路径候选查询；
- [`CPGFlowService`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/CPGFlowService.java)：默认引擎方法内数据流和逐跳污点传播；
- [`StainTrackingEngineV2`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/taintv2/StainTrackingEngineV2.java)：跨调用跳参数状态传递；
- [`V2TaintSourceInitializer`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/taintv2/V2TaintSourceInitializer.java)：链入口 Source 识别和无 Web Source 时全参数回退；
- [`WebFrameworkTaintSourceCollector`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/parser/WebFrameworkTaintSourceCollector.java)：Web Source 收集、内联实参 receiver 标记和方法匹配；
- [`TaintSinkArgumentPolicy`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/taint/TaintSinkArgumentPolicy.java)：当前 SQL 类 Sink 的参数 0 特判；
- [`DefaultEngineFindingFactory`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/DefaultEngineFindingFactory.java)：规范 verdict、调用路径证据和 sanitizer 节点匹配；
- [`FindingVerdict`](../backend/src/main/java/com/codeaudit/code_audit_backend/analysis/FindingVerdict.java)：现有五态证明结论；
- [`FindingEvidencePersistenceService`](../backend/src/main/java/com/codeaudit/code_audit_backend/analysis/FindingEvidencePersistenceService.java)：统一证据 envelope 落库；
- [`CallChainCodeExtractor`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/CallChainCodeExtractor.java)：基于 `call_graph` 的 AI 方法代码提取；
- [`CallChainAuditContext`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/CallChainAuditContext.java)：链帧补码范围和方法消歧；
- [`AuditPromptDefaults`](../backend/src/main/java/com/codeaudit/code_audit_backend/config/AuditPromptDefaults.java)：AI 三条件判定和当前二元收束规则；
- [`HitDefectAuditOrchestrator`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/ai/HitDefectAuditOrchestrator.java)：批量 AI 审计、分段发送与补码编排；
- [`useHitDefectsAudit`](../frontend/src/hooks/useHitDefectsAudit.ts)：接收每轮 `prompt` 和流式回答 SSE 事件；
- [`Layout`](../frontend/src/components/Layout.tsx)：将首轮 prompt 绑定到初始提问，并把后续 prompt 归档为独立用户消息；
- [`VulnerabilityAiAuditDrawer`](../frontend/src/components/VulnerabilityAiAuditDrawer.tsx)：审计结束后回读完整缺陷对话历史；
- [`defectPanelHistory`](../frontend/src/utils/defectPanelHistory.ts)：按落库顺序映射多轮消息，并为按需补码生成方法签名摘要；
- [`JavaDeepRulePackService`](../backend/src/main/java/com/codeaudit/code_audit_backend/analysis/rule/JavaDeepRulePackService.java)：JavaDeep 默认 Source/sanitizer pattern 组装；
- [`JavaDeepAnalyzer`](../java-analysis-worker/src/main/java/com/codeaudit/javaanalysisworker/analysis/JavaDeepAnalyzer.java)：现有跨方法返回值、集合传播、allocation-site List/一维数组抽象堆、局部别名强/弱更新、heap havoc、方法摘要与值流证据能力；
- [`DefaultEngineJavaQualityBaselineTest`](../backend/src/test/java/com/codeaudit/code_audit_backend/analysis/quality/DefaultEngineJavaQualityBaselineTest.java)：当前将所有 fixture 作为文本交给 `SimpleAuditEngine` 的 Java 质量 runner。
- [`ArtifactSimpleDetectorScanService`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/ArtifactSimpleDetectorScanService.java)：附加检测器条目范围、语言调度、严格文本解码、class-only 反编译和覆盖统计；
- [`ArtifactDetectorScanResult`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/ArtifactDetectorScanResult.java)：附加检测器 finding、字符集、跳过原因和 warning 的兼容详细结果；

相关既有分析与治理资料：

- [`taint-tracking-v2-defects.md`](./taint-tracking-v2-defects.md)：V2 跨跳状态、链入口回退及历史缺陷；
- [`bug-taint-source-first-hop-only.md`](./bug-taint-source-first-hop-only.md)：首跳 Source 策略问题；
- [`sast-chain-break-remediation-todo.md`](./sast-chain-break-remediation-todo.md)：调用图、混编制品、动态调用及断链治理；
- [`default-engine-hardening-todo.md`](./default-engine-hardening-todo.md)：默认引擎加固任务；
- [`default-engine-quality-baseline.md`](./default-engine-quality-baseline.md)：当前轻量基线口径；
- [`ast-callgraph-duplicate-method-rootcause-analysis.md`](./ast-callgraph-duplicate-method-rootcause-analysis.md)：重复 Method 节点根因；
- [`java-high-precision-static-analysis-architecture.md`](./java-high-precision-static-analysis-architecture.md)：高精度 Java 分析长期架构。
