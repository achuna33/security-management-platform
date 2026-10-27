# Java 高精度静态分析引擎架构设计

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

> 文档状态：架构设计草案（可进入技术评审）  
> 编写日期：2026-07-21  
> 适用范围：AICodeaudit Java 源码、Java 字节码、JAR/WAR/Spring Boot 制品的 SAST 分析  
> 关联模块：扫描任务、调用图、污点追踪、CodeQL、增量扫描、AI 审计、漏洞台账、质量门禁  
> 目标读者：架构师、静态分析工程师、后端工程师、安全规则工程师、测试与运维工程师
> 实施状态：2026-07-24 已完成 Phase 0、Phase 1A、Phase 1B、Phase 1C、Phase 1D、Phase 1E、Phase 1F、Phase 1G、Phase 1H、Phase 1I、Phase 1J、Phase 1K、Phase 1L、Phase 1M、Phase 1N、Phase 1O、Phase 1P、Phase 1Q、Phase 1R、Phase 1S、Phase 1T 与 Phase 1U。Phase 0 完成分析引擎 SPI、`INTERNAL_FAST`/`CODEQL` 兼容适配、独立 `JAVA_DEEP` 引擎入口、`analysis_runs` 与 `finding_evidence` 持久化基础；同时落地 `java-analysis-worker` 独立 JDK 17 脚手架、`JAVA_DEEP` Worker HTTP 协议、主后端回落兼容模式与基础端到端验证。Phase 1A 已在 Worker 内实现轻量语义索引、source/sanitizer 规则解释、方法内弱别名传播、sink 参数污染证明和数据流证据输出。Phase 1B 已实现同文件跨方法参数传播、固定点传播和兼容旧调用链字段的多节点 relationship 输出。Phase 1C 已实现跨文件 receiver 直接调用参数传播和 `crossFilePropagationCount` 指标。Phase 1D 已实现字段/局部变量类型索引、`implements` 接口索引和 typed receiver 到实现类方法的保守分派。Phase 1E 已实现方法参数到 sink 的轻量过程摘要、摘要证据生成和 `summaryBasedFindingCount` 指标。Phase 1F 已实现明确 `this.field` 形式的实例字段污点写入/读取，补齐了一类常见的跨方法数据流链路。Phase 1G 已实现显式 `return tainted` 到调用方赋值左值的返回值传播。Phase 1H 已实现 `add/put/offer/set` 容器写入的变量级污点传播。Phase 1I 已支持未被局部变量/参数遮蔽的省略 `this.` 字段读写。Phase 1J 已实现 JavaBean `setXxx/getXxx/isXxx` 字段访问器模型。Phase 1K 已实现 JavaDeep 规则高级配置持久化和 rulePack 覆盖转换。Phase 1L 已实现规则试跑/命中预览。Phase 1M 已实现参数级 sink 证明，降低同一语句或同一方法内无关 tainted 变量造成的误报。Phase 1N 已实现规则匹配代码视图过滤，降低注释、字符串和字符字面量导致的 source/sink 误命中。Phase 1O 已实现纯单词字面量 pattern 的词边界匹配，降低 `exec`/`execute`、`getParameter`/`getParameterCount` 这类过宽命中。Phase 1P 已把跨方法、跨文件、summary、setter 和 return 传播中的调用解析统一切到代码视图，降低注释/字符串伪调用造成的跨过程误证明。Phase 1Q 已实现调用实参与形参数量一致性校验，过滤同名不同参数个数的重载调用，避免摘要、setter 和返回值传播误挂到错误重载上。Phase 1R 已实现形参类型列表、实参类型推断和保守类型兼容判断，在同参数个数重载中优先过滤 `String`/`File`/数值/布尔等明显不兼容的目标。Phase 1S 已实现项目内 `extends` 类型索引和递归类型关系判断，receiver 分派与参数类型匹配均可识别父类、子类和接口继承链。Phase 1T 已在调用传播和摘要命中前过滤方法声明行伪调用，并为字段/局部变量记录 `new Concrete()` 初始化类型，receiver 分派优先使用具体类型以减少 sibling 实现类误传播。Phase 1U 已将 sink 参数证明切换为“代码视图抽变量 + 原始行解析 Map key”的双视图模型，并对 `map.put("key", tainted)` / `map.get("key")` 建立常量 key 级传播，降低不同 key 之间的 Map 误报。

---

## 1. 文档目的

当前 AICodeaudit 已经形成以下完整业务链路：

```text
上传制品
  -> 构建调用图
  -> Sink 规则匹配
  -> 逐跳污点确认
  -> SCA 组件分析
  -> 漏洞快照与项目台账
  -> AI 漏洞复核
  -> 质量门禁与漏洞运营同步
```

当前内置 SAST 引擎已经能够处理 Java 源码与字节码，并通过 Neo4j 调用图和 V2 污点追踪降低部分误报。但其分析基础仍以：

- JavaParser/ASM 提取方法和调用关系；
- Sink 签名匹配；
- Neo4j 多跳路径查询；
- 方法内轻量数据流；
- 跨方法参数索引逐跳传递；

为主。

该方式适合快速发现候选问题，但无法完整覆盖：

- 类型推导和方法重载解析；
- 虚调用、多态和接口分派；
- 对象别名和字段别名；
- 上下文敏感跨过程数据流；
- 反射、代理、依赖注入；
- 异步、响应式和消息驱动调用；
- 动态 SQL 和复杂字符串构造；
- 完整异常流和隐式控制流；

本设计的目标不是继续在现有轻量引擎中增加大量特殊判断，而是引入独立的高精度分析层，形成：

> 当前轻量引擎负责快速发现，高精度引擎负责语义验证，CodeQL 负责交叉验证，AI 负责解释、复核与治理。

本文给出可以分阶段实施的完整架构，包括：

1. 目标架构与模块边界；
2. 分析引擎 SPI；
3. Java 高精度分析 Worker；
4. IR、调用图、指针分析和 IFDS/IDE 污点分析；
5. Spring/MyBatis/JPA/异步/反射等框架模型；
6. 增量分析与缓存失效；
7. 数据库、Neo4j 和 API 改造；
8. AI、前端和漏洞台账接入；
9. 测试、基准、可观测性和验收标准；
10. 分阶段实施计划与回滚策略。

---

## 2. 当前系统事实

### 2.1 运行时约束

当前主后端：

- Spring Boot 2.7.18；
- 编译和运行环境严格限制为 Java 8；
- Maven Enforcer 明确拒绝 Java 9 及以上版本；
- MySQL 保存业务数据；
- Neo4j 保存方法和调用关系；
- Dify 承担 RAG 和 AI 工作流；
- CodeQL 作为独立扫描路径接入。

证据：

- [`backend/pom.xml`](../backend/pom.xml)
- [`ScanPipelineWorker`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/ScanPipelineWorker.java)
- [`CallGraphParseService`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/CallGraphParseService.java)
- [`SastRuleNeo4jEngine`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/SastRuleNeo4jEngine.java)
- [`TaintTrackingCoordinator`](../backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/taintv2/TaintTrackingCoordinator.java)

现代高精度 Java 分析框架通常依赖 Java 17 或更高版本，因此不能直接加入现有 Java 8 后端进程。

### 2.2 当前扫描流水线

当前统一扫描流水线为：

```text
QUEUED
  -> PREPARE
  -> PARSE_CALLGRAPH
  -> SAST_SCAN
  -> COMPONENT_SCAN
  -> PERSIST
  -> COMPLETED
```

对应实现：

- [`ScanStage`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/ScanStage.java)
- [`ScanPipelineWorker`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/ScanPipelineWorker.java)

当前 `ScanExecutionContext` 已包含：

- taskId；
- projectId；
- revision；
- engine；
- artifactPath；
- artifactSha256；
- overwrite；
- skipCallGraph；
- triggerSource；
- incrementalScanPlan；
- scanOptions；

因此具备扩展为多引擎分析请求的基础。

### 2.3 当前调用图

当前调用图存在三条主要解析路径：

| 制品类型 | 当前解析方式 | 主要用途 |
|---|---|---|
| Java 源码 | JavaParser/自定义 AST 算法 | 方法声明、调用关系 |
| Java 字节码 | ASM | 方法、指令和调用关系 |
| 混合制品 | 源码与字节码分别解析后合并 | Spring Boot、源码+依赖场景 |

结果写入 Neo4j，并用于：

- Sink 多跳匹配；
- 调用链展示；
- 污点逐跳输入；
- AI 代码证据提取；
- 增量影响面计算。

现有调用图的核心问题是：

1. 调用目标主要依赖名称、签名和启发式匹配；
2. 缺少完整 classpath 语义；
3. 缺少 points-to 集合；
4. 难以区分同一方法在不同调用上下文中的状态；
5. 反射、代理、异步和框架隐式边不完整；
6. Neo4j 中的 `CALLS` 边没有统一表达分派类型、置信度和证据来源。

### 2.4 当前污点分析

当前 V2 污点分析流程为：

```text
Neo4j 候选调用链
  -> 按调用链逐跳读取类源码/字节码
  -> 构建单方法 CPG
  -> 初始化 Web 输入或上一跳污染参数
  -> 方法内传播
  -> 判断是否到达下一跳调用实参
  -> 将污染参数索引传给下一跳
```

优点：

- 已支持跨方法逐跳验证；
- 已保存污染参数索引；
- 已支持链路诊断；
- 已有 V1/V2 配置切换；
- 对现有架构侵入较小。

不足：

- 分析结果主要是 `Map<String, Boolean>`；
- 上下文信息只通过参数索引传递；
- 缺少对象/字段/数组/集合别名；
- 方法调用目标在污点分析前已经固定；
- 无法统一处理异常边、回调边和异步边；
- 缺少完整 sanitizer 支配关系；
- 没有标准化数据流事实和过程摘要；
- 无法表达“不确定但可能到达”。

### 2.5 当前增量分析

当前系统已经实现：

- 制品 Manifest；
- 文件内容哈希；
- 基线任务；
- changed/added/modified/deleted 文件识别；
- 调用图增量替换；
- 影响方法与影响类计算；
- 基线结果合并；
- SCA 基线复用；
- 失败回退全量。

对应实现：

- [`IncrementalScanPlanner`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/incremental/IncrementalScanPlanner.java)
- [`IncrementalScanResultMerger`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/incremental/IncrementalScanResultMerger.java)
- [`IncrementalSastFilter`](../backend/src/main/java/com/codeaudit/code_audit_backend/scan/incremental/IncrementalSastFilter.java)

这些能力可以直接作为高精度引擎增量分析的上层输入，但高精度引擎还需要增加：

- 类层级变化失效；
- 调用目标变化失效；
- points-to 集合变化失效；
- 框架配置变化失效；
- 模型包版本变化失效；
- 分析配置变化失效；
- 方法摘要依赖图失效。

---

## 3. 问题根因

### 3.1 类型解析

当前 `DefaultCodeParser` 通过：

- importMap；
- 内置 `java.lang` 列表；
- 内置 `java.io` 列表；
- 简单类名回退；

解析部分类型。

这种方式无法稳定处理：

- 泛型实例化；
- 通配符；
- 内部类；
- 同名类；
- 静态导入；
- 继承成员；
- 类型变量；
- 方法重载；
- Kotlin 生成字节码；
- Lombok 生成成员；
- 依赖 JAR 中的类型；
- 不完整源码。

根因不是类型表不够大，而是缺少完整 classpath 和标准 IR。

### 3.2 多态分派

代码：

```java
PaymentService service = registry.get(type);
service.pay(request);
```

如果只根据 `PaymentService.pay` 连接调用关系，会出现：

- 对所有实现类都连边，误报增加；
- 只连声明类型，漏掉真实实现；
- 无法判断 `registry.get(type)` 可能返回哪些分配对象。

需要通过：

- 类层级分析；
- 变量 points-to 集合；
- 对象分配点；
- 调用上下文；

共同解析虚调用目标。

### 3.3 别名

代码：

```java
UserInput input = request.getBody();
UserInput alias = input;
this.pending = alias;
executor.submit(() -> sink(this.pending.getValue()));
```

逐变量传播无法可靠识别：

- `input` 与 `alias` 指向同一对象；
- `this.pending` 保存了同一对象；
- Lambda 捕获了 `this`；
- 异步执行后读取了污染字段。

需要 heap abstraction 和 points-to 分析。

### 3.4 上下文混淆

代码：

```java
String clean = normalize(constant);
String dirty = normalize(request.getParameter("x"));
sink(clean);
```

如果 `normalize` 的过程摘要不区分调用上下文，第二次调用产生的污染状态可能错误传播到第一次调用结果。

需要：

- call-site sensitivity；
- object sensitivity；
- 有界调用字符串；
- 或 IFDS 的 call/return matching。

### 3.5 框架隐式控制流

Spring、MyBatis、JPA、RPC、MQ 等框架中，调用关系不一定存在显式 Java 调用：

```text
HTTP 请求
  -> @RequestMapping
  -> 参数绑定
  -> Service 代理
  -> @Transactional 代理
  -> Mapper 接口
  -> MyBatis XML
  -> JDBC
```

必须通过框架模型补充：

- 入口点；
- 参数来源；
- 代理调用；
- XML 映射；
- ORM 查询；
- 生命周期回调；
- 消息消费；
- 调度任务。

### 3.6 反射

代码：

```java
Class<?> type = Class.forName(className);
Object bean = context.getBean(type);
Method method = type.getMethod(methodName);
method.invoke(bean, value);
```

纯静态分析无法总是得到唯一目标，但可以通过：

- 字符串常量传播；
- 配置文件；
- Spring Bean 注册信息；
- 注解扫描；
- ServiceLoader 文件；
- 运行时观测；

把未知目标缩小，并给边标记置信度。

---

## 4. 设计目标与非目标

### 4.1 设计目标

高精度分析层必须满足：

1. 不破坏当前 Java 8 后端；
2. 不删除当前快速扫描能力；
3. 支持源码、字节码和混合制品；
4. 支持完整 classpath；
5. 支持上下文敏感调用图；
6. 支持指针和别名分析；
7. 支持 IFDS/IDE 跨过程污点；
8. 支持框架语义模型；
9. 支持快速、均衡、深度三档分析；
10. 支持按需验证候选漏洞；
11. 支持增量和缓存；
12. 输出可解释证据；
13. 支持分析超时、取消和资源配额；
14. 支持版本化和可回滚；
15. 支持基准测试量化精度。

### 4.2 非目标

第一阶段不追求：

- 一次性覆盖所有 Java 框架；
- 对所有反射调用给出绝对精确结果；
- 完整支持 JNI/native 方法内部逻辑；
- 在 Neo4j 上实现整个数据流求解器；
- 用 AI 替代静态数据流证明；
- 一次发布即替换 CodeQL；
- 所有分析配置都暴露给普通用户；
- 深度模式与快速模式耗时相同。

---

## 5. 总体目标架构

```mermaid
flowchart TB
    UI["前端/CI/API"] --> API["Java 8 主后端"]
    API --> Queue["审计任务队列"]
    Queue --> Orchestrator["ScanPipelineWorker"]

    Orchestrator --> Fast["INTERNAL_FAST\n当前轻量引擎"]
    Orchestrator --> DeepClient["JAVA_DEEP Client"]
    Orchestrator --> CodeQL["CODEQL"]
    Orchestrator --> External["EXTERNAL_SARIF"]

    DeepClient --> Worker["Java 17 Analysis Worker"]

    Worker --> Classpath["Classpath Resolver"]
    Worker --> IR["IR/类型系统"]
    Worker --> Entry["EntryPoint Discovery"]
    Worker --> Pointer["Points-to/Alias"]
    Worker --> CG["Context-sensitive Call Graph"]
    Worker --> ICFG["ICFG"]
    Worker --> IFDS["IFDS/IDE Taint Solver"]
    Worker --> Models["Framework Model Packs"]
    Worker --> Evidence["Evidence Builder"]

    Fast --> Merge["Finding Normalizer/Merger"]
    CodeQL --> Merge
    External --> Merge
    Evidence --> Merge

    Merge --> MySQL["MySQL\n任务/漏洞/证据索引"]
    Merge --> Neo4j["Neo4j\n压缩证据图"]
    Merge --> AI["AI/RAG 复核"]
    Merge --> Gate["门禁/漏洞运营"]
```

### 5.1 核心原则

#### 原则一：控制面与分析面分离

主后端负责：

- 用户认证；
- 项目配置；
- 任务调度；
- 制品管理；
- 进度；
- 结果落库；
- 前端 API；
- RBAC；
- AI 编排；
- 漏洞运营。

分析 Worker 负责：

- classpath 解析；
- IR 构建；
- 调用图；
- 指针分析；
- IFDS/IDE；
- 框架模型；
- 证据构建。

#### 原则二：Neo4j 不是求解器

Neo4j 保存压缩后的：

- 方法节点；
- 调用边；
- 数据流证据边；
- Source/Sink/Sanitizer；
- 攻击路径；

但不保存求解过程中的全部：

- context；
- path edge；
- points-to set；
- exploded supergraph 节点；
- worklist；
- lattice state。

这些数据只存在于 Worker 本地分析缓存中。

#### 原则三：多引擎统一结果

所有引擎输出统一 Finding，而不是每个引擎直接写 `vulnerabilities`。

#### 原则四：证据优先

Finding 至少要表达：

- Source；
- Sink；
- 调用路径；
- 数据流路径；
- 经过的模型边；
- Sanitizer；
- 未解析边；
- 置信度；
- 分析配置与版本。

---

## 6. 模块划分

建议新增以下模块。

### 6.1 主后端模块

```text
backend/src/main/java/com/codeaudit/code_audit_backend/analysis/
├── api/
│   ├── StaticAnalysisEngine.java
│   ├── AnalysisRequest.java
│   ├── AnalysisResult.java
│   ├── AnalysisCapabilities.java
│   └── AnalysisProfile.java
├── registry/
│   ├── StaticAnalysisEngineRegistry.java
│   └── EngineSelectionService.java
├── worker/
│   ├── DeepAnalysisWorkerClient.java
│   ├── DeepAnalysisJobService.java
│   ├── DeepAnalysisPollingService.java
│   └── DeepAnalysisResultDownloader.java
├── finding/
│   ├── UnifiedFinding.java
│   ├── UnifiedEvidence.java
│   ├── UnifiedFindingNormalizer.java
│   ├── UnifiedFindingMerger.java
│   └── ConfidencePolicy.java
├── model/
│   ├── AnalysisModelPackService.java
│   └── AnalysisModelPackVersionService.java
└── persistence/
    ├── AnalysisRun.java
    ├── AnalysisArtifact.java
    ├── FindingEvidence.java
    └── AnalysisSummary.java
```

### 6.2 独立 Worker

```text
java-analysis-worker/
├── worker-api/
├── worker-runtime/
├── analyzer-core/
│   ├── classpath/
│   ├── ir/
│   ├── entrypoint/
│   ├── callgraph/
│   ├── pointer/
│   ├── icfg/
│   ├── dataflow/
│   ├── taint/
│   ├── stringanalysis/
│   ├── reflection/
│   ├── model/
│   ├── summary/
│   └── evidence/
├── framework-models/
│   ├── java-se/
│   ├── servlet/
│   ├── spring-mvc/
│   ├── spring-webflux/
│   ├── spring-data/
│   ├── mybatis/
│   ├── jdbc/
│   ├── messaging/
│   ├── reactor/
│   └── rpc/
├── analyzer-sootup/
├── analyzer-tests/
└── benchmark/
```

### 6.3 部署边界

推荐 Worker 使用：

- Java 17 或 Java 21；
- 独立容器；
- 只读挂载输入制品；
- 独立临时目录；
- CPU/内存限制；
- 无默认外网权限；
- 任务结束后清理工作目录；
- 通过 HTTP/gRPC 或任务目录交换结果。

---

## 7. 分析引擎 SPI

### 7.1 接口

建议新增：

```java
public interface StaticAnalysisEngine {

    String engineCode();

    AnalysisCapabilities capabilities();

    AnalysisHandle submit(AnalysisRequest request);

    AnalysisStatus query(String analysisRunId);

    AnalysisResult collect(String analysisRunId);

    void cancel(String analysisRunId);
}
```

需要异步接口，原因包括：

- 深度分析可能持续数十分钟；
- 主 HTTP 请求不能一直阻塞；
- 需要取消、重试和超时；
- Worker 可能独立扩缩容；
- 结果文件可能较大。

### 7.2 引擎编码

建议规范：

| engineCode | 含义 |
|---|---|
| `INTERNAL_FAST` | 当前 Neo4j + V2 污点 |
| `JAVA_DEEP` | 高精度 Java Worker |
| `CODEQL` | CodeQL |
| `EXTERNAL_SARIF` | 第三方 SARIF |
| `HYBRID` | FAST + JAVA_DEEP |
| `HYBRID_CODEQL` | FAST + JAVA_DEEP + CodeQL |

兼容期内：

```text
INTERNAL -> INTERNAL_FAST
CODEQL   -> CODEQL
```

实施落地时保持三个产品入口并列：

| 产品入口 | 后端任务 engine | 当前实现 |
|---|---|---|
| 默认引擎 | `INTERNAL` | 当前 Neo4j + V2 污点主路径 |
| CodeQL 引擎 | `CODEQL` | 现有 CodeQL SARIF 扫描路径 |
| Java 高精度引擎 | `JAVA_DEEP` | 已独立成引擎；默认走 Worker 协议，Worker 未启用或失败时可回落兼容内置 SAST |

`JAVA_DEEP` 不应覆盖或改名 `INTERNAL`。它必须独立保存任务幂等键、`analysis_runs.engine`、前端项目配置选项和后续 Worker 调度状态。

### 7.2.1 现阶段落地

当前仓库里已经具备：

- 主后端 `analysis` SPI；
- `INTERNAL_FAST`、`CODEQL`、`JAVA_DEEP` 三个引擎编码；
- `JavaDeepWorkerClient` 与 `JavaDeepWorkerProperties`；
- `java-analysis-worker/` 独立 Spring Boot 3.5 / JDK 17 脚手架；
- `POST /worker/v1/analysis-runs`、`GET /worker/v1/analysis-runs/{id}`、`POST /worker/v1/analysis-runs/{id}/cancel`、`GET /worker/v1/analysis-runs/{id}/result`；
- Worker 状态流转已支持 `QUEUED/RUNNING/COMPLETED/FAILED/CANCELLED`，并回传 `submittedAt`、`startedAt`、`completedAt`、`queueDepth`、`activeCount`；
- `JAVA_DEEP_WORKER_ENABLED=false` 默认回落兼容模式；
- Docker Compose 中的 Worker 预留服务与环境变量。
- Worker 已支持轻量语义索引：识别方法边界、Web 请求参数 source、局部变量赋值传播、sanitizer 过滤和 sink 参数污染证明；
- Worker 已支持同文件跨方法参数传播：入口方法将 tainted 实参传给 helper/service 方法时，callee 形参会继承污染并继续方法内传播；
- Worker 已支持跨文件 receiver 直接调用传播：`controller -> service.method(taintedArg)` 可把污染实参传播到另一个源文件中的同名方法形参；
- Worker 已支持 typed receiver 分派：当 `service` 字段或局部变量能解析到接口/类类型时，优先传播到匹配类或实现类方法；
- Worker 已支持轻量方法摘要：为每个方法记录“第 N 个形参可到达 sink”的摘要，当调用方传入 tainted 实参时，可基于摘要生成 `summary_call` 证据；
- Worker 已支持摘要升级：若同一 sink 先被普通 sink 匹配记录为 `CANDIDATE`，随后被方法摘要证明，会替换为 `PROVEN`，避免同一项目、同一引擎、同一任务内结果叠加；
- Worker 已支持实例字段流：对明确的 `this.field = tainted` 和 `sink(this.field)` 进行保守跟踪，并通过 `fieldTaintPropagationCount` 记录命中量；
- Worker 已支持省略 `this.` 的实例字段流：当字段名未被当前方法参数或局部变量遮蔽时，`field = tainted`、`sink(field)` 和 `return field` 可解析到实例字段；
- Worker 已支持 JavaBean 访问器流：`setXxx(tainted)` 可写入对应字段，`lhs = getXxx()`/`isXxx()` 可读取字段污染，并通过 `accessorTaintPropagationCount` 记录命中量；
- Worker 已支持返回值流：对 `return tainted` 与调用方 `lhs = callee()` 形式进行保守传播，并通过 `returnTaintPropagationCount` 记录命中量；
- Worker 已支持容器变量级传播：对 `add/put/offer/set` 写入 tainted 值的容器变量进行保守标记，并通过 `collectionTaintPropagationCount` 记录命中量；
- 规则管理已支持 JavaDeep 高级配置：可为单条规则覆盖 source/sink/sanitizer patterns 和 options JSON，rulePack 版本指纹会纳入这些字段；
- `JAVA_DEEP` 结果已区分 `PROVEN` 与 `CANDIDATE`，并在 evidence 中回传 `dataflow_source`、`dataflow_propagation`、`dataflow_sink`；
- 旧版 `relationship` 字段已从固定 `source->rule` 升级为 `n0->n1->...->x`，其中 `x` 继续表示 sink 节点，兼容现有前端调用链解析。

这意味着后续真正的高精度内核替换，不需要再碰前端项目配置、任务编码和主流程路由，只需要替换 Worker 内部分析实现即可。

### 7.2.2 JavaDeep 规则添加方式

`JAVA_DEEP` 的规则分两层管理。

第一层是兼容规则，复用现有 `sast_rules` 表和规则管理页面。规则启用后，主后端会在提交 `JAVA_DEEP` 分析前把启用规则转换为 `java-deep-rule-pack/v1`：

```json
{
  "schemaVersion": "java-deep-rule-pack/v1",
  "source": "sast_rules",
  "version": "sast-rules-<hash>",
  "rules": [
    {
      "ruleCode": "sast:12",
      "name": "SQL 注入",
      "severity": "HIGH",
      "type": "injection",
      "kind": "SINK_TAINT",
      "sourceKinds": ["web.request"],
      "sourcePatterns": [
        "\\.getParameter\\s*\\(",
        "\\.getHeader\\s*\\(",
        "@RequestParam\\b",
        "@RequestBody\\b"
      ],
      "sinkPatterns": ["java.sql.Statement.execute"],
      "sanitizerPatterns": [
        "PreparedStatement",
        "setString\\s*\\("
      ],
      "options": {
        "callChainLimit": 20
      }
    }
  ]
}
```

这类规则适合表达“从入口输入到危险函数”的污点规则。当前添加方式仍是：

1. 进入规则管理；
2. 新建或导入 SAST 规则；
3. 填写规则名称、类型、严重程度和 `pattern`；
4. 启用规则；
5. 使用 Java 高精度引擎启动扫描。

`pattern` 在默认引擎里仍表示 Neo4j sink 匹配模式；在 `JAVA_DEEP` 里会作为 `sinkPatterns` 下发给 Worker。也就是说，现阶段新增一条 sink 规则，可以同时服务默认引擎和 JavaDeep 引擎。

Phase 1K 后，规则管理页面新增 JavaDeep 高级配置。规则工程师可以在不影响默认引擎的前提下覆盖：

- `javaDeepSourcePatterns`：source pattern 列表，支持 JSON 数组、换行或逗号分隔；
- `javaDeepSinkPatterns`：sink pattern 列表；为空时回退到原有 `pattern`；
- `javaDeepSanitizerPatterns`：sanitizer pattern 列表；为空时使用后端默认 sanitizer；
- `javaDeepOptionsJson`：合并进单条规则 options，例如 `{"maxHits": 20, "callChainLimit": 10}`。

规则导入和导出会保留这些字段；rulePack `version` 指纹也会纳入专用 patterns 和 options，保证规则配置变更后结果可追溯。
主后端会在创建、更新和导入规则时做入库前校验：`javaDeepOptionsJson` 必须是 JSON 对象；
专用 pattern 字段保持宽松解析，支持 JSON 数组、普通正则、换行或逗号分隔文本。服务端参数错误返回 400，
导入时单条规则失败会进入 skipped/errors，不影响其他规则。更新规则时 `pattern` 只 trim 首尾空白，不再删除表达式内部空格，
避免破坏带空格的正则或 JavaDeep sink 表达式。

Phase 1L 增加规则试跑链路：规则管理弹窗可以提交当前表单规则和一段样例代码到
`POST /api/sast-rules/java-deep/preview`。主后端构造临时 `java-deep-rule-pack/v1`，通过
`inlineTextArtifacts` 调用 Worker `POST /worker/v1/rule-preview`，同步返回命中列表、`PROVEN/CANDIDATE`
状态、数据流证据、`rulePackVersion` 和 stageMetrics。试跑不会创建扫描任务，也不会落库。

2026-07-22 的 Phase 1A 实现中，主后端会为兼容规则自动补充常见 `sourcePatterns` 与 `sanitizerPatterns`。Worker 执行规则时不再只做 sink 文本命中，而是按以下顺序判定：

1. 在方法边界内识别请求参数、请求体、Header、输入流等 source；
2. 将 source 赋值给局部变量时标记变量为 tainted；
3. 对 `a = b`、`a = prefix + b`、`a = builder.append(b)` 这类弱别名/字符串传播进行方法内传播；
4. 若传播经过规则或默认 sanitizer，则停止证明，不把该变量继续视为已污染；
5. sink 命中时检查 sink 参数或当前语句中是否引用 tainted 变量；
6. 若命中 tainted 变量，输出 `PROVEN`、较高置信度和完整证据链；否则保留为 `CANDIDATE`。
7. Phase 1B 进一步对同文件方法调用做固定点传播：调用方已污染实参传入被调方法后，被调方法形参继承污染；随后再次执行方法内赋值传播，直到没有新增污染变量或达到轮次上限。
8. Phase 1C 对跨文件 `receiver.method(...)` 做保守传播：仅当调用语句显式出现 `.methodName(` 且被调方法形参位置匹配时，才把 tainted 实参传播到另一个文件的方法形参。
9. Phase 1D 增加字段/局部变量类型索引与 `implements` 索引：当 receiver 类型为接口时，可传播到实现类的同名方法；当 receiver 类型为具体类时，仅传播到该类方法。
10. Phase 1E 增加轻量过程摘要：Worker 会对每个方法逐个模拟形参污染，若该形参能到达规则 sink，则记录 `MethodSummary`；调用方把 tainted 实参传给该方法时，可直接基于摘要生成 `summary_call -> dataflow_* -> sink` 证据链。
11. Phase 1E 的摘要命中不会额外叠加同一 sink 行结果；如果原始 sink 匹配已经产生等价 `CANDIDATE`，摘要证明会将其升级为 `PROVEN`，并标记 `summaryBasedFinding=true`。
12. Phase 1F 增加明确实例字段污点：`this.field = tainted` 会写入字段级别污点状态，后续方法里 `sink(this.field)` 可以被证明；这仍然不是完整别名分析，只是字段级保守跟踪。
13. Phase 1G 增加返回值传播：Worker 会在固定点传播阶段检查 callee 的 `return` 语句，若返回表达式引用 tainted 局部变量、形参或明确 `this.field`，则可传播到调用方赋值左值。
14. Phase 1H 增加容器变量级传播：`list.add(tainted)`、`map.put(key, tainted)`、`queue.offer(tainted)`、`list.set(index, tainted)` 会把容器变量标记为 tainted，后续 `get/peek` 等表达式引用该容器时可继续传播。
15. Phase 1I 增加省略 `this.` 字段解析：Worker 记录参数/局部变量声明行号，只有字段名未被当前行之前的参数或局部变量遮蔽时，才把裸变量名解析为实例字段，避免 `String field = "safe"` 这类局部遮蔽导致误报。
16. Phase 1J 增加 JavaBean 访问器模型：根据 `setXxx/getXxx/isXxx` 方法名和类字段索引建立保守字段读写，即使访问器是一行方法，也能连接 `setter -> field -> getter -> caller lhs` 数据流。
17. Phase 1K 增加规则工程化配置：`sast_rules` 新增 `javaDeepSourcePatterns`、`javaDeepSinkPatterns`、`javaDeepSanitizerPatterns`、`javaDeepOptionsJson`，主后端生成 rulePack 时优先使用这些专用字段；为空时继续回退默认 source/sanitizer 和原有 `pattern`。
18. Phase 1Q 增加调用兼容性校验：调用参数个数必须与目标方法形参数量一致，才进入摘要命中、setter/accessor 或返回值传播，避免同名重载方法被错配。
19. Phase 1R 增加轻量方法签名和参数类型匹配：Worker 记录形参类型，调用点从局部变量、字段、字面量、`new Type(...)` 和显式 cast 推断实参类型；只有明确不兼容时才阻断传播，类型未知时继续保守放行。
20. Phase 1S 增加项目内继承关系索引：解析类和接口的 `extends`，并在 receiver 匹配和参数类型匹配时递归检查 `extends` / `implements` 链；项目内已知自定义类型若不存在继承或接口关系，会被视为不兼容以降低同名重载误报。
21. Phase 1T 增加伪调用过滤与具体 receiver 初始化类型：方法声明行不再作为 invocation 参与跨方法传播或摘要命中；字段/局部变量声明和赋值里的 `new Concrete()` 会记录为具体类型，父类/接口 receiver 调用优先按具体类型分派。
22. Phase 1U 增加 Map 常量 key 级传播：sink 证明用代码视图抽取变量，避免字符串字面量内标识符误证明；同时用原始行解析 `map.get("key")`，让 `map.put("cmd", tainted)` 只传播到相同常量 key 的读取。

该能力仍是方法内轻量语义分析，不等价于完整指针分析或上下文敏感 IFDS。它的目标是先把 JavaDeep 从“sink 候选扫描器”推进到“可解释的数据流证明器”，后续再替换为完整 IR、类型系统和跨过程求解器。

Phase 1B 到 Phase 1U 的跨方法传播、方法摘要、字段跟踪、返回值传播、容器传播、规则配置和轻量签名匹配有明确边界：

- 同文件内解析直接方法名调用；
- 跨文件只解析 `receiver.method(...)` 形式的直接调用；
- 已支持字段/局部变量声明中的接口/实现类保守匹配；
- 方法摘要当前只表达“形参到 sink”的直接摘要，不表达返回值、字段写入、集合元素、异常流或隐式控制依赖；
- 摘要在单次 Worker 分析进程内构建和消费，尚未持久化到 `method_analysis_summaries`，也未做跨任务增量失效；
- 字段跟踪当前支持明确 `this.field` 和未被局部变量/参数遮蔽的裸字段名，不支持数组、集合元素字段、链式 getter/setter、反射字段访问或跨对象别名；
- JavaBean 访问器按命名约定和同类字段保守匹配，不解析 Lombok 生成字节码、非标准命名、链式 setter 返回值或自定义访问器副作用；
- 返回值传播当前只支持显式 `return <expr>` 与 `lhs = callee(...)`，不处理多返回路径合并、异常返回、泛型容器返回或 builder/fluent API 的语义返回；
- 容器传播当前对 `Map` 常量字符串 key 做轻量区分，但仍不区分 List 下标、动态 Map key、集合元素对象，也不跟踪 iterator、stream、lambda 或复杂泛型容器；
- JavaDeep 高级规则配置当前只覆盖 patterns 和 options，不提供完整 DSL、框架模型、规则单测或在线规则调试器；
- 不解析动态分派和完整重载精确绑定；当前只做调用实参与形参数量一致性校验、项目内继承关系和轻量类型兼容判断，尚未进入完整类型签名、完整 Java 类型系统和上下文敏感解析；
- 不跨 JAR 依赖做调用图连接；
- 不建立对象字段、集合元素、Map key/value 的强别名；
- 仍适合作为高精度 Worker 的早期证明层，不应被误认为完整上下文敏感数据流引擎。

第二层是高精度专用规则包，后续放在 `java-analysis-worker` 内部或由主后端上传版本化规则包。它不应该只表达一个 sink，而应完整表达：

- `sources`：入口来源，如 Servlet 参数、Spring MVC 参数绑定、Header、Cookie、消息队列 payload；
- `sinks`：危险 API、框架 SQL 执行点、模板渲染点、文件系统、命令执行、反序列化入口；
- `sanitizers`：编码、白名单校验、参数化查询、路径规范化等净化函数；
- `propagators`：集合、Builder、JSON、字符串拼接、ORM Criteria、MyBatis 参数传递；
- `validators`：规则命中后的附加条件，如必须跨信任边界、必须缺少鉴权注解；
- `frameworkModels`：Spring、MyBatis、JPA、Reactor、MQ、RPC 的隐式边和绑定规则。

后续推荐新增专用管理接口：

```text
GET  /api/java-deep/rules
POST /api/java-deep/rules/import
POST /api/java-deep/rules/{ruleCode}/enable
POST /api/java-deep/rules/{ruleCode}/disable
GET  /api/java-deep/rule-packs/current
```

这样旧版 `sast_rules` 继续负责快速引擎兼容，高精度规则包负责更丰富的语义规则。

### 7.3 AnalysisRequest

```java
public class AnalysisRequest {
    private String analysisRunId;
    private Long taskId;
    private Long projectId;
    private String revision;
    private String artifactPath;
    private String artifactSha256;
    private String artifactType;
    private String language;
    private String profile;
    private String classpathMode;
    private List<String> changedFiles;
    private List<String> impactedMethods;
    private List<String> candidateSinkMethods;
    private List<String> ruleCodes;
    private String modelPackVersion;
    private String baselineRunId;
    private Map<String, Object> resourceLimits;
    private Map<String, Object> analyzerOptions;
}
```

### 7.4 AnalysisCapabilities

```java
public class AnalysisCapabilities {
    private Set<String> languages;
    private boolean sourceAnalysis;
    private boolean bytecodeAnalysis;
    private boolean mixedArtifactAnalysis;
    private boolean callGraph;
    private boolean pointsTo;
    private boolean contextSensitive;
    private boolean fieldSensitive;
    private boolean flowSensitive;
    private boolean incremental;
    private boolean frameworkModels;
    private boolean evidencePath;
    private boolean cancellation;
}
```

### 7.5 AnalysisResult

```java
public class AnalysisResult {
    private String analysisRunId;
    private String status;
    private String engine;
    private String analyzerVersion;
    private String modelPackVersion;
    private String profile;
    private List<UnifiedFinding> findings;
    private AnalysisMetrics metrics;
    private AnalysisArtifactRefs artifacts;
    private List<AnalysisWarning> warnings;
}
```

---

## 8. 分析档位

必须提供不同分析档位，避免所有任务都运行最高成本配置。

### 8.1 FAST

用途：

- 本地快速扫描；
- 普通提交；
- 候选生成；
- 小于分钟级反馈。

配置：

- 当前调用图；
- Sink 匹配；
- 当前 V2 污点；
- 简单框架模型；
- 不运行全量 points-to。

### 8.2 BALANCED

用途：

- CI 主分支；
- 日常生产扫描；
- 默认推荐。

配置：

- 完整 classpath；
- RTA 或轻量 points-to；
- 应用代码 1-call-site；
- 库代码上下文不敏感；
- 字段敏感；
- IFDS 跨过程污点；
- Spring MVC/MyBatis/JDBC 模型；
- 按候选规则执行。

### 8.3 DEEP

用途：

- 发布前；
- 高风险系统；
- 人工专项审计；
- 夜间全量。

配置：

- 更高精度 points-to；
- 1-object-sensitive 或选择性 2-object-sensitive；
- 字段和数组敏感；
- 更完整反射求解；
- 异步和消息模型；
- 字符串抽象解释；
- 全量高危规则；
- CodeQL 交叉验证；
- 更长超时和更高资源上限。

### 8.4 VERIFY_ONLY

用途：

- 验证 FAST/CodeQL/SARIF 候选；
- 控制深度分析成本。

输入：

- candidateSinkMethods；
- candidate source/sink 位置；
- 候选调用链；
- 影响方法集合。

仅围绕候选构建需求驱动分析。

---

## 9. 高精度 Worker 内部流水线

建议 Worker 内部阶段：

```text
RECEIVED
  -> MATERIALIZE_ARTIFACT
  -> RESOLVE_CLASSPATH
  -> BUILD_IR
  -> DISCOVER_ENTRYPOINTS
  -> LOAD_MODEL_PACKS
  -> BUILD_CLASS_HIERARCHY
  -> POINTS_TO
  -> BUILD_CALL_GRAPH
  -> BUILD_ICFG
  -> RUN_TAINT_ANALYSIS
  -> RUN_STRING_ANALYSIS
  -> BUILD_EVIDENCE
  -> SERIALIZE_RESULT
  -> COMPLETED
```

主后端的 `ScanStage` 可新增：

```text
RESOLVE_CLASSPATH
DEEP_ANALYSIS
DEEP_ANALYSIS_MERGE
```

或者继续对前端暴露 `SAST_SCAN`，内部通过 stage detail 展示 Worker 子阶段。

---

## 10. Classpath 解析

Classpath 是高精度分析的前提。

### 10.1 输入来源

按优先级：

1. 用户上传的完整可执行 JAR/WAR；
2. `BOOT-INF/classes`；
3. `BOOT-INF/lib/*.jar`；
4. `WEB-INF/classes`；
5. `WEB-INF/lib/*.jar`；
6. Maven `pom.xml`；
7. Gradle lockfile 和构建文件；
8. CI 显式上传的 classpath 清单；
9. 项目配置中的附加依赖目录；
10. JDK runtime classes。

### 10.2 classpathMode

| 模式 | 行为 |
|---|---|
| `artifact` | 仅使用制品内部依赖 |
| `manifest` | 解析 Maven/Gradle 元数据 |
| `provided` | 使用 CI 提交的 classpath |
| `hybrid` | 综合以上方式 |

默认使用 `hybrid`。

### 10.3 缺失依赖

缺失依赖不能直接让任务失败，应：

- 创建 phantom type；
- 记录 unresolved type；
- 对相关调用边降低置信度；
- 在结果中标记 `INCOMPLETE_CLASSPATH`；
- 对关键高危规则允许配置为失败；
- 输出缺失依赖 TopN。

### 10.4 Classpath 指纹

每次分析生成：

```text
classpathFingerprint =
  hash(
    JDK version
    + application classes
    + dependency jar coordinates
    + dependency jar hashes
    + model pack version
  )
```

该指纹用于：

- 缓存复用；
- 增量失效；
- 结果可追溯；
- 同代码不同依赖版本区分。

---

## 11. IR 与类型系统

### 11.1 选择

建议 Worker 采用 SootUp/Jimple 风格 IR。

原因：

- 源码语法差异被规范化；
- 字节码表达统一；
- 三地址形式便于数据流分析；
- 调用、字段、数组和异常边更明确；
- 适合构建 ICFG；
- 便于接入 points-to 和 IFDS。

### 11.2 IR 身份

每个方法使用稳定 ID：

```text
methodId =
  classFqn
  + "#"
  + methodName
  + "("
  + parameterDescriptor
  + ")"
  + returnDescriptor
```

不得继续仅用：

```text
className + methodName
```

否则重载方法会冲突。

### 11.3 语句身份

```text
statementId =
  methodId
  + "@"
  + bytecodeOffset/sourceLine
  + ":"
  + normalizedInstructionHash
```

用于：

- 数据流证据；
- 增量摘要；
- Finding 指纹；
- 前端定位。

### 11.4 源码映射

Worker 必须保留：

- class；
- method；
- source file；
- line；
- column；
- bytecode offset；
- original artifact entry；
- decompiled/source 标记。

当没有源码时：

- 使用字节码 offset；
- 可附带 CFR 反编译片段；
- 明确标记 `decompiled=true`；
- 不把反编译行号当作原始源码行号。

---

## 12. EntryPoint 发现

高精度调用图必须从合理入口点开始。

### 12.1 Java SE

- `public static void main`；
- Servlet 生命周期；
- Runnable/Callable；
- SPI Provider；
- 反序列化回调；
- 自定义配置入口。

### 12.2 Spring MVC

- `@Controller`；
- `@RestController`；
- `@RequestMapping`；
- `@GetMapping`；
- `@PostMapping`；
- `@PutMapping`；
- `@DeleteMapping`；
- 参数绑定和 RequestBody。

### 12.2.1 JAX-RS（Jersey / RESTEasy，TODO-175）

- 类/方法级 `@Path`；
- HTTP 动词注解 `@GET` / `@POST` / `@PUT` / `@DELETE` / `@PATCH` / `@HEAD` / `@OPTIONS`；
- 绑定注解 `@QueryParam` / `@FormParam` / `@HeaderParam` / `@CookieParam` /
  `@PathParam` / `@BeanParam`（细档对齐 Spring：param/header/cookie/path）；
- 资源方法**无注解参数**按请求体隐式绑定（与 Spring 隐式绑定同一守卫）；
- `@Context` 注入形参（UriInfo/HttpHeaders/SecurityContext 等）为框架载体，不标污。

### 12.2.2 Servlet 3.0 注解与 web.xml 声明式入口（TODO-175/177）

- `@WebServlet` / `@WebFilter` / `@WebInitParam`；
- `HttpServlet` 子类生命周期方法（service/doGet/doPost…，Servlet 请求型形参守卫）；
- `WEB-INF/web.xml` 声明的 servlet/filter/listener：由 `WebXmlEntryParser` 解析，
  产出类 FQN + urlPattern 路由，随项目全局上下文（`frameworkConfigEntries`）透出，
  供入口分类辅助与 AI 复核可达性判断。

### 12.2.3 Struts2（TODO-176）

- 动作类约定：`extends ActionSupport`（xwork2/struts2 任一包）、
  `implements Action / ServletRequestAware / SessionAware / ParameterAware`、
  `*Action` 命名（AST 精确匹配，`implements ActionListener` 等不误判）；
- 参数绑定 setter：动作类 public `setXxx(单参)` 的形参按 HTTP_PARAMETER 标污
  （params 拦截器按请求参数名反射调用 setter，dvja：request→setter→字段→
  getter→execute→sink）；
- `ActionContext.getContext().getParameter()` / `ServletActionContext.getRequest()`
  链式读取按既有 Web 读方法口径覆盖；
- `struts.xml` / `struts-plugin.xml`：`StrutsXmlEntryParser` 解析 package namespace +
  action name/class/method（缺省 execute，含通配符动作），路由随全局上下文透出。

### 12.2.4 JAX-WS 与 JSP（TODO-175/178）

- `@WebService` / `@WebMethod` → RPC 入口档；
- JSP 脚本段（scriptlet）：按行级检测进入扫描面（`.jsp` 为代码条目，内建
  `request` 对象污点）；**不做** JSP→Servlet 编译建模与 EL 解析（能力边界，
  深检由 AI 审计承担）。

### 12.2.5 Netty / Vert.x / Solon / JFinal / Quarkus（TODO-181，J-04 收口）

- **Netty**：`SimpleChannelInboundHandler` / `ChannelInboundHandlerAdapter` 子类的
  `channelRead` / `messageReceived`——首参 `ChannelHandlerContext` 为注入载体，
  其余消息形参按远端输入标污（HTTP_BODY 细档）；
- **Vert.x**：`Handler<RoutingContext>` 的 `handle`——`RoutingContext` /
  `HttpServerRequest` 为载体；`ctx.request().getParam()` / `getFormAttribute()`
  按 Web 读方法口径标污；
- **Solon**：`@Controller` + `@Mapping` / `@Get`/`@Post`/`@Put`/`@Delete`，绑定
  注解 `@Param` / `@Body`——与 MyBatis `@Param`、MapStruct `@Mapping`、
  Retrofit `@Body` 同名，按 import 表（含通配 import）做包名级防护，
  仅 `org.noear.solon.annotation` 来源按 Web 绑定处理；
- **JFinal**：`extends Controller` 动作方法 + `getPara` / `getParaMap` /
  `getParaValues` 读取（无接收者调用）；
- **Quarkus**：REST 端点为 JAX-RS 同名注解（javax/jakarta.ws.rs），随 §12.2.1
  天然覆盖；`@Scheduled`（io.quarkus.scheduler）随任务档简单名覆盖。

### 12.2.6 XML 配置式老 Spring MVC 与 Dubbo（TODO-181）

- 老 Spring MVC（XML 配置一代）：`SimpleFormController` / `AbstractController`
  子类的 `handleRequestInternal` / `formBackingObject` / `onSubmit(request,
  response, command, errors)`——Servlet 形参守卫 + `command` POJO 隐式绑定
  （`BindException` 为载体不标）；`SpringXmlEntryParser` 解析 `*-servlet.xml` /
  `applicationContext*.xml` 的 handler bean、`SimpleUrlHandlerMapping` 路由
  （`<prop key="/path">beanId</prop>`）与 `<mvc:view-controller path>`，
  路由随全局上下文（`frameworkConfigEntries`）透出；
- Dubbo XML：`<dubbo:service interface ref="beanId">` → 实现 bean 类登记为
  `dubbo-xml` 框架入口（route=接口 FQN）；实现类在 CPG 链上按 ASSUMED 档分类
  （无注解信号，登记边界而非静默漏报）。

### 12.3 Spring WebFlux

- RouterFunction；
- HandlerFunction；
- WebFlux Controller；
- Reactor 链入口。

### 12.4 任务和消息

- `@Scheduled`；
- `@Async`；
- Kafka Listener；
- Rabbit Listener；
- JMS Listener；
- RocketMQ Listener；
- Quartz Job；
- Dubbo/gRPC Provider；
- 自定义消息消费注解。

### 12.5 测试和非生产入口

默认排除：

- 单元测试；
- benchmark；
- sample；
- generated sources；

但允许项目配置重新包含。

### 12.6 入口点证据

每个 EntryPoint 保存：

```json
{
  "methodId": "com.demo.UserController#create(...)",
  "kind": "SPRING_MVC",
  "evidence": "@PostMapping(\"/users\")",
  "modelPack": "spring-mvc@1.0.0",
  "confidence": 1.0
}
```

---

## 13. 调用图算法

### 13.1 分层策略

调用图不应只提供一个算法。

| 档位 | 算法 |
|---|---|
| FAST | CHA/当前启发式 |
| BALANCED | RTA + 轻量 points-to |
| DEEP | Qilin points-to 驱动调用图 |

### 13.2 边类型

统一定义：

```text
STATIC
SPECIAL
VIRTUAL
INTERFACE
REFLECTION
SPRING_BEAN
SPRING_PROXY
CALLBACK
ASYNC
REACTIVE
MESSAGE
RPC
XML_MAPPER
NATIVE_SUMMARY
MODEL_SUMMARY
RUNTIME_OBSERVED
```

### 13.3 边属性

Neo4j `CALLS` 边建议增加：

```text
projectId
analysisRunId
callerMethodId
calleeMethodId
callSiteId
dispatchKind
contextId
confidence
evidenceType
modelPackVersion
runtimeObserved
incrementalGeneration
```

### 13.4 置信度

示例：

| 来源 | confidence |
|---|---:|
| invokestatic/invokespecial 精确目标 | 1.00 |
| points-to 唯一虚调用目标 | 0.98 |
| RTA 候选目标 | 0.85 |
| CHA 候选目标 | 0.65 |
| Spring Bean 类型唯一 | 0.95 |
| 反射常量解析 | 0.90 |
| 反射字符串未知 | 0.35 |
| 运行时 Agent 观测 | 1.00 |

置信度不是漏洞严重度，只表示边的解析确定性。

---

## 14. 指针与别名分析

### 14.1 抽象对象

默认使用 allocation-site abstraction：

```text
new UserInput() at MethodA:42
```

作为一个抽象堆对象。

### 14.2 分析对象

至少覆盖：

- 本地变量；
- 参数；
- 返回值；
- 实例字段；
- 静态字段；
- 数组元素；
- 集合元素；
- Lambda capture；
- 异常对象；
- Bean 实例。

### 14.3 敏感性

建议：

| 项目 | FAST | BALANCED | DEEP |
|---|---|---|---|
| flow-sensitive locals | 部分 | 是 | 是 |
| field-sensitive | 否 | 是 | 是 |
| array-sensitive | 否 | 合并元素 | 可配置 |
| context-sensitive | 否 | 1-call-site | 1-object/选择性 2-object |
| heap context | 否 | 有限 | 可配置 |

### 14.4 选择性上下文敏感

不应对全部第三方库使用高阶上下文敏感。

建议：

- 业务包：上下文敏感；
- Spring 服务对象：对象敏感；
- DTO/Entity：字段敏感；
- JDK 常用库：摘要模型；
- 大型第三方库：上下文不敏感；
- Source/Sink 附近：按需提高精度。

### 14.5 别名证据

Finding 中保存：

```json
{
  "from": "local:input",
  "to": "field:this.pending",
  "objectId": "alloc@UserController:52",
  "kind": "MAY_ALIAS",
  "confidence": 0.94
}
```

---

## 15. ICFG

高精度污点分析需要 Interprocedural Control Flow Graph。

### 15.1 节点

- 方法入口；
- 普通语句；
- 调用点；
- 返回点；
- 正常退出；
- 异常退出；
- 异步提交；
- 异步执行入口；
- 模型摘要节点。

### 15.2 边

- intraprocedural normal；
- intraprocedural exception；
- call；
- return；
- call-to-return；
- async submit-to-run；
- callback registration-to-callback；
- message publish-to-consume；
- reactive operator；
- model summary。

### 15.3 异常流

必须处理：

- try/catch；
- finally；
- throw；
- declared exceptions；
- runtime exceptions；
- 资源关闭；
- Spring exception handler；
- WebFlux error path。

异常边可按档位配置：

- FAST：忽略大部分异常边；
- BALANCED：处理显式 throw/catch；
- DEEP：处理可能异常指令和框架异常映射。

---

## 16. IFDS/IDE 污点分析

### 16.1 为什么使用 IFDS/IDE

当前逐跳污点方式把每个方法当作单独分析单元，再手工传递污染参数。IFDS/IDE 则在完整 ICFG 上统一处理：

- 调用；
- 返回；
- call-to-return；
- 递归；
- 多调用点；
- 多返回路径；
- 过程摘要；
- 上下文匹配。

### 16.2 数据流事实

建议事实结构：

```text
TaintFact {
  accessPath
  sourceKind
  sourceId
  labels
  sanitizationState
  confidence
}
```

### 16.3 Access Path

示例：

```text
x
x.field
x.user.name
array[*]
list.element
map.value
this.pending.value
```

需要设置最大长度，例如：

```text
analysis.taint.max-access-path-length=5
```

超过长度后折叠为通配路径，避免状态爆炸。

### 16.4 Flow Function

需要实现：

- normal flow；
- call flow；
- return flow；
- call-to-return flow；
- exceptional flow；
- async flow；
- model summary flow。

### 16.5 Source

Source 不能只写死为 `request.getParameter`。

应包括：

- HTTP query/header/cookie/body/path；
- ServletInputStream；
- JSON 反序列化字段；
- RPC 请求对象；
- MQ 消息；
- 文件上传；
- 环境变量；
- 数据库不可信数据；
- 外部 API 响应；
- 命令行参数；
- 用户可控配置；
- 反序列化入口。

Source 需要标签：

```text
USER_INPUT
HTTP_INPUT
FILE_INPUT
NETWORK_INPUT
DATABASE_INPUT
CONFIG_INPUT
SECRET
PERSONAL_DATA
```

### 16.6 Sink

Sink 模型包括：

- SQL；
- OS command；
- LDAP；
- XPath；
- Expression Language；
- Template；
- File path；
- SSRF；
- Deserialization；
- Logging；
- Response output；
- Cryptography；
- Access control；
- Redirect；
- Header；
- Code loading；
- Script execution。

### 16.7 Sanitizer

Sanitizer 必须区分漏洞类型：

```text
HTML escape 不能净化 SQL 注入
URL encode 不能净化命令注入
正则校验是否有效取决于白名单表达式
PreparedStatement 只有参数绑定位置才有效
```

结构：

```yaml
sanitizers:
  - id: jdbc.parameter-binding
    appliesTo:
      - SQL_INJECTION
    method: java.sql.PreparedStatement#setString
    effect: SANITIZE_ARGUMENT
```

### 16.8 Propagator

传播模型：

- StringBuilder；
- String concatenation；
- Optional；
- Stream；
- Collection；
- Map；
- Bean copy；
- JSON object；
- Reactor；
- CompletableFuture；
- 自定义 DTO mapper。

### 16.9 隐式流

第一阶段不建议默认开启全量 implicit flow：

```java
if (secret) {
    x = "A";
} else {
    x = "B";
}
```

原因是状态数量和误报会显著上升。

建议：

- 默认只跟踪显式数据流；
- 对密码学、隐私泄漏规则可单独开启控制依赖；
- 输出 `implicitFlowEnabled`。

---

## 17. 框架模型系统

### 17.1 模型与规则分离

规则描述“什么是漏洞”。

模型描述“框架如何传播数据和控制流”。

两者必须分离。

### 17.2 模型包结构

```text
framework-models/
└── spring-mvc/
    └── 1.0.0/
        ├── manifest.yml
        ├── entrypoints.yml
        ├── sources.yml
        ├── sinks.yml
        ├── sanitizers.yml
        ├── propagators.yml
        ├── callbacks.yml
        └── tests/
```

### 17.3 manifest

```yaml
id: spring-mvc
version: 1.0.0
requiresAnalyzer: ">=0.1.0"
supportedFrameworks:
  - group: org.springframework
    artifact: spring-webmvc
    versions: "[5.0,7.0)"
checksum: "..."
```

### 17.4 Source 模型

```yaml
sources:
  - id: spring.mvc.request-param
    match:
      annotation:
        parameter: org.springframework.web.bind.annotation.RequestParam
    taint:
      target: parameter
      labels: [HTTP_INPUT, USER_INPUT]

  - id: spring.mvc.request-body
    match:
      annotation:
        parameter: org.springframework.web.bind.annotation.RequestBody
    taint:
      target: object-graph
      maxDepth: 4
      labels: [HTTP_INPUT, USER_INPUT]
```

### 17.5 MyBatis

需要解析：

- Mapper interface；
- `@Select/@Update/@Insert/@Delete`；
- XML namespace；
- method id；
- `#{}` 参数绑定；
- `${}` 文本替换；
- `<if>`；
- `<foreach>`；
- `<choose>`；
- `<bind>`；
- Provider 类；
- 动态 SQL。

规则：

```text
#{value} 默认视为参数化
${value} 默认视为文本拼接
```

但必须允许模型覆盖，例如安全白名单 ORDER BY。

### 17.6 JPA/Hibernate

处理：

- EntityManager；
- createQuery/createNativeQuery；
- JPQL；
- Criteria API；
- Spring Data `@Query`；
- 方法名派生查询；
- Specification；
- nativeQuery；
- SpEL 参数。

### 17.7 Spring Bean 与代理

构建：

- Bean 类型集合；
- interface -> implementation；
- `@Autowired/@Inject/@Resource`；
- `@Bean` 返回值；
- `@Configuration`；
- `@Primary`；
- `@Qualifier`；
- AOP 代理；
- Transaction proxy；
- Security proxy。

代理边必须标记：

```text
dispatchKind=SPRING_PROXY
```

### 17.8 版本化

每个 Finding 保存：

```text
modelPackVersion=spring-mvc@1.0.0,mybatis@1.1.0
```

模型更新必须触发相关项目的分析缓存失效。

---

## 18. 反射分析

采用分层策略。

### 18.1 静态常量

处理：

- 字符串常量；
- final 字段；
- 枚举；
- 字符串拼接；
- Class literal；
- `getName()`；
- 配置常量。

### 18.2 配置驱动

读取：

- Spring XML；
- `spring.factories`；
- `AutoConfiguration.imports`；
- `META-INF/services`；
- MyBatis XML；
- Jackson subtype；
- Hibernate entity；
- 自定义插件配置。

### 18.3 框架容器

对：

```java
applicationContext.getBean("name")
applicationContext.getBean(Type.class)
```

结合 Bean 注册表解析目标。

### 18.4 运行时补图

可选增加 Java Agent：

```text
RUNTIME_OBSERVED
```

采集：

- 实际反射目标；
- 实际代理类；
- 实际异步回调；
- 实际 RPC handler；

运行时边只用于：

- 提高置信度；
- 补充静态图；
- 回归测试；

不能把“未观测到”当作“不可达”。

---

## 19. 异步、响应式和消息流

### 19.1 Executor

模型：

```text
Executor.execute(runnable)
  -> Runnable.run()

ExecutorService.submit(callable)
  -> Callable.call()
```

需要传播：

- 捕获变量；
- this；
- Future 返回值；
- 异常。

### 19.2 CompletableFuture

模型：

- supplyAsync；
- runAsync；
- thenApply；
- thenCompose；
- thenAccept；
- exceptionally；
- handle；
- allOf/anyOf。

### 19.3 Reactor

模型：

- just/fromCallable；
- map/flatMap；
- filter；
- doOnNext；
- publishOn/subscribeOn；
- subscribe；
- onErrorResume；
- zip；
- collectList；
- block。

需要区分：

- 数据元素传播；
- 容器对象传播；
- 控制回调；
- 错误路径。

### 19.4 MQ

建立逻辑边：

```text
producer.send(topic, payload)
  -> listener(topic).consume(payload)
```

边属性：

```text
dispatchKind=MESSAGE
channel=topicName
confidence
```

topic 无法静态解析时：

- 使用通配；
- 降低置信度；
- 限制候选消费者数量；
- 输出 unresolved warning。

---

## 20. 动态 SQL 分析

### 20.1 字符串抽象域

不能只判断变量是否污染，还需要保存字符串结构：

```text
Constant("select * from user")
Concat(Constant, TaintedSlot)
Template("order by {}", slot)
Prefix("select ... where id=")
Unknown
```

### 20.2 SQL 解析

对可构造 SQL：

1. 生成带占位符的近似 SQL；
2. 使用 SQL Parser 构建 AST；
3. 判断污染槽位所在语法位置；
4. 区分 value、identifier、keyword、order-by、table-name；
5. 检查是否参数绑定；
6. 输出 SQL 证据。

### 20.3 判定示例

```text
WHERE id = ? + PreparedStatement.setInt
  -> 安全参数化

"WHERE id = " + userInput
  -> 高置信度 SQL 注入

"ORDER BY " + whitelistColumn
  -> 需结合白名单验证

"ORDER BY " + requestParam
  -> 标识符注入
```

### 20.4 MyBatis

需要把：

```text
Java Mapper 参数
  -> XML parameter
  -> 动态节点
  -> 最终 SQL 位置
```

串联为证据路径。

---

## 21. 统一 Finding 模型

### 21.1 UnifiedFinding

```java
public class UnifiedFinding {
    private String findingKey;
    private String engine;
    private String analyzerVersion;
    private String ruleCode;
    private String ruleVersion;
    private String category;
    private String severity;
    private String confidenceLevel;
    private Double confidenceScore;
    private String proofStatus;
    private SourceLocation primaryLocation;
    private DataFlowEndpoint source;
    private DataFlowEndpoint sink;
    private List<EvidenceStep> evidencePath;
    private List<SanitizerEvidence> sanitizers;
    private List<UnresolvedEvidence> unresolved;
    private List<String> cwe;
    private List<String> owasp;
    private Map<String, Object> metadata;
}
```

### 21.2 proofStatus

统一定义：

| 状态 | 含义 |
|---|---|
| `PROVEN` | 高精度数据流证明 Source 到达 Sink |
| `LIKELY` | 路径成立，但包含保守模型或低确定性边 |
| `CANDIDATE` | Sink 命中，未完成完整数据流证明 |
| `SANITIZED` | 数据流存在，但已被有效净化 |
| `NOT_REACHABLE` | 在当前配置下证明不可达 |
| `INCONCLUSIVE` | classpath/反射/超时导致无法判断 |

### 21.3 置信度

置信度可以由以下因素计算：

```text
sourceConfidence
* minimum(callEdgeConfidence)
* aliasConfidence
* sinkConfidence
* frameworkModelConfidence
* completenessPenalty
```

置信度策略必须配置化，不建议散落在代码中。

### 21.4 Finding 指纹

建议：

```text
fingerprint =
  hash(
    project
    + normalized ruleCode
    + sink method signature
    + sink statement fingerprint
    + source kind
    + stable path anchor
  )
```

避免使用完整调用路径生成指纹，否则轻微调用链变化会产生新漏洞。

---

## 22. 证据路径

### 22.1 EvidenceStep

```java
public class EvidenceStep {
    private int order;
    private String kind;
    private String methodId;
    private String statementId;
    private SourceLocation location;
    private String codeSnippet;
    private String variable;
    private String accessPath;
    private String callEdgeKind;
    private Double confidence;
    private String modelId;
    private String message;
}
```

### 22.2 kind

```text
SOURCE
ASSIGN
FIELD_STORE
FIELD_LOAD
ARRAY_STORE
ARRAY_LOAD
ALIAS
CALL
RETURN
ASYNC_SUBMIT
ASYNC_RESUME
MESSAGE_PUBLISH
MESSAGE_CONSUME
SANITIZER
SINK
UNRESOLVED
```

### 22.3 前端展示

缺陷页面应展示：

```text
[Source] HTTP RequestBody.user.name
   ↓ 字段传播
[Service] dto -> command
   ↓ 对象别名
[Repository] command.name -> SQL parameter
   ↓ MyBatis ${name}
[Sink] Statement.execute(sql)
```

并提供：

- 只看调用链；
- 只看数据流；
- 查看 Sanitizer；
- 查看低置信度边；
- 查看模型来源；
- 查看分析配置。

---

## 23. MySQL 数据模型

不建议继续把所有证据塞进 `vulnerabilities.call_graph`。

### 23.1 analysis_runs

```sql
CREATE TABLE analysis_runs (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    analysis_run_id VARCHAR(64) NOT NULL,
    audit_task_id BIGINT NOT NULL,
    project_id BIGINT NOT NULL,
    engine VARCHAR(32) NOT NULL,
    analyzer_version VARCHAR(64),
    model_pack_version VARCHAR(255),
    profile VARCHAR(32),
    status VARCHAR(32) NOT NULL,
    artifact_sha256 VARCHAR(64),
    classpath_fingerprint VARCHAR(64),
    config_fingerprint VARCHAR(64),
    baseline_run_id VARCHAR(64),
    started_at DATETIME,
    finished_at DATETIME,
    duration_ms BIGINT,
    peak_memory_bytes BIGINT,
    error_code VARCHAR(64),
    error_message TEXT,
    warnings_json TEXT,
    metrics_json TEXT,
    UNIQUE KEY uk_analysis_run_id (analysis_run_id),
    KEY idx_analysis_task_engine (audit_task_id, engine)
);
```

### 23.2 finding_evidence

```sql
CREATE TABLE finding_evidence (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    vulnerability_id BIGINT,
    project_finding_id BIGINT,
    analysis_run_id VARCHAR(64) NOT NULL,
    engine VARCHAR(32) NOT NULL,
    rule_code VARCHAR(128),
    proof_status VARCHAR(32),
    confidence_score DOUBLE,
    source_json MEDIUMTEXT,
    sink_json MEDIUMTEXT,
    evidence_path_json LONGTEXT,
    sanitizers_json MEDIUMTEXT,
    unresolved_json MEDIUMTEXT,
    metadata_json MEDIUMTEXT,
    created_at DATETIME NOT NULL,
    KEY idx_evidence_vuln (vulnerability_id),
    KEY idx_evidence_finding (project_finding_id),
    KEY idx_evidence_run (analysis_run_id)
);
```

### 23.3 method_analysis_summaries

```sql
CREATE TABLE method_analysis_summaries (
    id BIGINT PRIMARY KEY AUTO_INCREMENT,
    project_id BIGINT NOT NULL,
    method_id VARCHAR(768) NOT NULL,
    method_hash VARCHAR(64) NOT NULL,
    analyzer_version VARCHAR(64) NOT NULL,
    model_pack_version VARCHAR(255) NOT NULL,
    config_fingerprint VARCHAR(64) NOT NULL,
    summary_type VARCHAR(32) NOT NULL,
    summary_blob LONGBLOB,
    summary_sha256 VARCHAR(64),
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE KEY uk_method_summary (
        project_id,
        method_id,
        method_hash,
        analyzer_version,
        model_pack_version,
        config_fingerprint,
        summary_type
    )
);
```

### 23.4 vulnerability 扩展

建议增加：

```text
engine
analyzer_version
rule_code
rule_version
proof_status
confidence_score
evidence_id
```

兼容字段：

```text
hit=true  -> PROVEN/LIKELY
hit=false -> NOT_REACHABLE/SANITIZED/CANDIDATE 不能直接等价
```

因此 `hit` 只能继续作为兼容字段，不能作为新的唯一真相。

---

## 24. Neo4j 模型

### 24.1 节点

```text
:Method
:Statement
:Source
:Sink
:Sanitizer
:FrameworkEntry
:AsyncBoundary
:MessageChannel
```

### 24.2 关系

```text
(:Method)-[:CALLS]->(:Method)
(:Statement)-[:DATA_FLOW]->(:Statement)
(:Statement)-[:MAY_ALIAS]->(:Statement)
(:Method)-[:ASYNC_CALLS]->(:Method)
(:Method)-[:CALLBACKS]->(:Method)
(:Method)-[:MESSAGE_FLOW]->(:Method)
(:Statement)-[:SANITIZED_BY]->(:Statement)
```

### 24.3 图压缩

只写入：

- Finding 相关路径；
- 项目调用图摘要；
- 人工查询需要的节点；

不写入：

- 全量 exploded supergraph；
- 每个 IFDS fact；
- 每轮 worklist 状态。

### 24.4 多版本隔离

所有节点和边至少带：

```text
projectId
analysisRunId
artifactSha256
```

项目当前图可使用 active generation 标识，旧任务图按 TTL 清理或归档。

---

## 25. Worker API

### 25.1 创建任务

```http
POST /worker/v1/analysis-runs
Content-Type: application/json
```

响应：

```json
{
  "analysisRunId": "anr_01...",
  "engine": "JAVA_DEEP",
  "state": "QUEUED"
}
```

### 25.2 查询状态

```http
GET /worker/v1/analysis-runs/{analysisRunId}
```

```json
{
  "analysisRunId": "anr_01...",
  "engine": "JAVA_DEEP",
  "state": "RUNNING",
  "stage": "ANALYZING",
  "progressPercent": 20,
  "message": "worker analyzing",
  "submittedAt": "2026-07-22T04:25:48.913Z",
  "startedAt": "2026-07-22T04:25:48.922Z",
  "completedAt": null,
  "queueDepth": 0,
  "activeCount": 1
}
```

### 25.3 取消

```http
POST /worker/v1/analysis-runs/{analysisRunId}/cancel
```

### 25.4 结果

```http
GET /worker/v1/analysis-runs/{analysisRunId}/result
```

大结果建议返回：

```json
{
  "resultObject": "file:///analysis-results/anr_01/result.json.gz",
  "sha256": "...",
  "size": 1234567
}
```

主后端下载后必须校验：

- sha256；
- 最大文件大小；
- JSON schema；
- analysisRunId；
- taskId；
- projectId；
- analyzerVersion。

---

## 26. Worker 通信安全

### 26.1 认证

至少使用：

- 内网 mTLS；
- 或短期签名 Token；
- 或 Unix socket/本机网络。

### 26.2 制品访问

优先方式：

1. 主后端生成只读任务目录；
2. Worker 只读挂载；
3. 不通过公开 HTTP 暴露源码；
4. 任务结束回收挂载。

### 26.3 反序列化安全

Worker 不加载和执行目标项目代码。

禁止：

- `Class.forName` 加载目标 class；
- 运行目标静态初始化；
- 执行 Maven/Gradle 项目脚本；
- 默认运行注解处理器；
- 默认运行项目测试；
- 执行目标 JAR。

只解析字节码和元数据。

### 26.4 资源隔离

容器限制：

```text
CPU
memory
pids
temporary disk
wall clock timeout
open files
network disabled
read-only root filesystem
```

---

## 27. 增量高精度分析

### 27.1 输入复用

复用当前 `IncrementalScanPlan`：

- changedFiles；
- deletedFiles；
- impactMethodIds；
- impactClassNames；
- baselineTaskId。

### 27.2 额外失效条件

下列任意变化必须扩大失效范围：

| 变化 | 失效范围 |
|---|---|
| 方法体变化 | 当前方法摘要 |
| 方法签名变化 | 调用者和重载解析 |
| 继承关系变化 | 类层级和虚调用边 |
| new 分配点变化 | points-to 依赖 |
| 字段变化 | 字段访问摘要 |
| Bean 配置变化 | Spring 注入边 |
| MyBatis XML 变化 | Mapper 和 SQL 摘要 |
| 依赖 JAR 变化 | classpath 相关全量失效 |
| 模型包变化 | 使用该模型的摘要 |
| 分析档位变化 | 配置相关摘要 |
| analyzerVersion 变化 | 默认全量失效 |

### 27.3 摘要依赖图

Worker 维护：

```text
method summary
  depends on
    callee summary
    allocation sites
    type hierarchy
    framework model
    classpath entry
```

变化时沿反向依赖传播失效。

### 27.4 安全回退

以下情况回退全量：

- baseline 缓存缺失；
- analyzerVersion 不一致；
- modelPackVersion 不一致；
- classpathFingerprint 变化过大；
- 类型层级变化超过阈值；
- 影响方法超过阈值；
- 摘要校验失败；
- Worker 版本不支持增量格式。

### 27.5 增量正确性

每个版本必须抽样执行：

```text
incremental result == full result
```

比较：

- Finding 集合；
- proofStatus；
- Source/Sink；
- 调用路径关键节点；
- Sanitizer；

不一致率超过阈值时自动禁用增量。

---

## 28. 规则系统

### 28.1 规则定义

规则不再只保存 Sink pattern。

建议：

```yaml
id: java.sql-injection
version: 1.0.0
category: SQL_INJECTION
severity: HIGH
cwe: [CWE-89]

sources:
  labels: [USER_INPUT, HTTP_INPUT]

sinks:
  modelIds:
    - jdbc.statement.execute
    - jpa.native-query
    - mybatis.text-substitution

required:
  explicitFlow: true

sanitizers:
  accept:
    - jdbc.prepared-binding
    - validated.sql-identifier-whitelist

analysis:
  minProfile: BALANCED
  requirePointsTo: true
  requireStringAnalysis: true
```

### 28.2 规则版本

任务必须记录：

- ruleCode；
- ruleVersion；
- rulePackVersion；
- enabled rules fingerprint；
- model pack version。

### 28.3 兼容现有规则

现有 `sast_rules.pattern` 可以继续用于：

- FAST 候选生成；
- Sink 模型迁移；
- VERIFY_ONLY 输入。

迁移工具应：

1. 读取现有 Sink pattern；
2. 生成候选 sink model；
3. 标记待人工审核；
4. 配置参数位置、返回值和漏洞类型；
5. 增加单元测试。

---

## 29. 混合引擎策略

### 29.1 HYBRID

推荐默认：

```text
FAST 发现候选
  -> JAVA_DEEP 验证
  -> 合并
  -> AI 复核
```

### 29.2 合并规则

| FAST | DEEP | 最终 |
|---|---|---|
| hit | PROVEN | 高置信度漏洞 |
| hit | SANITIZED | 静态误报候选 |
| hit | NOT_REACHABLE | 静态误报候选 |
| hit | INCONCLUSIVE | 保留并标记待确认 |
| miss | PROVEN | 新增深度漏洞 |
| candidate | LIKELY | 中高置信度漏洞 |

### 29.3 CodeQL 交叉验证

当：

- JAVA_DEEP 超时；
- 反射不确定；
- 高危规则；
- 发布前扫描；

可触发 CodeQL。

CodeQL 与 JAVA_DEEP 不要求路径完全一致，只需通过稳定 Finding 指纹和 Sink 锚点合并。

---

## 30. 与 AI 审计集成

### 30.1 AI 输入

AI 不应只接收：

- 漏洞描述；
- 单个代码片段；
- 布尔 hit。

应接收：

```json
{
  "proofStatus": "PROVEN",
  "confidence": 0.96,
  "source": {},
  "sink": {},
  "evidencePath": [],
  "sanitizers": [],
  "unresolvedEdges": [],
  "engineAgreement": {
    "INTERNAL_FAST": "hit",
    "JAVA_DEEP": "PROVEN",
    "CODEQL": "matched"
  },
  "analysisWarnings": []
}
```

### 30.2 AI 职责边界

AI 负责：

- 解释攻击条件；
- 结合业务上下文判断可利用性；
- 检查鉴权和外围校验；
- 生成修复建议；
- 识别静态模型缺失；
- 输出不确定项。

AI 不负责：

- 替代 Source-to-Sink 数据流证明；
- 在没有证据时把候选直接判定为漏洞；
- 修改静态证据；
- 隐藏未解析边。

### 30.3 反馈闭环

人工或 AI 判定的误报原因应分类：

```text
MISSING_SANITIZER_MODEL
MISSING_FRAMEWORK_MODEL
BAD_CALL_EDGE
BAD_SOURCE_MODEL
BAD_SINK_MODEL
INFEASIBLE_PATH
BUSINESS_CONSTRAINT
TEST_CODE
GENERATED_CODE
```

这些反馈进入：

- 模型包改进；
- 规则调优；
- benchmark 回归；
- 置信度策略。

---

## 31. 前端改造

### 31.1 项目配置

增加：

- 分析引擎；
- 分析档位；
- 高危规则强制深度验证；
- 反射分析；
- 异步模型；
- 动态 SQL；
- 最大分析时间；
- 最大内存；
- 缺失 classpath 策略；
- CodeQL 交叉验证；
- 模型包版本。

普通用户只显示：

```text
快速
标准
深度
```

高级参数放在管理员设置。

### 31.2 任务详情

显示 Worker 阶段：

```text
解析依赖
构建 IR
发现入口
指针分析
调用图
污点分析
证据生成
结果合并
```

### 31.3 漏洞详情

新增：

- 证明状态；
- 置信度；
- 引擎一致性；
- Source/Sink；
- 数据流路径；
- 调用边类型；
- Sanitizer；
- 未解析边；
- 分析版本；
- 模型版本；
- 分析警告。

### 31.4 筛选

支持：

- PROVEN；
- LIKELY；
- CANDIDATE；
- SANITIZED；
- INCONCLUSIVE；
- 单引擎；
- 多引擎一致；
- 含低置信度边；
- 缺失 classpath。

---

## 32. 可观测性

### 32.1 指标

Worker 指标：

```text
analysis_queue_wait_seconds
analysis_duration_seconds
analysis_peak_memory_bytes
analysis_classes_total
analysis_methods_total
analysis_statements_total
analysis_call_edges_total
analysis_points_to_pairs_total
analysis_ifds_facts_total
analysis_field_taint_propagations_total
analysis_return_taint_propagations_total
analysis_collection_taint_propagations_total
analysis_accessor_taint_propagations_total
analysis_method_summaries_total
analysis_summary_based_findings_total
analysis_findings_total
analysis_cache_hit_ratio
analysis_incremental_fallback_total
analysis_timeout_total
analysis_oom_total
analysis_unresolved_types_total
analysis_reflection_unresolved_total
```

### 32.2 阶段耗时

每阶段记录：

```text
startAt
endAt
durationMs
inputCount
outputCount
cacheHit
warningCount
```

### 32.3 结构化日志

统一字段：

```text
traceId
taskId
projectId
analysisRunId
engine
profile
stage
artifactSha256
analyzerVersion
modelPackVersion
durationMs
memoryBytes
errorCode
```

### 32.4 SLO

建议初始 SLO：

| 指标 | 目标 |
|---|---|
| BALANCED 成功率 | >= 98% |
| FAST 成功率 | >= 99.5% |
| Worker 任务可追踪率 | 100% |
| 结果版本可追溯率 | 100% |
| 工作目录清理率 | >= 99.9% |
| 增量与全量抽样一致率 | >= 99% |

---

## 33. 错误模型

错误码建议：

```text
ANALYSIS_ARTIFACT_MISSING
ANALYSIS_ARTIFACT_CORRUPTED
ANALYSIS_CLASSPATH_INCOMPLETE
ANALYSIS_IR_BUILD_FAILED
ANALYSIS_NO_ENTRYPOINT
ANALYSIS_POINTS_TO_TIMEOUT
ANALYSIS_CALL_GRAPH_FAILED
ANALYSIS_IFDS_TIMEOUT
ANALYSIS_OUT_OF_MEMORY
ANALYSIS_CANCELLED
ANALYSIS_MODEL_INVALID
ANALYSIS_RESULT_SCHEMA_INVALID
ANALYSIS_RESULT_HASH_MISMATCH
ANALYSIS_WORKER_UNAVAILABLE
ANALYSIS_INCREMENTAL_CACHE_INVALID
```

### 33.1 降级策略

| 错误 | 降级 |
|---|---|
| classpath 部分缺失 | 继续，降低 completeness |
| points-to 超时 | 回退 RTA |
| IFDS 超时 | 保留 CANDIDATE |
| Worker 不可用 | 回退 INTERNAL_FAST |
| 增量缓存坏 | 回退全量 |
| 模型包失败 | 禁用对应模型并警告，关键模型可直接失败 |
| 结果文件损坏 | 不落库，任务失败 |

### 33.2 事务边界

只有当 Worker 结果：

- schema 校验通过；
- hash 校验通过；
- task/project 匹配；
- 状态允许持久化；

才写入漏洞快照。

失败不得覆盖上一份有效结果。

---

## 34. 性能与容量

### 34.1 主要成本

- classpath 数量；
- 方法数量；
- 分配点数量；
- 虚调用数量；
- context 数量；
- access path 数量；
- Source/Sink 数量；
- 反射候选数；
- 框架模型复杂度。

### 34.2 保护阈值

建议配置：

```properties
analysis.deep.max-classes=100000
analysis.deep.max-methods=1000000
analysis.deep.max-call-edges=10000000
analysis.deep.max-points-to-pairs=50000000
analysis.deep.max-facts=100000000
analysis.deep.max-access-path-length=5
analysis.deep.max-reflection-targets-per-site=100
analysis.deep.max-contexts-per-method=50
analysis.deep.timeout-seconds=3600
analysis.deep.memory-limit-mb=16384
```

超过阈值时：

- 降低上下文敏感度；
- 折叠 access path；
- 切换需求驱动；
- 限制规则；
- 输出降级警告；
- 不允许静默改变分析语义。

### 34.3 调度

Worker 队列按：

- 租户；
- 项目；
- profile；
- 任务优先级；
- 预计资源；

调度。

建议：

```text
FAST 高并发
BALANCED 中并发
DEEP 低并发
VERIFY_ONLY 可抢占或高优先级
```

---

## 35. 测试体系

### 35.1 单元测试

每个模型必须包含最小测试：

```text
positive
negative
sanitized
overload
polymorphism
alias
field
exception
async
reflection
```

### 35.2 分析微基准

建立：

```text
benchmark/java/
├── type-resolution/
├── callgraph/
├── points-to/
├── context/
├── taint/
├── sanitizers/
├── reflection/
├── async/
├── spring/
├── mybatis/
└── dynamic-sql/
```

每个测试声明：

```yaml
expectedFindings:
  - rule: java.sql-injection
    sink: demo.UserMapper#query
    proofStatus: PROVEN

forbiddenFindings:
  - sink: demo.SafeMapper#query
```

### 35.3 公共基准

建议引入：

- OWASP Benchmark；
- Juliet Test Suite；
- 自建真实 CVE 回归集；
- 真实企业脱敏样本；
- Spring/MyBatis 专项样本。

### 35.4 指标

```text
TP
FP
FN
Precision
Recall
F1
扫描时间
峰值内存
每千方法耗时
增量加速比
未解析类型比例
不确定 Finding 比例
```

### 35.5 双跑

上线初期：

```text
INTERNAL_FAST 正常出结果
JAVA_DEEP shadow mode
```

JAVA_DEEP 不影响门禁，只记录：

- 新增发现；
- FAST 误报；
- 路径差异；
- 性能；
- 崩溃；
- 资源使用。

稳定后逐步进入正式结果。

---

## 36. 发布与版本治理

### 36.1 版本组成

每次分析记录：

```text
backendVersion
workerVersion
analyzerFrameworkVersion
rulePackVersion
modelPackVersion
schemaVersion
resultFormatVersion
```

### 36.2 兼容矩阵

主后端维护：

```text
backendVersion -> supportedWorkerApiVersions
workerVersion  -> supportedResultFormatVersions
```

### 36.3 灰度

灰度维度：

- 项目；
- 业务线；
- 用户；
- profile；
- 规则；
- Worker 版本。

### 36.4 回滚

Worker 回滚不需要回滚主后端。

回滚步骤：

1. 停止向新 Worker 版本派发；
2. 取消未开始任务；
3. 运行中任务等待或取消；
4. 切换 Worker 镜像；
5. 清除不兼容缓存；
6. 旧结果继续保留；
7. 必要时重新执行受影响任务。

---

## 37. 数据迁移

### 37.1 第一阶段

只新增：

- analysis_runs；
- finding_evidence；
- vulnerability 扩展字段。

现有 `call_graph` 和 `hit` 保持不变。

### 37.2 第二阶段

写双份：

```text
旧 call_graph
新 finding_evidence
```

前端优先读新证据，缺失时回退旧字段。

### 37.3 第三阶段

新任务不再把完整证据塞入 `call_graph`，只保存兼容摘要。

历史数据通过异步迁移：

- 能解析则生成 evidence；
- 无法解析则标记 legacy；
- 不重新推断不存在的精度信息。

---

## 38. 实施阶段

### 38.1 Phase 0：基线与契约

目标：

- 建立精度基线；
- 冻结结果契约；
- 不接入复杂分析。

任务：

1. 建立 benchmark 模块；
2. 记录当前 FAST Precision/Recall；
3. 新增 UnifiedFinding；
4. 新增 analysis_runs；
5. 新增 finding_evidence；
6. 抽象 StaticAnalysisEngine；
7. INTERNAL_FAST 适配 SPI；
8. CodeQL 适配 SPI；
9. 增加结果 schema；
10. 增加版本字段。

验收：

- 当前功能无回归；
- INTERNAL_FAST 通过新 SPI 输出相同 Finding；
- 每个 Finding 可追溯引擎和规则版本。

### 38.2 Phase 1：Worker 与高质量调用图

目标：

- 独立 Worker 可运行；
- 完成 classpath、IR 和调用图。

任务：

1. 创建 Java 17 Worker；
2. 建立任务 API；
3. 实现制品只读挂载；
4. classpath resolver；
5. Jimple IR；
6. EntryPoint discovery；
7. CHA/RTA；
8. Spring Bean 基础模型；
9. 结果写回；
10. Neo4j 新边属性。

验收：

- Spring Boot JAR 可构建完整应用调用图；
- 重载方法 ID 不冲突；
- 接口调用目标可解释；
- Worker 超时、取消、清理有效。

### 38.3 Phase 2：指针和别名

目标：

- 解决多态和对象别名。

任务：

1. 接入 Qilin；
2. allocation-site abstraction；
3. 字段敏感；
4. 数组/集合摘要；
5. 1-call-site；
6. 选择性 object-sensitive；
7. Lambda capture；
8. points-to 指标；
9. 边置信度；
10. 缓存与阈值。

验收：

- 多态微基准精度明显优于 FAST；
- 对象字段污点可跨方法传播；
- BALANCED 在目标项目资源上限内完成。

### 38.4 Phase 3：IFDS/IDE

目标：

- 用标准跨过程求解替代逐跳布尔传递。

任务：

1. ICFG；
2. Heros 接入；
3. access path；
4. source/sink/sanitizer；
5. call/return matching；
6. 异常边；
7. 过程摘要；
8. Finding 证据路径；
9. proofStatus；
10. FAST 与 DEEP 合并。

验收：

- 上下文混淆样本不再误报；
- sanitizer 可解释；
- Source-to-Sink 路径可前端展示；
- 超时结果为 INCONCLUSIVE，而不是静默 false。

### 38.5 Phase 4：框架语义

目标：

- 覆盖主流企业 Java 应用。

优先级：

1. Servlet；
2. Spring MVC；
3. JDBC；
4. MyBatis；
5. JPA/Hibernate；
6. Spring Security；
7. CompletableFuture/Executor；
8. Kafka/Rabbit；
9. Reactor/WebFlux；
10. RPC。

验收：

- 每个模型包有版本、测试和回滚；
- MyBatis Java/XML 数据流完整；
- Spring 注入和代理边可解释。

### 38.6 Phase 5：增量与生产化

目标：

- 大项目可稳定使用。

任务：

1. 方法摘要缓存；
2. 依赖图失效；
3. 增量一致性抽检；
4. Worker 池；
5. 多租户配额；
6. SLO；
7. 告警；
8. 灰度；
9. 版本治理；
10. 自动回退。

---

## 39. 建议 Epic 拆分

### EPIC-ANA-1：分析引擎 SPI

- Engine 接口；
- Registry；
- Engine selection；
- UnifiedFinding；
- INTERNAL_FAST 适配；
- CodeQL 适配；
- 单元测试。

### EPIC-ANA-2：Worker 基础设施

- Worker API；
- 队列；
- 任务目录；
- 制品挂载；
- 状态；
- 取消；
- 超时；
- 结果校验；
- 容器部署。

### EPIC-ANA-3：Classpath 与 IR

- Spring Boot JAR；
- WAR；
- Maven；
- Gradle；
- JDK；
- phantom type；
- source mapping；
- IR 缓存。

### EPIC-ANA-4：调用图与 points-to

- CHA；
- RTA；
- Qilin；
- 上下文策略；
- 边类型；
- 边置信度；
- Neo4j 输出。

### EPIC-ANA-5：IFDS 污点

- ICFG；
- Fact；
- AccessPath；
- Heros；
- Source；
- Sink；
- Sanitizer；
- Evidence。

### EPIC-ANA-6：框架模型

- DSL；
- 模型加载；
- 模型版本；
- Spring；
- MyBatis；
- JPA；
- Async；
- MQ；
- Reactor。

### EPIC-ANA-7：动态 SQL

- 字符串抽象域；
- SQL AST；
- MyBatis 动态节点；
- 参数绑定；
- identifier 注入；
- 证据展示。

### EPIC-ANA-8：增量与缓存

- 方法哈希；
- 摘要；
- 反向依赖；
- 失效；
- 一致性抽检；
- 回退。

### EPIC-ANA-9：产品接入

- 项目配置；
- 任务进度；
- 漏洞详情；
- 证据图；
- 筛选；
- AI 输入；
- 门禁策略。

### EPIC-ANA-10：质量与运营

- Benchmark；
- Precision/Recall；
- 指标；
- SLO；
- 灰度；
- Worker 版本治理；
- 模型反馈闭环。

---

## 40. 验收标准

### 40.1 功能

- 支持 Java 源码、class、JAR、WAR、Spring Boot JAR；
- 支持至少 Spring MVC + JDBC + MyBatis；
- 支持 Source-to-Sink 证据；
- 支持 Sanitizer；
- 支持多态；
- 支持字段别名；
- 支持异步基础模型；
- 支持 FAST/BALANCED/DEEP；
- 支持超时、取消和回退；
- 支持分析版本追踪。

### 40.2 精度

第一阶段建议目标：

| 指标 | 目标 |
|---|---:|
| SQL 注入 Precision | >= 85% |
| 命令注入 Precision | >= 85% |
| 路径遍历 Precision | >= 80% |
| 高危规则总体 Recall | >= 80% |
| 相比 FAST 的误报下降 | >= 30% |
| 多态调用基准正确率 | >= 90% |

具体阈值必须在建立基线后重新确认。

### 40.3 性能

按目标硬件定义：

| 项目规模 | BALANCED 目标 |
|---|---|
| 10 万方法以内 | 30 分钟内 |
| 30 万方法以内 | 60 分钟内 |
| 增量 500 个影响方法以内 | 5 分钟内 |

### 40.4 稳定性

- Worker 崩溃不影响主后端；
- 任务可恢复或明确失败；
- 结果不出现半写入；
- 超时不覆盖旧结果；
- 工作目录可自动清理；
- 内存超限被容器限制；
- 失败可以定位到阶段和错误码。

---

## 41. 风险与权衡

### 41.1 性能风险

上下文敏感、字段敏感和完整 points-to 会消耗大量内存。

缓解：

- 分析档位；
- 选择性上下文；
- 需求驱动；
- 摘要；
- 超时；
- 降级；
- Worker 资源隔离。

### 41.2 框架模型维护成本

框架升级会改变隐式语义。

缓解：

- 模型包版本化；
- 框架版本范围；
- 自动测试；
- 用户反馈分类；
- 不把模型写死在引擎代码中。

### 41.3 双引擎结果冲突

不同引擎可能给出不同结论。

缓解：

- 不强行覆盖；
- 保存每个引擎证据；
- 使用 proofStatus；
- 展示一致性；
- 门禁按策略决定。

### 41.4 增量不一致

高精度分析的缓存依赖比文件级调用图复杂。

缓解：

- 默认安全回退；
- 版本变化全量失效；
- 抽样全量对比；
- 不确定时不用缓存。

### 41.5 技术栈复杂度

增加 Java 17 Worker 会增加部署组件。

但相比把现代分析框架强行塞入 Java 8 后端，独立 Worker：

- 风险更低；
- 可独立升级；
- 可独立扩容；
- 可独立回滚；
- 不影响主业务 API。

---

## 42. 架构决策建议

### ADR-1：Worker 独立进程

建议：接受。

原因：

- Java 版本隔离；
- 资源隔离；
- 升级隔离；
- 故障隔离；
- 扩缩容。

### ADR-2：SootUp/Qilin/Heros 作为首选技术栈

建议：先通过两周 PoC 决定。

PoC 必须验证：

- Spring Boot JAR；
- 混合源码/字节码；
- 10 万方法；
- points-to；
- IFDS；
- source mapping；
- 内存；
- 许可证兼容性。

备选：

- WALA；
- Tai-e；
- 继续强化 CodeQL 集成；
- 自研 IR 不建议作为首选。

### ADR-3：Neo4j 只保存压缩证据

建议：接受。

### ADR-4：保留当前 FAST 引擎

建议：接受。

原因：

- 快速反馈；
- 兼容历史；
- 候选生成；
- Worker 故障降级；
- 迁移期双跑。

### ADR-5：`hit` 降级为兼容字段

建议：接受。

新的真相字段为：

```text
proofStatus + confidenceScore + evidence
```

---

## 43. PoC 验证清单

PoC 不要从完整产品页面开始，应先验证分析内核。

样本必须包含：

1. 接口多态；
2. 方法重载；
3. 字段别名；
4. 集合传播；
5. Spring 注入；
6. Controller Source；
7. MyBatis `${}`；
8. MyBatis `#{}`；
9. PreparedStatement；
10. CompletableFuture；
11. 反射常量；
12. 反射未知字符串；
13. Sanitizer；
14. 递归；
15. 异常流；
16. Spring Boot fat JAR；
17. 缺失依赖；
18. 10 万方法性能样本。

PoC 输出：

- 调用图；
- points-to；
- Source-to-Sink 路径；
- 内存；
- 耗时；
- 未解析类型；
- 与 FAST/CodeQL 的结果对比。

PoC 通过后再开始数据库、前端和生产任务改造。

---

## 44. 最终建议

当前系统不应沿着以下方式继续扩展：

```text
增加更多正则
  -> 增加更多特殊 if
  -> 增加更多类名白名单
  -> 在 Neo4j 中查询更长路径
  -> 用 AI 猜测数据流是否成立
```

推荐演进为：

```text
当前 FAST 引擎
  -> 低成本候选发现

Java 高精度 Worker
  -> 完整 classpath
  -> 标准 IR
  -> points-to/alias
  -> 上下文敏感调用图
  -> IFDS/IDE 污点
  -> 框架模型

CodeQL
  -> 高风险规则交叉验证

AI
  -> 证据解释
  -> 业务可利用性复核
  -> 修复建议
  -> 模型缺口反馈

漏洞台账
  -> 基线
  -> 门禁
  -> 风险接受
  -> 漏洞运营
```

这条路线能够保留当前工程已有的大量能力，同时把最薄弱的“分析理论深度”替换为独立、可演进、可量化的静态分析内核。

---

## 45. 参考资料

建议技术评审时核对以下一手资料：

- SootUp 官方文档与论文；
- Qilin pointer analysis 官方实现与论文；
- WALA 官方仓库和调用图/指针分析文档；
- Tai-e 官方文档；
- Heros IFDS/IDE solver；
- Reps、Horwitz、Sagiv 的 IFDS 原始论文；
- JavaParser Symbol Solver 官方文档；
- CodeQL Java 数据流与类型分析文档；
- OWASP Benchmark；
- NIST Juliet Test Suite。

本设计引用这些框架和算法作为候选技术基础，但最终选型必须以：

- PoC 精度；
- 性能；
- 内存；
- 许可证；
- Java 版本；
- 维护活跃度；
- 与当前制品格式的适配；

为准。
