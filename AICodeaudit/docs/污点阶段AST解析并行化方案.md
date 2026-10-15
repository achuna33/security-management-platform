# 污点阶段 AST 解析并行化方案（TODO-137）

> 状态：已实施（2026-10-15）。S1 锁拆分 = 提交 4221b46f；S2/S3 预热+自适应 = 提交 4e345d03。
> 范围：Java 主引擎污点追踪阶段（`StainTrackingEngineV2` → `TaintArtifactSession` → `DefaultCodeParser`）。
> 不改判定语义：本方案所有改动对 verdict / confidence / 断因的输出**逐比特一致**，只动"谁在哪个线程上做加载与解析"。

---

## 1. 问题定位

链路级并行早已存在：`TaintChainParallelExecutor` 把每条调用链作为一个任务，经
`ScanStageExecutorService.invokeAll(Stage.SAST_RULE, ...)` 并行调度，并行度
`TaintTrackingProperties.resolvedParallelism()`（默认 4，CPU cores/2 封顶）。

但每条链逐跳调用的 `TaintArtifactSession.loadForMethodEntry`
（`backend-scan-orch/.../audit/cpg/taint/TaintArtifactSession.java:126`）把
**「缓存检查 → zip 条目定位 → zip 读字节 → CFR 反编译 → AST 全量解析 → 写缓存」整体包在
`synchronized (zipFile)` 里**。4 条链并行推进时，一到类加载就全局排队——
CPU 密集的反编译与解析被降级为串行。

而反编译+解析正是本阶段公认的时间黑洞（`DefaultCodeParser.java:590` 注释原话：
"依赖反编译源码动辄数 MB，逐方法全量解析会让污点阶段远超任务超时预算"）。
已有的两处缓解（源码 sha256 的 `analysisContextCache`、`MAX_FULL_PARSE_SOURCE_CHARS=2MB`
单类上限）压的是**单类成本**，跨类并行仍被这把锁挡死。这是典型的 Amdahl 瓶颈：
并行度 4，热区串行。

补充事实：污点阶段第二个 CPU 热点——`CPGFlowService.buildAndSaveFlowGraphFull` →
`parser.analyzeDataFlow(method, fullCode)`（`CPGFlowService.java:215`）——运行在链线程上、
**锁外**，已经是并行的，且靠静态 `analysisContextCache`（Caffeine，64MB 权重上限）跨链去重。
因此本阶段唯一需要动刀的串行热点就是 `loadForMethodEntry` 的临界区。

## 2. 线程安全现状盘点（设计依据）

| 组件 | 现状 | 结论 |
| ---- | ---- | ---- |
| `cacheByFqn` / `missingByFqn`（TaintArtifactSession:50-51） | 已是 `ConcurrentHashMap` | 锁外读写安全 |
| `ClassDecompileCacheService.getOrDecompile`（:47） | Caffeine `cache.get(key, loader)`，同 key 并发只算一次 | 可移出锁 |
| CFR 反编译 `decompileViaDriver`（FileUploadController:3565） | 每调用独立临时目录 + 局部输出列表，无共享可变状态 | 天然并发安全 |
| `JavaParsers.light()`（utils/JavaParsers.java:34） | 每次 `new JavaParser`，仅共享不可变 `ParserConfiguration`（源码注释明确 JavaParser 非线程安全） | 可并发 |
| `DefaultCodeParser` | 逐调用无状态；唯一实例字段 `importMap`（:41）为**死字段**（声明后从未读写，实际全用局部变量传参） | 事实线程安全；死字段随本任务删除 |
| 静态 `analysisContextCache`（DefaultCodeParser:627） | Caffeine 线程安全，`ClassAnalysisContext` 契约"只读遍历，跨方法/线程不做变更"（:608） | 可并发 |
| ZipFile 相关：`findEntry` 回退、`getInputStream`、懒初始化 `nestedArchiveEntryNames`（TaintArtifactSession:242-256） | 均为**必须保持互斥**的段（不依赖 JDK ZipFile 的线程语义，统一锁内执行最稳） | 留在锁内 |
| `ClassArtifactContent` / `ClassSource` | 全 final 字段的不可变载体 | 锁内外传递安全 |

## 3. 方案总览

分三层，**每层独立提交、独立回退**：

- **S1 锁拆分（必做，语义等价改造）**：`loadForMethodEntry` 临界区收缩到"仅 zip IO"，
  反编译+AST 解析移出锁外。不新增线程池、不新增调度——CPU 工作继续跑在既有链任务线程上，
  并行度由 §6 自适应解析约束。预期收益：多类链场景反编译+解析吞吐 ≈ 并行度倍数。
- **S2 派发前并行预热（可选叠加，默认关）**：链任务派发前，把全部链节点涉及的类 FQN
  收集出来，分批并行"加载+反编译+解析"灌满 `cacheByFqn`，链阶段基本全命中缓存。
  需要新增 `Stage.PARSE` 阶段池。
- **S3 观测与开关（随 S1/S2 同步落地）**：一次性 INFO 统计日志 + S2 功能开关 + 内存熔断。
- **并行度不写死**：全文贯彻"池固定、每次调用自适应"——`Stage.PARSE` 池与既有链信号量
  按上限配置，实际并发度按 §6 的三层信号（数量档/内存档/CPU 档）在每次调用时解析，
  批间用实测反馈微调。动态伸缩线程池是反模式，不做。

```
现状（每链任务线程）                     S1 后（每链任务线程）
┌─链A─ load [锁:zip+反编译+解析] ─┐      ┌─链A─ load ─┤锁:zip IO├─ 反编译+解析(锁外) ─┐
├─链B─ load [锁:.........排队....]─┤  →  ├─链B─ load ─┤锁:zip IO├─ 反编译+解析(锁外) ─┤
└─链C─ load [锁:.........排队....]─┘      └─链C─ load ─┤锁:zip IO├─ 反编译+解析(锁外) ─┘
                                          （S2 叠加：派发前 PARSE 池已把 cacheByFqn 灌满，
                                            链内 load 大概率命中快路径，锁都不进）
```

## 4. S1：锁拆分详细设计

### 4.1 重构后的 `loadForMethodEntry`

```java
public ClassSource loadForMethodEntry(String methodLogicalEntry) throws IOException {
    // —— 参数校验与 fqn 提取：与现状逐字一致 ——
    String fqn = ...;

    // 快路径：无锁读（ConcurrentHashMap）
    ClassSource cached = cacheByFqn.get(fqn);
    if (cached != null) return cached;
    if (missingByFqn.containsKey(fqn)) return null;

    final ClassArtifactContent content;
    synchronized (zipFile) {                       // 临界区①：仅 zip IO 与缓存判定
        cached = cacheByFqn.get(fqn);             // double-check
        if (cached != null) return cached;
        if (missingByFqn.containsKey(fqn)) return null;
        String basePath = fqn.replace('.', '/');
        ClassArtifactContent c = loadTopLevelContent(basePath);
        if (c == null) c = loadNestedArchiveContent(basePath);   // 含懒索引初始化，锁内
        if (c == null) {
            missingByFqn.putIfAbsent(fqn, Boolean.TRUE);
            return null;
        }
        content = c;
    }

    // 临界区②（锁外）：先按体量准入（§6.2 在飞预算，自适应），再做 CPU 密集段。
    // 调用序列与现状逐字对齐，包括 getOrDecompile 可能返回 null →
    // parseSourceCode(null) 的既有行为，不夹带行为修正
    int permits = parseBudget.permitsFor(content.bytes.length);
    parseBudget.acquire(permits);        // 必须在退出 zip 锁之后申请（无锁序问题）
    final String fullCode;
    final CodeParser.ParseResult parseResult;
    try {
        fullCode = content.javaSource
                ? new String(content.bytes, StandardCharsets.UTF_8)
                : classDecompileCacheService.getOrDecompile(
                        artifactKey, content.entryName, content.bytes, content.companionClasses);
        parseResult = parser.parseSourceCode(fullCode);
    } finally {
        parseBudget.release(permits);
    }
    ClassSource source = new ClassSource(fullCode, parseResult);

    ClassSource winner = cacheByFqn.putIfAbsent(fqn, source);
    return winner != null ? winner : source;      // 并发重复加载：先到者胜，后到者丢弃
}
```

### 4.2 并发语义

- **同 FQN 并发首载**（两条链同时踩到同一个未缓存类）：各自在锁外完整计算一遍，
  `putIfAbsent` 先到先得，后到者的结果直接丢弃（可被 GC）。解析是确定性的，
  两份结果等价，**无正确性影响**，只浪费最坏一次计算。统计进 `duplicateLoads` 计数（S3）。
  预热（S2）开启后此情况集中在预热批次内，批次按 FQN 去重，实际重复率趋零。
- **负缓存**：锁内判定的 missing 结论与正缓存互斥一致，无竞态窗口
  （missing 只在"两条加载路径都找不到条目"后写入，与现状相同）。
- **不用 `computeIfAbsent` 挂长加载器**：CHM 的 `computeIfAbsent` 在计算期间持有桶锁，
  分钟级反编译会阻塞同桶无关键的读写，异常/超时语义也更复杂。double-check +
  锁外计算 + `putIfAbsent` 是等价且更稳的模式。
- **不变量**：
  1. `zipFile` 及其派生索引（`entryIndex`/`companionIndex`/`nestedArchiveEntryNames`）
     只在临界区①内触碰——不依赖 JDK `ZipFile` 的线程语义，零风险；
  2. 在飞准入的 acquire/release 均不持有 `zipFile` 锁——锁序唯一（admission 不嵌套任何锁），
     预算紧张时等待线程不占住 zip 临界区；
  3. `ClassSource`/`ClassArtifactContent` 全 final 字段，经 CHM 发布即安全发布；
  4. 锁外段抛异常时不写任何缓存（下次重试），链级异常隔离（H2 修复语义）继续生效；
  5. 单线程调用方（`diagnoseChain` 逐跳诊断、`EngineInspectService`）行为不变——
     准入预算对单线程调用方等于无损（独占全部额度）。

### 4.3 内存峰值

并发 N 路 = N 份瞬时 `byte[]`/`fullCode`/`ParseResult`。`ClassSource` 不持有
`CompilationUnit`（CU 只存在于 `analysisContextCache` 权重预算内，10 分钟过期），
因此峰值 ≈ N × 单类（源码 + 方法/字段表）。三层防护：单类成本已被 `MAX_CLASS_ENTRY_BYTES`
（zip 条目 256MB 硬顶）与 `MAX_FULL_PARSE_SOURCE_CHARS`（全解析 2MB 上限）约束；
跨类总量由 §6.2 在飞体量准入约束（大类自动压并发，在飞字符总量有预算硬顶）。

## 5. S2：派发前并行预热详细设计

### 5.1 FQN 集合来源

`StainTrackingEngineV2.parseDetailed` 在 `collectChainWorks` 之后、`runDetailed`
派发之前，遍历 `works` 的每个 `ChainWork.stainClassTrack`，逐节点提取类 FQN。
提取逻辑与 `loadForMethodEntry` 同源——抽公共静态方法
`TaintArtifactSession.fqnOfMethodEntry(String)`（`lastIndexOf('.')` 截断，
`lastDotIdx <= 0` 返回 null 跳过），**禁止复制粘贴第二份实现**（防口径漂移；
logicalId 形如 `com.foo.Bar.baz()V`，同一段截断逻辑已兼容）。

按链顺序去重保序（LinkedHashSet）：链首类天然排前，最坏收益类（深链尾部）排后。

### 5.2 新增 `Stage.PARSE` 阶段池

`ScanStageExecutorService` 增加：

- 枚举值 `PARSE`；
- `scan.stage-executor.parse-threads`（按**上限**配，默认 `max(4, cores/2)`；实际并发度由
  §6 自适应解析在每次调用压低，池本身不动态伸缩）、`scan.stage-executor.parse-queue-capacity`
  （默认 256）、拒绝策略 `CallerRunsPolicy`（与 CALL_GRAPH/SAST_RULE 一致）；
- 7 参便捷构造器补 PARSE 默认值（`ScanStageExecutorServiceTest` 在用，需同步扩展）。

同步在 `backend/src/main/resources/application.properties`（:516-526 区块）补两行样例。

### 5.3 预热执行（插入点：`parseDetailed`，session 打开后、任务构造前）

```java
if (taintTrackingProperties.isParsePrefetchEnabled() && works 不为空) {
    Set<String> fqns = collectPrefetchFqns(works);          // 5.1
    prefetchClassSources(artifactSession, fqns);            // 分批 invokeAll(Stage.PARSE, ...)
}
// 之后照常构造 tasks 并 runDetailed —— 未预热的类由链内加载兜底（S1 已使其并行）
```

- **分批**：每批 FQN 数 = 当前自适应并行度 × 2（§6.1，首批按保守估计解析，之后随实测调整），
  批内 `invokeAll(Stage.PARSE, tasks, p, batchTimeout)`——
  复用既有的信号量限流、1s 分段等待与 `Neo4jCancellationGuard` 取消探针，全部免费获得；
- **批超时**：默认 120s/批；超时即中止**剩余批次**（已完成的自然留在缓存里），
  记 `prefetchTimeout=true`，不视为失败；
- **任务体幂等**：`session.loadForMethodEntry(fqn)`——S1 之后它本身就是并发安全的
  快/慢路径结构，预热与链内加载走同一份代码，无第二套逻辑。

### 5.4 内存熔断

预热累计加载的 `fullCode` 总字符数超过 `parse-prefetch-max-source-chars`
（默认 512MB）即停止后续批次。链内兜底加载不受此预算限制（与现状一致），
预算只约束"提前集中驻留"的增量。

### 5.5 死锁与饥饿分析（显式）

1. **S1 不新增任何池、不存在嵌套提交**——锁外计算跑在链线程自身上。
2. **S2 预热在链派发之前、由调用方（扫描任务）线程驱动**：`invokeAll` 的
   `localSlots` 信号量在**调用方线程** acquire，PARSE 池的 `CallerRunsPolicy`
   最坏把任务退回调用方线程执行——变慢但绝不死锁（该任务不依赖调用方持有的任何锁；
   `loadForMethodEntry` 的 `zipFile` 锁由任务自身获取释放）。
3. **红线**：链任务（跑在 SAST_RULE 池上）**不得**再向 PARSE 池提交并同步等待——
   本设计不存在该路径（预热先于派发完成），后续演进也必须保持。
4. 与其他扫描任务的交互：`Stage.PARSE` 独立池 + `invokeAll` 每次调用的本地信号量，
   多任务共享全局池线程但不互相占用对方的信号量——与 SAST_RULE 既有语义一致。

## 6. 自适应并行度设计

并行度不写死。原则：**池固定、每次调用自适应**——`Stage.PARSE` 池与既有链信号量按上限配置，
实际并发度由三层信号在每次调用时解析，批间用实测反馈微调。动态改池线程数
（`setMaximumPoolSize` 抖动）是反模式：churn、破坏与其他扫描任务的隔离，不做。

### 6.1 三层信号与解析公式

```
P = clamp( min( coresTier, countTier, memTier ), 1, parallelism /*既有配置，语义升级为硬顶*/ )

coresTier = max(1, availableProcessors / 2)                 // CPU 档
countTier = max(1, ceil(itemCount / minItemsPerThread))     // 数量档，默认 4
memTier   = max(1, inflightCharsBudget / max(avgItemChars, 1))  // 内存档
```

- **数量档（countTier）**：待解析项太少时高并发是纯亏（上下文切换 + 瞬时内存峰值）——
  每线程至少分到 4 个待解析项才值得开。**同时作用于链派发**：`runDetailed` 的并行度从固定
  `resolvedParallelism()` 改为 `resolve(works.size(), ...)`，2 条链只占 2 路，不再空占 4。
- **内存档（memTier）**：反编译产物单类可达 2MB（解析上限），按"在飞字符预算 / 实测均值"
  压并发，防止 N × 2MB 在飞源码把堆打爆。均值来源：首批用保守默认 256KB/项，
  之后按已加载项滚动平均。
- **CPU 档（coresTier）**：保留既有 cores/2 封顶作为天花板之一（与
  `TaintTrackingProperties.resolvedParallelism()` 现状同源；JDK ≥8u191 容器感知 cgroup CPU 配额，
  容器小配额自动缩——部署 JDK 低于 8u191 时按宿主核数）。

实现落点：新类 `audit/cpg/taintv2/AdaptiveParseParallelism`——纯函数式解析 + 可注入的
堆余量采样（`LongSupplier`，测试免真的吃内存），无状态、可穷举单测。

### 6.2 在飞体量准入（S1+S2 共用，随 S1 落地）

`TaintArtifactSession` 内置 chunk 化在飞预算（`Semaphore`，chunk=256KB，默认预算 128MB）：

- 临界区①读到 `content.bytes` 后体量已知；**退出 zip 锁之后**按
  `permits = clamp(ceil(sourceChars / chunk), 1, maxPermits)` 获取，`ClassSource` 构建完成后
  释放（§4.2 不变量 2：申请/释放均不持 zip 锁）；
- 效果：混合大小类场景，小类照常高并发；接近 2MB 的大类自动把在飞并发压到 1~2——
  这是"按任务自适应"最直接的兑现：**任务对象多大，并发就自动让多少**；
- 上限 clamp 保证单个超预算大类独跑不死锁（至少 1 张许可永远可得）。

### 6.3 批间反馈（S2 预热阶段，轻量 AIMD）

每批 `invokeAll` 结束后为下一批重算并行度：

- 用本批实测均值/极值更新 memTier；
- 堆余量采样（`freeMemory/maxMemory`）< 15% → 并行度减半；
- 连续两批无超时、无重复加载 → 每次回升 +1，不超过三层最小值。

每次决策输出一行日志：
`event=taint.parse-parallelism cores=… count=…/4 mem=…/128M inflight=… resolved=P`；
`parse-adaptive-enabled=false` 时固定回退 `resolvedParallelism()`，行为与现状完全一致。

### 6.4 配置（前缀 `audit.taint-tracking`，挂 `TaintTrackingProperties`）

| 配置 | 默认 | 说明 |
| ---- | ---- | ---- |
| `parse-adaptive-enabled` | true | 总开关；false = 固定 `resolvedParallelism()` 现状行为 |
| `parse-min-items-per-thread` | 4 | 数量档粒度（每线程最少待解析项数） |
| `parse-inflight-chars-budget` | 134217728 | 在飞源码字符预算（128MB） |
| `parallelism` | 4 | 既有配置，语义升级为**硬顶**（向后兼容：原值即原行为上限） |

## 7. S3：观测与开关

- **统计**（一次性 INFO，`event=taint.artifact-load`）：
  `loads / cacheHits / missing / duplicateLoads / decompileCount / prefetch{batches, fqns, loadedChars, timeout}`。
  计数器用 `AtomicLong` 挂在 session 上（会话级，随 close 丢弃）。
- **开关**（`TaintTrackingProperties`，前缀 `audit.taint-tracking`）：
  - `parse-prefetch-enabled`（默认 **false**，灰度验证后翻 true）；
  - `parse-prefetch-batch-timeout-seconds`（默认 120）；
  - `parse-prefetch-max-source-chars`（默认 536870912）；
  - 自适应并行度开关与预算见 §6.4。
- S1 不设开关：它是语义等价改造，等价性由测试锁定，回退 = revert 单个提交。

## 8. 改动清单

| 文件 | 层 | 改动 |
| ---- | ---- | ---- |
| `audit/cpg/taint/TaintArtifactSession.java` | S1/§6.2 | `loadForMethodEntry` 临界区收缩 + 在飞体量准入（`ParseBudget`）+ `fqnOfMethodEntry` 静态提取 + 会话级计数器 |
| `audit/cpg/taintv2/AdaptiveParseParallelism.java` | §6 | 新增：三层信号并行度解析（纯函数）+ 堆余量采样注入 |
| `audit/cpg/taintv2/StainTrackingEngineV2.java` | S2/§6.1 | `parseDetailed` 预热插入点 + `collectPrefetchFqns` + 链派发并行度改自适应（`works.size()` 入参） |
| `scan/ScanStageExecutorService.java` | S2 | `Stage.PARSE` + 池配置（按上限）+ 便捷构造器默认值 |
| `audit/cpg/taintv2/TaintTrackingProperties.java` | S2/S3/§6.4 | 预热开关/批超时/累计预算 + 自适应开关与预算 |
| `backend/src/main/resources/application.properties` | S2 | `scan.stage-executor.parse-*` 两行样例 |
| `audit/parser/parser/DefaultCodeParser.java` | 顺手 | 删除死字段 `importMap`（:41，声明后从未读写；避免多线程语境误导） |
| `TODO.md` | 台账 | TODO-137 登记与收口记录 |

不动的文件：`CPGFlowService`、`TaintChainParallelExecutor`、`SinkMatcher`/`EvidenceAggregator`
等一切判定逻辑；`ClassDecompileCacheService`、`JavaParsers`（已满足并发要求）。

## 9. 测试与验收

### 9.1 新增测试

1. `TaintArtifactSessionConcurrentLoadTest`（新增）：
   - 多线程并发加载**同一** FQN（N=8，CyclicBarrier 对齐起跑）→ 全部返回等价
     `ClassSource`（className/方法数/字段数一致），无异常；
   - 多线程并发加载**不同** FQN → 全部成功，缓存条数 = FQN 数；
   - 并发查询 missing FQN → 全部 null，负缓存恰好一条；
   - **在飞准入并发上限**（§6.2）：预算调小 + 两个接近预算的大类并发 → 用
     CountDownLatch 探针实测最大并发 = 1；小类混合场景并发不受误伤；
   - `direct()` 关闭阶段池时 S2 预热回退为串行且结果一致（等价性）。
2. `AdaptiveParseParallelismTest`（新增，纯函数穷举）：
   - 数量档边界：itemCount = 1/3/16/100 → P = 1/1/4/4（硬顶 4）；
   - 内存档：均值 2MB + 预算 8MB → P=4；均值 256KB + 预算 128MB → 不约束；
   - CPU 档：注入 2 核环境 → coresTier=1；
   - `parse-adaptive-enabled=false` → 恒等于 `resolvedParallelism()`；
   - 批间反馈：注入 `freeMemory/maxMemory=10%` 采样 → 减半；恢复 → +1 回升且不超三层最小值。
3. `ScanStageExecutorServiceTest`（扩展）：`Stage.PARSE` 的 invokeAll 并行度上限、
   批超时返回 false、`enabled=false` 直跑路径。
4. `StainTrackingEngineV2DetailedTest`（扩展）：同一 fixtures 下
   `parse-prefetch-enabled=true/false`、`parse-adaptive-enabled=true/false` 四象限扫描的
   verdict map / reasons **完全一致**（判定零变化的回归锁）。

### 9.2 回归与验收口径（对齐仓库标准）

- `backend-scan-orch` surefire 全量绿 + JDK 8（1.8）编译通过；
- 同一多类制品（含嵌套 jar 与 .class 依赖）扫描（预热开/关 × 自适应开/关）：
  - findings 的 verdict/confidence/断因分布 diff 为空；
  - 日志 `event=taint.artifact-load` 显示 duplicateLoads 收敛、（S2 开启时）链内
    cacheHits 占比明显上升；
  - `event=taint.parse-parallelism` 决策日志可复核：小任务低并行、大任务顶满、
    大类场景在飞并发被准入压低；
  - 污点阶段 wall time 对比留档（预期多类链样本下降；全同类的样本持平属正常）。

## 10. 实施顺序与回退

1. **commit 1（S1 + §6.2 准入）**：锁拆分 + 在飞体量准入 + 死字段删除 + 并发测试 +
   等价性回归 → 单提交可 revert；
2. **commit 2（S2 + §6.1/§6.3 + S3）**：`Stage.PARSE` + 预热 + 三层自适应解析与批间反馈 +
   开关（默认关）+ 测试；
3. **commit 3**：文档收口 + TODO.md 台账回写（本方案 → 已完成，附提交号）。

回退：S1 = revert；S2 = 配置开关置 false（无需发版）；自适应异常 =
`parse-adaptive-enabled=false` 回退固定并行度（无需发版）。

## 11. 明确不做

- `parseSourceCode` 方法内/类内再拆线程——并行单位是"类"，类内拆分无收益徒增复杂度；
- 共享 `JavaParser` 实例（非线程安全，红线，`JavaParsers.light()` 现状即正确）；
- 把 `zipFile` 锁换成读写锁/`StampedLock`——S1 后临界区只剩快 IO，S2 后链内基本走
  无锁快路径，不值得引入新锁复杂度；
- 动态伸缩线程池（运行期 `setCorePoolSize`/`setMaximumPoolSize`）——churn 且破坏
  多任务隔离；池按上限固定，自适应只发生在每次调用的并行度解析与在飞准入（§6）；
- 预热结果落库/跨任务持久化——`cacheByFqn` 会话级语义保持（反编译结果已有跨任务的
  `ClassDecompileCacheService` 兜着，无需加层）。

## 12. 实施记录（2026-10-15）

| 项 | 结果 |
| ---- | ---- |
| S1 锁拆分 + ParseBudget 准入 + fqnOfMethodEntry + 死字段清理 | 提交 4221b46f |
| S2/S3 Stage.PARSE + 预热 + 三层自适应 + AIMD + 配置/日志 | 提交 4e345d03 |
| 新增测试 | TaintArtifactSessionConcurrentLoadTest 6 例（同/异 FQN 并发、负缓存、紧预算正确性、ParseBudget 数学与中断）、AdaptiveParseParallelismTest 5 例（机器无关断言）、ScanStageExecutorServiceTest PARSE 用例、StainTrackingEngineV2DetailedTest 四象限回归 |
| 模块回归 | backend-scan-orch 167 套件 762 例，仅 4 例既有基线红（chain 黄金未重生成×2、C#/Node worker 门禁×2，与本改动无关，改动前已复现）；backend 模块 test-compile 通过；JDK 1.8.0_461 |
| 提交方式 | 工作区含 102 文件无关在途改动，采用 git 底层命令外科手术式暂存——提交只含本任务 hunks，在途改动原样留在工作区 |
| 与方案的偏差 | ①11 参构造器兼容重载保留（既有测试在用，未改调用方）；②设计 5.2 中"parse-threads 默认 max(4, cores/2)"落地为默认 4（@Value 字面量默认，部署可调）；③负缓存并发语义修正为"仅首个进锁者记 missing，其余记 cacheHits"（断言锁定） |
| 残留 | ①预热开关默认 false，验证环境确认收益后翻 true；②端到端实扫对比（wall-time 与 `event=taint.parse-parallelism` 决策日志留档）待真实制品扫描环境；③既有 4 例基线红属其他在途工作，随其收口 |
