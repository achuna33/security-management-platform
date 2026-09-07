# 扫描引擎与 Server 分离落地方案

> 状态：**待评审 / 待实施**
> 编写日期：2026-09-07
> 范围：`AICodeaudit`（backend / go-analysis-worker / java-analysis-worker / 部署编排）
> 关联文档：《内存优化方案.md》（零功能损失原则、回归对拍方法均沿用该文档）、`docs/go-deep-taint-tracking-v2-design.md`、`docs/go-deep-custom-rule-management-design.md`

---

## 0. 结论速览

**引擎外置不是从零开始：GO_DEEP 已是生产默认形态，JAVA_DEEP 的外置通道（client、worker、降级链）已全部就绪但默认关闭。** 本方案要做的是沿既有的 `StaticAnalysisEngine` 接缝把剩余耦合补完，共四个阶段，每阶段可独立交付、独立回滚：

| 阶段 | 内容 | 核心产出 | 粗估工作量 |
|---|---|---|---|
| **P1 契约固化** | 三处手抄 DTO 固化为 golden 契约 + 对拍测试 | `contracts/worker-v1/` 契约目录，三端 CI 契约测试 | 2~3 人日 |
| **P2 JAVA_DEEP 默认外置** | 能力对齐审计 → 配置翻转 → 灰度放量 | JAVA_DEEP remote 占比 ≥95%，对拍零差异（或白名单） | 5~8 人日 |
| **P3 调用图与制品处理外置** | 非引擎型重活（调用图解析、制品解压）移出后端 JVM | 移除 `MEMORY_PRESSURE` 跳过与 256MB 调用图硬上限的前提 | 5~10 人日 |
| **P4a 长轮询** | `collectBlocking` sleep 轮询 → 长轮询 | 轮询 QPS 降 ≥90%，延迟无退化 | 1~2 人日 |
| **P4b 终态回调（可裁剪）** | worker 回调 + 编排事件化 | 扫描期间后端线程占用趋零 | 3~6 人日 |

**量化目标**（衔接《内存优化方案.md》§0 的指标体系）：

1. 后端单次扫描峰值堆 ≤1.2G，backend 容器 limit 从 3g 降到 2g；
2. JAVA_DEEP remote 执行占比 ≥95%，fallback 触发率 <5% 且可观测、可告警（阈值见 §6.4）；
3. compat（JVM 内）与 remote（worker）扫描结果对拍 **逐条 diff 零差异**（或差异进入白名单并逐条归因）；
4. 三端（backend / java-worker / go-worker）契约测试在 CI 内常绿，DTO 漂移在提交阶段被拦截；
5. remote run 无终态挂死：任一 run 超过租约时长未达终态，看门狗必触发 fallback 并显式标注（§6.2）。

**硬约束（沿用《内存优化方案.md》§0.5）**：零功能损失。分离不接受以削减扫描能力换架构整洁——凡是"拆出去以后少做点事"的路径一律不允许进入默认配置，compat 降级路径长期保留。

---

## 1. 现状盘点

### 1.1 五个引擎的进程归属

| 引擎 | 实现类 | 运行位置 | 默认状态 |
|---|---|---|---|
| GO_DEEP | `analysis/GoDeepStaticAnalysisEngine.java` | **外部进程** go-analysis-worker（:18085，Go） | **已外置，生产默认** |
| JAVA_DEEP | `analysis/JavaDeepStaticAnalysisEngine.java` | 通道已实现（java-analysis-worker :18083），但 `enabled=false` | **默认走 JVM 内 compat** |
| INTERNAL / INTERNAL_FAST | `analysis/InternalFastStaticAnalysisEngine.java` | 后端 JVM 内（`audit/SastRuleNeo4jEngine`） | 在用 |
| CODEQL | `analysis/CodeQlStaticAnalysisEngine.java` → `audit/codeql/CodeQlCliRunner.java` | 后端编排 docker 子进程 | 在用 |
| PHP_SAST | `analysis/PhpStaticAnalysisEngine.java` | JVM 内 + 可选 PHP 子进程 | 默认关闭 |

仍在后端 JVM 内的重负载：`audit/SastRuleNeo4jEngine`（CPG 解析 + Neo4j 污点追踪）、非 Go 项目的 `PARSE_CALLGRAPH` 阶段（`scan/CallGraphParseService`）、制品解压进堆、INTERNAL 系引擎。

### 1.2 已有的外置资产（无需重建）

这些是 GO_DEEP 路线已经验证过的资产，P2~P4 全部复用：

1. **可插拔引擎接口**：`analysis/StaticAnalysisEngine.java`（`engineCode/capabilities/submit/query/collect/cancel`）+ `StaticAnalysisEngineRegistry`（alias 解析、能力元数据含 `externalProcess`）。
2. **HTTP worker 契约**：`POST /worker/v1/analysis-runs` 提交 → `GET /{id}` 状态 → `GET /{id}/result` 结果 → `POST /{id}/cancel`，`X-Worker-Token` 鉴权。Go 与 Java worker 实现同一路由。
3. **worker 无状态设计**：不碰数据库；规则由 server 从 MySQL `SastRule` 构建为 rulePack **按 run 内联推送**（`attachRulePack`）；落库（finding/evidence/callGraph/AnalysisRun）全部收口在 server；制品经共享卷 `uploads_data` 传路径。
4. **降级链**：remote 不可用/失败 → `fallback-to-compat` → JVM 内引擎，全程 `degradedReason` + `AnalysisWarning` 标注（如 `JAVA_DEEP_COMPAT_FALLBACK`）。
5. **worker 侧工程化**：并发槽（go worker 默认 2）+ 队列（容量 64）+ 终态 TTL 清理 + 取消信号（`CancellationSignal`）；java-analysis-worker 已有 `JavaDeepAnalyzer`（源点发现 + 规则匹配 + CFG/过程间迭代上限）与基线测试（`JavaDeepProofQualityBaselineTest` 等）。
6. **既定路线**：`JavaDeepStaticAnalysisEngine` 类注释已写明 "Phase 0 … Phase 1 replaces the submit body with the Java 17/21 worker client"——remote 提交路径（`submitRemote`，含规则包推送、结果归一化、失败回落 compat）**已经实现**，本方案 P2 就是把 Phase 1 收尾并翻转默认值。

### 1.3 剩余耦合点与问题实证

| 层面 | 耦合点 | 后果 |
|---|---|---|
| 进程 | JAVA_DEEP 默认 compat；非 Go 调用图解析、制品解压、INTERNAL 系在 JVM 内 | 后端 3g limit 下承担全部重解析，《内存优化方案.md》实证：单次扫描峰值堆 = 制品体积 ×2~3 |
| 能力 | 为内存牺牲能力（该文档 §0.5"反向发现"）：调用图 256MB 硬上限超限 `throw` 整体失败；`MEMORY_PRESSURE` 静默跳文件（漏报） | 内存问题已侵蚀扫描能力 |
| 线程 | `GoDeepWorkerClient.collectBlocking`（L57-76）/ Java 同构：1.5s sleep 轮询、最长 3600s，每扫描占一个后端线程全程阻塞 | 引擎进程拆了，线程模型仍是同步的 |
| 契约 | `AnalysisRequest/Status/Result/Handle` 三处手抄：backend `analysis/`、java-worker `dto/`、go-worker `internal/model/model.go` | 无共享契约模块，字段漂移无防护 |
| 数据 | 运行状态双份：backend `AnalysisRun` 表 + worker 内存 run map | 无单一事实源，回调化（P4b）的障碍；worker 崩溃后 run 永久卡 RUNNING，无租约回收（§6.2） |

---

## 2. 目标与非目标

**目标**：

- **G1** JAVA_DEEP 默认走外置 worker，compat 降为降级路径（P2）；
- **G2** worker 契约单点固化，三端漂移在 CI 被拦截（P1）；
- **G3** 后端 JVM 不再承担重解析：调用图、制品处理移出或流式化，为移除 `MEMORY_PRESSURE` 与 256MB 上限创造条件（P3）；
- **G4** 扫描执行不再长期占用后端线程（P4）。

**非目标（明确不做）**：

1. **不外置 CODEQL**：已是 docker 子进程隔离，编排代码轻，收益低；docker.sock 挂载的安全收敛列为独立事项（§9 Q5）。
2. **不外置 INTERNAL / INTERNAL_FAST**：轻量，且承担降级链兜底职责，留在 JVM 内是特性不是债务。
3. **不引入消息中间件**（MQ/Kafka）：异步化用"worker 回调 + DB 状态表 + 轮询兜底"实现，避免为当前规模增加基础设施。
4. **不改前端 / 对外 API**：`StaticAnalysisEngine` 接缝之下的一切变化对 Controller 层透明。
5. **不做 worker 多实例弹性**：单实例 + 并发槽已满足当前量级；多实例引出的共享卷→对象存储改造列入口径（§9 Q4），不在本方案内。
6. **不在本方案内做传输层加密**（HTTPS/mTLS）：worker 链路限定在 compose 内网，结论与边界见 §6.1；若未来跨宿主机部署则重新评估。

---

## 3. 目标架构与设计原则

```mermaid
flowchart LR
    subgraph server["backend（编排层，目标 limit 2g）"]
        CTL[Controller / CI / webhook] --> PIPE[ScanPipelineWorker<br/>阶段编排]
        REG[StaticAnalysisEngineRegistry] --> GO[GoDeepStaticAnalysisEngine]
        REG --> JD[JavaDeepStaticAnalysisEngine]
        GO -.HTTP.- W1
        JD -.HTTP.- W2
        PIPE --> PERSIST[落库收口：<br/>Vulnerability / Evidence /<br/>Neo4j 调用图 / AnalysisRun]
    end
    subgraph workers["引擎层（无状态、无DB）"]
        W1[go-analysis-worker :18085]
        W2[java-analysis-worker :18083]
    end
    RULE[(MySQL SastRule)] -.rulePack 按 run 推送.-> W1 & W2
    ART[共享卷 uploads_data 只读] -.制品路径.-> W1 & W2
    W1 & W2 -.终态回调（P4b）.-> PIPE
```

**六条设计原则**（全部是 GO_DEEP 已验证模式的延续）：

1. **单一接缝**：一切引擎差异封装在 `StaticAnalysisEngine` 实现内，编排层（`ScanPipelineWorker`）不感知进程边界。
2. **worker 无状态、无数据库**：规则按 run 推送，制品按路径交接，结果整体回传，落库收口在 server。
3. **降级保留**：`fallback-to-compat` 长期开启，降级必须显式标注（`degradedReason` / warning code），不允许静默降级。
4. **零功能损失**：外置前后对拍零差异是放量前置条件（方法见 §4 P2）。
5. **单一事实源**：运行状态以 backend `AnalysisRun` 表为准，worker 内存 run map 仅是执行态缓存；worker 侧状态丢失不导致 run 挂死（租约看门狗，§6.2）。
6. **契约先行**：改 DTO 必须先改契约 fixtures，三端测试同步绿后再动实现。

---

## 4. 分阶段实施

### P1 契约固化（前置，所有阶段的地基）

**问题**：DTO 三处手抄，无漂移防护。这是后续所有阶段的放大器——每新增一个跨端字段（如 P4b 的 `callbackUrl`），漂移风险 ×3。

**方案选型**：

| 选项 | 内容 | 结论 |
|---|---|---|
| A. 共享 Maven 模块 | 新建 `worker-contract` 模块，backend 与 java-worker 共同依赖；Go 侧仍无法复用 | 工程结构改动大，收益仅覆盖两端，**暂缓** |
| **B. golden 契约 + 对拍测试（推荐）** | 契约目录 + JSON fixtures，三端各自 round-trip 对拍 | 零结构改动，三端全覆盖，**P1 采用** |

**任务清单**：

1. 新建 `AICodeaudit/contracts/worker-v1/`，含：
   - `schema/`：`analysis-request.schema.json`、`analysis-status.schema.json`、`analysis-result.schema.json`、`analysis-handle.schema.json`（JSON Schema 草案，字段以 backend `analysis/AnalysisRequest.java` 等现状为准）——schema 只覆盖**请求/响应体**；
   - `api.md`：端点清单与**非 body 契约**——路由、方法、查询参数（含 P4a 新增的 `waitSeconds`）、`X-Worker-Token` 头、错误码语义。body 之外的协议要素统一由该文件承载，避免"查询参数不属于 schema"造成的契约真空；
   - `fixtures/`：每个 DTO 至少 2 份样例（最小集 / 含 findings+污点链+warnings 的完整集），作为 golden 文件；
   - `README.md`：变更流程（先改 schema/fixtures/api.md → 三端测试红 → 改实现 → 全绿）。
2. backend 新增契约测试 `backend/src/test/java/.../analysis/WorkerContractConformanceTest.java`：序列化 `AnalysisRequest/AnalysisResult` 等与 fixtures 逐字段对拍；同时断言 `scanExecutionContext`、`incrementalScanPlan` 保持 `@JsonIgnore`（server 上下文不得泄漏到 wire 格式）。
3. java-analysis-worker 新增同构测试（`dto/` round-trip fixtures）。
4. go-analysis-worker 新增 `model_test.go`：`internal/model/model.go` 与 fixtures round-trip 对拍。
5. 契约版本显式化：确认 `scan.analysis.java-deep-model-version`（`java-deep-contract-1`）与 go 侧对等字段的语义，统一为 `contractVersion` 语义并在 schema 中必填，后续不兼容变更必须升版本；server 与 worker 版本不匹配时的行为定义为 **reject 提交并触发 fallback**（不允许按旧版本静默解析）。

**验收标准**：三端契约测试各自 CI 通过；人为在一端改一个字段名，三端中至少两端的测试变红（防单边漂移）。

**风险与回滚**：纯测试资产，无运行时影响，无回滚成本。主要风险是 fixtures 覆盖不足——用"完整集 fixture 必须来自一次真实扫描的脱敏采样"来兜底。

---

### P2 JAVA_DEEP 默认外置（收益最大的一步）

**目标**：`analysis.java-deep.worker.enabled` 默认 true，compat 从默认路径降级为 fallback 路径，且放量以对拍零差异（或白名单）为前置条件。

**2a. 能力对齐审计（放量的前置关卡）**

compat 路径 `sastRuleNeo4jEngine.executeForTaskDetailed(scanExecutionContext, incrementalScanPlan)` 与 remote 路径目前存在三处已知差距，逐项审计并定处理方式：

| # | 差距 | 现状证据 | 处理 |
|---|---|---|---|
| A1 | **增量扫描**：`incrementalScanPlan`、`scanExecutionContext` 是 `@JsonIgnore transient`，remote 收不到，等效全量分析 | `AnalysisRequest.java` L38-41 | 正确性无损、耗时退化。P2 先量化（对拍集计时），差距 >15% 则在 P3 评估契约扩展：把增量计划序列化为纯 DTO 下发（对应 P3 任务 5） |
| A2 | **调用图落 Neo4j**：remote 模式下 `ScanPipelineWorker` 跳过 `PARSE_CALLGRAPH`（L515-529）；GoDeep 有 `GoDeepCallGraphPersistenceService` 落库，JAVA_DEEP remote 是否有对等物待确认 | `JavaDeepStaticAnalysisEngine.capabilities()` 声明 `callGraph(true)`（worker 产调用图数据） | 若前端污点链/多路径展示（见《多路径污点分析展示设计方案.md》）依赖 Neo4j 调用图，需补 `JavaDeepCallGraphPersistenceService` 对齐 GoDeep 模式；这是 P2 内最大的一块潜在工作量 |
| A3 | **污点链质量**：compat 是 Neo4j CPG 污点，worker 是自带 CFG/过程间分析（有 `JavaDeepProofQualityBaselineTest` 基线） | 两套独立实现 | 用对拍集逐规则比对 precision/recall，差异逐条归因；接受白名单，不接受静默 |

**2b. 对拍与放量**

1. 构建对拍集：≥5 个代表性制品（含小样本、多模块 Maven、200MB 级 fat jar、含已知漏洞的靶场项目），复用《内存优化方案.md》§5 的回归对拍方法。
2. 同一制品分别以 `enabled=false`（compat）与 `enabled=true`（remote）执行，`findings` 逐条 diff（规则、位置、污点链、置信度），调用图节点/边 diff。
3. 灰度放量：翻转默认值前先按项目粒度灰度（项目级引擎选择已支持指定 JAVA_DEEP），观察 `AnalysisRun` 表中 remote/compat 比例、fallback 触发率、worker 队列深度，稳定后再翻默认值。**灰度配置载体**：新增配置项 `analysis.java-deep.worker.project-whitelist`（逗号分隔项目 ID，空 = 全量按默认值走），backend 在引擎选择时优先读白名单——仅依靠"项目级引擎选择"需要逐项目人工指定，无法承载灰度比例的自动化控制。

**任务清单**：

1. 补齐 A2（如审计确认需要）：`analysis/JavaDeepCallGraphPersistenceService.java`（对齐 `GoDeepCallGraphPersistenceService` 模式，从 worker 结果落 Neo4j）。
2. 观测面：`AnalysisRun` 记录 effectiveEngine/degradedReason 已有，补充 worker 队列深度与并发槽占用暴露（worker 侧 `/worker/v1/metrics` 或 status 里带队列长度），backend 侧统计 fallback 率；告警接线见 §6.4。
3. **run 租约看门狗**（放量前可靠性底线，见 §6.2）：backend 为每个 remote run 记录 `submittedAt` / `lastPollAt`，看门狗定时扫描超过租约时长（默认 = 轮询上限 3600s，可配 `analysis.*.worker.lease-timeout`）未达终态的 run，触发 fallback-to-compat，`degradedReason=WORKER_LOST`，并产生 warning。
4. 配置翻转（共四处，缺一不可）：
   - `backend/src/main/resources/application.properties` L109 `analysis.java-deep.worker.enabled=true`；
   - `application-docker.properties` L46 `JAVA_DEEP_WORKER_ENABLED:true`；
   - `.env.example` L76 `JAVA_DEEP_WORKER_ENABLED=true`（**一键部署的新用户实际以 .env.example 为准**，漏改将导致新装环境行为与文档相反）；
   - 灰度期默认仍 false 的环境（如生产 compose override）在放量计划里显式列出。
5. 部署联动：`docker-compose.yml` 中 java-analysis-worker 从"默认空跑"转为必启服务；`one-click-start.sh` / `install.sh` 健康检查纳入 :18083；`JAVA_DEEP_WORKER_TOKEN` 必须显式生成（当前默认空串，翻默认值时一并强制非空校验，**且 backend 与 worker 双侧启动时校验 token 已配置且一致**——单侧非空会造成全部请求 401 后静默 fallback，见 §6.1）。
6. **关联文档同步**：`docs/java-high-precision-static-analysis-architecture.md`（L662 "JAVA_DEEP_WORKER_ENABLED=false 默认回落兼容模式"）与 `java-analysis-worker/README.md`（L104）在默认值翻转后同步更新，避免文档漂移误导后续维护者。
7. 降级演练（验收必做）：停 java-analysis-worker 容器 → 发起 JAVA_DEEP 扫描 → 断言自动回落 compat、`degradedReason` 非空、`JAVA_DEEP_COMPAT_FALLBACK` warning 出现、结果仍完整落库；另补一组：**worker 进程 kill -9（模拟崩溃，run map 丢失）→ 断言看门狗在租约超时后触发 fallback 且 run 不挂死**。

**验收标准**：对拍集 diff 为零或全部进入白名单并附归因；remote 占比 ≥95%；两组降级演练（停机 / 崩溃）均通过；backend 侧无新增内存峰值（对比 compat 基线应有明显下降）。

**风险与回滚**：回滚 = 配置翻回 `false`（或 compose 环境变量），秒级生效，无数据迁移。最大风险是 A2/A3 质量差距被低估——所以对拍是放量前置关卡而不是事后验证。

---

### P3 调用图解析与制品处理外置

**目标**：把"P2 之后仍留在后端 JVM 的重活"移出——非 Go 项目的 `PARSE_CALLGRAPH`（`CallGraphParseService`）与制品解压。

**任务清单**：

1. **调用图并入 worker 产物（推荐路线）**：对 JAVA_DEEP 已在 P2-A2 落地（若走该路径）；对 INTERNAL 系项目，评估把 `PARSE_CALLGRAPH` 改造为"向对应 worker 提交仅含调用图阶段的 run"（契约复用，`analyzerOptions` 指定 `stages:["callgraph"]`），后端只消费结果落 Neo4j。独立 callgraph-worker 方案否决：多一个服务多一份契约，收益不成比例。
2. **制品解压治理**：确认 java-worker `ArtifactTextExtractor` 与 go-worker 的解压是否流式（不整包进堆）；对齐《内存优化方案.md》已实施的流式改造，后端侧剩余的整包解压点（`Map<String,byte[]>` 形态）改为按条目流式读取。
3. **制品临时文件清理责任**：worker 侧解压产生的临时目录（`ArtifactTextExtractor` 及 go 侧对等物）在 run 终态后由 **worker 自己**清理（挂到终态 TTL 清理同一生命周期）；共享卷 `uploads_data` 中 backend 写入的制品保持现有生命周期不变。worker 无状态不等于无磁盘累积，该条纳入 P3 验收的磁盘占用检查。
4. **能力上限回收**（衔接《内存优化方案.md》§0.5 的承诺）：在上述两项落地并稳定后，移除 `MEMORY_PRESSURE` 跳过逻辑（`ArtifactSimpleDetectorScanService` 318/340/358/383 四处触发点），提升或取消调用图 256MB 硬上限（`NestedArchiveEntryReader.reserve`）。回收动作单独一个变更，便于归因。
5. **（条件性）增量计划 DTO 化**：若 P2-A1 量化结果显示 remote 全量分析耗时退化 >15%，把 `incrementalScanPlan` 序列化为纯 DTO 加入 `AnalysisRequest`（走 P1 契约流程：先改 schema/fixtures → 三端测试 → 实现），消除"remote 等效全量"的性能退化。退化 ≤15% 则本任务降级为"暂不做"并在 §9 Q2 记录结论。
6. `MemoryPressureGuard` / `ScanResourceGovernor` 参数随负载迁移重新标定（信号量上限可放宽，因为 JVM 内并发解析者变少）。

**验收标准**：200MB 级制品扫描，backend 峰值堆 ≤1.2G（含结果回传，结果体积上限见 §6.3）；调用图对拍（同制品改造前后 Neo4j 节点/边 diff 为零）；`MEMORY_PRESSURE` 代码路径移除后全量回归通过；worker 连续运行 24h 后磁盘占用无累积性增长。

**风险与回滚**：调用图改造影响污点追踪上游数据，必须挂对拍；每项独立成变更、独立回滚。制品流式化与《内存优化方案.md》已实施部分可能重叠，动工前先核对该文档 §7 实施小结，避免重复改造。

---

### P4 通信异步化

**目标**：消除"每扫描占一个后端线程 sleep 轮询最长一小时"的残余耦合。分两步，4a 便宜先做，4b 视收益决定是否投入。

**4a. 长轮询（低成本中间态）**

1. worker 契约扩展：`GET /worker/v1/analysis-runs/{id}?waitSeconds=30`，终态或超时即返回（Go/Java worker 各自实现，内部用条件变量/notify 而非 sleep 循环）。
2. backend `GoDeepWorkerClient.collectBlocking` / `JavaDeepWorkerClient.collectBlocking` 改用长轮询：线程仍占用，但唤醒次数从 ~2400 次/小时降到 ~120 次/小时，CPU 与延迟双降。
3. 走 P1 契约流程：`waitSeconds` 是**查询参数不属于 body schema**，登记进契约目录 `api.md`（参数名、类型、取值范围、缺省行为），三端实现对齐。

**4b. 终态回调（可裁剪，收益最大但重构面最大）**

1. 契约扩展：`AnalysisRequest` 新增 `callbackUrl` / `callbackToken`（**注意这两个字段不能标 `@JsonIgnore transient`**，它们是 wire 契约的一部分）。**安全约束（§6.1）**：`callbackToken` 必须**按 run 随机生成**，不复用共享 `X-Worker-Token`；backend 下发前校验 `callbackUrl` 命中内网 allowlist（仅允许指向 backend 自身内网地址），worker 侧拒绝对 allowlist 外地址发起回调，双向防 SSRF 与伪造终态。
2. worker 终态时 `POST callbackUrl` 携带完整 `AnalysisResult`，指数退避重试 3 次；回调全部失败则置 `callbackFailed` 标记，等 backend 轮询兜底。
3. backend 新增内部端点 `POST /internal/worker-callback/{engine}/{analysisRunId}`（校验 per-run `callbackToken`），以 `AnalysisRun` 表为唯一事实源做幂等落账（重复回调按 runId + 状态机判重）。
4. `ScanPipelineWorker` 的 SAST 阶段改为事件驱动：提交后释放编排线程，回调到达后恢复流水线（COMPONENT_SCAN → PERSIST）。**这是本方案最大的一处重构**，若评估后认为线程占用已可接受（4a 之后），可以只做 1~3（回调落账 + 兜底轮询），不做 4。
5. **取消路径重设计**（4b 必做配套）：编排线程释放后，用户/系统取消不再天然持有轮询循环。设计为：取消请求 → backend 更新 `AnalysisRun` 状态为 CANCELLING → 异步向 worker 转发 `POST /{id}/cancel` → worker 终态回调到达时状态机识别 CANCELLING 并落 CANCELLED 终态；租约看门狗（§6.2）覆盖"取消转发失败 + worker 失联"的尾部场景，保证 CANCELLING 不挂死。

**验收标准**：4a——轮询 QPS 下降 ≥90%，扫描结果延迟无退化；4b——正常路径后端扫描期间占用线程数为 0，回调失败注入测试下轮询兜底生效、结果不丢，伪造 token / 越界 callbackUrl 注入测试被拒绝，取消路径在事件驱动下语义不变。

**风险与回滚**：4a 可独立回滚（客户端改回短轮询）；4b 保留轮询兜底，回滚 = 关闭 `analysis.worker.callback.enabled`。幂等性是关键风险点，回调重复/乱序必须以 `AnalysisRun` 状态机挡住。

---

## 5. 配置与部署变更汇总

| 变更项 | 文件 | 旧值 → 新值 | 阶段 |
|---|---|---|---|
| JAVA_DEEP worker 启用 | `backend/.../application.properties:109` | `false` → `true` | P2 |
| docker 默认启用 | `application-docker.properties:46` | `${JAVA_DEEP_WORKER_ENABLED:false}` → `:true` | P2 |
| env 模板默认启用 | `.env.example:76` | `JAVA_DEEP_WORKER_ENABLED=false` → `true` | P2 |
| 灰度白名单 | backend 配置 | 新增 `analysis.java-deep.worker.project-whitelist`（空 = 不灰度） | P2 |
| worker token 强制 | `application-docker.properties:48` 及 compose | 默认空 → 必填非空（**backend 与 worker 双侧启动校验一致性**） | P2 |
| run 租约超时 | backend 配置 | 新增 `analysis.*.worker.lease-timeout`（默认 3600s） | P2 |
| java-analysis-worker 角色 | `docker-compose.yml` | 可选服务 → 必启服务，纳入 one-click-start 健康检查 | P2 |
| 关联文档同步 | `docs/java-high-precision-static-analysis-architecture.md`、`java-analysis-worker/README.md` | 默认值描述随翻转更新 | P2 |
| backend 容器 limit | `docker-compose.yml` | 3g → 2g（JVM `-Xmx` 相应下调） | P3 完成后 |
| 长轮询参数 | worker 两端 + `analysis.*.worker.poll-*` | 新增 `waitSeconds`（登记 `contracts/worker-v1/api.md`） | P4a |
| 回调开关 | backend + worker 两端 | 新增 `analysis.worker.callback.enabled=false` 默认关 | P4b |
| 回调地址白名单 | backend 配置 | 新增 `analysis.worker.callback.url-allowlist`（默认仅 backend 内网地址） | P4b |

**Feature flag 总览**（所有运行时变更均可配置回滚，无数据迁移）：`analysis.java-deep.worker.enabled`、`analysis.java-deep.worker.project-whitelist`、`analysis.worker.callback.enabled`、`analysis.worker.callback.url-allowlist`、`analysis.*.worker.lease-timeout`。

---

## 6. 安全与可靠性设计

本节集中收口跨阶段的安全与可靠性决策，各阶段任务中只引用、不重复展开。

### 6.1 安全

1. **链路边界**：worker :18083 / :18085 仅绑定 compose 内网，不映射宿主机端口（部署检查项纳入 P2 验收）。`X-Worker-Token` 走 HTTP 明文在当前边界内接受（内网 + token）；worker 跨宿主机部署之日即重新评估传输加密（衔接 §9 Q4）。
2. **token 双侧校验**：`JAVA_DEEP_WORKER_TOKEN` / go 侧对等项，backend 与 worker 启动时各自校验非空，backend 首次提交失败为 401 时fail-fast 报错而非静默 fallback（401 是配置错误，不是可用性问题）。
3. **回调防伪造与 SSRF**（P4b）：`callbackToken` 按 run 随机生成、一次性、随 run 终态失效；`callbackUrl` 下发前命中 `analysis.worker.callback.url-allowlist`（默认仅 backend 内网地址），worker 侧同样校验目标地址在 allowlist 内才发起回调；backend 回调端点不鉴权通过即拒绝，且回调只按 `AnalysisRun` 状态机落账——伪造请求即使到达也无法改写非预期状态的 run。
4. **规则包敏感性**：rulePack 含全部启用规则内容，随 `AnalysisRequest` 内联传输；在 6.1.1 的内网边界内不追加加密，但 worker 日志不得打印 rulePack 全文（纳入 worker 侧 code review 检查项）。

### 6.2 run 租约与看门狗

**问题**：worker 无状态、run map 在内存。worker 崩溃 / OOM / 被 kill 后，backend 侧 run 永远停在 RUNNING——现有"轮询超时 fallback"只在有线程在轮询时才生效，P4b 事件化后轮询线程不存在，必须有一个与轮询解耦的兜底。

**设计**：

1. backend 为每个 remote run 记录 `submittedAt` / `lastPollAt` / `leaseTimeoutAt`（= submittedAt + `analysis.*.worker.lease-timeout`，默认 3600s）。
2. 看门狗（复用现有定时调度，周期 60s）扫描 `leaseTimeoutAt < now` 且非终态的 remote run：
   - 先向 worker 发一次状态查询（活则更新租约）；
   - worker 不可达或 run 不存在 → 触发 fallback-to-compat，`degradedReason=WORKER_LOST`，产生 warning，`AnalysisRun` 落账；
   - CANCELLING 状态的 run 超时 → 直接落 CANCELLED 终态并告警（取消转发失败的尾部场景）。
3. 该机制 **P2 放量前必须就绪**（P2 任务 3），不是 P4b 的可选配套。

### 6.3 结果体积上限

`AnalysisResult` 整体回传 + 整体落库，P3 把调用图并入 worker 产物后体积进一步放大（200MB fat jar 的 findings + 污点链 + 调用图可达数百 MB），直接威胁"backend 峰值堆 ≤1.2G"目标。

1. 契约定义 `resultSizeBytes` 上限（初始建议 64MB，随对拍集实测标定）：worker 产出超限结果时截断为"摘要 + 溢出标记"，完整结果落共享卷文件、契约增加 `resultArtifactPath` 字段，backend 流式读取落库（复用制品流式读取路径）。
2. backend 对回传体做硬上限校验，超限拒绝并 fallback，不允许整包进堆。
3. P3 验收的内存测量必须包含"结果回传 + 落库"阶段，而非只测解析阶段。

### 6.4 可观测与告警接线

§0 的量化目标只有接上告警才成立。指标与阈值：

| 指标 | 来源 | 告警阈值 | 阶段 |
|---|---|---|---|
| fallback 触发率（按引擎、按 degradedReason 分维度） | backend 聚合 `AnalysisRun` | 1h 窗口 >5% | P2 |
| worker 队列深度 / 并发槽占用 | worker `/worker/v1/metrics` | 队列深度 >48（容量 64 的 75%）持续 10min | P2 |
| 看门狗 fallback 次数（WORKER_LOST） | backend | >0 即告警（每次都必须有人归因） | P2 |
| run 端到端时长 P95 | backend | 较 compat 基线退化 >15% | P2 起 |
| 回调失败率 / 伪造回调拒绝数 | backend（P4b） | 失败率 >1%；拒绝数 >0 | P4b |

聚合目的地：复用现有监控系统（若当前无 Prometheus 类设施，最低要求为 backend 定时任务聚合 + 阈值触发现有告警通道，不为此新引入监控基础设施）。

---

## 7. 风险清单与降级策略

| 风险 | 等级 | 缓解 |
|---|---|---|
| remote 引擎质量不及 compat（漏报/误报） | 高 | 对拍零差异是放量前置关卡；白名单逐条归因；`fallback-to-compat` 常开 |
| 契约漂移（三端手抄） | 高 | P1 golden 契约 + api.md + CI；后续跨端字段变更强制走契约流程 |
| worker 单点故障 | 中 | 降级链自动回落 compat 并显式标注；worker 崩溃 / run map 丢失由 §6.2 租约看门狗兜底（P2 前置） |
| 回调伪造 / SSRF（P4b） | 中 | per-run 随机 `callbackToken` + `callbackUrl` 双向 allowlist + 状态机幂等（§6.1.3） |
| remote run 挂死（无终态） | 中 | §6.2 租约看门狗；CANCELLING 尾部场景同机制覆盖 |
| 结果体积击穿 backend 内存目标 | 中 | §6.3 体积上限 + 超限落卷流式读取；P3 验收含回传阶段测量 |
| 共享卷路径耦合（worker 与 backend 必须同宿主机） | 中 | 当前规模接受；多实例/跨机需求出现时再引入对象存储（§9 Q4） |
| 回调重复/乱序（P4b） | 中 | `AnalysisRun` 状态机幂等判重；轮询兜底常开 |
| 调用图改造影响污点追踪 | 中 | 对拍（Neo4j 节点/边 diff）；单独变更单独回滚 |
| 默认值翻转后文档/模板漂移 | 低 | P2 任务 4/6 四处配置 + 两份文档清单化，验收逐项打勾 |
| 后端 limit 下调过早导致 OOM | 低 | 仅在 P3 验收（峰值堆 ≤1.2G）达标后执行，且先观察一周 |

**降级链（长期保留，不随任何阶段移除）**：

```
JAVA_DEEP:  worker(:18083) ──不可用/失败/超时/看门狗──▶ fallback-to-compat ──▶ SastRuleNeo4jEngine(JVM)
            全程 degradedReason + JAVA_DEEP_COMPAT_FALLBACK warning + AnalysisRun 记录
GO_DEEP:    worker(:18085) ──不可用───────────▶ fallback-to-detector ──▶ JVM 内 detector（现状不变）
```

---

## 8. 里程碑与工作量

| 里程碑 | 交付物 | 前置依赖 | 粗估 |
|---|---|---|---|
| M1（P1） | 契约目录（schema + api.md + fixtures）+ 三端契约测试 CI 常绿 | 无 | 2~3 人日 |
| M2（P2） | 能力对齐审计报告（A1~A3 结论）→ 对拍通过 → 看门狗 + 灰度白名单 + 四处配置翻转 + 文档同步 + 两组降级演练记录 | M1 | 5~8 人日 |
| M3（P3） | 调用图外置 + 制品流式 + 临时文件清理 + 上限回收 +（条件性）增量 DTO 化 + backend limit 2g | M2 稳定运行 | 5~10 人日 |
| M4（P4a） | 长轮询落地 | M1 | 1~2 人日 |
| M5（P4b，可选） | 回调（含 per-run token / allowlist / 取消路径重设计）+ SAST 阶段事件化 | M4 | 3~6 人日 |

合计约 **16~29 人日**（不含 M5 为 13~23 人日）。建议节奏：M1 → M2 连续做完（一个迭代内），M2 灰度观察至少一周再进 M3；M4a 可与 M3 并行。

---

## 9. 开放问题（评审时需要拍板）

1. **JAVA_DEEP remote 的调用图是否必须落 Neo4j**（P2-A2）：前端污点链/多路径展示（《多路径污点分析展示设计方案.md》）与 Dify 审计整改流是否直接查询 Neo4j 调用图？若仅展示 worker 结果内联的污点链，A2 工作量可大幅缩减。
2. **增量扫描对 JAVA_DEEP remote 的必要性**（P2-A1 / P3 任务 5）：当前 transient 全量分析，若对拍耗时退化 ≤15% 且制品规模可控，P3 的契约扩展降级为"暂不做"，结论记录于此。
3. **契约形态**：golden fixtures（本方案推荐）何时升级为共享 Maven 模块——触发条件建议定为"第三次跨端字段变更"。
4. **worker 多实例时间点**：单实例并发槽（2）+ 队列（64）支撑的扫描吞吐上限是多少？需要容量数据支撑，超出时共享卷改造（对象存储）立项，届时一并重评传输加密（§6.1.1）。
5. **CodeQL 的 docker.sock 安全收敛**：backend 挂宿主 docker.sock 是独立安全议题，建议单独立项，不混入本方案。
6. **结果体积上限初始值**：§6.3 的 64MB 是占位建议，需用对拍集实测最大结果体积后标定；若实测普遍远超该值，改为默认走 `resultArtifactPath` 文件通道。

---

## 附：本方案引用的关键代码位置

| 位置 | 作用 |
|---|---|
| `backend/.../analysis/StaticAnalysisEngine.java` / `StaticAnalysisEngineRegistry.java` | 引擎接缝（一切改动的边界） |
| `backend/.../analysis/JavaDeepStaticAnalysisEngine.java` | JAVA_DEEP remote/compat 双路径（L94-128 remote，L130-175 compat） |
| `backend/.../analysis/worker/GoDeepWorkerClient.java` L57-76 | `collectBlocking` sleep 轮询（P4 改造对象）；`JavaDeepWorkerClient` 同构 |
| `backend/.../audit/SastRuleNeo4jEngine.java` L44-58 | compat 引擎的 Spring 深耦合注入点（长期保留为降级路径，不拆依赖） |
| `backend/.../scan/ScanPipelineWorker.java` L515-529 | `PARSE_CALLGRAPH` 的引擎条件跳过（P3 改造对象） |
| `backend/.../analysis/AnalysisRequest.java` L38-41 | `@JsonIgnore transient` 的 server 上下文剥离（P4b 加 callback 字段时注意区分） |
| `backend/.../resources/application.properties` L109-117 | java-deep worker 配置组 |
| `go-analysis-worker/internal/server/server.go` / `internal/model/model.go` | Go worker 路由与手抄契约（P1 对拍对象） |
| `java-analysis-worker/.../dto/` / `analysis/JavaDeepAnalyzer.java` | Java worker 契约与分析器（P2 对拍对象） |
