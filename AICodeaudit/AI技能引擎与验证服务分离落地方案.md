# AI 技能引擎与验证服务分离落地方案

> 状态：**待评审 / 待实施**（2026-09-08 二修：经代码核查补入 E9~E11、V7~V8、token 预算与用量计量、停机终态化、record/replay 对拍主口径、密钥加密材料检查项）
> 编写日期：2026-09-08
> 范围：`AICodeaudit` 新增开发内容（backend `analysis/aimem/` AI 技能引擎、`agent/SecurityAgentVerifyWorkerClient`、`security-agent-verifier` 服务、部署编排）
> 关联文档：《扫描引擎与Server分离落地方案.md》（下称"前案"；零功能损失原则、对拍方法、§6 安全与可靠性基线、租约看门狗、契约目录机制均沿用，本文只写增量）、《内存优化方案.md》

---

## 0. 结论速览

本次新增开发带来两块与"引擎外置"主线直接相关的资产，处境截然相反：

- **AI_MEM（AI 技能引擎）：能力最新、耦合最深。** 整个 LLM 审计（Pi Agent 最多 16 轮工具循环 / 单次 LLM 调用超时 600s / CLI 子进程最长 1800s）在 `submit()` 调用栈内**同步跑完**，比前案 §1.3 的"提交后 sleep 轮询"更进一步——连轮询都没有，编排线程直接被审计全程占用。
- **security-agent-verifier：架构已外置、治理未跟上。** 独立进程 :18084 已进 compose，但客户端是逐候选串行同步调用 + 第三处 sleep 轮询，契约双端手写（backend 侧用 Map 拼装、无类型防护），端口直接映射宿主机，且 verifier 自身 run store 无界、`/status` 无鉴权。

四个阶段，每阶段独立交付、独立回滚；S1 是"不修外置也必须修"的正确性问题，S4 是最大重构、可裁剪：

| 阶段 | 内容 | 核心产出 | 粗估工作量 |
|---|---|---|---|
| **S1 AI_MEM 执行模型修正** | submit 同步化解除、结果缓存 TTL、run 级双预算（时间 + token）、取消传播（含状态同步）、停机终态化、内部降级显式化、用量计量、测试网 | AI_MEM 扫描不再全程独占编排线程，最坏挂钟与 token 开销均有硬上限，用量可归因 | 4~6 人日 |
| **S2 契约并入 worker-v1** | verifier DTO 入契约目录；AI_MEM 外置契约字段预留 | verifier 两端手抄 DTO 纳入 CI 对拍 | 2~3 人日（依赖前案 P1） |
| **S3 verifier 调用链批量异步化** | 逐候选串行 → 批量提交 + 长轮询；fallback 显式标注；verifier 侧终态 TTL 与 `/status` 鉴权；安装脚本纳管 | 100 候选验证的 backend 线程占用 ≈ 0，verifier 侧泄漏与暴露面同步收敛 | 4~6 人日（依赖前案 P4a） |
| **S4 AI_MEM 外置 ai-audit-worker** | 工具循环 + LLM 调用整体下沉独立进程，密钥按 run 下发 | AI 审计负载（CPU/内存/长连接/重试 sleep）完全移出 backend JVM | 8~13 人日（可分 4a/4b，4b 可裁剪） |

**量化目标**（指标口径沿用前案 §0 / §6.4）：

1. 单次 AI_MEM 扫描对 `AuditTaskProcessor` 工作线程的占用：S1 后收敛为有界 executor（默认并发 2、队列 16），S4 后趋零；
2. AI_MEM 单 run 最坏挂钟时间可控：现状 ≈ `maxTurns(16) × (单次超时 600s + 退避 ≤360s)` ≈ **4.3 小时且无 run 级上限**；S1 后由 `analysis.ai-mem.run-timeout-seconds`（默认 3600s）硬封顶；
3. verifier 验证从"逐候选串行、每次阻塞 ≤30s"改为"批量异步、backend 线程占用 ≈0"，worker fallback 100% 显式标注进台账；
4. worker 端口收敛：18084（及复查 18082/18083/18085）不映射宿主机，仅 compose 内网可达（前案 §6.1.1 的部署检查项落地）；
5. AI_MEM 外置前后对拍零差异——**主口径为 record/replay 确定性回放对拍**（同制品同 skillBundle，findings 逐条 diff），live LLM 仅抽样冒烟，沿用前案放量前置关卡；
6. LLM 用量全程可计量：每 run 落 prompt/completion tokens（provider 未返回则标 unknown）并按 run/project/provider 归因；`analysis.ai-mem.max-tokens-per-run` 超限终止并标注 `AI_MEM_TOKEN_BUDGET_EXCEEDED`。

**硬约束（沿用前案 §0）**：零功能损失。AI_MEM 外置不接受以砍 maxTurns / 砍 skill 文档 / 降超时换架构整洁；JVM 内执行路径作为 fallback 长期保留。

---

## 1. 现状盘点（仅本次新增内容）

### 1.1 新组件进程归属

| 组件 | 实现 | 运行位置 | 默认状态 |
|---|---|---|---|
| AI_MEM 引擎 | `analysis/aimem/AiMemStaticAnalysisEngine.java` | **backend JVM 内**（Temurin 8），三种执行模式：PI_AGENT（默认）/ ONE_SHOT / CLI 子进程 | 在用，随引擎码 `AI_MEM` 选择启用 |
| 技能 LLM 调用链 | `audit/ai/engine/SkillEngineInvoker.java` → OpenAI 兼容 / DashScope / Anthropic SSE client | backend JVM 内，`sendBlocking` 同步阻塞 | 在用 |
| security-agent-verifier | `security-agent-verifier/`（独立 Spring Boot，JDK 17） | **独立进程 :18084**，compose 已纳管，只读挂 `uploads_data` | 已外置，`security-agent.verifier.enabled=false` 默认关 |
| ~~reviewer sidecar~~ | Spring AI Alibaba 复核 | 已退役（2026-09-26 复核收编主平台进程内，见 security-agent-integration.md V2.3） | 不复存在 |

### 1.2 AI_MEM 执行模型实证（问题清单）

| # | 问题 | 证据 | 后果 |
|---|---|---|---|
| E1 | **`submit()` 同步执行全部审计**：LLM 流 / Pi Agent 循环 / CLI 子进程在 submit 调用栈内跑完才返回句柄 | `AiMemStaticAnalysisEngine.submit` L88-149 | 比 GO_DEEP/JAVA_DEEP 的 collectBlocking 更差：编排线程从提交到终态全程被占，前案 P4 的异步化对 AI_MEM 无从下手 |
| E2 | **最坏挂钟时间无 run 级上限**：单次 LLM 调用超时 600s（本次 `ai.audit.dify-timeout-seconds` 从 180 调到 600），限流退避 sleep ≤120s×3，Pi Agent ≤16 轮（上限 32），CLI 模式 1800s | `SkillEngineInvoker` L34/127-183，`AiMemEngineProperties` L28-35/64；注意重试仅覆盖"无任何产出"的失败（L245 要求 `!hasAnswer() && !hasToolCalls()`），超时不重试——预算公式需带此前置条件 | 单 run 理论最坏 ≈4.3h；线程、LLM 配额、用户等待全部无预算概念 |
| E3 | **结果缓存泄漏**：`completedResults` ConcurrentHashMap 无 TTL、无容量上限，仅 `cancel` 删除 | `AiMemStaticAnalysisEngine` L46/132/174 | 长期运行后内存缓慢累积（对照：go worker 有终态 TTL 清理） |
| E4 | **不可取消**：`capabilities.cancellation(false)`；`cancel()` 只清 map，进行中的 LLM SSE 流与 CLI 子进程不中断（`destroyForcibly` 仅在超时分支） | L80/173-175；`AiMemCliAuditor` L40-44 | 用户取消 ≠ 资源释放；LLM 费用继续燃烧 |
| E5 | **工具循环直接在 backend JVM 内读制品**：PiAgentTools 对制品做 read/grep/find（含 `ZipFile` 打开），沙箱为虚拟路径 `/skills` `/target`（无 bash、无写盘，现状正确但耦合在 JVM） | `PiAgentTools` L20-40 | AI 审计的 IO/CPU 与 backend 共堆；外置时的主要迁移面 |
| E6 | **CLI 参数模板按空白 split**：`rendered.trim().split("\\s+")`，路径含空格即断 | `AiMemCliAuditor` L73 | 正确性 bug，外置前必须先修 |
| E7 | **引擎内直接落库**：`findingPersistenceService.persist(request, result)` 在 submit 栈内 | L130 | JVM 内现状与 GO_DEEP 一致，但外置时这是必须剥离的 server 侧职责 |
| E8 | AI_MEM 强制全量（语义正确）：pipeline 把增量计划改 fullScan，跳过 PARSE_CALLGRAPH | `ScanPipelineWorker` L170-175/547 | 外置无增量语义损失，对拍口径简单 |
| E9 | **LLM 用量与成本零计量**：`AuditLlmResult` 无 usage/tokens 字段，三个 LLM client 只写请求参数 `max_tokens`、不解析响应 usage，`DifyStreamClient` 同样无 usage 处理；而 ONE_SHOT 单请求可内联 24 文件×2500 字符源码 + 24K playbook 摘录（80K+ 字符），Pi Agent ≤16 轮叠加 | `audit/ai/engine/AuditLlmResult.java` 字段清单；`AiMemSourceInventory.read`；`AiMemPlaybookResources` L10 | token/费用无上限、无归因；时间预算管不住"调用快但贵"的场景 |
| E10 | **停机即切断，run 无终态**：`@PreDestroy` 全部 `shutdownNow()` 裸切，AI_MEM 运行中的 run 不落任何终态（无停机标注），CLI 侧以 InterruptedException 异常收场 | `AuditTaskProcessor` L603-609、`ScanStageExecutorService` L220-227 | 发布/重启窗口内扫描悬死，台账与实际状态不符 |
| E11 | **引擎内部静默降级**：PI_AGENT 未 submit 且无 findings（如 maxTurns 用尽）即回落 ONE_SHOT 再调一次 LLM，无 degradedReason 标注；引擎内 `degraded` 变量声明后从未赋值（恒 null，字段闲置） | `AiMemLlmAuditor` L25-32；`AiMemStaticAnalysisEngine` L101 | 违反"不允许静默降级"原则；台账无法区分单跑/双跑 |

### 1.3 verifier 现状（已外置，治理欠缺）

| # | 问题 | 证据 | 后果 |
|---|---|---|---|
| V1 | **客户端第三处 sleep 轮询**：异步模式 500ms sleep 轮询、`async-max-wait-ms` 仅 30s；同步模式 read-timeout 30s | `SecurityAgentVerifyWorkerClient` L45-52/101-121 | 前案 §1.3 的轮询问题新增一员；30s 上限对 harness 验证过紧；且 async 等待超时抛 `IllegalStateException`（L121）而非 `RestClientException`，不经 fallback-to-static 而进 planner 记 VERIFY_ERROR——降级标注需覆盖这条路径 |
| V2 | **逐候选串行验证**：Planner for 循环内逐条 `verifyWithWorker`，N 候选 = N 次串行 RT，全部在调用线程 | `SecurityAgentVerificationPlanner` L60-95/119-125 | 候选多时验证阶段挂钟 = N×RT，线程全程占用 |
| V3 | **端口映射宿主机**：`"18084:18084"`（reviewer `"18082:18082"` 同） | `docker-compose.yml` L92/125 | 违反前案 §6.1.1"worker 端口仅内网"原则 |
| V4 | **契约双端手写、backend 侧零类型防护**：verifier `model/` 有四个 DTO 类；backend 侧根本没有对应类——`SecurityAgentVerifyWorkerClient` 用 `LinkedHashMap` 手拼请求、按字符串字段名手工解 JSON，未入契约目录 | `SecurityAgentVerifyWorkerClient` L133-179（request()/candidate()/parseResult()） | 比"两份同名类"更糟：字段名拼错在 backend 侧无编译期检查，运行时才炸；前案 P1 的漂移问题即时复现 |
| V5 | **fallback 静默**：`fallback-to-static` 下 worker 异常返回 null 即回落本地静态验证，无 degradedReason 式标注 | `SecurityAgentVerifyWorkerClient` L79-85 | 台账无法区分"worker 验证过"与"worker 挂了退化的"，违反前案"不允许静默降级" |
| V6 | token 默认空串（`SECURITY_AGENT_VERIFIER_ADMIN_TOKEN:`） | `docker-compose.yml` L105 | 启用即裸奔，对齐前案 P2 的强制非空 |
| V7 | **verifier 侧同构问题**：`VerificationRunStore` 的 completedResults/statuses/futures/cancellationFlags 四个 map 无 TTL、无上限（COMPLETED 后仅清 workspace 目录）；`/status` 端点不鉴权即可探测能力清单（`WorkerAuthInterceptor` 只拦 worker API） | `VerificationRunStore` L26-28/169-185；`VerificationController` L33-44 | 与 E3 同构的内存泄漏 + 能力暴露面；只修 backend 半边会漏 |
| V8 | **安装脚本未纳管 verifier**：one-click-start.sh / install.sh / 一键启动.sh 中无 verifier/18084 构建 or 健康检查；compose `depends_on` 仅为 `service_started` 非 healthy | 脚本 grep 零命中；`docker-compose.yml` backend depends_on | 一键部署环境 verifier 静默缺席，启用前必须补部署联动 |

### 1.4 部署基线变化（本次合并引入）

1. standalone compose backend `JAVA_OPTS` **Xmx 1g → 768m**——AI 负载进 JVM 的同时堆反而下调，S1 之前并发 AI_MEM 扫描的 OOM 风险上行；
2. **backend 运行时为 Temurin 8**（`entrypoint.sh` 新增 JDK8 分支剔除 `G1PeriodicGCInterval`）——LLM SSE 长连接、TLS 栈都在 JDK8 上跑；verifier 已是 JDK 17，S4 外置同时完成运行时解耦；
3. verifier/reviewer/vuln-ops 均补了 `JAVA_TOOL_OPTIONS` 内存封顶，worker 侧资源治理意识已到位，backend 反而成为唯一没有 AI 负载隔离的进程。

---

## 2. 目标与非目标

**目标**：

- **G1** AI_MEM 扫描不再全程独占编排线程，单 run 挂钟有硬上限，取消语义真实生效（S1）；
- **G2** verifier 契约入 worker-v1 目录，验证调用批量异步化，fallback 全量显式标注（S2/S3）；
- **G3** AI_MEM 具备完整外置通道：工具循环、LLM 长连接、重试退避、CLI 子进程全部移出 backend JVM（S4）；
- **G4** 一切降级显式标注，一切配置可秒级回滚，外置前后对拍零差异（全程）。

**非目标（明确不做）**：

1. **不改 LLM 供应商协议族**：`SkillEngineInvoker` 的 OpenAI 兼容 / DashScope / Anthropic 编解码、限流退避策略原样搬迁或原样保留，不做重写；
2. **reviewer sidecar 已退役**（2026-09-26）：复核收编主平台进程内（InProcessSecurityAgentReviewer，复用技能引擎 LLM 客户端），:18082 不复存在；
3. **不为 AI_MEM 引入 MQ**：异步化沿用前案"worker 契约 + DB 状态 + 轮询兜底"；
4. **不改前端与对外 API**：`StaticAnalysisEngine` 接缝之下对 Controller 透明（`AiMemScanStrategyService` 的策略展示字段保持不变）；
5. **不合并 verifier 与 ai-audit-worker**：一个做确定性模板验证（无 LLM）、一个做 LLM 审计，资源画像与密钥边界完全不同；合并议题仅作开放问题记录（§9 Q3）；
6. **不顺带升级 backend JDK**：JDK 8 → 17/21 是独立事项（§9 Q4），本方案只保证 AI 负载迁出后该升级不再被 AI 模块阻塞。

---

## 3. 目标架构与设计原则

```mermaid
flowchart LR
    subgraph server["backend（编排层，Temurin 8）"]
        PIPE[ScanPipelineWorker<br/>AI_AUDIT 阶段] --> ENG[AiMemStaticAnalysisEngine<br/>S1: 有界 executor / S4: HTTP client]
        PLAN[SecurityAgentVerificationPlanner] --> VC[SecurityAgentVerifyWorkerClient<br/>S3: 批量 + 长轮询]
        PERSIST[落库收口：AnalysisRun / Vulnerability /<br/>VerifyJob 台账]
    end
    subgraph workers["引擎层（无状态、无DB）"]
        AW[ai-audit-worker（S4，JDK 17）<br/>PiAgentLoop / Tools / SSE clients / CLI]
        VW[security-agent-verifier :18084]
    end
    ENG -.HTTP worker-v1.- AW
    VC -.HTTP /worker/v1/security-agent/*（S2 入契约）.- VW
    SK[(MySQL SkillEngineConfig<br/>+ ai-audit-engine 文档)] -.llmProfile + skillBundle 按 run 下发.-> AW
    AW -.直连 LLM Provider（密钥仅内存、禁日志）.- LLM[(GLM / OpenAI 兼容 / DashScope / Anthropic)]
```

**设计原则**（前案六条全部沿用，新增两条）：

7. **密钥单点存储、按 run 下发、随 run 消亡**：LLM apiKey 唯一持久化点是 server MySQL（加密列）；worker 仅在 run 生命周期内持有于内存，不落盘、不进日志、终态即弃（§6.1）。
8. **AI 负载的资源画像独立标定**：LLM 长连接（600s 级）、退避 sleep、工具循环 IO 与 SAST 解析是完全不同的负载，不与其他引擎共用并发槽与超时参数。

---

## 4. 分阶段实施

### S1 AI_MEM 执行模型修正（前置；无论 S4 做不做，本阶段都必须做）

**问题**：E1~E4、E6、E9~E11 全是正确性/资源治理问题，且阻塞前案 P4 与本文 S4——异步化与外置都要求"submit 即返回"。

**任务清单**：

1. **submit 同步化解除**：引擎内引入有界 executor（核心/上限 = `analysis.ai-mem.concurrency` 默认 2，队列 16，满则 submit 快速失败并产生 warning，不排队挤占）；`submit()` 提交任务后立即返回 QUEUED 句柄，审计在 executor 线程执行，`query/collect` 从状态 map 读取。编排层（`ScanPipelineWorker`）现有 submit→query→collect 流程不变。
2. **结果缓存 TTL**：`completedResults` 加终态 TTL（默认 30min，对齐 go worker 终态清理模式）与容量上限；命中 TTL 清理时结果已从 `AiMemFindingPersistenceService` 落库，collect 不到时从 `AnalysisRun` 事实源重建状态而非报错。
3. **run 级双预算（时间 + token）**：时间闸——新增 `analysis.ai-mem.run-timeout-seconds`（默认 3600）；executor 任务起算，预算耗尽 → 中断执行线程 + CLI 子进程 `destroyForcibly` + LLM 流关闭，run 落 FAILED（`degradedReason=AI_MEM_RUN_TIMEOUT`）。E2 的乘积公式从此有顶。token 闸（E9，时间闸管不住"调用快但贵"）——三个 LLM client 与 `DifyStreamClient` 补解析响应 usage（provider 未返回则标 unknown），run 级累计 prompt/completion tokens 落 `AnalysisRun`；新增 `analysis.ai-mem.max-tokens-per-run`（默认 2,000,000，可配），超限中断并标注 `AI_MEM_TOKEN_BUDGET_EXCEEDED`。
4. **取消传播**：`cancel()` 从"清 map"改为中断执行句柄（`Future.cancel(true)`）→ LLM `sendBlocking` 响应中断关闭连接、CLI 子进程强杀；`capabilities.cancellation` 翻为 true 并补契约/回归。**同步终态到事实源**——现状 cancel 只清内存 map，`AnalysisRunService` 的 run 状态不同步（L91/133/140 双写、cancel 只动一半），取消后必须落 CANCELLED 终态进台账。
5. **CLI 参数模板修复**（E6）：`cli.arg-template` 从单字符串 split 改为 JSON 数组配置（`cli.args: ["--project","{project}",...]`），占位符逐个替换，彻底消除空格断词；旧字符串格式保留一个版本的兼容解析 + 启动告警。
6. **看门狗接入**：AI_MEM run 纳入前案 §6.2 租约看门狗（executor 内执行不等同于免死——executor 线程 hang 住同样由 `leaseTimeoutAt` 兜底）。
7. **内部降级显式化**（E11）：PI_AGENT 未 submit 且无 findings 时回落 ONE_SHOT 再调一次 LLM 的路径（`AiMemLlmAuditor` L25-32）必须置 `degradedReason=AI_MEM_AGENT_TO_ONESHOT`（引擎内已有 `degraded` 字段但从未赋值，接上即可），结果与 `AnalysisRun` 双侧可见——消除引擎内部的静默降级。
8. **停机终态化**（E10）：现状 `@PreDestroy` 全部 `shutdownNow()` 裸切，AI_MEM 运行中的 run 无终态。executor 增加 drain 窗口（`analysis.ai-mem.shutdown-drain-seconds`，默认 30s）：窗口内等待在跑 run，超窗中断并落 FAILED（`degradedReason=AI_MEM_SHUTDOWN_INTERRUPTED`）；本方案不新增任何裸 `shutdownNow()` 路径。
9. **测试网前置**：`AiMemStaticAnalysisEngine` / `AiMemCliAuditor` 目前零测试——重构前先补首版测试（沿用 `PiAgentLoopTest` 的接口 fake 模式）；同时引入 HTTP 层 LLM stub（fake SSE server）与 record/replay 设施雏形（录制每轮 request/response 脱敏落盘、按序回放），作为 S1 回归与 S4-6 对拍的共同基建。
10. **内存基线复测**：standalone compose backend Xmx 已降到 768m，S1 验收前按《内存优化方案.md》方法实测 2 并发 AI_MEM 的堆水位，不达标则回摆 Xmx 或先落地 S4-4a。

**验收标准**：2 并发 AI_MEM 扫描时第 3 个任务显式排队/失败而非挤占；扫描中取消，LLM 连接与 CLI 子进程 30s 内终止、run 落 CANCELLED 且 `AnalysisRun` 同步终态；连续 50 次扫描后 `completedResults` 归零；run 超时间预算自动 FAILED 且标注；token 预算超限 run 终止并标注 `AI_MEM_TOKEN_BUDGET_EXCEEDED`，provider 返回 usage 时 tokens 落库率 100%；停机 drain 窗口内未完成的 run 全部落 `AI_MEM_SHUTDOWN_INTERRUPTED` 终态（无悬死 RUNNING）；PI_AGENT→ONE_SHOT 回落在结果与台账可见标注；`AiMemStaticAnalysisEngine`/`AiMemCliAuditor` 首版测试落地；PiAgentLoopTest 等既有测试全绿。

**风险与回滚**：executor 化改变了 submit 的时序语义（同步抛错 → 异步失败），风险点是调用方依赖 submit 同步异常做参数校验——保留 `validateRequest` 同步校验不变，仅执行体异步。回滚 = 配置 `analysis.ai-mem.async-executor.enabled=false` 回到同步 submit（保留一个版本）。

---

### S2 契约并入 worker-v1（依赖前案 P1 契约目录已存在）

**任务清单**：

1. verifier DTO 入契：`contracts/worker-v1/` 下新增 `security-agent/` 子目录——`verify-request.schema.json`、`verify-result.schema.json`、`verification-handle.schema.json`、`verification-run-status.schema.json` + fixtures（VERIFIED / DISPROVED / INCONCLUSIVE 三态各一份，含 facts/path/limitations 完整集）；`api.md` 补 `/worker/v1/security-agent/verify` 与 `/runs` 两组端点（含 V1 参数）。
2. **backend 侧 DTO 物化 + 两端对拍测试**：现状 backend 无 DTO 类（V4——`LinkedHashMap` 手拼/字符串手解），先在 backend `agent/` 物化 `VerifyRequest/VerifyResult/VerificationHandle/VerificationRunStatus` 四类替换 Map 拼装，再与 fixtures 序列化对拍；verifier `model/` 包 round-trip 对拍。物化本身即是防漂移收益：字段名拼错恢复编译期检查。
3. **AI_MEM 外置契约预留（只定 schema 不实现）**：`AnalysisRequest` 扩展可选字段 `skillBundleRef`（skill/playbook 文档包引用）、`llmProfileRef`（引用而非内联，密钥下发走独立字段见 S4）；schema 中标注 `experimental`，S4 实现时转正。先定契约是为了 S1 的 executor 化与 S4 之间不再改两次 DTO。**fixtures 脱敏硬规则**：llmProfile 相关字段的样例值一律使用占位形态（如 `sk-REDACTED`），契约测试加静态断言扫描 fixtures——不得出现任何密钥形态的值，防止契约样例本身成为泄密面。
4. 契约版本：verifier API 标记 `contractVersion=security-agent-verify-1`；AI_MEM 复用 `worker-v1` 主版本。

**验收标准**：人为在 verifier 侧改一个字段名，backend 对拍测试变红（双向互锁）；`api.md` 与实际路由逐条核对通过。

**风险与回滚**：纯测试资产，无运行时影响。

---

### S3 verifier 调用链批量异步化

**目标**：消除 V1/V2/V5——验证阶段的线程占用与串行 RT，fallback 全程可见。

**任务清单**：

1. **批量验证契约**：verifier 新增 `POST /worker/v1/security-agent/verify-batch`（一次提交 `candidates[]`，verifier 侧并发度受现有 `async-core/max-pool-size` 1/2 与队列 32 控制，结果按 candidate fingerprint 逐条返回）；走 S2 契约流程。
2. **Planner 改造**：逐候选 for 循环 → 整批提交 + 单次等待；等待方式复用前案 P4a 的 `waitSeconds` 长轮询（若前案 P4a 未落地，先用 1.5s 轮询 + `async-max-wait-ms` 从 30s 提升到可配、默认 600s）。保留逐候选模式的配置开关用于回滚。
3. **fallback 显式标注**：`SecurityAgentVerifyResult` 增加 `degraded` / `degradedReason` 字段；worker 不可达/失败回落本地静态验证时置 `VERIFIER_WORKER_FALLBACK`，`SecurityAgentVerificationLedgerService` 台账落该字段，审计日志可见。`fallback-to-static=false` 时的快速失败语义不变。台账需同时能区分两类事件（现状 job 行无来源/降级字段）：worker 挂导致的 fallback，与 V1 中 async 等待超时抛 `IllegalStateException` 直接进 VERIFY_ERROR 的路径。
4. **token 强制非空 + 双侧启动校验**：`SECURITY_AGENT_VERIFIER_ADMIN_TOKEN` 默认空 → enabled=true 时必填；401 响应 fail-fast 报错而非 fallback（401 是配置错误，对齐前案 §6.1.2）。
5. **端口收敛**：`docker-compose.yml` verifier `ports: 18084:18084` → `expose: 18084`；同 PR 复查 reviewer 18082、go/java worker 18085/18083 的宿主映射（前案 §6.1.1 部署检查项一次性闭环）。
6. **verifier 侧同构治理**（V7）：`VerificationRunStore` 四个无界 map 增加终态 TTL + 容量上限（对齐 S1-2 与 go worker 的清理模式）；`/status` 端点纳入 `X-Worker-Token` 鉴权（`WorkerAuthInterceptor` 覆盖范围复查）。
7. **安装脚本纳管**（V8）：verifier 构建与健康检查进 one-click-start.sh / install.sh / 一键启动.sh；compose `depends_on` 从 `service_started` 升级为 healthcheck（对齐前案 worker 纳管模式）。

**验收标准**：构造 100 候选验证，backend 侧验证阶段线程占用 <1 线程 × 5s（批量等待除外），总挂钟较串行模式下降 ≥50%；停 verifier 容器后台账 100% 出现 `VERIFIER_WORKER_FALLBACK`；契约测试常绿；verifier 连续 100 次验证后 run store 常驻条目归零（终态 TTL 生效）；`/status` 无 token 访问返回 401。

**风险与回滚**：批量接口改变失败粒度（单候选失败 vs 整批失败）——契约要求 verifier 逐候选隔离失败（单候选异常不拖垮整批，该候选置 INCONCLUSIVE + reasonCode）。回滚 = Planner 配置开关回逐候选模式。

---

### S4 AI_MEM 外置 ai-audit-worker（最大重构，分 4a/4b，4b 可裁剪）

**关键架构决策：LLM 调用放哪一侧？**

| 选项 | 内容 | 结论 |
|---|---|---|
| **A. worker 直连 Provider（推荐）** | server 提交 run 时把解析后的 `llmProfile`（endpoint/model/**apiKey**/temperature/超时/退避参数）内联下发（rulePack 同款机制）；worker 内存使用、不落盘、禁日志、终态即弃 | 长连接、600s 超时、退避 sleep 全部移出 backend——外置的全部意义所在。**S4 采用**，安全控制见 §6.1 |
| B. server 做 LLM 代理 | worker 跑工具循环，每轮 LLM 回调 server 内部端点转发 | SSE 长连接与重试 sleep 回到 backend，外置失去意义；**否决** |

**4a. CLI 接缝先行（低成本，2~3 人日）**

`cli.enabled=true` 时 AI_MEM 本就是外部进程——4a 把这个 ProcessBuilder 接缝升级为 HTTP worker 薄壳：

1. 新建 `ai-audit-worker`（Java 17，复用 java-analysis-worker 的骨架/并发槽/终态 TTL/取消信号），V1 职责 = 承载 CLI 执行（`AiMemCliAuditor` 的 ProcessBuilder 逻辑平移）+ playbook 挂载；
2. backend `AiMemStaticAnalysisEngine` 增加 `submitRemote`（对齐 `JavaDeepStaticAnalysisEngine.submitRemote` 模式），配置 `analysis.ai-mem.worker.enabled=false` 起步；
3. 制品仍走共享卷路径；playbook 由 `AiMemDocumentStore.materializePlaybook` 产物经共享卷/内联下发。

**4b. 工具循环整体下沉（5~10 人日，可裁剪）**

1. `PiAgentLoop` / `PiAgentTools` / `PiSkillCatalog` / `AiMemSourceInventory` / `AiMemFindingParser` / SSE clients（`AbstractSseLlmClient` 族）整体迁移 ai-audit-worker；backend 仅保留 `AiMemStaticAnalysisEngine`（remote/compat 双路径）与落库服务；
2. **skillBundle 按 run 推送**：`AiMemDocumentStore` 白名单文档集（classpath + `config/ai-audit-engine/` 覆盖）打包为 versioned bundle（`skillBundleVersion` 进 `AnalysisResult.analyzerVersion` 口径，保证 finding 可重现），随 run 内联下发；
3. **llmProfile 下发**：`SharedModelConfigResolver.resolve` 结果（含解密后 apiKey）序列化为 run 级字段；worker 侧接收后立即脱敏处理（日志、异常 message、线程 dump 均不得含 apiKey——worker 启动自检 + code review 检查项，§6.1）；
4. **落库收口**：`AiMemFindingPersistenceService.persist` 保留在 server，worker 只回传 `AnalysisResult`（E7 剥离）；
5. **降级链**：remote 不可用/失败/超时/看门狗 → `fallback-to-injvm`（S1 之后的 executor 化 JVM 路径），`degradedReason` + warning 全程标注；
6. **灰度与对拍（主口径 = record/replay）**：对齐前案 P2——`analysis.ai-mem.worker.project-whitelist` 灰度。对拍分两层：
   - **record/replay 确定性对拍（主口径，放量关卡，可自动化）**：用 S1-9 设施录制真实 LLM 交互序列（每轮 request/response 脱敏落盘），同一录制分别在 JVM 路径与 worker 路径回放 → 对拍集（≥3 个制品 × PI_AGENT/ONE_SHOT 两模式）findings 逐字段 diff 零差异。这一层证明的是"迁移未改变引擎行为"，与 LLM 非确定性无关；
   - **live LLM 冒烟（次口径，抽样人工）**：同 bundle 同模型同温度，ruleCode/文件/行必须一致，confidence 允许 ±0.1 漂移白名单——仅作 sanity 抽样，不作为放量关卡（16 轮工具循环中任一轮分叉即后续全变，白名单救不了多轮场景）；
   - 降级演练（停 worker + kill -9 两组）。
7. **停机与网络出口**：worker 收 SIGTERM/`@PreDestroy` 时 drain 在跑 run（语义对齐 S1-8），超窗 run 落终态并标注；LLM 客户端为裸 `HttpURLConnection`、无代理支持——worker 容器 egress 仅放行 provider endpoint 白名单，出口受限/离线发行版场景必须快速失败并标注 `AI_MEM_WORKER_PROVIDER_UNREACHABLE`，不得挂死重试。

**验收标准**：4a——CLI 模式全程不经 backend ProcessBuilder；4b——AI_MEM 扫描期间 backend 无 LLM 连接、无工具 IO、线程占用趋零（配合前案 P4b 回调）；record/replay 对拍零差异、live 冒烟抽样通过；remote 占比 ≥95%；backend Xmx 768m 下 2 并发 AI_MEM 无内存水位告警。

**风险与回滚**：回滚 = `analysis.ai-mem.worker.enabled=false`，秒级。对拍口径的最大风险"LLM 非确定性导致 live 对拍不可重复"已通过 record/replay 主口径与模型非确定性解耦——live 冒烟口径评审不通过只影响冒烟频度，不阻塞放量；record/replay 对拍失败则视为迁移缺陷，必须修复后放量。

---

## 5. 配置与部署变更汇总

| 变更项 | 文件 | 旧值 → 新值 | 阶段 |
|---|---|---|---|
| AI_MEM 有界 executor | backend 配置 | 新增 `analysis.ai-mem.async-executor.enabled=true`、`analysis.ai-mem.concurrency=2` | S1 |
| run 级总预算 | backend 配置 | 新增 `analysis.ai-mem.run-timeout-seconds=3600` | S1 |
| run 级 token 预算 | backend 配置 | 新增 `analysis.ai-mem.max-tokens-per-run=2000000`（可配） | S1 |
| 停机 drain 窗口 | backend 配置 | 新增 `analysis.ai-mem.shutdown-drain-seconds=30` | S1 |
| CLI 参数数组化 | backend 配置 | `cli.arg-template`（字符串）→ `cli.args`（JSON 数组，旧格式兼容一版） | S1 |
| verifier 批量契约 | verifier + backend | 新增 `verify-batch` 端点（契约 S2 先行） | S3 |
| verifier 等待预算 | backend 配置 | `security-agent.verifier.async-max-wait-ms` 30000 → 600000（可配） | S3 |
| verifier 终态清理 | verifier 配置 | 新增终态 TTL 与容量上限（对齐 S1-2 清理模式） | S3 |
| verifier token 强制 | compose / `.env.example` | 默认空 → enabled 时必填非空，双侧校验 | S3 |
| 端口收敛 | `docker-compose.yml` | verifier 18084（复查 18082/18083/18085）`ports` → `expose` | S3 |
| ai-audit-worker 服务 | compose / one-click-start / install.sh | 新增服务（4a 可选、4b 必启），健康检查纳管 | S4 |
| AI_MEM worker 开关 | backend 配置组 | 新增 `analysis.ai-mem.worker.enabled=false`、token、project-whitelist | S4 |

**Feature flag 总览**：`analysis.ai-mem.async-executor.enabled`、`analysis.ai-mem.worker.enabled`、`analysis.ai-mem.worker.project-whitelist`、`security-agent.verifier.async-enabled`、`security-agent.verifier.fallback-to-static`——全部秒级回滚，无数据迁移。

---

## 6. 安全与可靠性设计（增量；前案 §6 全量沿用）

### 6.1 安全

1. **LLM apiKey 边界**（S4 选项 A 的安全闭环）：唯一持久化点 = server MySQL 加密列；下发仅限 run 提交载荷，worker 内存持有、终态即弃；worker 日志/异常 message/指标标签出现 apiKey 即视为事故（启动自检对日志框架做 key 模式过滤，code review 检查项写入 worker README）。若评审不接受密钥出域，S4 整体降级为只做 4a（CLI 模式不含密钥）。
2. **prompt 含源码**：worker 日志不得打印 prompt/messages/tool output 全文（对照前案 §6.1.4 rulePack 条款），调试开关默认关。
3. **CLI 命令注入**：现有"单可执行文件、禁止 shell 元字符"校验保留（`AiMemCliAuditor.buildCommand` L62-64），S1 参数数组化后校验逻辑不变。
4. **工具沙箱**：`PiAgentTools` 的 `/skills` `/target` 虚拟路径白名单、无 bash 无写盘的约束在外置后**不变**；worker 容器只读挂 `uploads_data`（verifier 已是范本）。
5. **端口内网**：S3-5 一次性闭环所有 worker 宿主端口映射。
6. **verify 结果完整性**：verifier token 强制非空（S3-4）；批量接口同样走 `X-Worker-Token`。
7. **密钥加密材料独立于 JWT secret**：`SecurityAgentSecretCipher` 未显式配置 `security-agent.config.encryption-key` 时回落 JWT secret（L41-45）——轮换 JWT_SECRET 将导致 MySQL 中已存 apiKey 全部解密失败。部署检查项：生产必须显式配置独立 encryption-key（`.env.example` 补生成指引），触发回落时启动告警；该项随 S3/S4 部署联动一并核查。

### 6.2 可靠性

1. **看门狗覆盖扩大**：前案 §6.2 租约看门狗覆盖 JAVA_DEEP/GO_DEEP，本方案把 AI_MEM（S1-6）与 verifier 异步 run（S3）一并纳入，语义不变。
2. **LLM 故障分类**：`AuditTaskProcessor.isNonRetryableModelFailure`（本次新增，invalid_api_key/配额耗尽/模型不存在等快速失败不重试）是正确的方向，S1  executor 化后保持该分类器位于重试决策点，不回归。
3. **LLM 非确定性与对拍**：S4-6 以 record/replay 确定性回放为主口径（把"迁移等价性"与"模型非确定性"解耦），live 冒烟口径（温度固定、confidence 漂移白名单）评审时拍板（§9 Q5）。
4. **停机语义**：S1-8 为 JVM executor 定义 drain 窗口 + 超窗终态化（`AI_MEM_SHUTDOWN_INTERRUPTED`）；S4-7 worker 同语义；verifier 异步 run（S3）复用。现有 `shutdownNow()` 裸切（`AuditTaskProcessor` L603-609、`ScanStageExecutorService` L220-227）不再新增。

### 6.3 可观测（增量指标，接入前案 §6.4 同一告警通道）

| 指标 | 阈值 | 阶段 |
|---|---|---|
| AI_MEM executor 队列深度 / 拒绝数 | 深度 >12 持续 10min；拒绝 >0 告警 | S1 |
| AI_MEM run 挂钟 P95 / 预算耗尽（AI_MEM_RUN_TIMEOUT）次数 | 预算耗尽 >0 即告警归因 | S1 |
| LLM 调用失败率（按 provider/errorCode 分维度） | 1h 窗口 >10% | S1 |
| AI_MEM run token 用量（promptTokens/completionTokens，按 run/project/provider 归因） | 单 run 超预算 80% 预警、100% 终止并告警 | S1 |
| 停机中断 run（AI_MEM_SHUTDOWN_INTERRUPTED）次数 | >0 即归因 | S1 |
| 内部降级（AI_MEM_AGENT_TO_ONESHOT）率 | 周环比突增告警 | S1 |
| verifier fallback（VERIFIER_WORKER_FALLBACK）率 | >5% 告警 | S3 |
| ai-audit-worker remote 占比 / fallback 率 | ≥95% / <5%（对齐前案） | S4 |

---

## 7. 风险清单与降级策略

| 风险 | 等级 | 缓解 |
|---|---|---|
| S1 executor 化改变 submit 时序语义，调用方隐式依赖同步异常 | 中 | 同步校验保留在 submit；全量回归 + 契约测试；配置开关回滚 |
| LLM 密钥下发出域（S4 选项 A）不被安全评审接受 | 高 | §6.1.1 控制集先行评审；不通过则 S4 裁剪为 4a only |
| LLM 非确定性导致 live 对拍不可重复 | 中 | record/replay 主口径把"迁移等价性"与"模型非确定性"解耦；live 仅抽样冒烟 |
| LLM 费用失控（现状零计量零预算，E9） | 中 | S1-3 token 预算 + usage 计量 + 告警 |
| 停机窗口 run 悬死、台账失真（E10） | 低 | S1-8 停机终态化（drain + INTERRUPTED 标注）；S4-7 worker 同语义 |
| verifier 侧 run store 无界 + `/status` 无鉴权（V7） | 中 | S3-6 终态 TTL + 鉴权收敛 |
| 密钥加密材料回落 JWT secret，密钥轮换即全量解密失败 | 中 | §6.1-7 独立 encryption-key 部署检查项 |
| verifier 批量接口失败粒度变粗 | 中 | 契约强制逐候选隔离失败；单候选异常 → INCONCLUSIVE + reasonCode |
| backend Xmx 768m + S1 前并发 AI_MEM 的 OOM | 中 | S1-10 水位实测前置；不达标回摆 Xmx 或先落 4a |
| JDK8 上 SSE 长连接/TLS 隐性故障 | 低 | S4 后 LLM 流量离开 JDK8 进程；残余 Dify 链路单列观察 |
| skillBundle 版本与历史 finding 可重现性 | 低 | bundleVersion 入 `AnalysisResult.analyzerVersion` 口径 |

**降级链（在前案基础上扩展，长期保留）**：

```
AI_MEM(S4 后):  ai-audit-worker ──不可用/失败/超时/看门狗──▶ fallback-to-injvm ──▶ executor 化 JVM 路径
                全程 degradedReason + warning + AnalysisRun 记录
VERIFY(S3 后):  verifier(:18084) ──不可达/失败──▶ fallback-to-static ──▶ 本地静态验证
                VERIFIER_WORKER_FALLBACK 台账显式标注（不再静默）
```

---

## 8. 里程碑与工作量

| 里程碑 | 交付物 | 前置依赖 | 粗估 |
|---|---|---|---|
| N1（S1） | AI_MEM executor 化 + TTL + 时间/token 双预算与用量计量 + 取消传播（含状态同步）+ CLI 修复 + 内部降级显式化 + 停机终态化 + 测试网 + 水位实测报告 | 无 | 4~6 人日 |
| N2（S2） | verifier 契约入目录 + 两端对拍 + AI_MEM 预留字段 schema | 前案 M1（P1） | 2~3 人日 |
| N3（S3） | verify-batch + Planner 批量 + fallback 标注 + 端口收敛 + verifier 侧 TTL/鉴权 + 安装脚本纳管 | N2；等待方式最优解依赖前案 M4 | 4~6 人日 |
| N4a（S4-4a） | ai-audit-worker 薄壳 + CLI 承载 + submitRemote | N1、N2 | 2~3 人日 |
| N4b（S4-4b，可裁剪） | 工具循环/LLM 下沉 + skillBundle/llmProfile 下发 + 对拍放量 | N4a；前案 P4a | 5~10 人日 |

合计约 **18~28 人日**（不含 N4b 为 12~18 人日）。建议节奏：N1 立即做（正确性问题不等人）；N2 与前案 M1 同迭代；N3 在 N2 后跟上；N4a 可与 N3 并行；N4b 待 S4 安全评审（密钥下发）与对拍口径评审双通过后再排期。

---

## 9. 开放问题（评审时需要拍板）

1. **LLM apiKey 下发是否接受**（S4 选项 A）：不接受则 S4 = 4a only，AI_MEM 的 LLM 路径永久留 JVM（此时 S1 的 executor 化与资源隔离就是最终形态，Xmx 需重新标定）。
2. **AI_MEM 取消语义的真实需求**：capabilities.cancellation 翻 true 后，前端/任务中心是否暴露取消入口？（S1-4 先把能力做对，入口可后补。）
3. **verifier 与 ai-audit-worker 是否合并**：本文否决（密钥边界与资源画像不同）；若运维侧强烈要求减少服务数，评审时复议。
4. **backend JDK 8 → 17/21 升级**：S4 后 AI 负载不再阻塞该升级，建议单独立项（现 entrypoint 的 JDK8 分支可随之退役）。
5. **LLM 对拍口径**：record/replay 已定为主口径；待拍板的是 live 冒烟参数（温度固定 0？confidence ±0.1 漂移白名单保留否？冒烟频度：每发布一次 vs 每周）。
6. **verifier V1 动态模板（本地 Harness）启用时点**：`harness-allowed-executables=java,javac` 已预留；启用后 verifier 负载画像变化，资源 limit（768m/1cpu）需重估，与本方案 S3 无冲突但需排期对齐。
7. **密钥加密材料显式化时点**（§6.1-7）：独立 `security-agent.config.encryption-key` 随 S1 一并落地（涉及已有部署 apiKey 的重加密迁移），还是作为独立部署整改项先行？

---

## 附：本方案引用的关键代码位置

| 位置 | 作用 |
|---|---|
| `backend/.../analysis/aimem/AiMemStaticAnalysisEngine.java` L88-149 | AI_MEM 同步 submit（S1 改造对象）；L46/132/174 结果缓存 TTL 与取消传播点 |
| `backend/.../analysis/aimem/AiMemCliAuditor.java` L62-80 | CLI 子进程接缝（S1-5 参数数组化；S4-4a 平移对象） |
| `backend/.../analysis/aimem/AiMemLlmAuditor.java` / `PiAgentLoop.java` / `PiAgentTools.java` | LLM 工具循环（S4-4b 下沉对象） |
| `backend/.../audit/ai/engine/SkillEngineInvoker.java` L127-183/215-261 | LLM sendBlocking + 退避重试（S4 选项 A 随 worker 下沉；选项 B 的否决依据） |
| `backend/.../audit/AuditTaskProcessor.java`（isNonRetryableModelFailure） | 模型故障快速失败分类器（S1 后保持不重试语义） |
| `backend/.../scan/ScanPipelineWorker.java` L170-175/528-548 | AI_AUDIT 阶段路由与 AI_MEM 全量化、跳过调用图（外置后语义不变） |
| `backend/.../agent/SecurityAgentVerifyWorkerClient.java` L45-121 | verifier 客户端：同步 30s / 500ms sleep 轮询（S3 改造对象） |
| `backend/.../agent/SecurityAgentVerificationPlanner.java` L60-95 | 逐候选串行 verify 循环（S3-2 批量化对象） |
| `security-agent-verifier/.../api/VerificationController.java` / `model/` | verifier 端点与手抄 DTO（S2 对拍对象） |
| `docker-compose.yml` L99-130 | verifier 服务定义、端口映射、token 默认空（S3-4/5 改造对象） |
| `docker/backend/entrypoint.sh`（JDK8 分支） | backend Temurin 8 实证（§9 Q4 升级议题依据） |
| `backend/.../analysis/aimem/AiMemDocumentStore.java` | skill/playbook 白名单文档集（S4-4b skillBundle 打包来源） |
| `backend/.../audit/ai/engine/AuditLlmResult.java` | 无 usage/tokens 字段实证（S1-3 token 计量改造对象） |
| `backend/.../analysis/aimem/AiMemLlmAuditor.java` L25-32 | PI_AGENT→ONE_SHOT 静默回落（S1-7 显式化对象） |
| `security-agent-verifier/.../service/VerificationRunStore.java` L26-28/169-185 | verifier 侧无界 map（S3-6 治理对象） |
| `backend/.../security/SecurityAgentSecretCipher.java` L41-45 | 加密材料回落 JWT secret（§6.1-7 检查项依据） |
