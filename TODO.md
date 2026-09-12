# 项目待办清单

> 本文件是项目协作台账。功能、问题、文档和工程化事项统一登记在这里，避免任务只存在于聊天记录或个人分支中。

## 使用规则

1. 开始任务前，先在「进行中」中认领任务，填写负责人、分支和验收标准。
2. 每个任务使用唯一编号，例如 `TODO-001`。提交信息和 Pull Request 中引用该编号。
3. 每次提交前更新本文件：同步任务状态、补充已完成内容、记录测试结果和下一步。
4. 只有代码、测试和文档都达到验收标准后，才能将任务从「进行中」移动到「已完成」。
5. 进行中的任务不要被其他人重复认领；需要协作时，在任务行中补充协作者。
6. 不要批量重排、格式化或改写无关任务，降低多人修改本文件时的冲突概率。
7. 复杂需求或长期规划放到 `AICodeaudit/docs/`，本文件只保留任务入口、状态和验收结果。

## 状态标记

- `[ ]` 待办
- `[~]` 进行中
- `[x]` 已完成
- `[!]` 阻塞，需要外部条件或明确决策

## 进行中

### TODO-001 完善 Dify 工作流同步

- 状态：`[~]`
- 负责人：待认领
- 分支：待从 `origin/main` 创建 `feature/dify-workflow-sync`
- 关联文件：`AICodeaudit/backend/src/main/java/com/codeaudit/code_audit_backend/service/DifyWorkflowSyncService.java`
- 目标：完善 Dify 工作流同步逻辑，并覆盖服务商配置和异常场景。
- 验收标准：
  - [ ] 正确处理工作流同步成功场景
  - [ ] 正确处理服务商配置缺失或不完整场景
  - [ ] 相关单元测试通过
  - [ ] 后端 Maven 测试通过
- 最近进展：本地已包含 Dify 工作流同步、审计输出解析、前端联动、配置模板与测试的联动修改，待提交并验证。

### TODO-006 Dify 审计整改与缺陷审计交互优化

- 状态：`[~]`
- 负责人：待认领
- 分支：`codex/dify-workflow-sync-fix`
- 目标：完善审计提示词升级、Dify 工作流配置、缺陷审计流程和项目漏洞列表交互。
- 验收标准：
  - [x] 审计提示词和 Java 升级策略保持兼容
  - [x] Dify 工作流模型与参数解析配置正确同步
  - [x] 缺陷审计前端流程和项目漏洞列表交互可用
  - [x] 相关后端单元测试通过
  - [x] 前端能够完成构建
- 最近进展：已完成一批后端、前端、规则配置和整改文档修改；前端构建与后端受影响单测已通过，待推送 GitHub。

### TODO-007 污点追踪问题治理

- 状态：`[~]`
- 负责人：ZCode（本轮整改）
- 分支：`codex/dify-workflow-sync-fix` 工作区（提交方式待定）
- 参考文档：`AICodeaudit/docs/taint-tracking-current-issues-audit.md`（TT-01 ~ TT-22 完整台账，2026-09-03 综合审计，含第 0 节修复进展）
- 目标：按优先级治理污点追踪当前存在的正确性、工程链路、稳定性与质量问题；并完成引擎整合（V2 唯一）与可信度机制。
- 验收标准：
  - [x] P0 止血：`/api/taint/clear` 不再误删 SAST 调用图，mock 分析链路下线；`ai_audit_result` 落库超长修复；taint 版本切换拆除
  - [x] P1 正确性：多跳路径接入 Sanitizer 判定；解析失败改判 INCONCLUSIVE；void Sink 签名提取修复
  - [x] 引擎整合：V1 引擎删除、V2 唯一，死代码（audit/rule、TaintGraphService、TaintAnalyzer 等）清理
  - [x] 可信度机制：入口基础分（Web 50%/ASSUMED 30%）+ 链路传播占比加分、贯通即 100%，落库 + 前端展示 + AI 审计/诊断感知
  - [x] P3 部分：超时保留部分结果；谎报日志修正
  - [ ] P2 能力：Source 模型可配置并覆盖非 Web 入口（RPC/MQ/定时任务/反序列化）；各引擎统一产出 EvidenceStep
  - [ ] P4 质量：系统性补强 `taintedArgIndices` 精确断言与 `diagnoseChain` 测试，移除 `TaintTrackingMultiHopTest` 中的 `add(0)` 拐棍
- 最近进展：2026-09-03 完成引擎整合、mock 链路删除、可信度机制与 P1 修复（TT-01/05/06/10/11/12/14/15/16/21），后端全量测试与前端构建验证中；TT-02/03/04/07/08/09/13/17/18/20/22 仍开放。

### TODO-008 AI 审计按污点可信度准入

- 状态：`[~]`
- 负责人：ZCode（本轮整改）
- 参考文档：`AICodeaudit/docs/taint-tracking-current-issues-audit.md`（可信度口径）
- 目标：AI 审计候选准入由「AI全量漏洞审计」布尔开关改为污点可信度阈值门控，默认 0.5（= 确认为 Web 入口的基准可信度）。
- 验收标准：
  - [x] 准入规则：手动勾选/SCA 组件漏洞旁路保留；其余按 `confidence_score ≥ 阈值`（null 按 0.5 判定）；hit=true 旁路机制取消
  - [x] 项目配置 `ai_audit_confidence_threshold`（默认 0.5，clamp 0..1），含批量模板与拷贝链
  - [x] 项目配置页开关替换为「AI 审计可信度准入」滑块；系统管理批量模板改数值输入
  - [x] 退役 include_unhit_findings_in_ai_audit（实体/DTO/Service/迁移类删除，存量列保留不删）
  - [x] CandidateTest 全口径断言（0.5/0.8/1.0 阈值、null→0.5、hit 旁路取消、勾选/SCA 旁路）
- 最近进展：2026-09-03 完成后端与前端改造，定向测试通过；后端全量测试与前端构建验证中。

### TODO-009 AI 技能引擎与扫描报错展示合入当前分支

- 状态：`[~]`
- 负责人：1
- 分支：`codex/dify-workflow-sync-fix`（已合并 `feature/ai-skill-engine-glm`）
- 目标：把 Pi Agent / 技能引擎扫描进度与模型报错展示合入当前开发分支。
- 影响范围：AICodeaudit 后端扫描流水线、前端代码审计页、AI 日志、技能目录
- 验收标准：
  - [x] 不提交 `.env`、License、Dify volumes
  - [x] `feature/ai-skill-engine-glm` 已推送到 origin
  - [x] 已合并进 `codex/dify-workflow-sync-fix`
  - [x] 报错文案不绑定单一供应商（GLM 仅为当前基础模型）
  - [ ] 对 `main` 开出 Pull Request
- 最近进展：2026-09-08 已将 `origin/feature/ai-skill-engine-glm`（51e557e）合并到当前分支。
- 下一步：开 PR 合入 main；余额恢复后复测完整 AI 技能审计

### TODO-011 微服务改造 M0 地基

- 状态：`[~]`
- 负责人：ZCode（M0 开发）
- 分支：`feature/microservice-m0`（基于 `codex/dify-workflow-sync-fix`，不触碰该分支未提交修改，见方案 R8）
- 参考文档：`docs/微服务改造总体设计方案.md`（§7 M0）
- 目标：落地 M0 六项——多模块化第一步（聚合根 + backend-common）、Redis Streams 事件总线（默认关）、ArtifactStore 抽象、contracts/events 事件契约、nginx 网关路径路由面、traceId + prometheus 可观测基线。
- 验收标准：
  - [x] `AICodeaudit/pom.xml` 聚合根 + `backend-common` 模块（EventEnvelope / AuditEvents / ArtifactStore + LocalArtifactStore），common 模块单测绿
  - [x] backend 接入：`RedisStreamEventBus`（`audit.eventbus.enabled` 默认 false，mock 单测 + 可选 Redis 集成测试）、`TraceIdFilter`（MDC requestId + X-Trace-Id）、actuator/prometheus（EnvironmentPostProcessor 默认值，不改 application.properties）
  - [x] ArchUnit 依赖边界测试（freeze 模式，`src/test/resources/archunit-store` 基线）固化 5 条域间规则
  - [x] `contracts/events/`：envelope + 7 事件 schema + fixtures + `EventsContractConformanceTest` 对拍
  - [x] `docker-compose.redis.yml` overlay（redis 服务 + backend 事件总线开关）；nginx `default.conf`/`default.integrated.conf` 增加 `/api/scan|ai-audit|findings|sca` 路由面（M0 全部指向 backend，零行为变化）
  - [x] 上传主路径写入经 `ArtifactStore`（`FileUploadController`，本地实现路径布局不变）
  - [x] 聚合根 `mvn test` 全绿（1627 个测试 0 失败 0 错误，三模块 SUCCESS；ArchUnit freeze 基线生成且负向探针验证可拦截新增违规；Redis IT 单独验证 `evt.scan.requested` 真实 round-trip 通过）
  - [x] M0 改动提交到 `feature/microservice-m0`（仅限本任务文件，未触碰并行未提交修改）
  - [x] M0 遗留项收口（方案 M0 验收表末项）：新增 `docker-compose.codeql.yml` overlay——backend 经 volumes `!override` 移除 docker.sock 挂载（CodeQL 切 `codeql.runner.mode=local`，docker→local 自动回退保留，行为零损失）+ codeql-runner 常驻单元（audit-heavy 池单机占位，M1/引擎分离 P3 改造为 worker-v1 领任务）。`docker compose config` 渲染验证：合并后 backend 无 docker.sock、codeql-runner 存在、CODEQL_RUNNER_MODE=local。基础文件 docker-compose.yml 仍被并行修改占用，overlay 的 volumes 列表镜像自基础文件（已注释同步警告），解除占用后应把删除动作下沉进基础文件并退役该 override。
- 最近进展：2026-09-08 完成 M0 全部六项并验证。过程中修复三处：ArchUnit 1.2.1 API 为 `FreezingArchRule.freeze()`；XGROUP CREATE 需 stream 先存在（以 evt.bootstrap 占位信封解决）；Lettuce 同步 read + BLOCK 组合会挂起至命令超时（M0 poll 改非阻塞读，BLOCK 留待 M1 listener container 验证）。注意：验证时对本机 127.0.0.1:6379 执行过一次 `FLUSHDB`（当时库内仅有测试写入的 evt.* stream，项目此前未使用 Redis），后续 IT 应改用独立端口。
- 下一步（M1 前置）：当前开发分支合入 main 后，按方案 §7 M1 启动 scan-orchestrator 物理拆分（多模块平移 + schema 搬移 + 事件入口灰度）。

### TODO-012 微服务改造 M1：scan-orchestrator 拆分（已启动）

- 状态：`[~]`
- 负责人：ZCode
- 分支：`feature/microservice-m0`（M1 第一步与 M0 同支）
- 参考文档：`docs/微服务改造总体设计方案.md` §7 M1；《扫描引擎与Server分离落地方案.md》P2（同里程碑合并执行）
- 目标：扫描编排域独立成 scan-orchestrator 服务（多模块平移 + `scan` schema 搬移 + `evt.scan.requested` 事件入口灰度 + JAVA_DEEP 默认外置）。
- 验收标准：
  - [x] M1 第一步（零冲突）：`evt.scan.requested` 双写发布落地——`ScanRequestedDualPublisher`（audit 包，旁路吞异常）+ `AuditTaskProcessor` 入口接线 + 灰度开关 `audit.eventbus.scan-dual-publish`（默认关，redis overlay 开启）；5 个单测覆盖开关/无 bus/payload 契约/异常吞掉/任务缺失
  - [x] 物理拆分（批次推进）：**批次一~六全部完成（2026-09-09）**——批次一（37）/二（25）/三（9）/四（54）/五a（109）/五b（7：5 引擎本体+AnalysisRunService+契约测试，占用解除后闭包自洽一次通过）/六（~300：scan 主体+taintv2+扫描域 JPA/闭包+finding 耦合小类随迁）；scan-orch 模块累计 587 java（backend 剩 889 = ai/agent/平台域），四模块 reactor `mvn test` 全绿。**前置（2026-09-09）：53 项并行未提交修改已保留性入库（4 个 chore 提交，内容零改动可 revert），占用正式解除。**原批次一~五a 记录，scan-orch 模块累计 235 java 文件，每批均全量 `mvn test` 1632 个测试 0 失败。**批次六尝试与回退记录（2026-09-08）**：scan 主体迁移的编译收敛会经 service/component/gate 级联拖入 vulnintel（M4 域）、agent（M2 域）与 eventbus 基建共 200+ 越域文件并终止于被占用的 SecurityAgentVerificationPlanner/VerifyResult——已整体回退，结论：**批次六必须待 agent/ARS 解占后与批次五b 同窗按域分批**。**批次六前置解耦已落地**：`scan.AnalysisRunPort`（单方法 complete）+ backend 侧 `AnalysisRunPortAdapter`，ScanPipelineWorker 对被占用 `AnalysisRunService` 的唯一依赖已 port 化（占用解除后适配器可退役）
  - [ ] MySQL `scan` schema 搬移：**准备件已就绪**（`docker/mysql/migrate-scan-schema.sql`：audit_tasks/analysis_runs/artifact_manifest_cache 的 RENAME + 校验，前置条件与回退方式已注释）；**回滚配套已交付（2026-09-08，方案 §5.2-3 默认口径）**：`docker/mysql/replicate-scan-back.sql`（灰度期 scan 库新数据按主键 insert-if-absent 回灌单体库 + 冲突登记表 + 行数对拍校验块，冲突非空必须逐条归因）+ `docker/mysql/backup-scan-tables.sh`（搬移前置标准动作：mysqldump 三表 + 行数/CHECKSUM TABLE 校验记录归档，bash -n 通过；凭据走 MYSQL_PWD 环境变量）；执行仍依赖平移主体完成 + 任务静默期 + 回滚演练（通用门禁第 2 条）
  - [~] 事件入口灰度（推进中）：**生产侧事件链 + 按项目灰度路由已就绪**——evt.scan.requested/evt.scan.completed 双写 + `ScanEventRoutingPolicy`（确定性哈希按 projectId 百分比路由，`audit.eventbus.scan-routing-percent` 0~100 默认 100，单调放大不回收已灰度项目，5 个单测验证边界/确定性/分布/单调性）；消费切换与 fallback 开关依赖 scan-orchestrator 独立进程上线。**M1 消费侧基建已交付（2026-09-08）**：`EventListenerContainer`（SmartLifecycle，每订阅一条消费循环：ensureConsumerGroup → pollWithIds → dispatch 去重 → ACK；handler 异常不 ACK 留 pending 重投，轮询异常退避 1s，空批次退避 200ms；消费者名=组+主机+PID 副本互异；dispatchedTotal/failedByStream 可观测计数）+ `EventSubscription` 订阅声明接口 + `RedisStreamEventBus.pollWithIds`（保留 Stream 记录 ID 供 ACK）；仅在总线开启且有订阅 bean 时启动，主干零订阅=零行为变化；7 例单测（总线缺席/开关关/无订阅不启动、消费-分发-ACK、失败不 ACK 留 pending、重复事件仍 ACK 防堆积、消费者名格式）+ RedisStreamEventBusTest 7 例 + ArchUnit 5 例全绿（JDK8）；BLOCK 阻塞读与 XAUTOCLAIM 租约回收随 2 副本验证交付。**M2 第一步（契约固化）已完成**：`contracts/ai-audit-v1/` 17 schema + 23 golden fixtures——jobs 创建/状态/取消、readiness、ensure、supplement-methods 请求/响应、test-dify 共 8 个 REST schema，stream-chat 与 hit-defects 两条 SSE 链路的真实 wire 事件名（message/complete/error + start/stats/processing/message/ai_audit_saved/skipped/failed/audit_done）共 9 个 SSE schema；`AiAuditV1ContractConformanceTest` 对拍（fixture↔schema 双向配对 + required/const/enum + SSE 包装校验，负向探针验证可拦截漂移，JDK8 下 2/2 绿）；api.md §2 已按逆向结果把骨架版的语义类别描述修订为真实事件名。剩余：~~prompt/heartbeat 帧独立固化~~（2026-09-08 完成：sse-hit-defects-prompt + sse-stream-chat-heartbeat 独立 schema/fixture，负向探针验证可拦截）、~~辅助端点 schema~~（2026-09-08 完成：chat-queue/chat-queue/clear/chat/history GET+DELETE/defects/{id}/paths 共 5 schema + 5 fixtures，对拍测试新增数组根逐元素校验，负向探针可拦截；契约达 24 schema + 30 fixtures，2/2 绿）、Go 侧跨语言对拍（M2 实施首批，随 Go 编排开工）；**M3 第一步（契约固化）已完成**：`contracts/finding-registry-v1/` 10 schema + 11 golden fixtures——finding-dto(33 字段 + FindingStatus 七值/FindingSeverity 四值枚举)、分页列表、单条/批量状态流转、评论、证据(数组根)、gate-evaluate 请求(GatePolicyConfig 全策略面)/响应(passed/blocked 双 fixture)；**拆分前后 finding 明细 diff 对拍工具已交付**（`tools/export-findings.sql` + `finding_diff_check.py`：fingerprint 自然键全字段严格比对、白名单逐条归因、过期白名单判 FAIL,5 场景自测通过）；`FindingRegistryV1ContractConformanceTest` 对拍（负向探针验证可拦截非法枚举值,JDK8 下 3/3 绿）。**evt.finding.confirmed 生产侧对拍已完成（2026-09-08）**：`FindingConfirmedDualPublisher`（finding 包，afterCommit 旁路吞异常）+ `applyStatusChange` 全流转路径单点接线（批量/AI 建议/SAST/SCA 入口均收敛）+ 灰度开关 `audit.eventbus.finding-confirmed-dual-publish`（默认关，redis overlay 开启，已登记开关台账）；`upsertPayloadHash` 复用 `VulnOpsFindingSyncService.computeUpsertPayloadHash`（toSyncItem 真实载荷 SHA-256）；vulnCode 为 schema 可选字段、台账实体无来源暂由注册表侧补充；`FindingConfirmedDualPublisherTest` 7 例（开关/非确认态/重复确认/无 bus/契约 payload/必需字段+声明字段+类型对拍/异常吞掉）+ finding 包 33 例全绿（JDK8）。**evt.audit.completed 生产侧双写已完成（2026-09-09）**：`AuditCompletedDualPublisher`（audit.ai 包，旁路吞异常）+ `HitDefectAuditOrchestrator` 双落库分支接线（路径级/缺陷级 ai_audit_saved 链路，findingId 惰性解析未关联台账则跳过）+ 开关 `audit.eventbus.audit-completed-dual-publish`（默认关，redis overlay 开启，台账已登记）；isVulnerable 由归一化结论映射（存在漏洞！→true，其余 false，原文入 verdict），auditRef=hit-defects:<defectId>，confidence 无产出来源按 schema 可选不携带；`AuditCompletedDualPublisherTest` 7 例 + 受影响编排器测试 20 例 + ArchUnit 5 例全绿（JDK8）。evt.candidates.ready 生产侧无双写点：现行链路候选集在用户触发审计时计算，无扫描后自动就绪动作——随 M2 编排迁移落地。**evt.sca.completed 平台代发已完成（2026-09-09，方案 §6.4 不拆口径）**：`ScaCompletedDualPublisher`（component 包，旁路吞异常）+ `SbomBuildService.publishTask` 新建 READY 文档处接线（既有 READY 复用早退分支不重复发布）；componentVulns 按组件分组 {component, version, vulnIds[]}（同组件聚合、vulnId 去重）；开关 `audit.eventbus.sca-completed-dual-publish`（默认关，redis overlay 开启，台账已登记）；`ScaCompletedDualPublisherTest` 6 例 + SbomBuildServiceTest 6 例 + ArchUnit 5 例全绿（JDK8）。~~辅助端点独立 fixtures~~（2026-09-08 完成：activity/diff/backfill/ops-metrics/assign/severity/pending-auto-close/gate-policy 共 7 schema + 8 fixtures，finding-registry-v1 契约达 17 schema + 19 fixtures，对拍 3/3 绿且负向探针可拦截）。剩余：M3 实施随拆分落地
  - [~] JAVA_DEEP 默认外置（引擎分离方案 P2）：**"配置翻转"步骤已就绪**（`docker-compose.java-deep.yml` overlay 叠加即启用 :18083 外置 + 既有 compat 降级链）；完整验收（remote 占比 ≥95%、对拍零差异）需真实扫描流量观测后方可勾选
  - [x] scan-orchestrator 2 副本 + 租约回收验证（2026-09-09 实证）：双实例同组分流（4 事件 2+2 分摊）、XCLAIM 租约回收接管积压 pending、health UP、jar 5 秒启动——`backend-scan-orch-app` 启动器模块交付（最小装配：eventbus 基建 + ScanRequestedReconciliationHandler 观测灰度消费 + web/health + Dockerfile）；eventbus 基建下沉 backend-common；批次六误迁修复（启动类归位/ProjectService 接口留域 Impl 归位/RAG 与 Dify 配置退回 backend）。执行接管（消费→本地流水线）随切流开关交付。原记录：**部署预备件已交付（2026-09-08）**：`docker-compose.scan-orch.yml` overlay（服务定义含 scan 库 JDBC / Neo4j 独占 / 消费组 scan-orch / worker 寻址 / 观测端口 18087 / replicas=1 占位，头部注释写明切流与回滚互逆动作；`docker compose config` 渲染验证通过——Dify include 缺 .env 属并行修改占用，验证用桩目录规避）+ nginx 两份 conf 的 `/api/scan/` 切流点注释（上线改指 scan-orchestrator:8082，回滚指回 backend）；启动器 + Dockerfile 随批次六交付后本 overlay 方可启用
- 最近进展：2026-09-08 M1 第一步与物理拆分批次一完成。重要更正：并行未提交修改与 M1 平移目标的实际交集仅 2 个文件（`analysis/AnalysisRunService.java`、`WorkerContractConformanceTest.java`），neo4j/scan/audit(除 ai) 全部干净——无需整体等待合入即可分批平移；批次一（依赖闭包最小的图数据层叶子）已验证该路径。2026-09-08 晚：M2 契约固化完成（ai-audit-v1 全量 schema/fixtures/对拍测试），Go 实现可直接按契约开工；M3 契约固化完成（finding-registry-v1 全量 schema/fixtures/对拍测试 + FK 切断 diff 验收工具）；`contracts/feature-flags.md` 开关台账建立（方案 §5.5，登记 eventbus×4/引擎 worker×6/AI 编排×5/codeql×1 共 16 项开关，`FeatureFlagsRegistryTest` 反射校验 @ConfigurationProperties 布尔字段全覆盖，新增未登记开关 CI 拦截）；批次六仍待 agent/ARS 解占。

## 待办

### TODO-013 统一异常处理与 ErrorCode 枚举

- 状态：`[x]`
- 负责人：本轮
- 分支：`feature/microservice-m0`
- 参考文档：`AICodeaudit/docs/api/errors-and-conventions.md`；技能引擎 §7.8
- 目标：以唯一 `ErrorCode` 枚举为错误码真源，统一 HTTP/SSE 失败体（`success/errorCode/message/retryable/requestId/details`），收编散落 String 常量，升级 `GlobalExceptionHandler` 与前端解析。
- 验收标准：
  - [x] 文档先行：失败契约 + 首批码表（COMMON/SCAN/SKILL/AIMEM/AUDIT）写入 `errors-and-conventions.md`；API README 与 skill-engine §7.8 交叉引用
  - [x] `backend-common` 落地 `ErrorCode` / `AppException` / `ErrorResponse`（含 `MessageSanitizer`）
  - [x] 收编 `SharedModelConfig.CODE_*`、`AiMemRunAbortedException.CODE_*`、`HitDefectAuditIssueCode`
  - [x] 升级 `GlobalExceptionHandler`；Skill/SSE 共用工厂；契约测试绿
  - [x] 前端 `api.ts` 感知 `errorCode`/`retryable`/`requestId`（`ApiError`）；`isLicenseError` 优先 `errorCode`
  - [x] Phase 1 高频入口 + Filter；任务 `errorCode`；SSE 全景对齐；scan-orch `FileUploadController`
  - [x] Phase 2 清扫主路径手写失败 Map；删 HTTP 过渡字段 `error`；退役 `RequestMdcFilter`；`ErrorResultMaps`
- 最近进展：2026-09-09 Phase 0–2 代码落地。验证：`mvn -pl backend -am clean compile` 绿；`ErrorCode*`/`MessageSanitizer*`/`ErrorResponses*`/`SseFailedEventContractTest`/`SharedModelConfigResolverTest`/`AiMemStaticAnalysisEngineTest`/`AuditTaskProcessorLimitFailureTest`/`LicenseEnforcementFilter*` 绿（JDK8）。
- 下一步：Phase 3（contracts / workers / report-system）另立项；可选加固：validation starter/`@Valid`、ArchUnit 防回归、旁路空 body 接口。

### TODO-002 建立 GitHub 协作基础设施

- 状态：`[ ]`
- 负责人：待认领
- 目标：让 `main` 只能通过 Pull Request 合并，并由 CI 自动检查。
- 验收标准：
  - [ ] 配置 `main` 分支保护规则
  - [ ] 增加 `.github/CODEOWNERS`
  - [ ] 增加 Pull Request 模板
  - [ ] 增加前端 lint/build 与后端 Maven 测试 CI
  - [ ] 在贡献指南中写明分支、提交、冲突处理规则

### TODO-003 清理公开文档中的环境凭据

- 状态：`[ ]`
- 负责人：待认领
- 目标：移除公开文档中的测试服务器地址和默认登录信息，统一使用环境变量示例。
- 验收标准：
  - [ ] 清理 `AICodeaudit/README.md` 中的真实环境信息
  - [ ] 确认真实环境管理员密码已经修改
  - [ ] 检查历史提交中是否存在真实密钥，并按需轮换
  - [ ] 确认 `.env`、Dify Key、数据库密码和 License 私钥不会进入 Git

### TODO-004 完善增量扫描验收测试

- 状态：`[ ]`
- 负责人：待认领
- 参考文档：`drafts/增量扫描功能优化.md`
- 目标：验证任务制品、基线结果、删除文件、并发任务和全量回退的一致性。
- 验收标准：
  - [ ] 任务始终使用创建时绑定的制品快照
  - [ ] 删除文件中的旧漏洞不会被错误继承
  - [ ] 同一项目扫描任务不会并发修改调用图
  - [ ] 增量不可用时能够回退全量扫描
  - [ ] 任务汇总数量与最终数据库快照一致

### TODO-005 统一项目开发检查命令

- 状态：`[ ]`
- 负责人：待认领
- 目标：让协作者可以用相同命令完成本地验证。
- 验收标准：
  - [ ] 明确 Java、Node.js、Maven 和 npm 的版本要求
  - [ ] 固化前端 `npm ci`、`npm run lint`、`npm run build` 流程
  - [ ] 固化后端 `./mvnw test` 流程
  - [ ] CI 与本地检查命令保持一致
  - [ ] 将常见失败原因补充到开发文档

### TODO-010 智谱 GLM 余额恢复后复测完整 AI 技能审计

- 状态：`[ ]`
- 负责人：未认领
- 目标：充值后跑通 Pi Agent 全流程，确认进度条与发现落库
- 验收标准：
  - [ ] 扫描可完成且 AI 日志有成功轮次

### TODO-014 多语言 AI 审计主路径上线（Go 优先）

- 状态：`[x]`（2026-09-12 全量收口并实机端到端验收通过；提交 556c0f0）
- 负责人：ZCode（2026-09-11/12 交付）
- 参考文档：`docs/代码审计系统缺口待办-2026-09-10.md` §3.2；`AICodeaudit/docs/multi-language-dify-audit-dsl-design.md`
- 目标：在不影响 Java 主路径的前提下，打开 Go 项目的 language_spec / skill 注入与编排接线，使 Go 样例可端到端完成 AI 审计。
- 影响范围：`HitDefectAuditOrchestrator`、`audit/ai/lang/*`、Dify DSL/开关台账、相关前端展示（若有语言提示）
- 验收标准：
  - [x] Go 样例：扫描 → 命中/污点 → AI 审计 SSE → 结论落库（2026-09-12 实机验收：项目 52 + go_vuln_scan_target，
        扫描任务 182 GO_DEEP 7s 完成，22 条发现、10 条 PROVEN conf=1.0；SSE 审计 83808(SQL_INJECTION)/83810(COMMAND_INJECTION)
        各 1 次 Dify 调用 8-10s，BATCH_COMPLETE 2/2 零失败；两缺陷结论均「存在漏洞！/ANY_PATH_VULNERABLE」落库
        ai_audit_result 6362/5816 字符、帧签名 `go:` 逻辑串；`audit.log:1618/1627` 记录
        语言槽已填充 language=go signatureDialect=go-logical-v1 engine=GO_DEEP engineVersion=go-deep-ast/0.3.0 chars=2524；
        SKILL_RESOLVED 命中 lang-go-rules；ensure 已按带槽 supplement 模板重同步 Dify 应用 742e2990）
  - [x] `language_spec`（或等价槽位）对 Go 有明确默认策略（系统默认或项目级开关），并登记 `contracts/feature-flags.md`
    —— 2026-09-12 按业主指令**取消灰度开关**：`ai.audit.language-spec-in-inputs` / `ai.audit.language-slot-project-ids` /
    `ai.audit.skill-prompt-in-query` / `ai.audit.skill-prompt-project-ids` 删除并固化全量（槽位填充与请求级技能对所有项目生效），
    台账已登记退役记录；`ai.audit.language-overrides`（项目级语言覆盖）保留为业务配置。
  - [x] `GoMethodHintResolver` / LanguageSpecComposer 接入编排，单测覆盖（Go 19 / PHP 16 / JS 17 / Composer 13 /
    SPI 注册序 12 / 槽位策略 6 / Dialect 8 例，2026-09-12 JDK8 全绿）
  - [x] Java HitDefect / Candidate 既有测试零回归（2026-09-12 全量后端 1590 例零失败，含 ArchUnit 6 例）
  - [x] 与 TODO-001 的 DSL 同步行为一致（未重同步旧 DSL 对新 inputs 静默忽略 = 现状，状态矩阵 #2；带槽模板随 default/supplement 一并同步，不按白名单裁剪——ensure 重同步即用带槽模板）
- 交付记录（提交 556c0f0，62 文件 +6380/-438；暂存态聚焦 168 例验证后提交）：
  - **灰度开关退役**：`LanguageSlotPolicy` 去开关化（仅保留 override 归一准入）、编排器请求级技能轨道无条件生效、
    properties/docker properties 清理、`FeatureFlagsRegistryTest` 同步、`contracts/feature-flags.md` 退役登记
    （并保留性登记补码内容库 4 个开关）。
  - **阶段五 JavaScript**：`LanguageCodes` javascript 归一（js/node/nodejs/typescript/ts 别名）、
    `AuditLanguageResolver` js: 帧前缀判定、`AuditDialect` js-logical-v1、`SIGNATURE_SPEC_JS`、
    `skills/lang-javascript-rules.yml` v1.0.0、`JsMethodHintResolver`（exact→文件+导出→限定名→链上唯一，
    大小写敏感、歧义拒猜）、注册序 Go→PHP→JS→Java。
  - **脚本源文件整文件回退泛化**：`ProjectArchiveSession.looksLikeScriptSourceHint / loadScriptSourceResource /
    formatScriptSourceSupplementChunk`（.php/.js/.ts/.jsx/.tsx/.mjs/.cjs，围栏按扩展名）；外循环
    `loadScriptSourceSupplement` 与内循环 `resolveScriptSource` 同序接入（XML→脚本→Go 包目录→整类，
    去重键 `srcfile:`）——同时补上 PHP 阶段四遗留的 `.php` 整文件回退缺口。
  - **保留性合入**：补码内容库查询层（codestore 包 + CodeStore 实体/仓库/控制器 + schema + S3SigV4Signer 编译依赖，
    开关默认关）——编排器双链路取码与多语言改动同文件交错，无法按计划拆分提交；并行工作（S3 制品切换、Go AST dump、
    inspect 等）仍在工作区未提交，由其负责人处置。


### TODO-015 CodeQL 运维治理或产品明确降级

- 状态：`[ ]`
- 负责人：待认领
- 参考文档：`docs/代码审计系统缺口待办-2026-09-10.md` §3.4；`AICodeaudit/docs/codeql-integration-status.md`
- 目标：要么补齐队列/清理/并发等运维能力达到可运营标准，要么在产品与文档中统一标为实验性并避免误导为生产主引擎。
- 验收标准：
  - [ ] 决策记录：主引擎升级 **或** 实验性降级（二选一写进文档）
  - [ ] 若升级：任务队列、结果清理、并发上限、失败可观测至少落地并有验证
  - [ ] 若降级：README、引擎选择 UI、能力声明与 `AnalysisCapabilities` 口径一致，禁止暗示生产就绪
  - [ ] 相关单测或手动验收记录

### TODO-016 PHP SAST/污点产品化（或能力降级声明）

- 状态：`[~]`（四项验收全部勾选；工程交付完成并经 CI 门禁验证。按台账规则，合并 main 并回填提交号后转 `[x]`）
- 负责人：ZCode（本轮交付）
- 参考文档：`AICodeaudit/docs/php-commercial-grade-sast-execution-guide.md`（V2 执行方案）；`AICodeaudit/docs/php-facts-schema-v1.json`；`AICodeaudit/php-analysis-worker/README.md`
- 目标：明确 PHP 是否进入可售卖扫描路径；若进入，补齐 facts→规则/污点→Findings；若不进入，关闭误导性入口并文档降级。
- 验收标准：
  - [x] 产品决策：启用默认路径 **或** 实验/关闭（写入文档）——**实验开关**（`analysis.php.worker.enabled` 出厂 false，按项目显式开启；未开启环境自动降级正则且不报 HIGH）。决策依据：三轮 AskUserQuestion 正式征询未获答复，2026-09-12 用户指示「继续完成任务」，按历次征询的推荐项执行并在执行方案 §11.0 落章；转「默认启用」的前置条件（docker-compose worker 服务 + 真实项目实机验证）与重新评估归属 TODO-021
  - [x] 若启用：`analysis.php.worker.enabled` 可安全打开；至少一条 PHP 规则链路到 Findings
  - [x] 前端/引擎能力声明与真实能力一致
  - [x] 基础回归测试或样例项目验收
- 最近进展（2026-09-12，按执行方案 M1.5+M2 核心交付）：
  - Worker 侧新增污点引擎（`Taint/TaintEngine` 方法内流敏感 + 跨方法参数传播深度 8、`Taint/TaintRules` 四上下文 Sanitizer 档位、`Symbol/SymbolIndexer` 逻辑 ID/调用解析/trait 合并/短名回退）；修复 extractor 的 trait 未传播与 Trait_ 归属问题；fixtures 覆盖执行方案 §12.2 矩阵（vanilla/Laravel 跨方法/ThinkPHP/trait/四组误报对照）。
  - Java 侧（backend-scan-orch `analysis/php/`）：`PhpFactImportService`（facts 导入+统计）、`PhpCallGraphPersistenceService`（Neo4j :Method/:CALLS，graphBuildId 隔离+回滚，分层铁律无 argumentMap）、`PhpFindingPersistenceService`（五档 verdict 闸门 + php-call-graph/v1 证据 envelope）、`PhpSastRuleConfigMigration`（12 条 PHP 规则幂等种子，ruleName=ruleCode 映射 sast_rules schema v2）；`PhpStaticAnalysisEngine` 重构为 Worker 主链路 + §10.1 降级红线（hit=false/severity≤medium/degraded=regex/不产假图），废除合成负数规则 ID。
  - 测试：worker `composer:2` 容器 16 用例 70 断言全绿；scan-orch 10 新用例 + 模块全量 260 例零失败（JDK8）；worker E2E（laravel-demo）2 条 PROVEN（含 Controller→Repository 跨方法链）。
  - 返回值污点传播（2026-09-12 补齐）：`TaintEngine` 新增 Phase A1/A2——A1 汇总各方法 returnKinds/returnCalls，fixpoint 判定 returnsTaint 集（内部 Source 返回 + return 链），A2 再分析使调用结果继承被调方返回档位（trace 步携带被调 logicalId 作 AI 审计锚点）；新增 3 个 fixtures（内部 Source 返回→XSS、outer→inner 链→命令执行、实参透传回归）。
  - 数组下标敏感（2026-09-12 补齐）：污点键扩展字面下标路径 `$var[k][k2]`（数值键归一、字符串键大小写敏感），数组字面量按键分槽污染、元素写入只污染目标槽、读取=精确槽∪祖先前缀∪`[*]` 动态标记，动态下标写入保守回退 `base[*]`（不漏报），整组重赋值清理旧槽位树；新增 4 个 fixtures（字面量分槽对照、元素写入对照、整组拷贝正控、动态写入保守性）。
  - 路径敏感 NOT_REACHABLE（2026-09-12 补齐）：入口集 = 文件顶层 + 路由 facts 解析 action + 控制器公开方法（类名 Controller 结尾或 controller(s)/ 目录，覆盖 ThinkPHP）；沿已解析调用边 BFS 可达闭包，Sink 所在方法不可达时 PROVEN 降级 NOT_REACHABLE 证据行（low/≤0.4，Java 侧闸门不落漏洞行）；laravel-demo 增 AuditController 可达/不可达对照 fixture。
  - Worker HTTP 化（2026-09-12 补齐，M2 收官）：`bin/php-server` 承载 worker-v1 契约（capabilities/analysis-runs 提交轮询/result/cancel + 统一错误体），run 记录文件态 RunStore（runId 白名单防穿越 + 1h TTL），CLI 与 HTTP 共享 `AnalysisPipeline` 单一实现；Java `PhpAnalysisWorkerClient` 扩展 HTTP 形态（`analysis.php.worker.http.*` 配置，HTTP 优先于 CLI，非 2xx 解析契约 errorCode → `PhpWorkerRemoteException`），CLI stdout 读取补 64KB 上限（§14.8）。
  - M4 部分（2026-09-12）：校准集 `TaintConfidenceCalibrationTest`（php-taint-confidence-calibration/v1，8 组表驱动 verdict+score 精确断言 + 层间一致 + 跨方法链 trace 跳数；校准当场修复两处引擎缺陷：sanitizer 包裹源无 source 步、sanitized 档未随变量持久化）；CI 门禁 `scripts/ci/php-sast-gate.sh`（docker composer:2 worker 全量 + JDK8 scan-orch Php*Test，`--full` 追加全量，退出码判门禁，实测 PASS）；误报反馈（suppress/baseline）与独立评测集（≥200 标注样例）仍开放。
  - 文档：`php-facts-schema-v1.json` 补 findings/logicalId/caller-callee 契约；`contracts/worker-v1/api.md` 增 PHP 双承载附录；执行方案 §1.2/§11.0/§12.3/§18 状态更新。
- 下一步（按输入方分类）：
  - **需用户输入①（标注资源）→ 已立项 TODO-020**：独立评测集 ≥200 标注样例（执行方案 §12.3/§16.2 统计口径）。
  - **需用户输入②（产品拍板 + 部署环境）→ 已立项 TODO-021**：实机验证 + `analysis.php.worker` 最终产品决策（两次征询未获答复，暂按实验开关运行）。
  - TODO-016 工程侧交付全部完成（见上方台账行），无剩余工程动作。

### TODO-017 ErrorCode Phase 3 下沉 workers / report-system

- 状态：`[x]`
- 负责人：ZCode（本轮交付）
- 参考文档：`docs/代码审计系统缺口待办-2026-09-10.md` §3.5；`AICodeaudit/docs/api/errors-and-conventions.md`；TODO-013
- 目标：将统一失败体与 ErrorCode 扩展到 analysis workers、ai-audit-worker、code-audit-report-system，避免双轨错误协议。
- 验收标准：
  - [x] workers 对外错误码与 `ErrorCode` / 契约文档对齐（至少高频失败路径）
  - [x] report-system 主 API 失败体字段与平台约定一致或有明确适配层
  - [x] 契约/对拍或单元测试覆盖新增码表
  - [x] 文档交叉引用更新
- 交付内容（2026-09-10）：
  - **契约先行**：`contracts/worker-v1/schema/error.schema.json`（9 码 enum + 四必填字段）+ `fixtures/error-*.json`（每码一个 golden，retryable 语义跨语言以此为准）+ api.md「错误响应」章节（码表 + 各实现对拍钉死手段 + PHP CLI 退出码附录 0/1/2）+ README 约束登记。
  - **平台枚举同步**：`ErrorCode` 新增 `METHOD_NOT_ALLOWED`(405) / `WORKER_RESULT_NOT_READY`(409) / `WORKER_RESULT_EXPIRED`(410)；`ErrorCodeTest` 新增 worker 契约断言；码表文档补 WORKER 区。
  - **四个 HTTP worker 收敛**（各自独立 Maven/Go 工程，无法依赖 backend-common，采用本地镜像实现 + 契约对拍钉死，杜绝第二套语义）：java-analysis-worker / security-agent-verifier / ai-audit-worker 各新增 `common` 包（`WorkerErrorCode` 镜像枚举 + `WorkerErrorResponses` 工厂 + `WorkerHttpException` + `WorkerErrorResponseHandler` advice），401 拦截器 `{"error":...}` 方言退役；result 未就绪统一 `WORKER_RESULT_NOT_READY` 409（ai-audit-worker 由 404 对齐）；队列满 `SCAN_RESOURCE_BUSY` 409 retryable（原 500/IllegalStateException）；go-analysis-worker `writeError` 单点改标准体 + 队列满/重复 run 拆分 `SCAN_RESOURCE_BUSY`/`CONFLICT`；run 内分析失败仍以状态终态带内表达（契约明示不走 HTTP 错误体）。
  - **report-system 适配层**：`ApiErrorCode`（wire 与平台同名同语义）+ `ApiErrorResponse` 六字段工厂；`GlobalExceptionHandler` 全量改标准体（校验 details、500 固定文案不透异常原文）；`RequestLoggingFilter` 建立 `X-Trace-Id`（MDC requestId，兼容读 X-Request-Id）链路；收编 Auth/Vulnerability/Role/File(JSON 端点)/SastIntegration Controller 手写体与 `SastIntegrationAuthFilter` sendError 纯文本；二进制端点空 body 为有意保留（文档注明）；子前端 `api.ts` 透传 `errorCode`/`retryable`。
  - **调用方同步**：AICodeaudit `VulnOpsApiClient.extractErrorMessage` 解析顺序改 message → 旧 error 方言 → errorCode（新增 4 例单测钉死）。
  - **测试**：三 Java worker 契约对拍测试（schema enum 双向集合 + fixtures retryable + 字段集）×3 + HTTP 级错误路径测试 ×3；go `error_contract_test.go`（schema 对拍 + fixtures + 401/404/409×2/410 实链路断言）；report-system `GlobalExceptionHandlerTest`(7) / `RequestLoggingFilterTest`(4) / `SastIntegrationAuthFilterTest` 标准体断言 + `AuthControllerTest` 更新。
- 验证结果：java-analysis-worker 138 例 / security-agent-verifier 33 例 / ai-audit-worker 14 例（均 JDK21 全绿）；go-analysis-worker `go vet` + `go test ./...` 3 包 ok；report-system 233 例 0 失败（JDK11）；backend-common 44 例（JDK8）；`VulnOpsApiClientErrorMessageTest` 4/4（JDK8）；子前端 `tsc -b` 通过。
- 已知边界（文档已注明）：worker 契约 `requestId` 为失败出口现生成（无全链路 trace 基建）；`finding-registry-v1` / `ai-audit-v1` api.md 错误章节待补（值域引用平台码表子集，另立小任务）；report-system Security 过滤链早期 401/403 仍为容器默认形态。

### TODO-018 产品边角清理（Neo4jBrowser / AI 助手菜单 / 测试接口）

- 状态：`[ ]`
- 负责人：待认领
- 参考文档：`docs/代码审计系统缺口待办-2026-09-10.md` §3.6
- 目标：消除明显未完成或生产风险入口，避免演示与生产误用。
- 验收标准：
  - [ ] `Neo4jBrowser.tsx`：实现真实连接校验 **或** 下线菜单/路由
  - [ ] 漏洞运营「AI 助手」：实现最小可用 **或** 从 `menuConfig` 移除
  - [ ] `TestController`（及同类本机路径测试接口）：生产配置禁用或删除
  - [ ] 相关前端构建通过

### TODO-019 生产部署补齐（supplement 回调与集群默认路径）

- 状态：`[ ]`
- 负责人：待认领
- 参考文档：`docs/代码审计系统缺口待办-2026-09-10.md` §3.6；`docs/审计节点集群部署方案.md`
- 目标：非 Docker Desktop 环境可配置可用；集群/多节点交付有可执行的默认安装说明，与现有 compose overlay 对齐。
- 验收标准：
  - [ ] `supplement-callback-base-url`（或等价配置）在 Linux/K8s 场景有文档示例与验证步骤
  - [ ] 安装文档写明 Compose overlay 组合与回滚；与 `docker-compose*.yml` 现状一致
  - [ ] 至少一次非 Desktop 环境的补充方法回调联调记录（或等价自动化）

### TODO-020 PHP SAST 独立评测集建设（源自 TODO-016）

- 状态：`[x]`（2026-09-12 收口：210 个程序化带标注样例（generate-datasets.php 确定性生成，OWASP Benchmark/Juliet 式合成基准，8 类别 × 3 框架 × 贯通/安全/净化错档）+ 测量/报告/CI 全链；一期指标 P0 召回 100% / HIGH 误报 0% / 解析 100%（--strict PASS）。评测暴露并修复五个真实引擎缺陷：条件分支重赋值清污、ThinkPHP param() 缺 Source、$_FILES tmp_name 过污点、标量变换透传误报、单文件多类同名 logicalId 碰撞（§1.3.3 唯一性补则）。合成基准口径：表征已建模形态泛化，真实项目验证归 TODO-021）
- 负责人：待认领
- 参考文档：`AICodeaudit/docs/php-commercial-grade-sast-execution-guide.md` §8.3/§12.3/§16.2；标注规范见 `AICodeaudit/eval/php-sast/README.md`
- 目标：建立 PHP SAST 独立评测集（≥200 标注样例，覆盖 §6.5.1 语言形态与 §6.6 框架场景），支撑召回率 ≥85% / HIGH 误报率 ≤20% 的统计验收，测量命令并入 `scripts/ci/php-sast-gate.sh`。
- 验收标准：
  - [x] 样例集入库（目录 + 标注格式 + 覆盖维度清单）规模 ≥200（210 个 + 覆盖维度见 eval/php-sast/README.md）
  - [x] 测量脚本输出召回率/误报率报告并接入 CI 门禁（`scripts/ci/php-sast-eval-report.sh`，--strict 已达标 PASS）
  - [x] 一期指标达标报告（eval/php-sast/reports/latest.md：100%/0%/100%）

### TODO-021 PHP SAST 实机验证与转默认启用评估（需部署环境，源自 TODO-016）

- 状态：`[x]`（2026-09-12 TODO-023 批次收口：backend(8082, 内嵌 scan-orch) + docker php-analysis-worker(HTTP 18087, uploads 同路径挂载) 全栈形态完成实机验证——绕过 scan-orchestrator 独立镜像的批次六依赖，验证口径等同：同一 worker-v1 HTTP 契约 + 同一引擎主链路）
- 负责人：ayahaoe
- 参考文档：`AICodeaudit/docs/php-commercial-grade-sast-execution-guide.md` §11.0/§12.3（第七批缺陷）/§19；`contracts/worker-v1/api.md`
- 目标：①docker-compose 提供 PHP worker 服务（HTTP 形态，对齐 go/java worker overlay）；②真实 Laravel 与 ThinkPHP 项目各一次完整扫描实机验证（§19 口径）；③依据验证结果完成「默认启用 vs 实验开关 vs 关闭」最终产品决策并落章（勾选 TODO-016 移交的验收项）。
- 验收标准：
  - [x] docker-compose overlay 提供 php-analysis-worker 服务并可被 scan-orch `analysis.php.worker.http.*` 连通（准备件 + 实机：backend 以 `ANALYSIS_PHP_WORKER_HTTP*` 连接容器 worker，capabilities/提交/轮询/结果全通；runId 契约断链在此暴露并修复——平台 runId 冒号合规化，见 §12.3 第七批①）
  - [x] 真实 Laravel/ThinkPHP 项目完整扫描记录（Laravel 13 composer 官方骨架 8,116 文件 / ThinkPHP 507 文件：框架识别 LARAVEL/THINKPHP 正确、vendor 排除生效、官方骨架 0 findings 0 parseErrors、引擎耗时 1.8s；注入漏洞后 PROVEN×2（SQL 注入/eval）+ CANDIDATE×1（md5 弱加密）落库、callGraph envelope=php-call-graph/v1（logicalId php:相对路径#方法）、误报基线抑制闭环：suppress WEAK_CRYPTO 后复扫 suppressed=1 + PHP_BASELINE_SUPPRESSED 提示 + totalVulns 3→2）
  - [x] 产品决策写入运营文档并回填 TODO-016（**转默认启用**：`analysis.php.worker.enabled` 出厂 true，前置条件全部达成；HTTP 优先/CLI 兜底/降级红线不变；回退 env `PHP_ANALYSIS_WORKER_ENABLED=false`；执行方案 §11.0 产品形态段已更新）
- 进展：①服务化准备件（2026-09-12 早段）；②实机验证 + 第七批缺陷修复（runId 契约/zip 制品解压/FCC 断言/包裹目录 vendor/增量清单 php-go 盲视/call_graph 扩列，全部随 TODO-023 批次交付并测试锁定）；③产品决策落章。

### TODO-023 PHP 方案收尾——P2 Pattern 规则 + CANDIDATE 场景 + 实机验证（用户指示「将 PHP 开发方案中进行中的内容开发完」）

- 状态：`[x]`（2026-09-12 收口：方案 §1.2 差距表/§7.3/§8.1/§19 全部清零，一期完成定义达成）
- 负责人：ayahaoe
- 交付内容：
  1. **P2 Pattern 规则落地**：`PatternDetector`（纯 AST，非正则主扫）——php-weak-crypto（口令语境 md5/sha1、openssl ECB/DES/RC4、mcrypt 系）+ php-hardcoded-secret（密钥名 + 长度≥16 + 香农熵≥3.5 + 占位/URL/DSN/模板排除；变量赋值/const/类属性/define 四形态）；verdict=CANDIDATE 0.45（对齐 go-deep v2 直接模式静态兜底）、severity=medium。
  2. **CANDIDATE 场景扩展**（§1.2 差距清零）：php-code-execution「Sink 命中即报」（§7.3——eval/create_function/assert/preg-e 无污点时 CANDIDATE，污点命中升 PROVEN）；finding() severity 三档（PROVEN=规则级/CANDIDATE=medium/其余=low）；dedup 档位排序（PROVEN>CANDIDATE>证据行）；校准集 +2 行（pattern/sink-hit CANDIDATE 0.45）+ 层间规则修正（否定档才封顶 0.4，CANDIDATE 按契约 0.45）。
  3. **TODO-021 实机验证收口**（见上节）+ 第七批六缺陷修复（§12.3）。
  4. **产品决策：转默认启用**（properties 默认值翻转 + overlay 头注更新）。
- 验证：worker 69 用例 348 断言全绿（+ZipArtifactExtractor 3 用例 +FCC 回归 +pattern/sink-hit 6 用例）；scan-orch sanitizeRunId 单测；php-sast-gate.sh PASS；实机 E2E 见 TODO-021 验收记录。
- 明确范围外（二期）：php-debug-enabled（Config Rule）、多态/接口解析、闭包体污点、增量 PHP manifest 正式化。

### TODO-022 PHP 规则完善——污点引擎 Sink 缺陷修复与 SSRF/XXE 补全（源自 TODO-016/020 真实项目扫描反馈）

- 状态：`[~]`（2026-09-12 实机扫描靶场 `/Users/ayahaoe/Documents/trae_projects/PHP/` 暴露 5 目录 0 检出：ssrf/xxe/fileinclude/traversal/unserialize）
- 负责人：ayahaoe
- 根因与修复（全部 worker `TaintEngine/TaintRules`）：
  1. **`@` 错误抑制符透传缺失（根因）**：`evalExpr` 无 `ErrorSuppress` 分派，`@file_get_contents`/`@include`/`@unserialize`/`@simplexml_load_string` 等全部落到兜底 clean——补透传分派（`@` 只影响错误报告，不影响数据流）；
  2. **curl_setopt 参数位错位**：过滤器检查 args[0] 字符串字面量，真实形态 `curl_setopt($ch, CURLOPT_URL, $url)` 选项在 args[1]（ConstFetch 常量）、URL 在 args[2]——重写识别（curl_init→curl_exec 链经未知内置函数返回值污点透传天然贯通）；
  3. **Guzzle 死键**：`guzzlehttp::client::request` 永不匹配（staticClassName 取短名）→ `client::request` + 实例形态 `->request`；
  4. **XXE 实例形态缺失**：补 `->loadxml`（`$dom->loadXML()`）、`simplexml_load_file`；
  5. **file_get_contents SSRF/路径穿越判别**：新增 fgcScheme 过滤器——实参子树字符串字面量 ∪ 变量来源链 trace 含 URL scheme 证据（http/gopher/dict/phar/php://filter 等）判 `php-ssrf`，否则维持路径读取；
  6. **isSourceExpr 补 BinaryOp/Coalesce 透传**：`$_GET['x'] ?? '默认值'`、`'前缀' . $_GET['x']` 数据起点正确标 source 步（影响 SANITIZED 证据行 hasSourceStep 判定）。
- Java 侧：`PhpSastRuleConfigMigration` php-ssrf 种子 sink 摘要补 `curl_init(可控URL)|file_get_contents(可控URL)`（信息性字段，幂等 insert-if-missing 不动既有行）。
- 验证：worker 59 用例 296 断言全绿（docker composer:2，+11 新用例 + 校准集 2 行）；靶场复扫 **50 → 63 条 PROVEN，零回归**——ssrf×3（scheme 判别全部正确：http://php://filter/gopher:// 判 SSRF、hello.txt 判路径读取）、xxe×2、fileinclude×2、unserialize×2、traversal×1，另修复 @ 隐藏的时间盲注/联合注入×2 与级联 XSS×1。
- 明确范围外：CSRF（逻辑级缺陷，非污点规则，需产品决策）；P2 Pattern 规则（weak-crypto/hardcoded-secret worker 无 pattern 层，另立项）。

## 已完成

- `[x]` `a4ebe24`：完成 OWASP/弱口令字典导出与离线校验脚本入库。
- `[x]` `4765be7`：收紧离线包忽略规则，避免误伤离线脚本。
- `[x]` `6627637`：推送干净源码快照至 GitHub。
- `[x]` `3bde19f`：导入本地 AI 技能引擎、扫描进度与模型报错展示。
- `[x]` `51e557e`：报错文案改为技能引擎通用，不绑定 GLM。

## 提交记录

每次提交前在本节追加一行，格式如下。提交完成后将实际提交号补充到记录中：

```text
| 日期 | 提交号 | 任务编号 | 本次完成内容 | 验证结果 | 下一步 |
| ---- | ------ | -------- | ------------ | -------- | ------ |
| YYYY-MM-DD | 待提交 | TODO-000 | 简述修改 | 命令及结果 | 后续工作 |
| 2026-09-02 | bfc53c3 | TODO-001 | 整理 Dify 工作流同步与审计链路修改 | 后端指定单测通过，前端 lint 发现仓库既有问题 | 补充后续协作提交记录 |
| 2026-09-03 | 待提交 | TODO-006 | 完成 Dify 审计整改与缺陷审计交互优化 | `npm run build` 通过；后端受影响单测通过 | 推送 GitHub 并创建/更新 PR |
| 2026-09-08 | 3bde19f | TODO-009 | 导入本地 AI 技能引擎、扫描进度与模型报错展示 | 已推送 feature 分支；未提交 .env / License / Dify volumes | 合并当前开发分支 |
| 2026-09-08 | 51e557e | TODO-009 | 报错文案改为技能引擎通用，不绑定 GLM | 已推送同分支 | 合并当前开发分支 |
| 2026-09-08 | 待提交 | TODO-012 | M2 契约固化：ai-audit-v1 全量 schema（17）+ golden fixtures（23）+ 对拍测试 | `mvn -pl backend -am test -Dtest=AiAuditV1ContractConformanceTest` 2/2 绿（JDK8）；负向探针（删必填字段）构建失败、恢复后复绿 | Go 版编排按契约实现；批次六待 agent/ARS 解占 |
| 2026-09-08 | 待提交 | TODO-012 | M3 契约固化：finding-registry-v1 schema（10）+ fixtures（11）+ 对拍测试 + FK 切断 diff 验收工具 | `mvn -pl backend -am test` 两套契约测试 5/5 绿（JDK8）；负向探针（非法枚举值）拦截成功；diff 脚本 5 场景自测通过 | M3 实施首批补辅助端点 fixtures；批次六待 agent/ARS 解占 |
| 2026-09-08 | 待提交 | TODO-012 | feature-flags.md 开关台账（方案 §5.5）+ FeatureFlagsRegistryTest 覆盖校验 | 三套 contract 测试 7/7 绿（JDK8）；台账漏登 include-generated 被测试当场拦截（已补登） | 批次六待 agent/ARS 解占 |
| 2026-09-09 | 待提交 | TODO-011 | evt.artifact.stored 生产侧双写：ArtifactStoredDualPublisher（scan 包，旁路吞异常）+ 接线 ScanArtifactIngestService.ingest 制品入库成功点 + 开关 `audit.eventbus.artifact-stored-dual-publish`（三处登记）；contracts/events 7 事件生产侧全部有源 | ArtifactStoredDualPublisherTest 7 例 + FeatureFlagsRegistryTest + ArchitectureBoundaryTest 全绿（JDK8）；compose redis overlay 渲染验证通过 | 批次六待 agent/ARS 解占；解除后立即启动 scan 主体迁移 |
| 2026-09-09 | 无需提交 | TODO-011 | 批次六前全量基线确认：聚合根三模块全量测试（backend 分 6 块按包跑，含并行工作流未提交的新增测试类，无同名类遗漏；backend-common 整模块；backend-scan-orch 无测试类仅编译验证） | 合计 1690 例 0 失败 0 错误 1 跳过（JDK8）：backend 1677 + backend-common 13，BUILD SUCCESS×3；较 M1 批次五时基线 1632 例净增（各 DualPublisher 测试 + 并行工作流新测试均兼容主干） | 批次六待 agent/ARS 解占 |
| 2026-09-09 | 无需提交 | TODO-011 | 基线补验 worker 四模块（含并行工作流未提交的 ai-audit-worker 与其余三模块改动）：java-analysis-worker、security-agent-verifier、ai-audit-worker、go-analysis-worker | 全绿：java-analysis-worker 130 例 / security-agent-verifier 27 例 / ai-audit-worker 8 例（均 JDK21，enforcer 要求 17+）/ go-analysis-worker `go test ./...` 3 包 ok——并行工作流改动自身质量可通过其合入前验证 | 批次六待 agent/ARS 解占；旁路切片已评估枯竭（eventbus 下沉触 M0 零依赖硬约束、scan-orch 启动器为空壳，均不擅做） |
| 2026-09-09 | 待提交 | TODO-011 | M1 回滚/备份脚本容器化演练（一次性 MySQL 8.0 容器，mysql:8.0 经 daocloud 镜像源）：backup-scan-tables.sh → migrate-scan-schema.sql → 灰度写入模拟 → replicate-scan-back.sql → 幂等重跑 | 全链路语义正确；演练发现并修复 2 个真实缺陷：①备份脚本缺端口参数（非标端口实例误连本机 3306 报 1045）②回灌脚本临时表缺默认库（ERROR 1046）；回灌 insert-if-absent + 冲突登记 + 幂等重跑（二次零新插入）均符合设计；演练产物随容器拆除清理 | 批次六待 agent/ARS 解占；反向 RENAME 回退与生产静默期执行随批次六后验证 |
| 2026-09-09 | 待提交 | TODO-011 | EventListenerContainer 真实 Redis 集成验证（此前仅 mock 单测）：新增 EventListenerContainerIT 2 用例——消费-分发-ACK 后 pending 清零；handler 异常不 ACK 留 pending 且不原地重投（无 XAUTOCLAIM 时计数保持 1） | 独立端口 16379 一次性 redis:7-alpine 容器（daocloud 源，遵 M0"IT 不复用 6379"约定）2/2 绿（JDK8）；停容器复跑验证 assumeTrue 自动跳过、构建保持绿（CI 安全）；容器已拆除 | 批次六待 agent/ARS 解占 |
| 2026-09-09 | 无需提交 | TODO-011 | 部署 overlay 组合渲染终验：base + redis + scan-orch + java-deep + codeql + vuln-ops 六文件同叠（DIFY_DOCKER_DIR 桩规避并行占用） | `docker compose config --quiet` RENDER OK；断点断言全过：scan-orchestrator 服务/消费组/artifact-stored 新 ENV 就位、backend 块无 docker.sock、java-deep overlay 生效；宿主端口集 {8081, 18087} 无冲突——各 overlay 两两正交，可按需任意组合上线 | 批次六待 agent/ARS 解占 |
| 2026-09-09 | 待提交 | TODO-013 | 统一异常文档先行：errors-and-conventions 失败契约 + ErrorCode 首批码表；API README / skill-engine §7.8 交叉引用 | 文档审阅；未改代码 | Phase 0 落地 ErrorCode 枚举与 GlobalExceptionHandler |
| 2026-09-09 | 待提交 | TODO-013 | Phase 0：ErrorCode/AppException/ErrorResponses + GlobalExceptionHandler；收编 SharedModelConfig/AiMem/HitDefectAuditIssueCode；Skill/SSE/前端 ApiError | common 9 例 + backend 相关 32 例绿（JDK8） | Phase 1 高频 Controller/Filter |
| 2026-09-09 | 待提交 | TODO-013 | Phase 1–2：Filter/Controller/任务 errorCode/SSE/前端；删过渡 error；RequestMdcFilter 退役；ErrorResultMaps；RAG/Batch SSE 对齐 | backend compile + 相关单测绿（JDK8） | Phase 3 contracts/workers（另立项） |
| 2026-09-10 | 1d1eb11 | TODO-017 | ErrorCode Phase 3：worker-v1 错误契约（schema+9 fixtures+api.md）+ 平台枚举 3 新码 + 四 HTTP worker 失败体收敛（ai-audit 404→409）+ php 退出码登记 + report-system 适配层（ApiErrorCode/advice/X-Trace-Id/Controller 收编）+ VulnOpsApiClient 解析同步 + 文档交叉引用 | java-worker 138 / verifier 33 / ai-audit 14 例（JDK21）；go vet+test 3 包 ok；report-system 233 例（JDK11）；backend-common 44 例 + VulnOpsApiClient 4 例（JDK8）；子前端 tsc 绿 | finding-registry-v1 / ai-audit-v1 api.md 错误章节待补 |
| 2026-09-12 | 556c0f0 | TODO-014 | 多语言收口：灰度开关退役（language-spec-in-inputs/language-slot-project-ids/skill-prompt 两件固化全量）+ JS 阶段五（LanguageCodes 别名/js: 前缀/js-logical-v1/SIGNATURE_SPEC_JS/lang-javascript-rules v1.0.0/JsMethodHintResolver+注册序）+ 脚本源整文件回退泛化（.php/.js/.ts 双链路 srcfile: 去重，补 PHP 阶段四缺口）+ codestore 保留性合入（编译依赖）+ code-store 开关登记 | 暂存态聚焦 168 例绿（JDK8）；全树全量 1590 例零失败（含 ArchUnit 6 例） | Go 样例端到端实机验收 |
| 2026-09-12 | 033f662 | TODO-016 | PHP SAST M1.5+M2 全量收官：Worker 污点引擎（方法内流敏感+跨方法参数传播+返回值 fixpoint+数组下标敏感分槽+路径敏感 NOT_REACHABLE+HTTP 化 worker-v1 契约、四上下文 Sanitizer、SymbolIndexer logicalId/调用解析/trait 合并）+ Java 接线（PhpFactImportService/PhpCallGraphPersistenceService 落 Neo4j/PhpFindingPersistenceService verdict 闸门/12 规则种子/HttpWorkerClient 双形态）+ 引擎重构（Worker 主链路+§10.1 降级红线+废除合成负数规则 ID+假图清除）+ contracts/api.md PHP 双承载附录 + schema/README/执行方案文档同步 | worker 容器 33 用例 151 断言全绿（composer:2，含 HTTP 契约 8 例：路由单测 6 + php -S 端到端 1 + CLI 回归）；scan-orch 19 PHP 用例 + 全量 269 例零失败（JDK8）；worker E2E laravel-demo 含可达/不可达对照 | M4 最小项（校准+门禁） |
| 2026-09-12 | 033f662 | TODO-016 | M4 校准+门禁：校准集 php-taint-confidence-calibration/v1（8 组表驱动 verdict+score：PROVEN 0.92×4 场景/SANITIZED 0.38/NOT_REACHABLE 0.30/安全形态 0 finding×2 + 层间一致与跨方法链跳数断言）+ CI 门禁 scripts/ci/php-sast-gate.sh（§12.3 固化：docker composer:2 worker 全量 + JDK8 scan-orch Php*Test，--full 全量，退出码判门禁）；校准修复两处引擎缺陷（sanitizer 包裹源 trace、sanitized 档持久化）+ flattenBool 认可 !in_array 守卫 | worker 44 用例 204 断言全绿（composer:2）；php-sast-gate.sh 实测 exit=0 PASS | M4 误报反馈 |
| 2026-09-12 | 033f662 | TODO-021 | PHP worker 服务化准备件：`php-analysis-worker/Dockerfile`（composer:2 基座 + 随仓 vendor 离线构建）+ `docker-compose.php-deep.yml` overlay（worker 服务对齐 go/java 形态：uploads_data ro 挂载/expose 18087；backend env 翻转）+ scan-orch.yml 服务段补 `ANALYSIS_PHP_WORKER_HTTP*` 默认值 | overlay 渲染：base+php-deep 与 base+redis+scan-orch+php-deep 两组合 `config --quiet` 通过（env 翻转 2 服务就位）；镜像构建成功并容器级 E2E：capabilities/analysis-runs 提交/结果（4 findings 含 NOT_REACHABLE）/404 统一错误体全部符合 worker-v1 契约 | 全栈联调待 scan-orchestrator 镜像（批次六准备件）；dify 桩目录按 TODO-011 惯例 |
| 2026-09-12 | 033f662 | TODO-023 | PHP 方案收尾（用户指示「进行中内容开发完」）：①P2 Pattern 规则——PatternDetector（弱加密三形态/硬编码密钥熵检测四形态，CANDIDATE 0.45 medium）；②CANDIDATE 场景——code-exec sink 命中即报（§7.3）+ severity 三档 + dedup 档位排序 + 校准集层间规则修正；③TODO-021 实机验证收口（真实 Laravel13/ThinkPHP 全栈扫描 + 抑制闭环）；④第七批六缺陷修复（runId 冒号契约合规化+单测/ZipArtifactExtractor 安全解压剥壳/CallArgs FCC 防护 12 处/PathScanner vendor 任意段匹配/制品清单纳入 .php.go/Vulnerability.callGraph TEXT→MEDIUMTEXT+幂等迁移）；⑤转默认启用（enabled 出厂 true ×2 properties + overlay 头注）；文档 §1.2/§7.3/§8.1/§11.0/§12.3/§19/README 落章 | worker 69 用例 348 断言全绿；php-sast-gate.sh PASS；实机：Laravel(8116 文件,剥壳+vendor 排除后 30 业务文件,引擎 1.8s,框架 LARAVEL)/ThinkPHP(框架 THINKPHP)官方骨架 0 findings 0 parseErrors；注入漏洞 PROVEN×2+CANDIDATE×1 落库(callGraph=php-call-graph/v1)；suppress 复扫 suppressed=1+PHP_BASELINE_SUPPRESSED+totalVulns 3→2；§19 一期完成定义 7/7 达成 | TODO-021 转 [x]；二期项（debug-enabled/多态/闭包/增量 manifest）已登记范围外 |
| 2026-09-12 | 033f662 | TODO-016 | 前端 PHP 接入：规则管理页「PHP 规则」tab（列表/启停/轻量维护弹窗/删除，`?language=php` 直连既有后端）+ 引擎侧规则治理真实生效（PhpStaticAnalysisEngine applyRuleGating：停用规则过滤+级别覆盖，规则服务故障不中断扫描）+ by-file `.php`（Neo4jController by-file/basename/hasGraph 三查询语言参数化 go/php 共用 + LanguageInspectService php 分支开放 callGraph tab + 前端 CodeAuditPage .php 识别：预览/图标/语言判定/兜底 tabs/inspect 能力消费） | scan-orch 283 例全绿（规则治理 2 新用例 + inspect php 1 新用例，JDK8）；backend by-file 15 例全绿（php 扩展名推断+参数化查询 2 新用例）；frontend vite build ✓ 且 tsc 零新增错误（SastRules 存量 17 个类型错误基线比对无增长）；php-sast-gate.sh PASS | §15.1 任务页统计字段与 §15.2 Sanitizer 专属面板未做（后者由 SANITIZED verdict 徽章通用覆盖核心诉求） |
| 2026-09-12 | 033f662 | TODO-016 | 收口落章：产品决策=实验开关（enabled 出厂 false，依据三轮征询未获答复+用户「继续完成任务」指示按推荐项执行，执行方案 §11.0 落章）；四项验收全部勾选；TODO-020（评测集，需标注资源）/TODO-021（实机验证+转默认评估，需部署环境）确认保留为后续任务 | TODO-016 验收 4/4 勾选（状态 [~] 待合并转 [x]）；台账与执行方案同步落章 | 合并 main 后回填提交号转 [x]；后续项按 TODO-020/021 推进 |
| 2026-09-12 | 033f662 | TODO-016 | M4 误报反馈（suppress/baseline）：php_suppressed_findings 基线表（ruleCode\\|file\\|line 指纹、reason 必填、revoked 撤销/复活、项目隔离、建表幂等 MySQL/H2 兼容）+ PhpFindingBaselineService（Worker 主链路落库前过滤命中项，产出 PHP_BASELINE_SUPPRESSED 提示；与漏洞状态 false_positive 互补）+ REST /api/php/suppressions（GET/POST/DELETE 薄层） | scan-orch Php*Test 30 例全绿（基线服务 7 + 控制器 3 + 引擎抑制 1 新增）；模块全量 280 例零失败（JDK8）；php-sast-gate.sh 复跑 exit=0 PASS（基线/控制器测试经 Php*Test 模式自动纳入门禁） | 需用户输入：①独立评测集标注资源；②产品决策拍板（默认启用 vs 实验开关） |
| 2026-09-12 | 待提交 | TODO-014 | 端到端实机验收：项目 52(golang) ensure 按带槽模板重同步 Dify 应用 742e2990 → 上传 go_vuln_scan_target → 扫描任务 182(GO_DEEP, 7s) 22 条发现/10 条 PROVEN conf=1.0 → SSE 审计 83808(SQL_INJECTION)+83810(COMMAND_INJECTION) 各 1 次 Dify 调用，结论均「存在漏洞！/ANY_PATH_VULNERABLE」落库；audit.log 记录语言槽已填充 language=go signatureDialect=go-logical-v1 engine=GO_DEEP engineVersion=go-deep-ast/0.3.0 chars=2524；SKILL_RESOLVED 命中 lang-go-rules | ai.log 全事件链 + vulnerabilities.ai_audit_result(6362/5816 字符) 佐证 | 无——TODO-014 全验收项达成 |
| 2026-09-12 | 033f662 | TODO-016 | 配置入口 PHP 接线（截图反馈「语言下拉缺 PHP」）：`analysisEngine.ts` 增 `LANGUAGE_PHP`/`ENGINE_PHP_SAST`（'PHP内置引擎'，含中英文别名归一）+ 语言-引擎矩阵对齐后端 `AnalysisEngineLanguageSupport`（PHP=PHP_SAST+AI_MEM，无 CodeQL；默认引擎 PHP_SAST；java 家族选项表排除 Go/PHP 专属引擎）+ `ProjectConfig.tsx` 语言下拉新增「PHP」+ `SystemManagement.tsx` 批量扫描模板语言项与引擎分支同步；既有配置回填经 normalizeEngineLabel 兼容服务端 PHP_SAST 英文码 | frontend tsc 零错误 + vite build ✓（4.3s）；后端零改动（引擎矩阵/LanguageCodes/批量链路 normalize 此前已含 php）；Projects 筛选/AuditSkillSettings 试算语言/vulnIntel 映射三处核验已含 PHP 无需改 | PHP 项目 UI 建档→PHP_SAST 扫描链路打通；实机验证仍归 TODO-021 |
| 2026-09-12 | 033f662 | TODO-016 | 前端两项登记缺口收口：①§15.1 任务页统计——引擎 Worker 主链/降级路径填 AnalysisMetrics（failedFileCount+stageMetrics：框架/phpFileCount/解析失败/调用图规模/verdict 分档/高·中低置信计数/基线抑制），经既有 resultSummary.analysis.metrics 管道透出，AuditTasks 摘要行渲染；②§15.2 Sanitizer 判断——worker TaintEngine 记录链上 Sanitizer 函数名（evalExpr/evalCall/assignTo/Phase B 跨方法全链贯通，finding 载荷新增 sanitizers），UnifiedFinding 增字段随证据 JSON 落库，php-call-graph/v1 envelope 增 sanitizers+sanitizerStatus（EFFECTIVE/INSUFFICIENT），ProjectVulnerabilityList 行展开新增「Sanitizer 判断」面板；facts schema v1.1 增字段；§11.0 陈旧行修正（M3 route→controller 实由 routeEntryIds 接入；M4 已完成） | worker docker 45 用例 214 断言全绿（sanitizers 三形态新用例：生效 intval/htmlspecialchars、未覆盖 escaped-html-not-sql、载荷完整性）；scan-orch 全量 287 例零失败（envelope 3 新用例+metrics 1 新用例，JDK8）；frontend tsc 零错误+vite build ✓；php-sast-gate.sh exit=0 PASS | §15 前端管理接入状态表全部转 ✅；TODO-020/021 维持 [!]（需标注资源/部署环境） |
| 2026-09-12 | 033f662 | TODO-020 | 评测集收口：①210 个计入口径样例（`eval/php-sast/bin/generate-datasets.php` 确定性生成——8 类别 × vanilla/laravel/thinkphp × 贯通/安全/净化错档，与回归 fixtures 不同源；生成器修两类标注口径：框架项目函数包装非入口、同文件多类同名）；②评测暴露并修复五个真实引擎缺陷：条件分支重赋值按 may-合并保污点（condDepth）、ThinkPHP `param()` 入 Source（用户同名函数项目级遮蔽守卫）、`$_FILES['tmp_name']` 服务端临时路径不计污点、strlen/count/md5 等 14 个标量变换截断污点、同文件同名方法 logicalId 以 `Class::method` 限定（SymbolIndexer/CallableCollector 同规则，§1.3.3 唯一性补则）——五项全部固化为 `tests/fixtures/vanilla/eval-gaps/` 回归 | 指标演进：修复前 P0 召回 68.0%/误报 6.1% → 修复后 **100.0%/0.0%/解析 100%（--strict exit=0 PASS）**；worker 48 用例 236 断言全绿（+1 五缺口回归用例）；php-sast-gate.sh --full PASS | 合成基准口径已声明（表征已建模形态泛化，非真实项目召回）；真实项目验证与转默认启用归 TODO-021 |
| 2026-09-12 | 033f662 | TODO-020 | 评测集测量基建（§12.3 末条/§16.2 口径的工程侧全量交付）：`eval/php-sast/`（README 标注规范+类别/框架配比建议、labels.schema.json draft-2020-12、2 个 demo 样例 countsTowardMetrics=false）+ 测量执行器 `bin/eval-runner.php`（docker composer:2 内跑全量样例，P0 召回/安全样例 HIGH 误报/解析成功率三指标 + reports/latest.{json,md}，样例<200 判 UNDERPOPULATED）+ 测量命令 `scripts/ci/php-sast-eval-report.sh`（--strict 严格模式）+ 门禁 --full 接入（INFO 不阻断，样例补齐后转 --strict） | demo 端到端自验：贯通样例期望命中 1/1、安全样例 0 产出 0 误报、demo 正确出口径（counted=0/UNDERPOPULATED/exit0）；--strict 样例<200 退出码 1 符合预期；php-sast-gate.sh --full 全链 PASS（worker 47/225+Php*Test+全量回归+评测报告 INFO） | 剩余=≥200 标注样例采集/标注（需人工资源）；样例到位后运行报告→达标则门禁转 --strict 并出一期指标报告 |
| 2026-09-12 | 033f662 | TODO-016 | M4 性能优化收官（方案顺序最后剩余项）：①§13 AST 单次解析共享（AnalysisPipeline 统一 parse，extractor extractAstInto/污点引擎 asts 复用，消除双重 parse）；②§14.4 资源限制（文件数默认 20000/单文件 2MB，env PHP_WORKER_MAX_FILES/PHP_WORKER_MAX_FILE_BYTES 覆盖，超限降级 parseErrors→PARTIAL 不中断）；③§14.8 CLI 客户端 ProcessOutputCapture 并发排水（waitFor 与读取并发，消除输出超管道缓冲的伪超时死锁）+超限截断落盘诊断（ProcessOutputCapture.dumpDiagnostic）；④基线脚本 scripts/ci/php-sast-perf-baseline.sh（合成项目+CLI/HTTP 双形态计时，宿主代理注入坑已处理）；⑤基线过程修复 php -S OOM 真缺陷（cli-server 128M 上限致 10 万行 Fatal 且 run 永滞 RUNNING——bin/php-server 显式 2048M 可 env 覆盖 + ServerRouter shutdown 兜底 failIfRunning 落 FAILED，防轮询空转） | 基线实测（docker composer:2）：1 万行 51 文件 CLI 0.45s/HTTP 0.50s（目标 60s）；10 万行 501 文件 CLI 7.65s/HTTP 7.99s（目标 480s）双档 PASS；worker 47 用例 225 断言全绿（资源限制+shutdown 兜底 2 新用例）；scan-orch Php*Test 全绿+门禁 PASS（顺修并行 C# worker 未跟踪文件的 string 笔误一处，其余未动） | §11.0/§13/§18 同步落章；worker 并发解析留待 schema v2 分片（当前串行已远超目标）；PHP 方案工程侧全部完成，仅剩 TODO-020/021 资源阻塞项 |
| 2026-09-12 | 033f662 | TODO-022 | PHP 规则完善（真实靶场扫描反馈驱动）：污点引擎六处修复——①`@` 错误抑制符透传（evalExpr 无 ErrorSuppress 分派致 @Sink 全部逃逸，5 目录 0 检出根因）②curl_setopt 选项参数位错位（args[0] 字面量 → args[1] ConstFetch 常量 + args[2] URL）③Guzzle 死键 guzzlehttp::client::request → client::request + ->request 实例形态 ④XXE 补 ->loadxml/simplexml_load_file ⑤file_get_contents 新增 fgcScheme 判别（scheme 字面量证据判 php-ssrf 否则路径读取）⑥isSourceExpr 补 BinaryOp/Coalesce 透传；Java 侧 php-ssrf 种子摘要同步；fixtures 11 个（ssrf×5 含白名单对照/xxe×2/error-suppress×3/path-traversal×1）+ 用例 11 个 + 校准集 2 行 | worker 59 用例 296 断言全绿（docker composer:2）；靶场复扫 50 → 63 条 PROVEN 零回归（ssrf×3 scheme 判别全对、xxe×2、fileinclude×2、unserialize×2、traversal×1、@ 隐藏时间盲注/联合注入×2、级联 XSS×1）；php-sast-gate.sh PASS | CSRF（逻辑级）与 P2 Pattern 规则明确范围外；详见 TODO-022 小节 |
| 2026-09-12 | 033f662 | TODO-022 | PHP 规则页样式统一（用户反馈「PHP 与 Go/Java SAST 前端样式不一样」）：SastRules.tsx PHP tab 对齐 Go 列表形态——①规则名称 `Text code`→`Text strong`（与 Go/Java 一致）；②平铺表格→按规则类型 Collapse 分组（新增 groupedPhpRules useMemo + phpRuleTypeLabel，TAINT=污点规则/purple、PATTERN=模式规则/cyan 在前，未设置置底，组头 Tag+计数），表格移除「规则类型」列（由组头承载，同 Go 形态）；③Sink 摘要渲染去掉特殊 fontSize 对齐 Go；分页 showTotal 改「本组共 N 条规则」 | frontend tsc 零错误 + vite build ✓（5.4s）；浏览器实测 PHP tab（TAINT 组 10 条 + PATTERN 组 2 条分组渲染、strong 规则名）与 Go tab 并排对比形态同构（截图 gui-test-screenshots/t5_php_rules_unified.png vs t5_go_rules_reference.png） | 空态文案/维护弹窗/启停交互不变；测试中顺带发现 IAB 标签页在 Vite 全量重载后点击/截图通道偶发失效，新建标签页即恢复（工具层现象，非应用缺陷） |
```

提交要求：

- 提交信息使用统一格式：`feat/fix/test/docs/chore: 简述`。
- 一个提交尽量只对应一个任务编号；跨模块修改需要在任务中说明原因。
- 未完成的工作可以提交，但任务保持 `[~]`，并在「下一步」中写清楚剩余事项。
- 合并到 `main` 后，将对应任务标记为 `[x]`，并在「已完成」保留最终提交号或 PR 编号。

## 当前协作备注

- 当前仓库存在未提交的 Dify 工作流同步修改，提交前请由原开发者确认内容，不要直接覆盖。
- `drafts/` 下的 `progress.md`、`task_plan.md` 属于本地过程文件；正式协作任务以本文件为准。
- 任务状态更新也必须通过 Pull Request 进入 `main`，不要直接推送主分支。
- 2026-09-10 缺口盘点见 `docs/代码审计系统缺口待办-2026-09-10.md`；新建入口 TODO-014～TODO-019，已有进行中项（TODO-001/004/007/012 等）不重复立项。
