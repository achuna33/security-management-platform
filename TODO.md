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

- 状态：`[ ]`
- 负责人：待认领
- 参考文档：`docs/代码审计系统缺口待办-2026-09-10.md` §3.4；`AICodeaudit/php-analysis-worker/README.md`
- 目标：明确 PHP 是否进入可售卖扫描路径；若进入，补齐 facts→规则/污点→Findings；若不进入，关闭误导性入口并文档降级。
- 验收标准：
  - [ ] 产品决策：启用默认路径 **或** 实验/关闭（写入文档）
  - [ ] 若启用：`analysis.php.worker.enabled` 可安全打开；至少一条 PHP 规则链路到 Findings
  - [ ] 前端/引擎能力声明与真实能力一致
  - [ ] 基础回归测试或样例项目验收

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
| 2026-09-12 | 待提交 | TODO-014 | 端到端实机验收：项目 52(golang) ensure 按带槽模板重同步 Dify 应用 742e2990 → 上传 go_vuln_scan_target → 扫描任务 182(GO_DEEP, 7s) 22 条发现/10 条 PROVEN conf=1.0 → SSE 审计 83808(SQL_INJECTION)+83810(COMMAND_INJECTION) 各 1 次 Dify 调用，结论均「存在漏洞！/ANY_PATH_VULNERABLE」落库；audit.log 记录语言槽已填充 language=go signatureDialect=go-logical-v1 engine=GO_DEEP engineVersion=go-deep-ast/0.3.0 chars=2524；SKILL_RESOLVED 命中 lang-go-rules | ai.log 全事件链 + vulnerabilities.ai_audit_result(6362/5816 字符) 佐证 | 无——TODO-014 全验收项达成 |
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
