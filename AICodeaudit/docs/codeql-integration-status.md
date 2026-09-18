# CodeQL 集成现状

## 当前成熟度

- 当前整体成熟度介于 `L3` 与 `L4` 之间。
- 已具备端到端链路：项目引擎配置 -> 后端分发路由 -> CodeQL 执行 -> SARIF 解析 -> 漏洞落库 -> 前端结果展示。
- 但治理能力部分仍处于 MVP 阶段（清理策略、执行控制、调度能力、深度可观测性）。

## 证据映射

- 路由分发与引擎决策：[backend/src/main/java/com/codeaudit/code_audit_backend/controller/SastRuleController.java](backend/src/main/java/com/codeaudit/code_audit_backend/controller/SastRuleController.java)
- CodeQL 主流程编排：[backend/src/main/java/com/codeaudit/code_audit_backend/audit/codeql/CodeQlEngine.java](backend/src/main/java/com/codeaudit/code_audit_backend/audit/codeql/CodeQlEngine.java)
- Docker CLI 执行封装：[backend/src/main/java/com/codeaudit/code_audit_backend/audit/codeql/CodeQlCliRunner.java](backend/src/main/java/com/codeaudit/code_audit_backend/audit/codeql/CodeQlCliRunner.java)
- SARIF 到漏洞领域模型映射：[backend/src/main/java/com/codeaudit/code_audit_backend/audit/codeql/CodeQlFindingMapper.java](backend/src/main/java/com/codeaudit/code_audit_backend/audit/codeql/CodeQlFindingMapper.java)
- 自动化审计触发与进度展示：[frontend/src/pages/CodeAuditPage.tsx](frontend/src/pages/CodeAuditPage.tsx)
- 项目级引擎配置入口：[frontend/src/pages/ProjectConfig.tsx](frontend/src/pages/ProjectConfig.tsx)
- 运行时参数配置：[backend/src/main/resources/application.properties](backend/src/main/resources/application.properties)

## 集成流程图

```mermaid
flowchart TD
  uiConfig[ProjectConfigEngineSelect] --> saveCfg[SaveProjectConfigEngine]
  uiAudit[CodeAuditPageAutoAudit] --> apiAutoAudit[POST_api_sast_rules_auto_audit]
  apiAutoAudit --> loadCfg[LoadProjectConfigByProjectId]
  loadCfg --> engineDecision{resolvedEngine}

  engineDecision -->|"CodeQL"| codeqlEngine[CodeQlEngineExecute]
  engineDecision -->|"内置引擎_or_spotbug"| builtinEngine[SastRuleNeo4jEngineExecute]
  engineDecision -->|"不支持的值"| badReq[Return400UnsupportedEngine]

  codeqlEngine --> extractPkg[ExtractArchiveToTempSrc]
  extractPkg --> dbCreate[CodeQLDatabaseCreate]
  dbCreate --> dbUpgrade[CodeQLDatabaseUpgrade]
  dbUpgrade --> dbAnalyze[CodeQLDatabaseAnalyzeSarif]
  dbAnalyze --> sarifParse[ParseSarifFindings]
  sarifParse --> findingMap[MapToVulnerabilityDTO]
  findingMap --> vulnSave[PersistVulnerabilityRecords]
  vulnSave --> apiResp[AutoAuditResponseWithEngineAndResult]

  uiAudit --> pollProgress[GET_api_sast_rules_codeql_progress]
  pollProgress --> progressMgr[ProgressManagerStatus]
  progressMgr --> uiAudit

  apiResp --> defectView[DefectAuditAndVulnerabilityPages]
```

## 分层评分

- 接入层：`L4`（项目级引擎选择与后端分发已打通）。
- 执行层：`L3`（已具备 `database create/upgrade/analyze` 与 Docker 化执行）。
- 数据层：`L4`（SARIF 结果已映射并落库到现有漏洞模型）。
- 交互层：`L4`（已具备 CodeQL 专属进度轮询与状态展示）。
- 治理层：`L2-L3`（队列、重试、资源隔离、清理闭环仍待完善）。

## 现存缺口

- `CodeQlEngine` 的工作目录清理尚未完全实现（临时目录删除仍为占位逻辑）。
- 引擎值治理虽有一定约束（`unsupported` 返回 400），但仍保留兼容回退路径，可能掩盖配置质量问题。
- CodeQL 流程仍在请求链路中同步执行，缺少显式任务队列和并发保护。
- 可观测信息已有基础日志，但缺少可长期分析的结构化阶段指标。

## 一句话评估

当前 CodeQL 集成已达到“可用业务版 MVP+”：核心扫描与落库闭环完整，但距离平台级稳定生产能力仍需补齐运维与治理能力。

## 运维与治理能力补齐方案

### 目标状态

- 将治理层从 `L2-L3` 提升到 `L4+`，做到“可控、可观测、可恢复、可审计”。
- 把同步请求式扫描升级为任务化扫描，避免长请求阻塞与并发失控。
- 为失败重试、资源隔离、容量规划、审计追踪提供统一机制。

### 分阶段落地（建议 3 个里程碑）

- `P0（1-2 周）`：稳定性兜底  
  完成临时目录清理、超时与取消、并发上限、结构化日志。
- `P1（2-4 周）`：任务化与可恢复  
  引入任务队列、状态机、失败重试、幂等防重、阶段级指标。
- `P2（4-8 周）`：平台化治理  
  引入资源配额、多租户隔离、规则包版本治理、SLO/告警闭环。

### 能力补齐清单（按优先级）

- `P0-1 清理闭环`  
  在 `CodeQlEngine` 中实现 `workDir` 递归删除（`finally` 强制执行，失败记 warn），并增加定时兜底清理任务（按 TTL 扫描遗留目录）。
- `P0-2 超时与中断`  
  给 `docker run` 增加最大执行时长（如 30-60 分钟可配置）；超时后 kill 子进程并标记任务失败，避免僵尸任务。
- `P0-3 并发闸门`  
  在后端增加 CodeQL 扫描并发上限（如 semaphore），超过上限返回“排队中/稍后重试”。
- `P0-4 结构化日志`  
  统一日志字段：`traceId, projectId, taskId, engine, stage, durationMs, exitCode, errorCode`，便于聚合检索。
- `P1-1 任务队列`  
  将 `/auto-audit` 改为“创建任务并立即返回 taskId”，后台异步执行；前端改为轮询任务状态而非只轮询进度值。
- `P1-2 状态机`  
  建立任务状态：`PENDING -> RUNNING -> SUCCESS|FAILED|CANCELLED|TIMEOUT`，并记录每阶段开始/结束时间。
- `P1-3 重试策略`  
  对可恢复错误（网络抖动、镜像拉取失败）做有限次指数退避重试；对业务错误（配置缺失、引擎非法）不重试。
- `P1-4 幂等防重`  
  同一 `projectId + codeRevision + engine` 在运行中禁止重复入队；重复请求返回已有任务信息。
- `P1-5 结果一致性`  
  采用“任务级事务边界”：只有扫描成功才覆盖旧结果；失败不污染已有有效漏洞数据。
- `P2-1 资源配额`  
  按项目/租户配置 CPU、内存、磁盘上限，并将配额参数透传到 Docker 运行参数。
- `P2-2 规则与版本治理`  
  固化 CodeQL 规则集版本、镜像版本、语言包版本，支持灰度升级和回滚。
- `P2-3 可观测性平台`  
  建立核心指标：成功率、P95 耗时、队列等待时长、失败原因 TopN、单阶段耗时分布。
- `P2-4 告警与 SLO`  
  设定 SLO（如日成功率 > 98%、P95 < 20min），并对超时率/失败率/队列积压做自动告警。

### 建议新增的数据模型

- `audit_task`（任务主表）：`taskId, projectId, engine, status, triggerUser, revision, createdAt, startedAt, finishedAt, errorCode, errorMessage`。
- `audit_task_stage`（阶段表）：`taskId, stageName, status, startAt, endAt, durationMs, metadataJson`。
- `audit_task_log_ref`（可选）：关联外部日志系统索引，支持从页面一跳定位日志。

### 建议新增接口

- `POST /api/sast-rules/auto-audit`：创建任务并返回 `taskId`（兼容期可同时返回旧字段）。
- `GET /api/audit-tasks/{taskId}`：查询任务状态与摘要。
- `GET /api/audit-tasks/{taskId}/stages`：查询阶段级进度。
- `POST /api/audit-tasks/{taskId}/cancel`：取消任务。
- `GET /api/audit-tasks?projectId=...`：查询历史任务，支撑审计追踪。

### 运维治理架构示意

```mermaid
flowchart TD
  userReq[UserAutoAuditRequest] --> apiCreate[CreateAuditTaskAPI]
  apiCreate --> taskStore[(AuditTaskTable)]
  apiCreate --> queue[TaskQueue]
  queue --> worker[CodeQLWorkerPool]
  worker --> limit[ConcurrencyAndQuotaGuard]
  limit --> codeqlRun[DockerCodeQLRun]
  codeqlRun --> stageStore[(AuditTaskStageTable)]
  codeqlRun --> vulnStore[(VulnerabilityTable)]
  worker --> metrics[MetricsAndTracing]
  worker --> logSys[StructuredLogs]
  metrics --> alert[AlertAndSLO]
  logSys --> alert
  uiPoll[FrontendTaskPolling] --> apiTask[TaskStatusAPI]
  apiTask --> taskStore
  apiTask --> stageStore
```

### 验收标准（治理补齐）

- 任务执行失败后，工作目录残留率接近 0（可通过每日巡检任务验证）。
- 高峰期并发受控，无明显请求雪崩或 Docker 资源抢占导致的系统抖动。
- 任意一次失败可追踪到：任务、阶段、错误码、日志链路。
- 同一代码版本重复触发不会产生重复并发任务。
- 关键 SLO 可持续达标，并具备自动告警与回溯能力。
