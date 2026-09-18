# 统一异步扫描任务 — 最优改造方案

> **版本**：v1.0  
> **日期**：2026-05-31  
> **状态**：设计稿（评审通过后实施）  
> **关联**：[ci-cd-design.md](./ci-cd-design.md) · Phase 0

---

## 1. 设计目标

| 目标 | 说明 |
|------|------|
| **一条链路** | Web UI、CI、未来 Webhook 共用同一扫描任务模型 |
| **功能等价** | 覆盖现有「Neo4j 解析 → SAST/CodeQL → 污点 → 落库」全部能力 |
| **异步优先** | HTTP 秒级返回 `taskId`；长耗时在 Worker 内执行 |
| **可追踪** | 进度、结果、漏洞均绑定 `taskId`；支持 CI 门禁快照 |
| **最小破坏** | 分阶段迁移；过渡期保留旧 API 桥接 |

---

## 2. 现状问题（必须解决）

### 2.1 三套并行路径

```
路径 A（Web UI 主流程）
  CodeAuditPage → GET save-method-call-graph（后台 Thread + ProgressManager@projectId）
               → POST auto-audit（同步 HTTP）
               → SastRuleNeo4jEngine / CodeQlEngine
               → 漏洞无 audit_task_id

路径 B（audit-tasks）
  AuditTasks 页 → POST audit-tasks/upload
               → AuditTaskProcessor（线程池 + DB 进度@taskId）
               → JarBytecodeAnalyzer / SimpleAuditEngine（遗留 Demo）
               → 漏洞有 audit_task_id，但与 A 不一致

路径 C（CI 计划）
  期望 → audit-tasks → 实际落到路径 B，结果不可信
```

### 2.2 进度双轨且不可靠

| 机制 | 键 | 持久化 | 问题 |
|------|-----|--------|------|
| `ProgressManager` | `projectId` | 内存 | 重启丢失；同项目并发互相覆盖 |
| `audit_tasks.progress_*` | `taskId` | MySQL | 仅路径 B 使用，且未接真实引擎 |

### 2.3 落库语义分裂

- 路径 A：`vulnerabilityService.addVulnerabilityReturnId()`，`audit_task_id = null`
- 路径 B：`AuditTaskProcessor.saveVulnerabilities()`，有 taskId 但数据不可信
- Web UI 覆盖扫描：`deleteByProjectId` 清全项目，无版本快照

---

## 3. 方案选型

### 3.1 曾考虑的三种方案

| 方案 | 描述 | 结论 |
|------|------|------|
| **A. 仅改 AuditTaskProcessor** | 把真实引擎塞进 `executeAudit()` | ❌ Neo4j 解析逻辑锁在 `Neo4jController` 800+ 行，无法复用 |
| **B. 拆成两个 Task**（解析 Task + 扫描 Task） | CI/Web 编排两次 | ❌ 两个 taskId、双倍轮询、失败补偿复杂 |
| **C. 单 Task + 内部 Stage**（推荐） | 一个 `audit_task` 驱动完整流水线 | ✅ 一个 taskId、进度统一、CI/Web 最简单 |

### 3.2 最优方案：单 Task 流水线（Scan Pipeline）

**一个 `audit_tasks` 记录 = 一次完整扫描**（从准备到落库），内部按 Stage 顺序执行。

```mermaid
stateDiagram-v2
  [*] --> QUEUED
  QUEUED --> PREPARE: Worker 拾取
  PREPARE --> PARSE_CALLGRAPH: 内置引擎 / 未 skip
  PREPARE --> SAST_SCAN: CodeQL + skipCallGraph
  PARSE_CALLGRAPH --> SAST_SCAN: 成功
  PARSE_CALLGRAPH --> FAILED: 失败
  SAST_SCAN --> PERSIST: 引擎返回
  SAST_SCAN --> FAILED
  PERSIST --> SUCCESS
  FAILED --> [*]
  SUCCESS --> [*]
```

**不采用「两个 HTTP + 前端编排」的原因**：现有 Web UI 已经是在前端串 Neo4j 和 auto-audit，把编排**下沉到 Worker** 才能同时 Fix CI 和简化前端。

---

## 4. 目标架构

### 4.1 组件职责

```
com.codeaudit.code_audit_backend.scan
├── ScanPipelineService          # 创建任务、幂等、入队、项目互斥
├── ScanPipelineWorker           # Stage 编排（替代 executeAudit 主体）
├── CallGraphParseFacade         # 从 Neo4jController 抽出的解析能力
├── ScanExecutionContext         # taskId, projectId, fileUuid, engine, flags
├── ScanProgressReporter         # 统一写 audit_tasks 进度
└── ScanStage                    # 枚举：QUEUED/PREPARE/PARSE_CALLGRAPH/SAST_SCAN/PERSIST/DONE/FAILED

改造现有引擎（签名扩展，行为不变）：
├── SastRuleNeo4jEngine.executeForTask(ctx)
├── CodeQlEngine.executeForTask(ctx)
└── VulnerabilityService         # 落库必须带 auditTaskId
```

**保留 `AuditTaskProcessor`**：作为调度壳（线程池、重试、超时、取消、背压），内部改为调用 `ScanPipelineWorker.run(ctx)`，删除 `JarBytecodeAnalyzer` / `SimpleAuditEngine` / `getSampleCode`。

### 4.2 数据流

```mermaid
sequenceDiagram
  participant Client as Web / CI
  participant API as ScanPipelineService
  participant DB as audit_tasks
  participant Worker as ScanPipelineWorker
  participant Parse as CallGraphParseFacade
  participant Engine as SAST Engine

  Client->>API: POST /api/scan-tasks
  API->>DB: INSERT pending, idempotencyKey
  API-->>Client: 202 { taskId }
  API->>Worker: enqueue(taskId)

  Worker->>DB: PREPARE (5%)
  Note over Worker: 校验 file_uuid / 完整性<br/>可选 prepareProjectRescan

  alt 内置引擎 或 需要调用图
    Worker->>Parse: parseCallGraph(projectId, fileUuid)
    Parse-->>Worker: ok / fail
    Worker->>DB: PARSE_CALLGRAPH (10-45%)
  end

  Worker->>Engine: executeForTask(ctx)
  Engine-->>Worker: 漏洞列表 / 引擎内已落库
  Worker->>DB: SAST_SCAN (45-90%)

  Worker->>DB: PERSIST, resultSummary, SUCCESS
```

---

## 5. Stage 详细设计

### Stage 0 — QUEUED（0%）

- `AuditTaskProcessor` 线程池拾取
- 检查 `cancelRequested`、项目级互斥锁

### Stage 1 — PREPARE（1–5%）

| 步骤 | 说明 |
|------|------|
| 校验 `project_config` | 存在且 `file_uuid` 非空 |
| 完整性校验 | 复用 `UploadArtifactIntegrityService.assertIntact` |
| 覆盖策略 | `overwrite=true`（默认）→ `prepareProjectRescan`；`false` → 仅新 task 快照（CI baseline 预留） |
| 解析引擎 | 读 `project_config.engine`，task 可 override |

**删除**：无 file_uuid 时跑 sample 代码（Demo 行为）。改为 **fail fast** 并明确错误信息。

### Stage 2 — PARSE_CALLGRAPH（5–45%）

**条件**：

| 引擎 | 默认 |
|------|------|
| 内置引擎 | **必须** |
| CodeQL | **跳过**（`skipCallGraph=true`，task 级可改） |

**实现**：

1. 从 `Neo4jController` 抽出 `CallGraphParseFacade.parse(projectId, fileUuid, reporter)`
2. 逻辑与原 `save-method-call-graph` 后台 Thread **相同**（含策略选择、Accumulator 写库）
3. 在 Worker 线程内**同步调用**（Worker 本身已异步，不占用 HTTP 线程）
4. 进度：`reporter.update(percent, "解析: xxx.java")` → 写 `audit_tasks`

**不再**为解析单独开 `new Thread()` + `ProgressManager@projectId`。

### Stage 3 — SAST_SCAN（45–90%）

统一入口：

```java
// 伪代码
if (ENGINE_CODEQL) {
    codeQlEngine.executeForTask(ctx);
} else {
    sastRuleNeo4jEngine.executeForTask(ctx);
}
```

**引擎改造要点**（最小侵入）：

1. 新增 `executeForTask(ScanExecutionContext ctx)`，内部调用现有 `executeSastRulesQuery` / `executeCodeQlScan` 逻辑
2. 进度回调：`(taskId, pct, msg) -> scanProgressReporter.update(...)`，替代 `ProgressManager.updateProgressPercent(projectId, ...)`
3. 落库：`addVulnerabilityReturnId(dto, taskId)` — **每条漏洞绑定 task**
4. CodeQL 不在引擎内 `deleteByProjectId`；清理由 PREPARE 阶段统一做

### Stage 4 — PERSIST（90–100%）

- 汇总 `resultSummary`（critical/high/medium/low 计数）
- `audit_completed = true`（项目级标记，与现 Web UI 一致）
- `status = success`
- （Phase 2）触发 Webhook `scan.task.completed`

---

## 6. 进度模型：统一到 taskId

### 6.1 原则

- **唯一真相**：`audit_tasks.progress_percent` + `progress_stage` + `error_message`
- **废弃**（迁移完成后）：`ProgressManager` 作为扫描进度源
- **兼容桥接**（过渡期）：`GET /api/neo4j/parse-progress?projectId=` 若存在 running task 则转发 task 进度

### 6.2 进度区间映射

| Stage | progress 区间 |
|-------|---------------|
| QUEUED | 0 |
| PREPARE | 1–5 |
| PARSE_CALLGRAPH | 5–45 |
| SAST_SCAN（内置） | 45–90 |
| SAST_SCAN（CodeQL，skip 图） | 5–90 |
| PERSIST | 90–100 |

CodeQL 细粒度（建库 20%、分析 70% 等）映射到 SAST_SCAN 区间内插值。

### 6.3 查询 API

```
GET /api/audit-tasks/{taskId}/progress   # 主入口
GET /api/audit-tasks/{taskId}            # 含 status、resultSummary
```

---

## 7. 漏洞快照策略

### 7.1 落库规则

- **强制**：本次扫描产生的漏洞 `audit_task_id = taskId`
- **覆盖模式**（Web UI 默认）：PREPARE 阶段 `deleteByProjectId` + 清 Neo4j 图，与现行为一致
- **快照模式**（CI 预留）：不删历史，仅追加；门禁只查 `taskId`

### 7.2 查询默认行为

| API | 行为 |
|-----|------|
| `GET /vulnerabilities?taskId=` | 该次扫描快照（CI 门禁） |
| `GET /vulnerabilities?projectId=` | **最新 success task** 的漏洞（Web UI 列表） |
| 无 task 的历史漏洞 | 仅在未做覆盖清理时可见；迁移期可接受 |

### 7.3 引擎改造

```java
// VulnerabilityService
Long addVulnerabilityReturnId(VulnerabilityDTO dto, Long auditTaskId);

// SastRuleNeo4jEngine.saveScanResultToDatabase(..., Long taskId)
// CodeQlEngine 落库循环同样传入 taskId
```

---

## 8. API 设计

### 8.1 主入口（新）

```
POST /api/scan-tasks
Content-Type: application/json
→ 202 Accepted

{
  "projectId": 42,
  "revision": "abc123",           // 可选，默认 "latest"
  "engine": "INTERNAL",           // 可选，默认读 project_config
  "name": "scan-20260531",
  "timeoutSeconds": 3600,
  "overwrite": true,              // 是否覆盖项目旧漏洞/图
  "skipCallGraph": false,         // CodeQL 可 true
  "triggerSource": "web_ui"       // web_ui | ci | api
}
```

### 8.2 带制品接入（CI）

```
POST /api/scan-tasks/ingest
multipart: file, projectId, revision, engine?, ...
→ 保存 file_uuid → 创建 task → 202
```

### 8.3 兼容别名

| 旧 API | 迁移策略 |
|--------|----------|
| `POST /api/audit-tasks` | 转发 `ScanPipelineService.create` |
| `POST /api/sast-rules/auto-audit` | **Phase B**：改为 create task + 返回 `{ taskId }`；可选 `?wait=true` 兼容旧前端 |
| `GET /api/neo4j/save-method-call-graph` | **Phase C 废弃**；仅保留给关系图单独重建场景 |
| `GET /api/neo4j/parse-progress` | 桥接到 running task 进度 |
| `GET /api/sast-rules/codeql-progress` | 同上 |

### 8.4 项目级互斥

```
同一 projectId 同时只允许 1 个 status in (pending, running) 的 scan task
```

已有 `runningConflict` 检查，扩展为**不限 revision** 的项目级锁（Neo4j 图写入必须互斥）。

---

## 9. 前端迁移（CodeAuditPage）

### 现在（1 步 + 轮询）✅

```
check-vulnerabilities → 确认 overwrite
→ POST /api/scan-tasks
→ GET /api/audit-tasks/{id}/progress（轮询至 terminal）
```

### 历史（已废弃）

```
check-vulnerabilities → delete-vulnerabilities?
→ runNeo4jParseToCompletion()     // save-method-call-graph + parse-progress
→ post auto-audit                 // 同步阻塞
```

### 目标（1 步 + 轮询）

```typescript
const { id: taskId } = await post('/api/scan-tasks', {
  projectId,
  revision: 'latest',
  overwrite: userConfirmed,
});
while (true) {
  const p = await get(`/api/audit-tasks/${taskId}/progress`);
  updateUI(p.progressPercent, p.stage);
  if (terminal(p.status)) break;
  await sleep(1000);
}
```

进度条从「1/2 解析 + 2/2 审计」变为**单条连续进度**。

---

## 10. 可删除代码

| 组件 | 时机 | 原因 |
|------|------|------|
| `JarBytecodeAnalyzer` | Phase A | 遗留 Demo，无生产价值 |
| `AuditTaskProcessor.executeAudit()` | Phase A | 由 `ScanPipelineWorker` 替代 |
| `AuditTaskProcessor.getSampleCode()` | Phase A | 无 file_uuid 应 fail |
| `SimpleAuditEngine` 在 task 路径的引用 | Phase A | 同上 |
| `ProgressManager` 作扫描进度 | Phase D | 由 DB task 进度替代 |

**保留**：

- `Neo4jController` 的关系图**查询**接口（`/execute-query` 等）
- `MethodCallGraphGenerator` / ASM（调用图解析，与 JarBytecodeAnalyzer 无关）
- `AuditTaskProcessor` 线程池与调度逻辑

---

## 11. 实施分期（推荐顺序）

### Phase A — 后端流水线（不改前端，可独立验证）

| # | 任务 | 验收 |
|---|------|------|
| A1 | 新增 `ScanExecutionContext`、`ScanProgressReporter` | 单元测试 |
| A2 | 抽取 `CallGraphParseFacade`（从 Neo4jController） | 与现 parse 结果边数一致 |
| A3 | 引擎 `executeForTask` + 漏洞绑 taskId | 落库字段正确 |
| A4 | `ScanPipelineWorker` 四 Stage 编排 | 集成测试 |
| A5 | `AuditTaskProcessor` 委托 Worker；删 JarBytecodeAnalyzer | mvn test 通过 |
| A6 | `POST /api/scan-tasks` 新入口 | Postman 跑通 |

**DoD**：`POST /api/scan-tasks` 触发的漏洞集合 ≈ 现 Web UI 手动流程（同一项目、同一 file_uuid）。

### Phase B — API 兼容

| # | 任务 |
|---|------|
| B1 | `auto-audit` 委托 `ScanPipelineService`，返回 taskId | ✅ |
| B2 | `audit-tasks` POST 转发；upload 支持 revision | ✅ |
| B3 | `export?taskId=` | ✅ |
| B4 | parse-progress / codeql-progress 桥接 | ✅ |

### Phase C — 前端

| # | 任务 |
|---|------|
| C1 | `CodeAuditPage` 改为单 task 轮询 | ✅ |
| C2 | `AuditTasks` 页对齐新流程 | ✅ |
| C3 | 移除前端对 auto-audit 同步阻塞的依赖 | ✅ |

### Phase D — 清理

| # | 任务 |
|---|------|
| D1 | 移除 ProgressManager 扫描用途 | ✅ |
| D2 | 标记 `save-method-call-graph` deprecated | ✅ |
| D3 | 文档更新 | ✅ |

---

## 12. 风险与对策

| 风险 | 对策 |
|------|------|
| Neo4jController 抽取引入回归 | 黄金项目对比：边数、节点数、SAST 命中数 |
| 前端迁移期双 API 并存 | `auto-audit?wait=true` 短期保留 |
| 长任务取消 | Stage 间检查 `cancelRequested`；CodeQL 子进程 kill（后续） |
| 服务重启 task 丢失 | pending/running 任务启动时标记 failed 或 requeue（可选 A6+） |
| 同项目并发 | 项目级 scan lock，409 返回已有 taskId |

---

## 13. 开放决策（评审拍板）

| # | 问题 | 建议 |
|---|------|------|
| 1 | CodeQL 默认 skip 调用图？ | **是** |
| 2 | `GET vulnerabilities?projectId` 默认最新 task？ | **是** |
| 3 | 无 file_uuid 时？ | **fail**，不跑 sample |
| 4 | auto-audit 何时改 202？ | Phase B，先加 `?async=true` opt-in |
| 5 | 解析失败是否继续 SAST？ | **否**，整 task failed |

---

## 14. 与 CI/CD 的关系

本方案是 [ci-cd-design.md](./ci-cd-design.md) Phase 0 的**具体实现蓝图**：

- CI 调 `POST /api/scan-tasks/ingest` 或 `POST /api/scan-tasks`
- 轮询 `GET /api/audit-tasks/{id}`
- 门禁 `export?taskId=` / 未来 `gate/evaluate`

**没有 Phase A，CI 集成不可上线。**

---

## 修订记录

| 日期 | 说明 |
|------|------|
| 2026-05-31 | v1.1：Phase B/C/D 完成；Web UI 与 legacy API 迁移说明 |
| 2026-05-31 | v1.0：单 Task 流水线方案、Stage 设计、进度/落库/API/分期 |
