# CI/CD 集成设计方案

> **版本**：v1.0  
> **日期**：2026-05-31  
> **状态**：设计稿（待评审）  
> **关联**：`GOV-5` · `GOV-6` · [scan-async-architecture.md](./scan-async-architecture.md)（Phase 0 实现蓝图） · [ci-integration-plan.md](../plan/ci-integration-plan.md) · [development-goals.md](./development-goals.md)

---

## 1. 目标与范围

### 1.1 产品目标

使 AICodeaudit 可嵌入 **GitHub Actions、GitLab CI、Jenkins** 等流水线，实现：

```
Push / MR → 代码接入 → 异步 SAST → 质量门禁 → exit 0/1 → Webhook 通知
```

### 1.2 非目标（本阶段不做）

| 项 | 说明 |
|----|------|
| PR Check Run / MR 评论装饰 | Phase 3 |
| 增量扫描（仅 diff 文件） | Phase 3，依赖 GOV-1 |
| CI 中自动触发 RAG + AI 批量审计 | 仅 Nightly/Release 可选，不阻断 PR |
| 多语言 CI（非 Java） | PLAT-8 后续 |

### 1.3 设计原则

1. **异步优先**：CI Job 创建任务后立即返回，轮询或 Webhook 获知结果；禁止同步 `auto-audit` 阻塞 HTTP。
2. **任务快照隔离**：门禁判定必须基于**本次 taskId** 的漏洞快照，不能读项目全量 open 漏洞。
3. **幂等与可重入**：同一 `projectId + revision + engine` 重复触发返回已有 taskId。
4. **引擎统一**：Web UI、CI、Webhook 共用同一扫描执行链路与状态机。
5. **最小权限**：CI 使用专用 Service Token，scope 限定项目级只读 + 扫描触发。

---

## 2. 现状与关键差距

### 2.1 已具备能力

| 能力 | 模块 | CI 可用性 |
|------|------|-----------|
| JWT 认证 | `AuthController` | ✅ 可用，但不适合长期 Secret |
| 异步任务骨架 | `AuditTaskController` / `AuditTaskProcessor` | ⚠️ 骨架有，引擎未对接 |
| 幂等键 | `idempotencyKey = projectId:revision:engine` | ✅ |
| 任务状态机 | pending → running → success/failed/timeout/cancelled | ✅ |
| 进度查询 | `GET /api/audit-tasks/{id}/progress` | ✅ |
| 漏洞导出 | `GET /api/vulnerabilities/export` | ⚠️ 无 taskId 过滤 |
| 真实 SAST 引擎 | `SastRuleNeo4jEngine` / `CodeQlEngine` | ✅ 仅经 `auto-audit` 同步调用 |
| Webhook UI | `WebhookSettings.tsx` | ❌ 后端未实现 |
| 上传完整性 | `UploadArtifactIntegrityService` | ✅ SHA-256，可复用于 CI upload |

### 2.2 阻塞性问题（Phase 0，必须先修）

#### GAP-1：audit-tasks 未对接真实 SAST 引擎

当前 `AuditTaskProcessor.executeAudit()` 走 **遗留路径**（`JarBytecodeAnalyzer` / 示例代码），**不会**调用 `SastRuleNeo4jEngine` 或 `CodeQlEngine`。

Web UI「代码审计」走的是：

```
Neo4j 解析 → POST /api/sast-rules/auto-audit（同步）
```

**结论**：现有 CI 模板若直接调用 `/api/audit-tasks`，扫描结果与 Web UI 不一致，**不可用于生产门禁**。

#### GAP-2：漏洞未绑定 audit_task_id

`SastRuleNeo4jEngine.saveScanResultToDatabase()` 与 `CodeQlEngine` 落库路径**不设置** `audit_task_id`；仅 `AuditTaskProcessor.saveVulnerabilities()` 会绑定。

**结论**：即使 task 成功，export 也无法按 taskId 精确过滤。

#### GAP-3：CI 代码接入链路不完整

| 路径 | 现状 | CI 需求 |
|------|------|---------|
| 项目已配置 `file_uuid`（Git/历史上传） | 可用 | MR 需新 commit 对应新制品 |
| `POST /api/audit-tasks/upload` | revision 写死 `"latest"` | 需传 `revision=CI_COMMIT_SHA` |
| `POST /api/files/upload` + 更新 project_config | Web UI 流程 | CI 需一键「上传 + 绑定 + 扫描」 |

#### GAP-4：export 无 taskId

`VulnerabilityController.exportVulnerabilities()` 仅支持 `projectId + severity + status`，CI 会读到历史扫描残留。

---

## 3. 目标架构

### 3.1 四层能力模型

```mermaid
flowchart TB
  subgraph L1 [① 触发层]
    GH[GitHub Actions]
    GL[GitLab CI]
    JK[Jenkins]
  end

  subgraph L2 [② 执行层]
    Auth[CI Service Token / JWT]
    Ingest[代码接入 CI Ingest]
    Task[ScanTaskOrchestrator]
    Worker[ScanTaskWorker]
  end

  subgraph L3 [③ 门禁层]
    Gate[GatePolicyService]
    Eval[POST gate/evaluate]
  end

  subgraph L4 [④ 反馈层]
    WH[WebhookDispatcher]
    SARIF[SARIF Export]
    CLI[aicodeaudit CLI]
  end

  GH --> Auth --> Ingest --> Task --> Worker
  Worker --> Eval
  Eval --> WH
  Eval --> SARIF
  GH --> Eval
```

### 3.2 统一扫描执行链（核心改造）

将 Web UI 与 CI 收敛到 **同一 Orchestrator**：

```mermaid
sequenceDiagram
  participant Client as CI / Web UI
  participant API as ScanTaskController
  participant Orch as ScanTaskOrchestrator
  participant Worker as ScanTaskWorker
  participant Neo4j as Neo4j Parse
  participant Engine as SAST Engine
  participant DB as MySQL

  Client->>API: POST /api/scan-tasks
  API->>Orch: createTask(projectId, revision, engine, source)
  Orch->>DB: INSERT audit_tasks (pending)
  Orch-->>Client: taskId (202 Accepted)

  Worker->>DB: status=running
  Worker->>Neo4j: save-method-call-graph (if needed)
  Worker->>Engine: SastRuleNeo4jEngine / CodeQlEngine
  Engine->>DB: vulnerabilities (audit_task_id=taskId)
  Worker->>DB: status=success, resultSummary
  Worker->>WH: scan.task.completed
```

**兼容策略**：

- 保留 `POST /api/audit-tasks` 作为别名，内部转发到 `ScanTaskOrchestrator`。
- `POST /api/sast-rules/auto-audit` Phase 2 改为：创建 task → 立即返回 taskId（breaking change 需版本公告）。
- Web UI `CodeAuditPage` 逐步迁移到新 API，消除前端自行编排 Neo4j + auto-audit。

### 3.3 ScanTaskWorker 阶段定义

| stage | progress | 说明 |
|-------|----------|------|
| `QUEUED` | 0 | 等待线程池 |
| `INGEST` | 5 | 校验制品 / 绑定 file_uuid |
| `PARSE_CALLGRAPH` | 10–40 | Neo4j 关系图（内置引擎必需；CodeQL 可配置 skip） |
| `SAST_SCAN` | 40–85 | 规则匹配 / CodeQL analyze |
| `TAINT_TRACK` | 85–95 | 内置引擎污点追踪 |
| `PERSIST` | 95–100 | 漏洞落库 + resultSummary |

---

## 4. API 设计

### 4.1 认证

#### Phase 1：JWT（现有）

```
POST /api/auth/login
{ "username": "...", "password": "..." }
→ { "token": "eyJ..." }
```

#### Phase 2：CI Service Token（新增）

```
POST /api/ci-tokens
Authorization: Bearer <admin-jwt>
{
  "name": "github-actions-proj-42",
  "projectId": 42,
  "scopes": ["scan:trigger", "scan:read", "gate:evaluate"],
  "expiresAt": "2027-01-01T00:00:00Z"
}
→ { "token": "aica_sk_...", "tokenPrefix": "aica_sk_abcd" }
```

| Header | 值 |
|--------|-----|
| `Authorization` | `Bearer aica_sk_...` |
| `X-AICodeaudit-Project-Id` | 可选，scope 校验 |

**SecurityConfig 变更**：新增 `CiTokenAuthenticationFilter`，在 JWT 过滤器之前匹配 `aica_sk_` 前缀。

Token 存储：`ci_tokens` 表仅存 `token_hash`（SHA-256），明文仅创建时返回一次。

---

### 4.2 代码接入（CI Ingest）

#### 4.2.1 上传并扫描（推荐）

```
POST /api/scan-tasks/ingest
Content-Type: multipart/form-data
Authorization: Bearer <token>

file:           <zip/jar 制品>
projectId:      42
revision:       abc123def456     # Git commit SHA，必填
engine:         INTERNAL | CODEQL  # 可选，默认读 project_config
name:           CI-abc123
timeoutSeconds: 3600
skipCallGraph:  false              # CodeQL 可选 true
contentSha256:  <hex>               # 可选，与前端一致做完整性校验
```

**响应 202**：

```json
{
  "id": 1001,
  "status": "pending",
  "revision": "abc123def456",
  "engine": "CODEQL",
  "idempotencyKey": "42:abc123def456:CODEQL",
  "reportUrl": "/projects/42/vulnerabilities?taskId=1001"
}
```

**内部流程**：

1. 保存文件 → `uploads/{fileUuid}.zip`，写入 `file_info`（含 `contentSha256`）。
2. 更新 `project_configs.file_uuid` 指向新制品（CI 扫描以本次 commit 为准）。
3. 创建 `audit_tasks`，异步执行 ScanTaskWorker。

#### 4.2.2 仅触发扫描（项目已有 Git 同步制品）

```
POST /api/scan-tasks
Content-Type: application/json

{
  "projectId": 42,
  "revision": "abc123def456",
  "engine": "INTERNAL",
  "name": "CI-abc123",
  "timeoutSeconds": 3600,
  "source": {
    "type": "project_config"
  }
}
```

`source.type = project_config` 时使用项目当前 `file_uuid`；revision 仅作版本标记与幂等键，**不自动拉 Git**（Git 拉取仍由 `GitSourceService` 或 CI 侧 checkout + upload 完成）。

#### 4.2.3 幂等行为

| 场景 | 行为 |
|------|------|
| 相同 idempotencyKey 已有 success 任务 | 返回已有 task（HTTP 200，header `X-Task-Replayed: true`） |
| 相同 key 有 running/pending | 返回已有 task，不重复入队 |
| 相同 key 上次 failed | 默认返回 failed task；`?force=true` 创建新 task |
| 不同 revision | 新 task，新漏洞快照 |

---

### 4.3 任务查询

现有 API 保留，扩展响应字段：

```
GET /api/audit-tasks/{id}
GET /api/audit-tasks/{id}/progress
GET /api/audit-tasks?projectId=42&revision=abc123
```

**AuditTaskDTO 扩展**：

```json
{
  "id": 1001,
  "status": "running",
  "progressPercent": 45,
  "progressStage": "SAST_SCAN",
  "revision": "abc123def456",
  "engine": "CODEQL",
  "resultSummary": {
    "totalVulnerabilities": 12,
    "critical": 0,
    "high": 3,
    "medium": 5,
    "low": 4
  },
  "gatePolicyId": null,
  "reportUrl": "...",
  "createdAt": "...",
  "durationSeconds": 320
}
```

---

### 4.4 漏洞查询与导出

#### 4.4.1 按 taskId 过滤（Phase 1 必做）

```
GET /api/vulnerabilities?taskId=1001&severity=high&status=open
GET /api/vulnerabilities/export?taskId=1001&format=json
GET /api/vulnerabilities/export?taskId=1001&format=csv
GET /api/vulnerabilities/export?taskId=1001&format=sarif   # Phase 2
```

**规则**：

- 传 `taskId` 时 **忽略** `projectId`（以 task 所属 project 为准）。
- task 状态非 `success` 时 export 返回 `409 Conflict`。
- `taskId` 与 `projectId` 均不传时拒绝 `400`（防止 CI 误用全量导出）。

#### 4.4.2 SARIF 2.1.0 导出（Phase 2）

映射字段：

| SARIF | AICodeaudit |
|-------|-------------|
| `runs[].tool.driver.name` | `AICodeaudit` / `CodeQL` |
| `results[].ruleId` | `slink` 或 rule type |
| `results[].level` | severity → error/warning/note |
| `results[].locations[].physicalLocation` | file + line |
| `runs[].automationDetails.guid` | taskId |

---

### 4.5 质量门禁 API（Phase 2 核心）

```
POST /api/projects/{projectId}/gate/evaluate
Authorization: Bearer <token>
Content-Type: application/json
```

**Request**：

```json
{
  "taskId": 1001,
  "revision": "abc123",
  "policy": {
    "maxCritical": 0,
    "maxHigh": 0,
    "maxMedium": null,
    "blockSeverities": ["CRITICAL", "HIGH"],
    "allowedStatuses": ["open"],
    "ignoreTypes": [],
    "requireHit": false,
    "baselineRevision": null
  }
}
```

`taskId` 与 `revision` 二选一；传 `revision` 时取该 revision 最新 success task。

**Response 200 (passed)**：

```json
{
  "passed": true,
  "taskId": 1001,
  "revision": "abc123def456",
  "summary": {
    "critical": 0,
    "high": 1,
    "medium": 5,
    "low": 2,
    "blocking": 0
  },
  "evaluatedAt": "2026-05-31T10:00:00Z"
}
```

**Response 422 (failed)**：

```json
{
  "passed": false,
  "taskId": 1001,
  "summary": { "critical": 1, "high": 2, "blocking": 3 },
  "blocking": [
    {
      "id": 501,
      "severity": "CRITICAL",
      "type": "SQL_INJECTION",
      "file": "com.example.UserController",
      "line": "42",
      "name": "SQL Injection",
      "hit": true
    }
  ],
  "reportUrl": "https://audit.example.com/projects/42/vulnerabilities?taskId=1001"
}
```

**HTTP 语义**：

| 状态码 | 含义 |
|--------|------|
| 200 + `passed: true` | 门禁通过 |
| 422 + `passed: false` | 门禁未通过（CI 应 exit 1） |
| 404 | task / revision 不存在 |
| 409 | task 未完成 |
| 403 | token scope 不足 |

#### 项目级默认 Policy（Phase 2）

```
GET  /api/projects/{projectId}/gate/policy
PUT  /api/projects/{projectId}/gate/policy
```

`gate/evaluate` 未传 `policy` 时使用项目默认；CI 可覆盖。

**数据表 `gate_policies`**：

| 字段 | 类型 | 说明 |
|------|------|------|
| id | BIGINT PK | |
| project_id | BIGINT FK | 每项目一条 |
| config_json | JSON | policy 对象 |
| updated_at | DATETIME | |

---

### 4.6 Webhook（Phase 2）

#### 4.6.1 端点管理

```
GET    /api/webhooks/endpoints
POST   /api/webhooks/endpoints
PUT    /api/webhooks/endpoints/{id}
DELETE /api/webhooks/endpoints/{id}
POST   /api/webhooks/endpoints/{id}/test
GET    /api/webhooks/deliveries?endpointId=&limit=50
```

对接现有 `WebhookSettings.tsx`，替换占位数据。

#### 4.6.2 事件类型

与前端 `WEBHOOK_EVENT_OPTIONS` 对齐：

| event | 触发时机 |
|-------|----------|
| `scan.task.completed` | task status → success |
| `scan.task.failed` | task status → failed / timeout |
| `scan.task.cancelled` | task status → cancelled |
| `vulnerability.high_found` | 本次 task 存在 CRITICAL/HIGH 且 status=open |
| `vulnerability.threshold_exceeded` | gate evaluate 返回 passed=false |

#### 4.6.3 Payload 规范

```json
{
  "id": "evt_01HXYZ...",
  "event": "scan.task.completed",
  "timestamp": "2026-05-31T10:00:00Z",
  "data": {
    "taskId": 1001,
    "projectId": 42,
    "projectName": "payment-service",
    "revision": "abc123def456",
    "engine": "CODEQL",
    "status": "success",
    "durationSeconds": 320,
    "summary": {
      "critical": 0,
      "high": 2,
      "medium": 5
    },
    "gatePassed": null,
    "reportUrl": "https://audit.example.com/projects/42/vulnerabilities?taskId=1001"
  }
}
```

#### 4.6.4 签名

```
X-AICodeaudit-Signature: sha256=<hex>
X-AICodeaudit-Delivery-Id: del_01HXYZ...
X-AICodeaudit-Event: scan.task.completed
```

签名算法：`HMAC-SHA256(secret, timestamp + "." + rawBody)`，与 Stripe/GitHub 类似。

#### 4.6.5 投递语义

- 异步线程池投递，不阻塞扫描 Worker。
- 失败指数退避重试：1m / 5m / 30m，最多 3 次。
- 写入 `webhook_deliveries`（request/response/status/duration）。
- 端点连续失败 10 次自动 `enabled=false` 并告警。

---

## 5. 数据模型变更

### 5.1 现有表扩展

**audit_tasks**（已有，扩展字段）：

| 新增字段 | 类型 | 说明 |
|----------|------|------|
| trigger_source | VARCHAR(32) | `web_ui` / `ci` / `api` / `schedule` |
| file_uuid | VARCHAR(64) | 本次扫描使用的制品 |
| content_sha256 | VARCHAR(64) | 制品哈希快照 |
| gate_passed | BOOLEAN | 最近一次 gate 结果 |
| rule_snapshot_id | BIGINT | 规则版本快照 FK（Phase 3） |

**vulnerabilities**（已有，强化约束）：

| 变更 | 说明 |
|------|------|
| audit_task_id | 所有扫描路径**必须**写入 |
| 索引 | `INDEX idx_vuln_task (audit_task_id)` |
| 索引 | `INDEX idx_vuln_project_status (project_id, status, severity)` |

### 5.2 新增表

```sql
-- CI Service Token
CREATE TABLE ci_tokens (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(128) NOT NULL,
  token_hash VARCHAR(64) NOT NULL UNIQUE,
  token_prefix VARCHAR(16) NOT NULL,
  project_id BIGINT,
  scopes JSON NOT NULL,
  created_by BIGINT,
  expires_at DATETIME,
  last_used_at DATETIME,
  revoked_at DATETIME,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Webhook 端点
CREATE TABLE webhook_endpoints (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  name VARCHAR(128) NOT NULL,
  url VARCHAR(512) NOT NULL,
  secret_hash VARCHAR(64) NOT NULL,
  enabled BOOLEAN DEFAULT TRUE,
  events JSON NOT NULL,
  project_id BIGINT,          -- NULL = 全局
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME
);

-- Webhook 投递日志
CREATE TABLE webhook_deliveries (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  endpoint_id BIGINT NOT NULL,
  event_type VARCHAR(64) NOT NULL,
  payload_json JSON NOT NULL,
  response_status INT,
  response_body TEXT,
  duration_ms INT,
  status ENUM('pending','success','failed') NOT NULL,
  attempt INT DEFAULT 1,
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 门禁策略
CREATE TABLE gate_policies (
  id BIGINT PRIMARY KEY AUTO_INCREMENT,
  project_id BIGINT NOT NULL UNIQUE,
  config_json JSON NOT NULL,
  updated_at DATETIME
);
```

---

## 6. CI 集成流程

### 6.1 GitHub Actions（标准 PR 门禁）

```yaml
# .github/workflows/aicodeaudit-sast.yml
on:
  pull_request:
  push:
    branches: [main]

jobs:
  sast:
    runs-on: ubuntu-latest
    timeout-minutes: 90
    steps:
      - uses: actions/checkout@v4

      - name: Package source
        run: zip -r repo.zip . -x '.git/*'

      - name: Upload & scan
        id: scan
        env:
          TOKEN: ${{ secrets.AICODEAUDIT_TOKEN }}
          URL: ${{ vars.AICODEAUDIT_URL }}
          PROJECT_ID: ${{ vars.AICODEAUDIT_PROJECT_ID }}
        run: |
          RESP=$(curl -sf -X POST "$URL/api/scan-tasks/ingest" \
            -H "Authorization: Bearer $TOKEN" \
            -F "file=@repo.zip" \
            -F "projectId=$PROJECT_ID" \
            -F "revision=${{ github.sha }}" \
            -F "engine=CODEQL" \
            -F "name=CI-${GITHUB_SHA:0:8}" \
            -F "timeoutSeconds=3600")
          echo "task_id=$(echo $RESP | jq -r .id)" >> $GITHUB_OUTPUT

      - name: Wait for completion
        run: |
          # poll GET /api/audit-tasks/{id} until terminal state

      - name: Quality gate
        run: |
          curl -sf -X POST "$URL/api/projects/$PROJECT_ID/gate/evaluate" \
            -H "Authorization: Bearer $TOKEN" \
            -H "Content-Type: application/json" \
            -d '{"taskId": '${{ steps.scan.outputs.task_id }}', "policy": {"maxCritical": 0, "maxHigh": 0}}' \
            -o gate.json
          jq -e '.passed == true' gate.json

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: sast-report
          path: gate.json
```

### 6.2 GitLab CI

```yaml
aicodeaudit:
  stage: security
  script:
    - zip -r repo.zip .
    - |
      TASK_ID=$(curl -sf -X POST "$AICODEAUDIT_URL/api/scan-tasks/ingest" \
        -H "Authorization: Bearer $AICODEAUDIT_TOKEN" \
        -F "file=@repo.zip" \
        -F "projectId=$AICODEAUDIT_PROJECT_ID" \
        -F "revision=$CI_COMMIT_SHA" \
        -F "engine=INTERNAL" | jq -r .id)
    - ./scripts/wait-aicodeaudit-task.sh "$TASK_ID"
    - ./scripts/gate-aicodeaudit.sh "$TASK_ID"
```

### 6.3 Jenkins Pipeline

```groovy
stage('SAST') {
  steps {
    sh 'zip -r repo.zip .'
    script {
      def taskId = sh(returnStdout: true, script: """
        curl -sf ... -F revision=${env.GIT_COMMIT} ...
      """).trim()
      waitForAuditTask(taskId)
      gateEvaluate(taskId)
    }
  }
}
```

### 6.4 Nightly 深度审计（可选，不阻断 PR）

```yaml
on:
  schedule:
    - cron: '0 2 * * *'

jobs:
  deep-audit:
    steps:
      # SAST gate 通过后
      - name: Trigger RAG rebuild
        run: curl -X POST .../api/rag-kb/create-stream?projectId=...
      # AI hit-defects 批量审计（异步，失败仅告警）
```

---

## 7. 分阶段实施计划

### Phase 0 — 引擎统一（约 1 周，阻塞项）

| ID | 任务 | 交付 |
|----|------|------|
| CI-0.1 | `ScanTaskWorker` 对接真实引擎 | 替换 `AuditTaskProcessor.executeAudit` 遗留逻辑 |
| CI-0.2 | 漏洞绑定 taskId | `SastRuleNeo4jEngine` / `CodeQlEngine` 落库时传入 task |
| CI-0.3 | Worker 复用 Web UI 编排 | INGEST → PARSE_CALLGRAPH → SAST → TAINT → PERSIST |
| CI-0.4 | 集成测试 | 同一项目 Web UI 与 API task 扫描结果一致 |

**DoD**：`POST /api/audit-tasks` + upload 触发的扫描与 Web UI SAST 漏洞数一致（±0）。

### Phase 1 — 能用（约 1–2 周）

| ID | 任务 | 交付 |
|----|------|------|
| CI-1 | CI 集成指南 | `docs/ci-integration.md` |
| CI-2 | GitHub Actions 模板 | 更新 `plan/templates/github-actions-sast.yml` |
| CI-3 | export 支持 taskId | `VulnerabilityController` + Service |
| CI-4 | upload 支持 revision | `AuditTaskController.upload` + ingest API |
| CI-5 | CI 只读账号文档 | 最小权限用户 + Secret 轮换 |

### Phase 2 — 好用（约 4–6 周）

| ID | 任务 | 交付 |
|----|------|------|
| CI-6 | Gate API | `GatePolicyController` + `GatePolicyService` |
| CI-7 | Webhook 后端 | CRUD + 投递 + 对接 UI |
| CI-8 | Webhook 事件 | 5 种事件 + 签名 |
| CI-9 | auto-audit 异步化 | 返回 taskId，废弃同步模式 |
| CI-10 | SARIF 导出 | GitHub upload-sarif 兼容 |
| CI-11 | CI Service Token | `ci_tokens` + Filter |

### Phase 3 — 企业级（约 8–12 周）

| ID | 任务 | 交付 |
|----|------|------|
| CI-12 | baseline diff 门禁 | 依赖 GOV-1 |
| CI-13 | GitHub Check Run | GitHub App |
| CI-14 | GitLab MR 评论 | |
| CI-15 | 增量扫描 | diff 文件列表 |
| CI-16 | Policy 管理 UI | 项目设置页 |
| CI-17 | CLI 工具 | `aicodeaudit` npm/go binary |

---

## 8. 模块拆分（后端）

```
com.codeaudit.code_audit_backend.ci
├── ScanTaskOrchestrator          # 创建任务、幂等、入队
├── ScanTaskWorker                # 阶段编排（替代 AuditTaskProcessor 核心逻辑）
├── CiIngestService               # upload + file_uuid 绑定 + 完整性校验
├── GatePolicyService             # evaluate + 默认 policy
├── WebhookEndpointService        # CRUD
├── WebhookDispatcher             # 异步投递 + 重试
├── CiTokenService                # 签发/校验/吊销
├── SarifExportService            # SARIF 2.1.0
└── controller
    ├── ScanTaskController        # /api/scan-tasks/*
    ├── GatePolicyController      # /api/projects/{id}/gate/*
    ├── WebhookController         # /api/webhooks/*
    └── CiTokenController         # /api/ci-tokens
```

**与现有代码关系**：

- `AuditTaskProcessor` → 薄包装，委托 `ScanTaskWorker`。
- `SastRuleNeo4jEngine.executeSastRulesQuery(projectId)` → 增加 `taskId` 参数，落库绑 task。
- `CodeQlEngine.executeCodeQlScan(projectId)` → 同上。

---

## 9. 安全与运维

| 项 | 要求 |
|----|------|
| Token 存储 | 仅 hash；创建时一次性展示 |
| Token scope | 项目级隔离；`scan:trigger` 不含删除权限 |
| Webhook secret | 每端点独立；支持 rotate |
| 速率限制 | CI ingest 每 project 每分钟 ≤ 10 次 |
| 文件大小 | 复用现有 upload 限制；CI 文档说明 zip 不含 `.git` |
| CodeQL | docker.sock 风险文档化；建议独立 Runner |
| 日志 | taskId 全链路 trace；gate evaluate 记录 policy 快照 |
| 审计 | ci_token 创建/吊销、gate 判定写入 operation_log |

---

## 10. 验收标准（总览）

### Phase 0

- [ ] API 触发扫描与 Web UI 结果一致
- [ ] 所有新漏洞带 `audit_task_id`

### Phase 1

- [ ] GitHub Actions 模板在测试仓库跑通：ingest → poll → export(taskId) → exit 0/1
- [ ] 同 commit 重复触发返回同一 taskId
- [ ] 文档明确禁止 CI 使用 `auto-audit`

### Phase 2

- [ ] `gate/evaluate`  alone 决定 CI exit code
- [ ] Webhook 配置 UI 可保存、测试、查看投递日志
- [ ] SARIF 可被 GitHub `upload-sarif` 消费
- [ ] CI Token 可创建、吊销、scope 受限

### Phase 3

- [ ] baseline 模式：存量 HIGH 不阻断，新增 HIGH 阻断
- [ ] MR 页面可见扫描摘要

---

## 11. 风险与依赖

```mermaid
flowchart LR
  P0[Phase 0 引擎统一] --> P1[Phase 1 文档+补丁]
  P1 --> P2[Phase 2 Gate+Webhook]
  GOV1[GOV-1 版本 diff] --> CI12[CI-12 baseline]
  CQL2[CQL-2 CodeQL 异步] --> P0
  P2 --> P3[Phase 3 PR 集成]
```

| 风险 | 影响 | 缓解 |
|------|------|------|
| Phase 0 改造面大 | 回归 Web UI 扫描 | 黄金项目 E2E；feature flag `scan.worker.v2` |
| CodeQL 耗时长 | CI 超时 | 默认 3600s；独立 Runner；队列可见 |
| 历史漏洞无 taskId | export 过滤不准 | 迁移脚本仅对新扫描生效；文档说明 |
| auto-audit 异步化 | 破坏旧前端 | 双轨期：同步+异步并存 1 个版本 |

---

## 12. 开放问题（评审待定）

1. **ingest 是否自动更新 project_config.file_uuid？** 建议：是（CI 以 commit 为准）；Web UI 上传走独立路径。
2. **CodeQL 项目是否 skip 关系图解析？** 建议：默认 skip，可配置 `skipCallGraph=true`。
3. **gate 422 vs 200+passed:false？** 建议：422 表示 failed，便于 curl `-f`；200 表示 passed。
4. **同 revision 重新扫描是否覆盖漏洞？** 建议：新 task 新快照；旧 task 漏洞保留可查询。
5. **CLI 实现语言？** 建议：Phase 3 用 Go 单二进制，便于 Jenkins/GitLab 无 Node 环境。

---

## 修订记录

| 日期 | 版本 | 说明 |
|------|------|------|
| 2026-05-31 | v1.0 | 初版：架构、API、数据模型、分阶段计划；明确 Phase 0 引擎统一阻塞项 |
