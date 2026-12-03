# CI API 参考

> **受众**：GitHub Actions、GitLab CI、Jenkins 等流水线集成开发者。  
> **教程**：[ci-integration.md](../ci-integration.md) · **认证**：[authentication.md](./authentication.md)

Base URL：`https://{host}/api`

---

## 1. 端到端时序

```mermaid
sequenceDiagram
  participant CI as CI Pipeline
  participant API as AICodeaudit

  CI->>API: POST /scan-tasks/ingest
  API-->>CI: 202 taskId

  loop 每 15-30s
    CI->>API: GET /audit-tasks/{taskId}
    API-->>CI: status, progressPercent
  end

  CI->>API: POST /projects/{id}/gate/evaluate
  alt passed
    API-->>CI: 200 passed=true
  else failed
    API-->>CI: 422 passed=false
  end

  opt SARIF
    CI->>API: GET /vulnerabilities/export?format=sarif
    API-->>CI: SARIF JSON
  end
```

---

## 2. 扫描任务

### POST /api/scan-tasks/ingest

**用途**：CI 推荐入口 — 上传 zip/jar 并创建异步扫描任务。  
**认证 Scope**：`scan:trigger`  
**Content-Type**：`multipart/form-data`

#### 请求参数

| 参数 | 类型 | 必填 | 说明 |
|------|------|------|------|
| file | file | 是 | 源码 zip 或 jar |
| projectId | long | 是 | 平台项目 ID |
| revision | string | 是 | Git commit SHA |
| engine | string | 否 | `INTERNAL`；默认读项目配置 |
| name | string | 否 | 任务名称；默认 `CI-{revision前8位}` |
| timeoutSeconds | int | 否 | 超时秒数，默认 3600 |
| overwrite | boolean | 否 | 是否覆盖旧漏洞/图，默认 false |
| skipCallGraph | boolean | 否 | 是否跳过关系图解析 |
| contentSha256 | string | 否 | 客户端预计算 SHA-256 hex，服务端校验 |
| force | boolean | 否 | 幂等命中 failed 任务时强制新建，默认 false |
| scanMode | string | 否 | `auto` / `full` / `incremental` |
| baseTaskId | long | 否 | 显式指定增量基线任务 |
| baseRevision | string | 否 | 显式指定增量基线 revision |
| branchName | string | 否 | 当前 revision 所属分支 |
| parentRevision | string | 否 | 当前 revision 的父提交号 |
| parentTaskId | long | 否 | 父提交对应的成功扫描任务 ID |
| changedFiles | string[] | 否 | CI 已知的变更文件列表 |

#### 响应

| 状态码 | 含义 |
|--------|------|
| 202 | 新建任务 |
| 200 | 幂等 replay（已有任务） |
| 400 | 参数错误 |
| 401/403 | 认证/授权失败 |

**202 / 200 响应体**

```json
{
  "id": 1001,
  "taskId": 1001,
  "status": "pending",
  "projectId": 42,
  "revision": "abc123def456",
  "engine": "INTERNAL",
  "idempotencyKey": "42:abc123def456:INTERNAL",
  "replayed": false,
  "reportUrl": "/defect-audit?projectId=42"
}
```

**响应头（replay 时）**：`X-Task-Replayed: true`

#### 内部行为

1. 幂等检查 → 命中则 **跳过上传** 直接返回已有 task
2. 保存制品 → 更新 `project_config.file_uuid`
3. 创建 `audit_tasks` 并入队异步扫描

---

### POST /api/scan-tasks

**用途**：项目已有制品（`project_config.file_uuid`）时仅创建任务。  
**认证 Scope**：`scan:trigger`  
**Content-Type**：`application/json`

#### 请求体

```json
{
  "projectId": 42,
  "revision": "abc123def456",
  "branchName": "feature/login",
  "parentRevision": "987654fedcba",
  "parentTaskId": 998,
  "engine": "INTERNAL",
  "name": "CI-abc123",
  "timeoutSeconds": 3600,
  "overwrite": false,
  "skipCallGraph": false,
  "triggerSource": "ci",
  "force": false,
  "scanMode": "auto"
}
```

| 字段 | 类型 | 必填 | 说明 |
|------|------|------|------|
| projectId | long | 是 | 项目 ID |
| revision | string | 否 | 默认 `latest` |
| branchName | string | 否 | 当前 revision 所属分支 |
| parentRevision | string | 否 | 当前 revision 的父提交号 |
| parentTaskId | long | 否 | 父提交对应的成功扫描任务 ID |
| engine | string | 否 | `INTERNAL` |
| name | string | 否 | 任务名 |
| timeoutSeconds | int | 否 | 默认 3600 |
| overwrite | boolean | 否 | 默认 true |
| skipCallGraph | boolean | 否 | 是否跳过关系图解析 |
| triggerSource | string | 否 | 如 `ci` |
| force | boolean | 否 | 强制新建 |
| scanMode | string | 否 | `auto` / `full` / `incremental` |
| baseTaskId | long | 否 | 显式基线任务 ID |
| baseRevision | string | 否 | 显式基线 revision |
| changedFiles | string[] | 否 | 变更文件列表 |

Query 参数：`?force=true` 等价于 body.force。

#### 响应

同 [ingest](#post-apiscan-tasksingest)。

---

### POST /api/audit-tasks/upload

**用途**：与 ingest 等价的遗留路径（multipart）。  
**认证 Scope**：`scan:trigger`

参数与 ingest 类似，额外必填 `name`、`scanType`（通常 `STATIC`）。  
**新集成请优先使用 `/api/scan-tasks/ingest`。**

---

## 3. 任务查询

### GET /api/audit-tasks/{id}

**用途**：查询任务状态与摘要。  
**认证 Scope**：`scan:read`

#### 响应 200

```json
{
  "id": 1001,
  "projectId": 42,
  "projectName": "payment-service",
  "name": "CI-abc123",
  "status": "running",
  "progressPercent": 45,
  "progressStage": "SAST_SCAN",
  "revision": "abc123def456",
  "engine": "INTERNAL",
  "idempotencyKey": "42:abc123def456:INTERNAL",
  "startTime": "2026-05-31T10:00:00",
  "endTime": null,
  "errorMessage": null,
  "timeoutSeconds": 3600,
  "triggerSource": "ci-ingest"
}
```

#### 任务状态

| status | 说明 | CI 动作 |
|--------|------|---------|
| pending | 排队中 | 继续轮询 |
| running | 执行中 | 继续轮询 |
| success | 成功 | 进入门禁/export |
| failed | 失败 | exit 1 |
| cancelled | 已取消 | exit 1 |
| timeout | 超时 | exit 1 |

---

### GET /api/audit-tasks/{id}/progress

**用途**：细粒度进度（阶段 + 百分比）。  
**认证 Scope**：`scan:read`

```json
{
  "taskId": 1001,
  "status": "running",
  "progressPercent": 45,
  "progressStage": "SAST_SCAN",
  "message": "开始 SAST 扫描..."
}
```

#### 扫描阶段（progressStage）

| 阶段 | 说明 |
|------|------|
| PREPARE | 校验配置与制品 |
| PARSE_CALLGRAPH | 构建调用图（内置引擎） |
| SAST_SCAN | SAST / CodeQL 扫描 |
| PERSIST | 漏洞落库 |
| COMPLETED | 完成 |
| FAILED / TIMEOUT / CANCELLED | 终态 |

---

### GET /api/audit-tasks

**用途**：按项目 / revision 列表查询。  
**认证 Scope**：`scan:read`

| 参数 | 说明 |
|------|------|
| projectId | 过滤项目 |
| revision | 与 projectId 联用，过滤 commit |

---

## 4. 漏洞导出

### GET /api/vulnerabilities/export

**用途**：导出某次扫描的漏洞快照（门禁 / 报告 / SARIF）。  
**认证 Scope**：`scan:read`

#### 查询参数

| 参数 | 必填 | 说明 |
|------|------|------|
| taskId | 推荐 | 按任务导出；**CI 必传** |
| projectId | 否 | 无 taskId 时按项目最近 success 任务 |
| severity | 否 | 过滤：`critical` / `high` / … |
| status | 否 | 过滤：`open` / `fixed` / … |
| format | 否 | `csv`（默认）/ `json` / `sarif` |

#### 响应

| 状态码 | 说明 |
|--------|------|
| 200 | 文件流（`Content-Disposition: attachment`） |
| 400 | 未传 taskId 且未传 projectId |
| 409 | taskId 对应任务非 success |
| 404 | task 不存在 |

#### format=sarif

- Content-Type：`application/sarif+json`
- SARIF 2.1.0，`runs[].automationDetails.guid` = taskId
- 可上传 GitHub Code Scanning（`github/codeql-action/upload-sarif`）

---

## 5. 漏洞版本 Diff

### GET /api/projects/{projectId}/findings/diff

比较同一项目下两个成功扫描任务：

```text
?baseTaskId=998&targetTaskId=1001
```

响应同时提供两套互不覆盖的状态：

- `comparisonStatus`：仅描述目标任务相对于基线任务的集合变化，取值为
  `added`、`fixed`、`unchanged`。
- `lifecycleStatus`：描述项目漏洞历史事件，取值为
  `first_seen`、`regressed`、`active`、`resolved`、`absent`。

一个漏洞可以同时为 `comparisonStatus=added` 和
`lifecycleStatus=regressed`：它不在所选基线中，但在更早版本出现并关闭过。

```json
{
  "projectId": 42,
  "baseTaskId": 998,
  "targetTaskId": 1001,
  "comparisonSummary": {
    "added": 2,
    "fixed": 1,
    "unchanged": 8
  },
  "lifecycleSummary": {
    "first_seen": 1,
    "regressed": 1,
    "active": 8,
    "resolved": 1,
    "absent": 0
  },
  "changes": [
    {
      "fingerprint": "sast|42|src/Main.java|query|INJECTION|rule-sql",
      "comparisonStatus": "added",
      "lifecycleStatus": "regressed",
      "previousStatus": "fixed"
    }
  ]
}
```

兼容字段 `summary`、`added`、`fixed`、`regressed` 继续保留。新调用方应优先使用
`comparisonSummary`、`lifecycleSummary` 和 `changes`。

**基线可得上报（TODO-235）**：响应带 `baselineAvailable`。平台默认的覆盖/全量扫描会删除旧任务的发现行，
diff 对每个任务都先用发现行，再用任务-台账出现记录补齐发现行里已经没有的台账（覆盖扫描只删 SAST 发现行，
Agent 行与组件行会留下，不能据此认为该任务的 SAST 结果还在）；两者都没有时才退回台账首次出现任务：

| `baselineAvailable` | 含义 | 调用方应如何理解 |
|---|---|---|
| `true` | 基线任务有发现行或出现记录 | `fixed` 可信 |
| `false` | 基线任务两者都没有（早于出现记录机制上线） | `fixed` 恒为空、不可信；`added` 为按台账首次出现任务判定的结果 |

两个任务都必须是正式扫描：对话 SCA 快照任务返回 `400`。「上一个任务」类比较按**同引擎的最近正式扫描**解析。

`lifecycleStatus=resolved` 以台账状态是否为 `fixed` 为准（人工或强证据自动确认）；只是本次没报出、尚未确认的记为 `absent`。

`lifecycleStatus=regressed` 不依赖发现行是否还在：目标任务只剩出现记录时，按该任务的重开记录还原。

---

## 6. 质量门禁

### POST /api/projects/{projectId}/gate/evaluate

**用途**：平台侧门禁判定，**CI 应用此结果决定 exit 0/1**。  
**认证 Scope**：`gate:evaluate`

#### 请求体

```json
{
  "taskId": 1001,
  "revision": "abc123",
  "policy": {
    "maxCritical": 0,
    "maxHigh": 0,
    "maxMedium": null,
    "maxLow": null,
    "blockSeverities": ["CRITICAL", "HIGH"],
    "allowedStatuses": ["open"],
    "ignoreTypes": [],
    "requireHit": false
  }
}
```

| 字段 | 说明 |
|------|------|
| taskId | 与 revision 二选一 |
| revision | 取该 revision 最新 **success** 任务 |
| policy | 可选；不传则用项目默认策略 |

#### policy 字段

| 字段 | 类型 | 默认 | 说明 |
|------|------|------|------|
| maxCritical | int | 0 | 超过则 fail |
| maxHigh | int | 0 | 超过则 fail |
| maxMedium | int | null | null = 不限制 |
| maxLow | int | null | null = 不限制 |
| blockSeverities | string[] | CRITICAL,HIGH | 命中即 blocking |
| allowedStatuses | string[] | open | 只统计这些状态 |
| ignoreTypes | string[] | [] | 排除漏洞类型 |
| requireHit | boolean | false | 仅统计 hit=true |
| baselineRevision | string | null | Phase 3 增量模式 |
| blockUnverifiedFixed | boolean | false | 未经确认的修复（疑似已修复）是否照常计入门禁。默认保持不阻断；打开后疑似已修复按 `open` 计入统计与阻断（TODO-235） |

`baselineMode=diff_added` / `diff_added_regressed` 时的基线任务按**同引擎的最近正式扫描**解析（TODO-235：
此前不过滤引擎与任务类型，引擎不一致时 diff 失败被静默吞掉、退回只看快照 `diffStatus` 的口径）。

#### 响应 200（passed）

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
  "blocking": [],
  "reportUrl": "/defect-audit?projectId=42&taskId=1001",
  "evaluatedAt": "2026-05-31T10:30:00Z"
}
```

#### 响应 422（failed）

```json
{
  "passed": false,
  "taskId": 1001,
  "summary": { "critical": 1, "high": 2, "blocking": 3 },
  "blocking": [
    {
      "id": 501,
      "severity": "CRITICAL",
      "type": "injection",
      "file": "com.example.UserController",
      "line": "42",
      "name": "SQL Injection",
      "hit": true
    }
  ],
  "reportUrl": "/defect-audit?projectId=42&taskId=1001",
  "evaluatedAt": "2026-05-31T10:30:00Z"
}
```

| 状态码 | CI 动作 |
|--------|---------|
| 200 + passed=true | exit 0 |
| 422 + passed=false | exit 1 |
| 409 | 任务未完成，继续轮询或 fail |
| 404 | task/revision 不存在 |

---

### GET /api/projects/{projectId}/gate/policy

返回项目默认门禁策略（结构同 policy 对象）。

### PUT /api/projects/{projectId}/gate/policy

保存项目默认策略。请求体同 policy 对象。

---

## 7. CI Service Token

详见 [authentication.md](./authentication.md#方式二ci-service-token推荐用于流水线)。

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/ci-tokens` | 创建（超管） |
| GET | `/api/ci-tokens` | 列表 |
| DELETE | `/api/ci-tokens/{id}` | 吊销 |

---

## 8. Webhook

### 端点管理

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/api/webhooks/endpoints` | 列表 |
| POST | `/api/webhooks/endpoints` | 创建 |
| PUT | `/api/webhooks/endpoints/{id}` | 更新 |
| DELETE | `/api/webhooks/endpoints/{id}` | 删除 |
| POST | `/api/webhooks/endpoints/{id}/test` | 发送测试事件 |
| GET | `/api/webhooks/deliveries` | 投递记录 |

创建请求示例：

```json
{
  "name": "Slack 通知",
  "url": "https://hooks.example.com/audit",
  "secret": "whsec_...",
  "enabled": true,
  "events": ["scan.task.completed", "scan.task.failed", "vulnerability.threshold_exceeded"],
  "projectId": 42
}
```

### 事件类型

| event | 触发时机 |
|-------|----------|
| scan.task.completed | 扫描 success |
| scan.task.failed | failed / timeout |
| scan.task.cancelled | cancelled |
| vulnerability.high_found | 本次 task 含 CRITICAL/HIGH |
| vulnerability.threshold_exceeded | gate evaluate 未通过 |

### Payload 示例

```json
{
  "id": "evt_...",
  "event": "scan.task.completed",
  "timestamp": "2026-05-31T10:00:00Z",
  "data": {
    "taskId": 1001,
    "projectId": 42,
    "projectName": "payment-service",
    "revision": "abc123",
    "engine": "CODEQL",
    "status": "success",
    "summary": { "total": 12, "critical": 0, "high": 2, "medium": 5, "low": 5 },
    "reportUrl": "/defect-audit?projectId=42&taskId=1001"
  }
}
```

### 签名

| Header | 说明 |
|--------|------|
| X-AICodeaudit-Signature | `sha256=` + HMAC-SHA256(secret, timestamp + "." + body) |
| X-AICodeaudit-Delivery-Id | 投递 ID |
| X-AICodeaudit-Event | 事件类型 |

---

## 9. 幂等与并发

| 场景 | 行为 |
|------|------|
| 相同 projectId+revision+engine 再次 ingest | 200 replay，不重复上传/扫描 |
| 同项目不同 revision 扫描进行中 | 400「已有进行中的扫描任务」 |
| 上次 failed，需重跑 | `force=true` |
| 服务重启 | stale pending/running → failed，需重新触发 |

---

## 10. 快速参考表

| 步骤 | 方法 | 路径 |
|------|------|------|
| 认证 | POST | `/api/auth/login` 或使用 `aica_sk_` Token |
| 上传扫描 | POST | `/api/scan-tasks/ingest` |
| 轮询 | GET | `/api/audit-tasks/{id}` |
| 门禁 | POST | `/api/projects/{id}/gate/evaluate` |
| SARIF | GET | `/api/vulnerabilities/export?taskId=&format=sarif` |
| Webhook | CRUD | `/api/webhooks/endpoints` |

---

## 修订记录

| 日期 | 说明 |
|------|------|
| 2026-05-31 | 初版：覆盖 Phase 1–2 CI 全量接口 |
| 2026-11-26 | TODO-235：diff 响应新增 `baselineAvailable`（基线不可得时 `fixed` 不可信）、拒绝对话快照任务、基线按同引擎最近正式扫描解析；门禁策略新增 `blockUnverifiedFixed`（默认 false） |
| 2026-11-26 | TODO-235 实机测试后修正：出现记录始终并入取数（不再因任务还剩 Agent 行 / 组件行而跳过）；只剩出现记录时回归仍判 `regressed` |
