# CI 集成开发计划

> **目标**：使 AICodeaudit 可嵌入 GitHub Actions、GitLab CI、Jenkins 等流水线，实现「Push/MR 自动扫描 → 质量门禁 → 构建通过/失败 → 事件通知」的 DevSecOps 闭环。  
> **关联目标 ID**：`GOV-5`（CI/CD 集成）、`GOV-6`（Webhook 通知），见 [后续开发目标](../docs/development-goals.md)。

**相关文档**

- [CI/CD 集成设计方案（详细）](../docs/ci-cd-design.md) — API、数据模型、Phase 0 阻塞项
- [**CI API 接口参考**](../docs/api/ci-api-reference.md) — CI 接口契约（参数/响应/错误码）
- [**REST API 总览**](../docs/api/rest-api-overview.md) — 全平台 API 索引
- [API 文档入口](../docs/api/README.md)
- [开发计划目录](README.md)
- [开发计划（能力差距与分阶段路线）](../docs/development-plan.md)
- [代码审计全流程](../docs/code-audit-full-flow.md)
- [CodeQL 集成现状](../docs/codeql-integration-status.md)

**文档维护**：任务完成后更新下表状态；Phase 验收通过后修订「整体进度」。

---

## 整体进度

| 阶段 | 主题 | 状态 |
|------|------|------|
| Phase 1 | 能用：基于现有 API 文档化 + 小补丁 | 已完成（待 E2E 验收） |
| Phase 2 | 好用：Gate API + Webhook + 异步统一 | 已完成（待 E2E 验收） |
| Phase 3 | 企业级：增量 diff、PR 装饰、Policy UI | 未开始 |

---

## 1. 背景与定义

### 1.1 什么是「可嵌入 CI」

「可嵌入 CI」指平台不仅能通过 Web UI 手工扫描，还能作为 **流水线 Job** 在每次 Push、Merge Request、定时构建时自动运行，并根据扫描结果 **决定构建是否通过**。

商业 SAST（Fortify、Checkmarx、Snyk、Semgrep Enterprise）的 CI 集成通常包含四层能力：

```mermaid
flowchart TB
  subgraph trigger [① 触发层]
    Push[Push / MR 事件]
    Schedule[定时 / 手动]
  end

  subgraph exec [② 执行层]
    Auth[认证]
    Upload[代码接入]
    Scan[创建扫描任务]
    Poll[轮询任务状态]
  end

  subgraph gate [③ 门禁层]
    Query[查询漏洞结果]
    Policy[策略判定]
    Exit[exit 0 / 1]
  end

  subgraph notify [④ 反馈层]
    Webhook[Webhook 推送]
    PR[PR/MR 评论]
    Report[报告 / SARIF]
  end

  Push --> Auth --> Upload --> Scan --> Poll
  Poll --> Query --> Policy --> Exit
  Exit --> Webhook
  Exit --> PR
  Exit --> Report
```

| 层级 | 作用 | 商业平台典型能力 |
|------|------|------------------|
| **触发** | 何时扫 | Push、PR、Tag、Cron、workflow_dispatch |
| **执行** | 怎么扫 | 异步 taskId、幂等、超时、并发控制 |
| **门禁** | 过不过 | 按严重级别 / 规则 / 增量 diff 判定，阻断合并 |
| **反馈** | 怎么告知 | Webhook、PR 注释、SARIF、钉钉 / 企微 |

### 1.2 与产品定位的关系

- **PR 门禁**（快）：SAST 扫描 + 策略判定，目标反馈 < 15 分钟。
- **Release / Nightly**（深）：可在 CI 成功后可选触发 RAG + AI 批量审计（`hit-defects`），适合发 sniff，**不建议阻断每次 PR**。

---

## 2. 现状盘点

### 2.1 已具备（可支撑 Phase 1 原型）

#### 认证

- 所有业务 API 需 JWT：`POST /api/auth/login` 获取 token。
- **缺口**：无专用 CI Service Token / API Key（流水线暂只能用账号密码换 token）。

#### 异步任务 API（CI 推荐入口）

控制器：`AuditTaskController`（`/api/audit-tasks`）

| 方法 | 路径 | CI 用途 |
|------|------|---------|
| POST | `/api/audit-tasks` | 创建任务并自动异步执行 |
| GET | `/api/audit-tasks/{id}` | 查询状态与摘要 |
| GET | `/api/audit-tasks/{id}/progress` | 进度百分比、阶段 |
| PATCH | `/api/audit-tasks/{id}/cancel` | 取消任务 |
| POST | `/api/audit-tasks/{id}/retry` | 失败重试 |
| POST | `/api/audit-tasks/upload` | 上传 JAR/ZIP 并创建任务 |
| GET | `/api/audit-tasks/metrics` | 队列与运行时指标 |

任务模型关键字段（`AuditTask`）：

- `revision` — 版本号 / Git commit SHA
- `engine` — `INTERNAL` / `CODEQL`
- `idempotencyKey` — `projectId:revision:engine`
- 状态：`pending` / `running` / `success` / `failed` / `cancelled` / `timeout`

幂等与防重（`AuditTaskServiceImpl.createAuditTask`）：

- 相同 `projectId + revision + engine` 已有任务 → 直接返回，不重复扫描。
- 同项目同版本同引擎正在执行 → 拒绝重复入队。

#### 结果查询与导出

| 方法 | 路径 | CI 用途 |
|------|------|---------|
| GET | `/api/vulnerabilities/project/{projectId}` | JSON 漏洞列表 |
| GET | `/api/vulnerabilities/export` | CSV/JSON 导出（支持 severity、status 过滤） |

#### 任务处理能力

- 异步执行、超时（默认 1800s）、重试、取消、并发闸门（见 `AuditTaskProcessor`）。
- 扫描成功后才落库漏洞（结果快照，失败不污染已有数据）。

### 2.2 不适合直接用于 CI 的路径

**`POST /api/sast-rules/auto-audit?projectId=`**

- Web UI「代码审计」页使用。
- **同步 HTTP**：CodeQL 大项目长时间占用连接，CI Job 易超时。
- 文档 [codeql-integration-status.md](../docs/codeql-integration-status.md) 已建议改为「创建 taskId 立即返回」——**尚未完成**。

**CI 集成应优先使用 `/api/audit-tasks`，不要使用 `auto-audit`。**

### 2.3 明确未实现

| 能力 | 状态 | 说明 |
|------|------|------|
| 质量门禁 API | ❌ | 无 `gate/evaluate`，需 CI 脚本自行判定 |
| Webhook 推送 | ❌ | 前端 `WebhookSettings.tsx` 有 UI，后端未实现 |
| PR/MR 装饰 | ❌ | GitHub Check、GitLab MR 评论 |
| SARIF 导出 | ❌ | GitHub/GitLab 原生 SARIF 集成 |
| 增量扫描（仅 diff 文件） | ❌ | Git diff 能力在仓库浏览层，未接入扫描 |
| CI 专用 Token | ❌ | 仅 JWT 人类账号 |
| 扫描版本 diff（新增/修复/重开） | ❌ | GOV-1 未实现 |
| export 按 taskId 过滤 | ❌ | 当前按 project 过滤，CI 可能读到非本次任务结果 |
| upload 支持 revision 参数 | ❌ | 当前写死 `revision=latest` |

---

## 3. 差距与风险

| 风险 | 影响 | 缓解（Phase 1） |
|------|------|-----------------|
| export 未绑 taskId | CI 门禁可能基于错误快照 | Phase 1 补 `taskId` 参数；文档要求等 `status=success` 后再导出 |
| auto-audit 同步 | 大项目 CI 超时 | 强制文档约定使用 audit-tasks |
| 无 Gate API | 每个客户重复写脚本 | Phase 2 提供统一 gate 接口 |
| JWT 人类账号 | Secret 管理不便 | Phase 2 CI Service Token |
| 无增量 diff | 无法「只阻断新增漏洞」 | Phase 3 依赖 GOV-1 基线能力 |

---

## 4. 分阶段开发路线

### Phase 1 — 能用（约 1–2 周）

**目标**：基于现有 API，交付可复制的 CI 模板与最小补丁，团队能跑通 GitHub Actions / GitLab CI。

| ID | 任务 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| CI-1 | CI 集成指南 | `docs/ci-integration.md`：认证、创建任务、轮询、门禁脚本、Secret 配置 | P1 | 已完成 |
| CI-2 | GitHub Actions 模板 | `plan/templates/github-actions-sast.yml` | P1 | 已完成 |
| CI-3 | export 支持 taskId | `GET /api/vulnerabilities/export?taskId=` 仅导出该次任务漏洞 | P1 | 已完成 |
| CI-4 | upload 支持 revision | `POST /api/audit-tasks/upload` 与 `/api/scan-tasks/ingest` | P1 | 已完成 |
| CI-5 | CI 专用只读账号说明 | 文档：创建最小权限用户、Secret 轮换建议 | P2 | 未开始 |

**Phase 1 验收标准（DoD）**

- [ ] 在测试项目上，Push 触发 GitHub Actions 可完成：login → ingest → 轮询 success → export → exit 0/1。
- [ ] 同一 commit 重复触发流水线，返回已有 taskId，不产生并发重复扫描。
- [x] export 带 `taskId` 时，结果与对应任务一致。
- [x] 文档中明确标注：**禁止使用 `auto-audit` 做 CI 门禁**。

---

### Phase 2 — 好用（约 4–6 周）

**目标**：平台提供门禁与通知能力，减少 CI 脚本维护成本；统一异步扫描入口。

| ID | 任务 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| CI-6 | 质量门禁 API | `POST /api/projects/{projectId}/gate/evaluate` | P1 | 已完成 |
| CI-7 | Webhook 后端 | 端点 CRUD、事件投递、签名、投递日志；对接现有 `WebhookSettings` UI | P1 | 已完成 |
| CI-8 | Webhook 事件 | `scan.task.completed/failed/cancelled`、`vulnerability.high_found`、`vulnerability.threshold_exceeded` | P1 | 已完成 |
| CI-9 | auto-audit 异步化 | `POST /api/scan-tasks` + 进度轮询；`auto-audit` 已桥接并标记 deprecated | P1 | 已完成 |
| CI-10 | SARIF v2.1 导出 | `GET /api/vulnerabilities/export?format=sarif` | P2 | 已完成 |
| CI-11 | CI Service Token | 长期 API Key、项目级 scope、SecurityConfig 放行 | P2 | 已完成 |
| DOC-1 | CI / REST API 文档 | `docs/api/` 契约层：ci-api-reference、rest-api-overview | P1 | 已完成 |

#### CI-6 门禁 API 草案

```
POST /api/projects/{projectId}/gate/evaluate
Authorization: Bearer <token>

Request:
{
  "revision": "abc123",
  "taskId": 1001,                    // 可选，与 revision 二选一
  "policy": {
    "maxCritical": 0,
    "maxHigh": 3,
    "blockSeverities": ["CRITICAL", "HIGH"],
    "allowedStatuses": ["open"],
    "ignoreTypes": []                // 可选规则类型白名单
  }
}

Response 200 (passed):
{
  "passed": true,
  "summary": { "critical": 0, "high": 1, "medium": 5, "blocking": 0 },
  "taskId": 1001,
  "revision": "abc123"
}

Response 422 (failed):
{
  "passed": false,
  "summary": { "critical": 1, "high": 2, "blocking": 3 },
  "blocking": [
    { "id": 1, "severity": "CRITICAL", "file": "...", "line": 42, "name": "..." }
  ]
}
```

#### CI-7 Webhook Payload 草案

```json
{
  "event": "scan.task.completed",
  "timestamp": "2026-05-23T10:00:00Z",
  "signature": "sha256=...",
  "data": {
    "taskId": 1001,
    "projectId": 42,
    "revision": "abc123def",
    "status": "success",
    "summary": { "critical": 0, "high": 2, "medium": 5 },
    "gatePassed": false,
    "reportUrl": "https://audit.example.com/projects/42/vulnerabilities?task=1001"
  }
}
```

**Phase 2 验收标准（DoD）**

- [ ] CI 脚本可仅调用 `gate/evaluate` 决定 exit code，无需自行解析 export JSON。
- [ ] Webhook 配置保存后，扫描完成/失败/门禁未通过可推送到测试 HTTP 端点。
- [x] `auto-audit` 与 `audit-tasks` 共用同一任务状态机与进度查询接口（Web/CI 推荐 `POST /api/scan-tasks`）。
- [ ] 至少 1 条真实 CI 流水线（GitHub 或 GitLab）接入 gate API 并生效。

---

### Phase 3 — 企业级（约 8–12 周）

**目标**：对标商业 SAST 的 PR 体验与增量治理。

| ID | 任务 | 交付物 | 优先级 | 状态 |
|----|------|--------|--------|------|
| CI-12 | 扫描版本 baseline diff | 依赖 GOV-1；gate 支持 `baselineRevision` 增量模式 | P1 | 未开始 |
| CI-13 | GitHub App 集成 | Check Run + PR 评论（或 SARIF upload） | P2 | 未开始 |
| CI-14 | GitLab MR 集成 | MR 评论 + GitLab SAST report 格式 | P2 | 未开始 |
| CI-15 | 增量扫描 | 仅扫描 MR diff 涉及文件/模块 | P2 | 未开始 |
| CI-16 | Policy 管理 UI | 项目级门禁规则配置（非脚本） | P2 | 未开始 |
| CI-17 | CLI 工具 | `aicodeaudit scan --project --revision --wait --gate` | P2 | 未开始 |

**Phase 3 验收标准（DoD）**

- [ ] MR 页面可看到本次扫描摘要与新增 HIGH 数量。
- [ ] 基线模式下，存量漏洞不阻断，仅新增漏洞触发 fail。
- [ ] 安全管理员可在 UI 配置门禁策略，无需改 CI YAML。

---

## 5. 推荐 CI 集成流程（Phase 1 参考实现）

### 5.1 时序

```mermaid
sequenceDiagram
  participant CI as GitHub Actions
  participant Auth as AICodeaudit API
  participant Task as Audit Task Worker
  participant DB as MySQL

  CI->>Auth: POST /api/auth/login
  Auth-->>CI: JWT token

  CI->>Auth: POST /api/audit-tasks (revision=SHA, engine=CODEQL)
  Auth->>Task: processAuditTask (async)
  Auth-->>CI: taskId

  loop 每 15-30s
    CI->>Auth: GET /api/audit-tasks/{taskId}
    Auth-->>CI: status, progressPercent
  end

  CI->>Auth: GET /api/vulnerabilities/export?taskId=&format=json
  Auth-->>CI: 漏洞列表

  CI->>CI: 门禁：HIGH/CRITICAL > 0 → exit 1
```

### 5.2 前置条件（一次性）

1. 平台创建项目，记录 `projectId`。
2. 项目配置选定引擎（内置 / CodeQL）。
3. CI Secret：`AICODEAUDIT_URL`、`AICODEAUDIT_USER`、`AICODEAUDIT_PASSWORD`、`AICODEAUDIT_PROJECT_ID`。

### 5.3 GitHub Actions 模板（Phase 1）

Phase 1 完成后，正式模板存放路径：

- `docs/ci-integration.md`（说明）
- `plan/templates/github-actions-sast.yml`（可复制模板）

核心步骤：

1. `POST /api/auth/login` 获取 JWT。
2. `POST /api/audit-tasks`，body 含 `projectId`、`revision=${{ github.sha }}`、`engine`、`timeoutSeconds`。
3. 轮询 `GET /api/audit-tasks/{id}` 直至 `success` / `failed` / `timeout`。
4. `GET /api/vulnerabilities/export?projectId=&severity=high&status=open&format=json`（Phase 1）；Phase 2 起改用 `gate/evaluate`。
5. `upload-artifact` 保存报告；门禁 fail 时 `exit 1`。

### 5.4 质量门禁策略参考

| 策略 | 说明 | Phase |
|------|------|-------|
| 绝对阈值 | CRITICAL>0 或 HIGH>3 则 fail | 1（脚本）/ 2（API） |
| 仅增量 | 只阻断本次 MR 新增漏洞 | 3（需 GOV-1） |
| 误报豁免 | false_positive 不计入 | 2（gate policy） |
| 基线模式 | 存量不阻断，只阻断新增 | 3 |
| 分支策略 | main 严格、feature 宽松 | 1（不同 workflow 不同阈值） |

---

## 6. 平台差异与注意事项

### 6.1 GitHub Actions

- 原生 Secret、artifact、PR 上下文（`github.event.pull_request`）。
- Phase 3：SARIF → `github/codeql-action/upload-sarif` 兼容。

### 6.2 GitLab CI

- 可使用 `CI_COMMIT_SHA` 作为 revision。
- Phase 3：对接 [GitLab SAST report format](https://docs.gitlab.com/ee/user/application_security/sast/)。

### 6.3 Jenkins

- Pipeline + Credentials Binding 存 JWT。
- 长任务必须异步 taskId + 轮询，禁止 `auto-audit` 同步调用。

### 6.4 安全与运维

| 项 | 建议 |
|----|------|
| 认证 | Phase 2 前每 Job login；Phase 2 起 CI Service Token |
| 超时 | 大项目显式传 `timeoutSeconds: 3600` |
| 并发 | 同 revision 幂等；高峰期可能排队 |
| CodeQL | 依赖 docker.sock，Runner 需能访问 Docker 或 local 模式 |
| 结果一致性 | 仅在 `status=success` 后查询/export；优先使用 `taskId` 过滤 |

---

## 7. 与竞品对比（定位）

| 维度 | Fortify / Snyk | AICodeaudit 现状 | 本计划目标 |
|------|----------------|------------------|------------|
| 触发 | CLI + API + 插件 | API 有，无 CLI | Phase 3 CLI |
| 异步 | 标准 | ✅ audit-tasks | 保持 |
| 门禁 | 内置 Policy | ❌ | Phase 2 Gate API |
| PR 反馈 | 原生 | ❌ | Phase 3 |
| AI 复核 | 弱 | ✅ hit-defects | nightly 可选，不阻断 PR |
| 增量 diff | 有 | ❌ | Phase 3 + GOV-1 |

---

## 8. 依赖关系

```mermaid
flowchart LR
  GOV1[GOV-1 版本 diff] --> CI12[CI-12 增量门禁]
  GOV5[GOV-5 CI/CD] --> CI6[CI-6 Gate API]
  GOV6[GOV-6 Webhook] --> CI7[CI-7 Webhook 后端]
  CQL2[CQL-2 CodeQL 异步] --> CI9[CI-9 auto-audit 异步化]
  CI3[CI-3 export taskId] --> CI6
  CI6 --> CI12
```

**建议实施顺序**

1. CI-3、CI-4（小补丁，解除 CI 数据准确性风险）
2. CI-1、CI-2（文档与模板，可对外演示）
3. CI-6、CI-7、CI-9（平台化门禁与通知）
4. CI-10 ~ CI-17（SARIF、PR、增量、CLI）

---

## 9. 任务导入模板

每个子任务（如 `CI-6`）导入 Jira / Linear 时建议包含：

- **背景与目标**（链接本文档 ID）
- **接口 / 表结构变更**（如 `webhook_endpoints`、`webhook_deliveries` 表）
- **兼容与回滚方案**
- **验收标准**（功能 + 性能 + 安全）
- **风险与依赖**

---

## 修订记录

| 日期 | 说明 |
|------|------|
| 2026-05-23 | 初版：CI 四层能力模型、现状盘点、Phase 1–3 任务分解与 API 草案 |
