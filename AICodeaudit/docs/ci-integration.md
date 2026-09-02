# CI 集成指南

> 版本：Phase 2 · 2026-05-31  
> 关联：[ci-cd-design.md](./ci-cd-design.md) · [scan-async-architecture.md](./scan-async-architecture.md)  
> **接口契约**：[api/ci-api-reference.md](./api/ci-api-reference.md) · [api/README.md](./api/README.md)

## 1. 原则

1. **禁止使用** `POST /api/sast-rules/auto-audit` 做 CI 门禁（同步阻塞，已 deprecated）。
2. **推荐入口**：`POST /api/scan-tasks/ingest`（上传制品 + 创建任务）或 `POST /api/scan-tasks`（项目已有制品）。
3. **门禁数据**必须按 **`taskId`** 导出，避免读到历史漏洞：`GET /api/vulnerabilities/export?taskId=`。
4. 同一 `projectId + revision + engine` **幂等**：重复触发返回已有任务（响应头 `X-Task-Replayed: true`）。

---

## 2. 认证

### 2.1 JWT（Phase 1）

```bash
TOKEN=$(curl -sf -X POST "$AICODEAUDIT_URL/api/auth/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"'"$AUDIT_USER"'","password":"'"$AUDIT_PASS"'"}' \
  | jq -r '.token')
```

### 2.2 CI Service Token（Phase 2 推荐）

由超级管理员创建（**明文仅返回一次**）：

```bash
curl -sf -X POST "$AICODEAUDIT_URL/api/ci-tokens" \
  -H "Authorization: Bearer $ADMIN_JWT" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "github-actions-proj-42",
    "projectId": 42,
    "scopes": ["scan:trigger", "scan:read", "gate:evaluate"]
  }'
```

响应示例：

```json
{
  "token": "aica_sk_...",
  "tokenPrefix": "aica_sk_abcd",
  "projectId": 42
}
```

CI 中使用：

```bash
export AICODEAUDIT_TOKEN="aica_sk_..."
curl -H "Authorization: Bearer $AICODEAUDIT_TOKEN" ...
```

| Scope | 允许访问 |
|-------|----------|
| `scan:trigger` | `POST /api/scan-tasks`、`/ingest` |
| `scan:read` | `GET /api/audit-tasks/*`、`/vulnerabilities/export` |
| `gate:evaluate` | `POST /api/projects/{id}/gate/evaluate` |

GitHub Secrets 建议：

| Secret | 说明 |
|--------|------|
| `AUDIT_USER` | 平台账号（JWT 方式时使用） |
| `AUDIT_PASS` | 密码（JWT 方式时使用） |
| `AICODEAUDIT_TOKEN` | CI Service Token（`aica_sk_...`，推荐） |
| `AICODEAUDIT_URL` | 平台地址，如 `https://audit.example.com` |
| `AICODEAUDIT_PROJECT_ID` | 项目 ID |

---

## 3. 推荐流程（Git Push / MR）

### 3.1 打包并上传（ingest）

```bash
SHA="${GITHUB_SHA}"
PROJECT_ID=42

# 将 checkout 后的代码打成 zip（示例）
zip -r source.zip . -x ".git/*"

RESP=$(curl -sf -X POST "$AICODEAUDIT_URL/api/scan-tasks/ingest" \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@source.zip" \
  -F "projectId=$PROJECT_ID" \
  -F "revision=$SHA" \
  -F "engine=CODEQL" \
  -F "name=CI-${SHA:0:8}" \
  -F "overwrite=false")

TASK_ID=$(echo "$RESP" | jq -r '.taskId')
echo "taskId=$TASK_ID"
```

### 3.2 轮询至完成

```bash
for i in $(seq 1 120); do
  STATUS=$(curl -sf "$AICODEAUDIT_URL/api/audit-tasks/$TASK_ID" \
    -H "Authorization: Bearer $TOKEN" | jq -r '.status')
  echo "poll $i: $STATUS"
  case "$STATUS" in
    success) break ;;
    failed|cancelled|timeout) echo "Scan failed: $STATUS"; exit 1 ;;
  esac
  sleep 30
done
```

进度细节（可选）：

```bash
curl -sf "$AICODEAUDIT_URL/api/audit-tasks/$TASK_ID/progress" \
  -H "Authorization: Bearer $TOKEN" | jq .
```

### 3.3 质量门禁（Gate API，Phase 2 推荐）

```bash
HTTP_CODE=$(curl -s -o gate.json -w "%{http_code}" \
  -X POST "$AICODEAUDIT_URL/api/projects/$PROJECT_ID/gate/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"taskId": '"$TASK_ID"', "policy": {"maxCritical": 0, "maxHigh": 0}}')

cat gate.json | jq .
case "$HTTP_CODE" in
  200) exit 0 ;;
  422) exit 1 ;;
  *) echo "Unexpected gate response: $HTTP_CODE"; exit 1 ;;
esac
```

Phase 1 仍可用 `GET /api/vulnerabilities/export?taskId=` 自行判定；Phase 2 起推荐 Gate API。

### 3.4 项目默认门禁策略（可选）

```bash
curl -sf -X PUT "$AICODEAUDIT_URL/api/projects/$PROJECT_ID/gate/policy" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"maxCritical": 0, "maxHigh": 3, "blockSeverities": ["CRITICAL", "HIGH"], "allowedStatuses": ["open"]}'
```

### 3.5 SARIF 导出（GitHub Code Scanning，可选）

任务 `status=success` 后导出 SARIF 2.1.0：

```bash
curl -sf "$AICODEAUDIT_URL/api/vulnerabilities/export?taskId=$TASK_ID&format=sarif" \
  -H "Authorization: Bearer $TOKEN" \
  -o results.sarif.json
```

GitHub Actions 上传（需在仓库启用 Code scanning）：

```yaml
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: results.sarif.json
```

---

## 4. 仅触发扫描（项目已有制品）

若 CI 不重新上传，仅标记 commit 并扫描当前 `project_config.file_uuid`：

```bash
curl -sf -X POST "$AICODEAUDIT_URL/api/scan-tasks" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "projectId": 42,
    "revision": "'"$SHA"'",
    "engine": "INTERNAL",
    "overwrite": false,
    "triggerSource": "ci"
  }'
```

---

## 5. 幂等与重试

| 场景 | 行为 |
|------|------|
| 相同 SHA 再次触发 | 返回已有 task（HTTP 200，`X-Task-Replayed: true`） |
| 上次 failed，需重跑 | 加 `force=true`（query 或 JSON 字段） |
| 服务重启 | 遗留 pending/running 任务自动标记 failed，需重新触发 |

---

## 6. API 速查

| 方法 | 路径 | 用途 |
|------|------|------|
| POST | `/api/scan-tasks/ingest` | CI 上传 zip/jar 并扫描 |
| POST | `/api/scan-tasks` | 仅创建任务 |
| GET | `/api/audit-tasks/{id}` | 任务状态 |
| GET | `/api/audit-tasks/{id}/progress` | 进度 |
| GET | `/api/vulnerabilities/export?taskId=` | 按任务导出（Phase 1 门禁） |
| POST | `/api/projects/{id}/gate/evaluate` | 质量门禁判定（Phase 2 推荐） |
| GET/PUT | `/api/projects/{id}/gate/policy` | 项目默认门禁策略 |
| GET/POST/PUT/DELETE | `/api/webhooks/endpoints` | 系统 Webhook 端点管理（管理员） |
| POST | `/api/webhooks/endpoints/{id}/test` | 测试 Webhook 投递 |
| GET/POST/PUT/DELETE | `/api/users/me/webhooks` | 个人 Webhook 端点（当前用户） |
| POST | `/api/users/me/webhooks/{id}/test` | 测试个人 Webhook |
| GET | `/api/users/me/webhooks/deliveries` | 个人 Webhook 投递记录 |
| GET | `/api/vulnerabilities/export?taskId=&format=sarif` | SARIF 2.1.0 导出 |
| POST | `/api/ci-tokens` | 创建 CI Token（超管） |
| DELETE | `/api/ci-tokens/{id}` | 吊销 CI Token |

**Deprecated（勿用于 CI）**：`auto-audit`、`save-method-call-graph`、`codeql-progress`

---

## 7. 模板

可复制 [plan/templates/github-actions-sast.yml](../plan/templates/github-actions-sast.yml) 到仓库 `.github/workflows/`。

**完整接口说明**（参数、错误码、响应 schema）见 [api/ci-api-reference.md](./api/ci-api-reference.md)。

---

## 8. Webhook

- 在「系统设置 → Webhook 通知」配置端点，扫描完成/失败/门禁未通过时推送 JSON 事件（含 `X-AICodeaudit-Signature` 签名头）。
