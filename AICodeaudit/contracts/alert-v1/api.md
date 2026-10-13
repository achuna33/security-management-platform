# alert-v1

运维告警查询与外发契约（P2 告警接线，方案 `AICodeaudit/P2告警接线落地方案.md`）。
独立于 `contracts/heartbeat-v1`（心跳数据只读复用），不改 webhook 既有信封/签名。

对拍测试：`backend/src/test/java/com/codeaudit/code_audit_backend/contract/AlertV1ContractConformanceTest.java`

## GET /api/system-monitor/alerts

- JWT；`status` = `firing`（默认）/ `resolved` / `all`，`limit` 上限 200（默认 50）
- 返回 `{ summary: { firingCount, criticalFiringCount }, alerts: [...] }`
- `alerts[]`：`id / ruleKey / severity / status / dimension / metricName / metricValue /
  thresholdValue / windowSummary / firstTriggeredAt / lastNotifiedAt / resolvedAt / lastedMinutes / createdAt`
- `ruleKey` 枚举：`fallback_rate` / `engine_queue_depth` / `engine_offline` / `supply_gap_file_present`（TODO-121 S5b 一次性对账信号）/ `codestore_import_failed`（TODO-128 R4：内容库导入 FAILED 即 warning，回灌 READY 即恢复）；
  `severity` 枚举：`critical` / `warning` / `info`；`status` 枚举：`firing` / `resolved`

## GET /api/system-monitor/alerts/summary

JWT。返回 `{ firingCount, criticalFiringCount }`（横幅用）。

## webhook 事件 ops.alert.triggered / ops.alert.resolved

- 复用既有 webhook 信封 `{ id, event, timestamp, data }` 与 HMAC 头
  （`X-AICodeaudit-Signature: sha256=<hex>`，`HmacSHA256(secret, timestamp + "." + body)`）
- 订阅：管理端 `POST /api/webhooks`（scope=system，`perm:webhook:manage`），
  `events_json` 含 `ops.alert.triggered` / `ops.alert.resolved`
- `triggered.data`：`alertId / ruleKey / severity / dimension / metric / windowSummary /
  summary / firstTriggeredAt / repeat / dashboardUrl`；`repeat=true` 表示 cooldown 到期仍未恢复的重发
- `resolved.data`：同上另含 `resolvedAt / lastedMinutes`
- `GRACEFUL_SHUTDOWN` 下线只记表（severity=info 的记录不外发）
