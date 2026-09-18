# heartbeat-v1

Worker → Server 引擎存活心跳契约。独立于 `contracts/worker-v1` / `worker-v2`，不改扫描编排路径。

对拍测试：`backend/src/test/java/com/codeaudit/code_audit_backend/contract/HeartbeatV1ContractConformanceTest.java`

## POST /internal/engine-heartbeat

- 鉴权：请求头 `X-Heartbeat-Token`（与 `X-Worker-Token` 独立）
- Body 上限：4KB
- 成功：`200` `{ accepted, serverTime, intervalSeconds }`，禁止携带配置或指令
- `401` token 缺失/错误（注册表无写入）
- `400` 非法字段 / 非白名单 engineCode / 超长 / 超 4KB
- `503` `engine.registry.enabled=false`

## GET /api/system-monitor/engines

JWT + 菜单键 `system_monitor_connection`。返回 `summary` + `groups`。

## GET /api/system-monitor/engines/events

JWT。最近状态变迁（REGISTERED / RESTARTED / RESUMED / OFFLINE / SHUTDOWN），`limit` 上限 200。
