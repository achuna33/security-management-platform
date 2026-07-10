# 通用约定与错误处理

## HTTP 语义

| 状态码 | 含义 | 典型场景 |
|--------|------|----------|
| 200 | 成功 | 查询、门禁通过 |
| 202 | 已接受 | 新建扫描任务（非幂等 replay） |
| 400 | 请求无效 | 缺少必填参数 |
| 401 | 未认证 | 无 Token 或 Token 无效 |
| 403 | 无权限 | Scope 不足、RBAC 拒绝 |
| 404 | 不存在 | task / project 未找到 |
| 409 | 冲突 | 任务未完成即 export |
| 422 | 业务未通过 | 门禁 evaluate 未通过 |
| 500 | 服务器错误 | 内部异常 |

## 错误响应格式

多数写操作失败时返回：

```json
{
  "success": false,
  "message": "人类可读错误说明"
}
```

门禁 / 导出等专用异常同上结构，HTTP 状态码见各接口说明。

## 分页

当前多数列表接口 **未统一分页**，返回全量数组。  
后续引入分页时将采用 `page` + `size` 查询参数（OpenAPI Phase D2）。

## 幂等

扫描任务幂等键：`{projectId}:{revision}:{engine}`

| 场景 | HTTP | Header |
|------|------|--------|
| 命中已有 success/pending/running 任务 | 200 | `X-Task-Replayed: true` |
| 新建任务 | 202 | — |

## Deprecated API

**CI 集成禁止使用以下接口：**

| 方法 | 路径 | 替代方案 | 原因 |
|------|------|----------|------|
| POST | `/api/sast-rules/auto-audit` | `POST /api/scan-tasks` | 同步阻塞 HTTP |
| GET | `/api/neo4j/save-method-call-graph` | `POST /api/scan-tasks`（内置引擎自动解析） | 与流水线重复 |
| GET | `/api/sast-rules/codeql-progress` | `GET /api/audit-tasks/{id}/progress` | 旧进度模型 |

Deprecated 响应可能包含：

```json
{
  "deprecation": "请改用 POST /api/scan-tasks",
  ...
}
```

HTTP Header：`Link: </api/scan-tasks>; rel="successor-version"`

## 内容类型

| 场景 | Content-Type |
|------|--------------|
| JSON 请求/响应 | `application/json` |
| 文件上传 | `multipart/form-data` |
| CSV 导出 | `text/csv` |
| SARIF 导出 | `application/sarif+json` |

## 时间与时区

- API 返回 `LocalDateTime` / ISO-8601 字符串
- 客户端应统一按 UTC 或带时区解析

## 文件上传限制

- 制品格式：`.zip` · `.jar`
- 完整性：可选 `contentSha256` 校验（SHA-256 hex）
- 具体大小限制见部署配置（`uploadFilePath`）
