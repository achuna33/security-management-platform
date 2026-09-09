# AICodeaudit API 文档

> 本目录为 **REST / CI 接口** 的正式文档入口。  
> 最后更新：2026-09-09

---

## 文档地图

| 文档 | 读者 | 内容 |
|------|------|------|
| [api-documentation-design.md](./api-documentation-design.md) | 维护者 | 文档体系设计、规范、演进路线 |
| [authentication.md](./authentication.md) | 集成方 / 运维 | JWT、CI Service Token、Scope |
| [errors-and-conventions.md](./errors-and-conventions.md) | 集成方 / 后端 | **统一失败体、`ErrorCode` 码表、HTTP 语义、Deprecated** |
| [**ci-api-reference.md**](./ci-api-reference.md) | **CI / DevOps** | **扫描、门禁、导出、Webhook、Token（完整接口说明）** |
| [rest-api-overview.md](./rest-api-overview.md) | 前端 / 二次开发 | 全平台 REST API 分组索引 |

## 与现有文档的关系

| 文档 | 定位 |
|------|------|
| [ci-integration.md](../ci-integration.md) | **CI 集成教程**（流程、Secrets、Actions 示例） |
| [ci-cd-design.md](../ci-cd-design.md) | CI/CD 架构设计稿 |
| [scan-async-architecture.md](../scan-async-architecture.md) | 扫描流水线内部实现 |
| **本目录 `api/`** | **接口契约**（请求/响应/错误码/权限） |

**推荐阅读路径**

- **接 GitHub Actions / GitLab CI** → [ci-integration.md](../ci-integration.md) + [ci-api-reference.md](./ci-api-reference.md)
- **对接 Web UI 同类能力** → [rest-api-overview.md](./rest-api-overview.md)
- **维护文档 / 生成 OpenAPI** → [api-documentation-design.md](./api-documentation-design.md)

## Base URL

```
https://{host}/api
```

本地开发默认：`http://localhost:8080/api`

## 快速示例（CI 最小路径）

```bash
# 1. 认证（CI Token 或 JWT 二选一）
export TOKEN="aica_sk_..."

# 2. 上传并扫描
curl -X POST "$BASE/api/scan-tasks/ingest" \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@source.zip" \
  -F "projectId=42" \
  -F "revision=$SHA" \
  -F "engine=CODEQL"

# 3. 轮询
curl "$BASE/api/audit-tasks/{taskId}" -H "Authorization: Bearer $TOKEN"

# 4. 门禁
curl -X POST "$BASE/api/projects/42/gate/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"taskId": 1001, "policy": {"maxCritical": 0, "maxHigh": 0}}'
```

详见 [ci-api-reference.md](./ci-api-reference.md)。
