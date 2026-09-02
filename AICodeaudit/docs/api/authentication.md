# 认证与授权

> 所有 `/api/**` 接口（除下表公开路径）均需认证。

## 公开路径（无需 Token）

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/api/auth/login` | 登录获取 JWT |
| GET | `/api/license/status` | License 状态 |
| POST | `/api/license/upload` | License 上传（未激活时） |

---

## 方式一：JWT（Web UI / 脚本）

### 登录

```http
POST /api/auth/login
Content-Type: application/json

{
  "username": "admin",
  "password": "your-password"
}
```

**响应 200**

```json
{
  "token": "eyJhbGciOiJIUzI1NiIs...",
  "username": "admin",
  "role": "SUPER_ADMIN",
  "menus": ["..."],
  "permissions": ["..."]
}
```

### 使用

```http
Authorization: Bearer eyJhbGciOiJIUzI1NiIs...
```

- 默认有效期 **24 小时**
- 401/403 时客户端应重新登录

### JWT 签名密钥（运维）

| 项 | 说明 |
|----|------|
| 环境变量 | `JWT_SECRET`（HS256，至少 32 字符） |
| Docker 一体化 | `install.sh` / `install.bat` 首次安装会写入根目录 `.env` |
| 轮换 | 修改 `JWT_SECRET` 并重启 backend → 所有已签发 JWT 失效，用户需重新登录 |
| 本地 `mvn` | 可 `export JWT_SECRET=...` 或 `application-local.properties` 配置 `security.jwt.secret`；未配置时可在 local 文件设置 `security.jwt.allow-insecure-dev-secret=true`（**禁止用于生产/Docker**） |

---

## 方式二：CI Service Token（推荐用于流水线）

长期 API Key，前缀固定为 `aica_sk_`。

### 创建（仅超级管理员）

```http
POST /api/ci-tokens
Authorization: Bearer {admin-jwt}
Content-Type: application/json

{
  "name": "github-actions-proj-42",
  "projectId": 42,
  "scopes": ["scan:trigger", "scan:read", "gate:evaluate"],
  "expiresAt": "2027-01-01T00:00:00"
}
```

| 字段 | 必填 | 说明 |
|------|------|------|
| name | 是 | Token 显示名称 |
| projectId | 否 | 限定项目；null 表示全局 |
| scopes | 否 | 默认三项全开（见下表） |
| expiresAt | 否 | 过期时间；null 表示永不过期 |

**响应 200**（`token` 明文 **仅返回一次**）

```json
{
  "id": 1,
  "name": "github-actions-proj-42",
  "token": "aica_sk_a1b2c3...",
  "tokenPrefix": "aica_sk_a1b2",
  "projectId": 42,
  "scopes": ["scan:trigger", "scan:read", "gate:evaluate"],
  "expiresAt": "2027-01-01T00:00:00",
  "createdAt": "2026-05-31T10:00:00"
}
```

### 列表 / 吊销

```http
GET    /api/ci-tokens           # 列表（不含明文 token）
DELETE /api/ci-tokens/{id}      # 吊销
```

### 使用

```http
Authorization: Bearer aica_sk_a1b2c3...
```

可选项目头（project 限定 Token 时建议携带）：

```http
X-AICodeaudit-Project-Id: 42
```

### Scope 权限矩阵

| Scope | 允许的路径 |
|-------|-----------|
| `scan:trigger` | `POST /api/scan-tasks`、`POST /api/scan-tasks/ingest`、`POST /api/audit-tasks/upload` |
| `scan:read` | `GET /api/audit-tasks/**`、`GET /api/vulnerabilities/export` |
| `gate:evaluate` | `POST /api/projects/{id}/gate/evaluate`、`GET /api/projects/{id}/gate/policy` |

Scope 不足或项目不匹配 → **403 Forbidden**。

---

## RBAC（JWT 用户）

JWT 用户另受 RBAC 菜单/操作权限控制（`perm:*` · `ROLE_SUPER_ADMIN`）。  
CI Token **不走 RBAC**，仅校验 Scope + projectId。

---

## SSE / EventSource 特殊说明

部分 AI 审计接口支持 URL 参数传 token（EventSource 无法设 Header）：

```
GET /api/ai-audit/stream-chat?token={jwt}
```

CI 集成 **不应** 依赖 SSE 接口。
