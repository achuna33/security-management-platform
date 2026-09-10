# 漏洞运营子系统集成说明

本文档说明如何将 **code-audit-report-system**（漏洞运营子系统）嵌入 **AICodeaudit**（SAST 主系统），实现页面融合与跳转。

---

## 1. 架构概览

```mermaid
flowchart LR
  subgraph host [AICodeaudit 主系统]
    Layout[Layout 侧栏]
    Embed[VulnOpsEmbed iframe]
    Proxy[Vite / Nginx 代理]
  end

  subgraph child [code-audit-report-system]
    UI[React 前端 :3000]
    API[Spring Boot :8881]
  end

  Layout -->|/vuln-ops/*| Embed
  Embed -->|/vuln-ops-app/*| Proxy
  Proxy --> UI
  Embed -->|/vuln-ops-api/*| Proxy
  Proxy --> API
```

| 路径前缀 | 用途 |
|----------|------|
| `/vuln-ops/*` | 主系统路由，渲染 iframe 壳 |
| `/vuln-ops-app/*` | 代理到子系统前端 |
| `/vuln-ops-api/*` | 代理到子系统后端 `/api` |

**认证统一（SSO）**：嵌入模式下，主系统通过 postMessage 将 JWT 传递给子系统 iframe，子系统调用 `POST /api/auth/sso` 换取本地 token，实现免二次登录。两系统须配置相同的 `JWT_SECRET`。

---

## 2. 本地开发启动

> 同机一键脚本见仓库根目录 [docs/same-machine-integration.md](../../docs/same-machine-integration.md)。

```bash
# 推荐：仓库根目录
./scripts/sync-integration-env.sh
./scripts/dev-integrated.sh
```

### 2.1 手动启动四个服务

```bash
# 终端 1 — SAST 后端
cd AICodeaudit/backend && mvn spring-boot:run

# 终端 2 — 漏洞运营后端
cd code-audit-report-system/backend-java && mvn spring-boot:run

# 终端 3 — 漏洞运营前端
cd code-audit-report-system/frontend && npm run dev

# 终端 4 — SAST 前端
cd AICodeaudit/frontend && npm run dev
```

### 2.2 访问入口

- 主系统：`http://localhost:5173`
- 侧栏 **漏洞运营** → 运营看板 / 漏洞台账 / 我的漏洞 等
- 缺陷审计页 **进入漏洞运营** 按钮（需带 `projectId`）

### 2.3 首次使用

嵌入 iframe 内会**自动使用主系统已登录账号**完成 SSO（两系统 `JWT_SECRET` 须一致）。  
若 SSO 失败（如密钥不一致或未登录主系统），可手动使用子系统账号登录（默认 `admin` / `123456`）。

---

## 3. 页面跳转映射

| 主系统路由 | 子系统页面 |
|------------|------------|
| `/vuln-ops/dashboard` | 运营看板 |
| `/vuln-ops/vulnerabilities` | 漏洞台账 |
| `/vuln-ops/vulnerabilities/my` | 我的漏洞 |
| `/vuln-ops/vulnerability-approvals` | 审批管理 |
| `/vuln-ops/projects` | 审计项目 |
| `/vuln-ops/systems` | 应用系统 |
| `/vuln-ops/system/sla-policies` | SLA 策略 |

### 从 SAST 跳转（带上下文）

缺陷审计 / 项目漏洞列表跳转时会附加 query：

- `sastProjectId` — 主系统项目 ID
- `sastProjectName` — 项目名称
- `sastSystemId` / `sastSystemName` — 系统信息（如有）

子系统后续可读取这些参数做筛选或同步（Phase 2）。

---

## 4. 生产部署（Nginx 示例）

Standalone Docker（`./install.sh --standalone`）已内置漏洞运营容器与 nginx 代理，无需手改。

手动部署时可参考：

```nginx
# 主系统 SPA
location / {
    try_files $uri /index.html;
}

# SAST API
location /api/ {
    proxy_pass http://127.0.0.1:8082/api/;
}

# 漏洞运营子系统前端
location /vuln-ops-app/ {
    proxy_pass http://127.0.0.1:3000/;   # 或静态资源目录
}

# 漏洞运营子系统 API
location /vuln-ops-api/ {
    proxy_pass http://127.0.0.1:8881/api/;
}
```

也可将子系统前端 build 产物部署到 `/vuln-ops-app/` 静态目录。

---

## 5. 环境变量

### AICodeaudit 前端（可选）

| 变量 | 默认值 | 说明 |
|------|--------|------|
| `VITE_VULN_OPS_APP_URL` | `http://127.0.0.1:3000` | 开发代理目标 |
| `VITE_VULN_OPS_API_URL` | `http://127.0.0.1:8881` | 开发 API 代理目标 |

### 子系统 CORS

生产环境请将主系统域名加入 `CORS_ALLOWED_ORIGINS`（`.env`）。

### 统一认证（SSO）与系统同步

| 变量 | 说明 |
|------|------|
| `JWT_SECRET` | **两系统必须使用相同值**。AICodeaudit 签发 JWT，子系统校验 |
| `INTEGRATION_SYNC_TOKEN` | **两系统必须使用相同值**。系统档案 / 漏洞 batch 同步请求头 `X-Integration-Token` |
| `VULN_OPS_API_BASE_URL` | AICodeaudit 侧漏洞运营 API（Docker 内 `http://vuln-ops-backend:8881`） |
| `sso.auto-provision` | 子系统配置，默认 `true`：SSO 时自动创建不存在的用户 |

子系统 SSO 端点：`POST /vuln-ops-api/auth/sso`，请求体 `{ "hostToken": "<AICodeaudit JWT>" }`。

---

## 6. 关键代码位置

### AICodeaudit

| 文件 | 说明 |
|------|------|
| `frontend/src/pages/VulnOpsEmbed.tsx` | iframe 嵌入壳 + SSO token 桥接 |
| `frontend/src/config/vulnOps.ts` | 路由与代理前缀配置 |
| `frontend/src/utils/vulnOpsNavigation.ts` | 跨系统跳转工具 |
| `frontend/vite.config.ts` | `/vuln-ops-app`、`/vuln-ops-api` 代理 |
| `frontend/src/components/Layout.tsx` | 侧栏「漏洞运营」菜单 |
| `backend/.../DataInitializer.java` | `vuln_ops` 菜单种子 |

### code-audit-report-system

| 文件 | 说明 |
|------|------|
| `frontend/src/config/embedConfig.ts` | 嵌入模式检测、API 前缀 |
| `frontend/src/utils/authStorage.ts` | 独立 token 键 |
| `frontend/src/utils/hostAuthBridge.ts` | SSO postMessage 协议 |
| `frontend/src/hooks/useHostSso.ts` | 嵌入模式自动 SSO |
| `frontend/src/hooks/useEmbedNavigationSync.ts` | 路由同步到父页面 |
| `frontend/src/App.tsx` | 嵌入模式隐藏 Topbar/Sidebar |

---

## 7. 错误协议适配层（TODO-017，2026-09-10）

子系统失败体已对齐主平台统一失败契约（同构六字段），但实现为**独立适配层**而非共享 jar（两工程 Maven 仓库 / JDK 版本独立）：

- **失败体**：`{success:false, errorCode, message, retryable, requestId, details}`，出口为子系统
  `com.audit.exception.ApiErrorResponse`（`GlobalExceptionHandler` / `SastIntegrationAuthFilter` /
  Auth、Vulnerability、Role、File、SastIntegration Controller 收编）。
- **错误码**：`com.audit.exception.ApiErrorCode`，wire 值与主平台
  `backend-common` `ErrorCode` 同名同语义（`VALIDATION_FAILED` / `UNAUTHORIZED` / `FORBIDDEN` /
  `NOT_FOUND` / `CONFLICT` / `PAYLOAD_TOO_LARGE` / `UNSUPPORTED_MEDIA_TYPE` / `INTERNAL_ERROR` /
  `SERVICE_UNAVAILABLE`）。**新增码必须先在主平台枚举登记，再同步此处**（人工同步点，
  `GlobalExceptionHandlerTest.apiErrorCodeWiresMatchPlatformConventions` 钉住 HTTP/retryable 口径）。
- **requestId 链路**：`RequestLoggingFilter` 优先复用上游 `X-Trace-Id`（兼容读 `X-Request-Id`），
  写 MDC + 响应头，advice 失败体同源携带。
- **机器对机器边界**：`/api/integrations/sast/**` 401/503 输出标准 JSON（原 `sendError` 纯文本退役）；
  本平台侧 `VulnOpsApiClient.extractErrorMessage` 按 `message` → 旧 `error` 方言（一个兼容周期）→
  `errorCode` 顺序解析。
- **保留差异（有意）**：文件/模板等二进制端点失败仍为空 body 状态码（消费方为浏览器下载/`<img>`，无法解析 JSON）；
  子前端 `api.ts` 在抛出的 Error 上透传 `errorCode`/`retryable` 供调用方机器分支。
- 详见子系统侧 [`docs/api-error-conventions.md`](../../../code-audit-report-system/docs/api-error-conventions.md)
  与主平台 [`docs/api/errors-and-conventions.md`](./api/errors-and-conventions.md)「跨服务/跨进程错误传播」第 6 条。

## 8. 后续 Phase 2

- [ ] SAST 检出结果自动同步到子系统漏洞台账
- [x] 主系统 JWT → 子系统 SSO 桥接（免二次登录）
- [ ] 子系统读取 `sastProjectId` 自动过滤
- [ ] 统一用户 / 组织架构（当前 SSO 支持按用户名自动建档，角色从 JWT `role` claim 映射）

相关设计见 [漏洞运营闭环技术方案](vulnerability-ops-closed-loop-design.md)。
