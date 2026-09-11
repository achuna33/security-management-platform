# REST API 总览

> 全平台 HTTP API 分组索引。CI 专用接口详见 [ci-api-reference.md](./ci-api-reference.md)。  
> Base URL：`https://{host}/api`

**图例**：🔒 需 JWT 或 CI Token · ⚠️ Deprecated · 🤖 CI 常用

---

## 认证与用户

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/auth/login` | 登录，返回 JWT（成功/失败均写入登录审计） |
| POST | `/auth/register` | 已禁用 |
| GET | `/login-logs` | 登录日志分页查询（含 `clientIp` 登录尝试 IP；username、result、failureReason、时间范围） 🔒 |
| GET | `/users` | 用户列表 🔒 |
| GET | `/users/{id}` | 用户详情 🔒 |
| GET | `/users/me` | 当前用户 🔒 |
| PUT | `/users/me` | 更新个人信息 🔒 |
| PUT | `/users/me/password` | 修改密码 🔒 |
| POST | `/users` | 创建用户 🔒 |
| PUT | `/users/{id}` | 更新用户 🔒 |
| DELETE | `/users/{id}` | 删除用户 🔒 |

---

## 项目与配置

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/projects` | 项目列表（可选 systemId） 🔒 |
| GET | `/projects/{id}` | 项目详情 🔒 |
| GET | `/projects/{id}/files` | 项目文件列表 🔒 |
| POST | `/projects` | 创建项目 🔒 |
| PUT | `/projects/{id}` | 更新项目 🔒 |
| DELETE | `/projects/{id}` | 删除项目 🔒 |
| GET | `/project-configs/project/{projectId}` | 项目配置（引擎、file_uuid） 🔒 |
| POST | `/project-configs` | 保存项目配置 🔒 |
| DELETE | `/project-configs/project/{projectId}` | 删除配置 🔒 |

---

## 扫描与审计任务 🤖

| 方法 | 路径 | 说明 |
|------|------|------|
| POST 🤖 | `/scan-tasks/ingest` | CI 上传制品并扫描 |
| POST 🤖 | `/scan-tasks` | 创建扫描任务 |
| GET 🤖 | `/audit-tasks/{id}` | 任务详情 |
| GET 🤖 | `/audit-tasks/{id}/progress` | 任务进度 |
| GET | `/audit-tasks` | 任务列表（projectId, revision） 🔒 |
| GET | `/audit-tasks/metrics` | 队列、运行时及增量扫描缓存指标 🔒 |
| POST | `/audit-tasks` | 创建任务（通用） 🔒 |
| POST 🤖 | `/audit-tasks/upload` | 上传并扫描（遗留路径） |
| POST | `/audit-tasks/{id}/retry` | 重试失败任务 🔒 |
| PATCH | `/audit-tasks/{id}/cancel` | 取消任务 🔒 |
| DELETE | `/audit-tasks/{id}` | 删除任务 🔒 |

---

## 漏洞 🤖

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/vulnerabilities` | 列表（projectId, severity, status） 🔒 |
| GET | `/vulnerabilities/{id}` | 详情 🔒 |
| GET | `/vulnerabilities/project/{projectId}` | 按项目 🔒 |
| GET 🤖 | `/vulnerabilities/export` | 导出 csv/json/sarif |
| POST | `/vulnerabilities` | 创建 🔒 |
| PATCH/PUT | `/vulnerabilities/{id}/status` | 更新状态 🔒 |
| DELETE | `/vulnerabilities/{id}` | 删除 🔒 |

---

## 质量门禁 🤖

| 方法 | 路径 | 说明 |
|------|------|------|
| POST 🤖 | `/projects/{projectId}/gate/evaluate` | 门禁判定 |
| GET | `/projects/{projectId}/gate/policy` | 读取默认策略 🔒 |
| PUT | `/projects/{projectId}/gate/policy` | 保存默认策略 🔒 |

---

## CI 集成 🤖

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/ci-tokens` | 创建 CI Token（超管） 🔒 |
| GET | `/ci-tokens` | Token 列表 🔒 |
| DELETE | `/ci-tokens/{id}` | 吊销 Token 🔒 |
| GET/POST/PUT/DELETE | `/webhooks/endpoints` | 系统 Webhook 端点 CRUD（管理员） 🔒 |
| POST | `/webhooks/endpoints/{id}/test` | 测试投递 🔒 |
| GET | `/webhooks/deliveries` | 系统投递记录 🔒 |
| GET/POST/PUT/DELETE | `/users/me/webhooks` | 个人 Webhook 端点 CRUD 🔒 |
| POST | `/users/me/webhooks/{id}/test` | 测试个人 Webhook 🔒 |
| GET | `/users/me/webhooks/deliveries` | 个人投递记录 🔒 |

---

## 文件与制品

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/files/upload` | Web UI 上传 zip/jar 🔒 |
| GET | `/files/info` | 文件元信息 🔒 |
| GET | `/files/verify` | 完整性校验 🔒 |
| GET | `/files/download` | 下载 🔒 |
| GET | `/files/source-code` | 源码树 🔒 |
| GET | `/files/jar-structure` | JAR 结构 🔒 |
| GET | `/files/jar-file-content` | JAR 内文件内容 🔒 |
| GET | `/files/jar-file-ast` | AST（`.class`/`.java` 原链路 + `.go` 走 worker ast-dump） 🔒 |
| GET | `/files/go-definition` | Go 跳转到定义（Server 读归档 → worker symbol-at → Neo4j 候选消歧；found/ambiguous/not-found 带内返回） 🔒 |
| GET | `/files/jar-file-method-call-graph` | 方法调用图 🔒 |

---

## SAST 规则

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/sast-rules` | 规则列表 🔒 |
| POST | `/sast-rules` | 创建规则 🔒 |
| PUT | `/sast-rules/{id}` | 更新 🔒 |
| DELETE | `/sast-rules/{id}` | 删除 🔒 |
| POST ⚠️ | `/sast-rules/auto-audit` | **Deprecated** 同步扫描 |
| GET ⚠️ | `/sast-rules/codeql-progress` | **Deprecated** 旧进度 |
| GET | `/sast-rules/export` | 导出规则 🔒 |
| POST | `/sast-rules/import` | 导入规则 🔒 |
| GET/POST/PUT/DELETE | `/sast-rules/types` | 规则类型 CRUD 🔒 |

---

## CodeQL

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/codeql-rules` | CodeQL 规则列表 🔒 |
| POST/PUT/DELETE | `/codeql-rules/{id}` | 规则 CRUD 🔒 |
| GET | `/system/codeql/status` | CodeQL 安装状态 🔒 |
| POST | `/system/codeql/install` | 安装 CodeQL 🔒 |

---

## Neo4j 关系图

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/neo4j/health` | 健康检查 🔒 |
| GET ⚠️ | `/neo4j/save-method-call-graph` | **Deprecated** 单独建图 |
| GET ⚠️ | `/neo4j/parse-progress` | 解析进度（Web UI） 🔒 |
| GET | `/neo4j/count-methods` | 方法计数 🔒 |
| POST | `/neo4j/execute-query` | Cypher 查询 🔒 |
| GET | `/neo4j/call-graph/by-file` | 按归档内文件路径查调用图（`language=go` 按文件 / `language=java` 按类名，服务端 BOOT-INF 归一；参数化 Cypher + 三重 pending 过滤；响应体与 execute-query 同构并附 meta：file/className、fallback、hasGoGraph） 🔒 |

---

## CPG / 污点

| 方法 | 路径 | 说明 |
|------|------|------|
| POST | `/cpg/parse/file` | 解析单文件 🔒 |
| POST | `/cpg/parse/jar` | 解析 JAR 🔒 |
| POST | `/cpg/flow/build` | 构建流图 🔒 |
| POST | `/taint/analyze` | 污点分析 🔒 |
| GET | `/taint/path/{vulnerabilityId}` | 污点路径 🔒 |
| GET | `/taint/graph` | 污点图 🔒 |

---

## AI 审计

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/ai-audit/hit-defects` | SSE 批量审计 🔒 |
| POST | `/ai-audit/hit-defects/jobs` | 创建后台 Job 🔒 |
| GET | `/ai-audit/hit-defects/jobs/{jobId}` | Job 状态 🔒 |
| GET | `/ai-audit/stream-chat` | SSE 流式聊天 🔒 |
| GET | `/ai-audit/chat/history` | 聊天历史 🔒 |
| GET/PUT | `/ai-audit/model-config` | 模型配置 🔒 |
| GET/POST/DELETE | `/ai-audit/rag/*` | RAG 知识库 🔒 |
| GET | `/ai-audit/report/generate-md` | 生成审计报告 🔒 |

---

## 代码仓库

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/repositories` | 仓库列表 🔒 |
| GET | `/repositories/{id}` | 仓库详情 🔒 |
| POST | `/repositories/{id}/sync` | 同步 🔒 |
| GET | `/repositories/{id}/git/tree` | Git 目录树 🔒 |
| GET | `/repositories/{id}/git/file/content` | 文件内容 🔒 |
| POST | `/repositories/{id}/git/diff` | Diff 🔒 |

---

## 系统与治理

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/systems` | 业务系统列表 🔒 |
| GET | `/dashboard/stats` | 仪表盘统计 🔒 |
| GET/PUT | `/system-settings` | 系统设置 🔒 |
| GET | `/env-variables` | 环境变量 🔒 |
| GET | `/rbac/roles` | RBAC 角色 🔒 |
| GET | `/rbac/me` | 当前用户权限 🔒 |
| GET | `/license/status` | License 状态（公开） |
| POST | `/license/upload` | License 上传 |
| GET | `/system-monitor/host-resources` | 主机资源 🔒 |
| GET | `/system/logs` | 系统日志 🔒 |
| POST | `/clear/*` | 数据清理（危险操作） 🔒 |

---

## 缺陷审计

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/defects` | 缺陷列表 🔒 |
| GET | `/defects/audit` | 缺陷审计视图 🔒 |

---

## 凭证

| 方法 | 路径 | 说明 |
|------|------|------|
| GET/POST/PUT/DELETE | `/credentials` | Git 凭证 CRUD 🔒 |
| POST | `/credentials/{id}/test-git-connection` | 测试连接 🔒 |

---

## 后续计划

域级详细文档将按优先级补充至 `docs/api/domains/`：

1. `scan-tasks.md` — 扫描流水线细节
2. `vulnerabilities.md` — 漏洞模型与状态机
3. `ai-audit.md` — SSE / Job API
4. `webhooks.md` — Webhook 完整规范

OpenAPI 规范见 [api-documentation-design.md](./api-documentation-design.md#8-openapi-演进计划)。
