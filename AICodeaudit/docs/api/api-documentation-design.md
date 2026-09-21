# API 文档体系设计

> 版本：v1.0 · 2026-05-31  
> 状态：已落地初版（`docs/api/` 目录）

---

## 1. 背景与问题

当前仓库存在：

| 已有 | 缺口 |
|------|------|
| [ci-integration.md](../ci-integration.md) 集成教程 | 无结构化 **接口契约**（参数表、错误码、响应 schema） |
| [ci-cd-design.md](../ci-cd-design.md) 架构设计 | 无 **全平台 REST API 索引** |
| 代码内 `@RequestMapping` | 无 OpenAPI/Swagger，外部集成需读源码 |

**目标**：让 CI 集成方、二次开发者、运维能在 **不读 Java 源码** 的情况下完成对接。

文档或契约任务完成后，必须回写仓库根目录 `TODO.md`（改状态、写验证结果、追加提交记录）。只合代码/文档不回写台账视为未完成。

---

## 2. 文档分层

```mermaid
flowchart TB
  subgraph L1 [L1 教程层]
    CIGuide[ci-integration.md]
    FullFlow[code-audit-full-flow.md]
  end

  subgraph L2 [L2 契约层 — docs/api/]
    CIRef[ci-api-reference.md]
    RESTOverview[rest-api-overview.md]
    Auth[authentication.md]
    Errors[errors-and-conventions.md]
  end

  subgraph L3 [L3 机器可读层 — 规划中]
    OpenAPI[openapi.yaml]
    Postman[postman-collection.json]
  end

  CIGuide --> CIRef
  RESTOverview --> OpenAPI
  CIRef --> OpenAPI
```

| 层级 | 产物 | 维护频率 |
|------|------|----------|
| L1 教程 | 流程、Secrets、YAML 模板 | 功能变更时 |
| L2 契约 | 请求/响应/错误/权限 | **每个 API PR 必须同步** |
| L3 机器可读 | OpenAPI 3.0 | CI 模块稳定后自动生成 |

---

## 3. 目录结构（`docs/api/`）

```
docs/api/
├── README.md                    # 入口与导航
├── api-documentation-design.md  # 本文档
├── authentication.md          # 认证与授权
├── errors-and-conventions.md    # 通用约定
├── ci-api-reference.md          # CI 专用完整参考（P0）
├── rest-api-overview.md         # 全平台 API 索引（P0）
└── (future)
    ├── openapi.yaml             # OpenAPI 3.0 规范
    ├── domains/                 # 按域拆分的详细参考
    │   ├── scan-tasks.md
    │   ├── vulnerabilities.md
    │   ├── ai-audit.md
    │   └── ...
    └── postman/                 # Postman Collection
```

---

## 4. 单接口文档模板

每个 CI 关键接口在 `ci-api-reference.md` 中按以下结构描述：

```markdown
### POST /api/scan-tasks/ingest

**用途** · **认证 Scope** · **Content-Type**

#### 请求参数
| 参数 | 位置 | 类型 | 必填 | 说明 |

#### 响应
| 状态码 | 含义 |
| JSON 示例 |

#### 错误
| 状态码 | 场景 |

#### 幂等 / 备注
```

REST 概览接口在 `rest-api-overview.md` 中采用 **表格索引**（方法、路径、一句话说明、详细文档链接）。

---

## 5. 命名与版本约定

| 项 | 约定 |
|----|------|
| Base path | `/api` 前缀，无版本号（当前 v0 隐式稳定） |
| Breaking change | 响应体新增字段向后兼容；删除/改名需公告 + Deprecated 头 |
| Deprecated | 响应 JSON 含 `deprecation` 字段；HTTP `Link: </api/scan-tasks>; rel="successor-version"` |
| 时间 | ISO-8601（`2026-05-31T10:00:00Z`） |
| ID | `Long` 数字主键 |
| 引擎枚举 | `INTERNAL` · `CODEQL` |
| 任务状态 | `pending` · `running` · `success` · `failed` · `cancelled` · `timeout` |
| 漏洞 severity | `CRITICAL` · `HIGH` · `MEDIUM` · `LOW`（大小写不敏感） |

---

## 6. CI API 范围（契约层必覆盖）

以下接口已在 [ci-api-reference.md](./ci-api-reference.md) 完整文档化：

| 分组 | 接口 |
|------|------|
| 认证 | `POST /api/auth/login` · `POST/GET/DELETE /api/ci-tokens` |
| 扫描触发 | `POST /api/scan-tasks` · `POST /api/scan-tasks/ingest` |
| 任务查询 | `GET /api/audit-tasks/{id}` · `GET .../progress` |
| 结果导出 | `GET /api/vulnerabilities/export` |
| 质量门禁 | `POST /api/projects/{id}/gate/evaluate` · `GET/PUT .../gate/policy` |
| Webhook | `CRUD /api/webhooks/endpoints` · `GET /api/webhooks/deliveries` |

**明确不在 CI 范围**（见 Deprecated 列表）：`auto-audit`、`save-method-call-graph`、`codeql-progress`。

---

## 7. REST API 范围（概览层）

[rest-api-overview.md](./rest-api-overview.md) 按 **业务域** 索引全部 Controller：

| 域 | 前缀 | 主要用途 |
|----|------|----------|
| 认证与用户 | `/api/auth` · `/api/users` | 登录、用户管理 |
| 项目与配置 | `/api/projects` · `/api/project-configs` | 项目、引擎配置 |
| 扫描与任务 | `/api/scan-tasks` · `/api/audit-tasks` | 异步扫描 |
| 漏洞 | `/api/vulnerabilities` | 漏洞 CRUD、导出 |
| 门禁 | `/api/projects/{id}/gate` | CI 门禁 |
| 规则 | `/api/sast-rules` · `/api/codeql-rules` | 规则管理 |
| 关系图 | `/api/neo4j` · `/api/cpg` | 调用图 / CPG |
| AI 审计 | `/api/ai-audit` | RAG、批量审计、聊天 |
| 仓库 | `/api/repositories` | Git 仓库 |
| 系统 | `/api/system-settings` · `/api/rbac` | 设置、权限 |
| CI 集成 | `/api/ci-tokens` · `/api/webhooks` | Token、Webhook |

域级详细参考（`domains/*.md`）按优先级分批补充。

---

## 8. OpenAPI 演进计划

| 阶段 | 交付 | 方式 |
|------|------|------|
| **Phase D0（当前）** | Markdown 契约文档 | 手工维护 `docs/api/` |
| Phase D1 | CI 模块 OpenAPI | 从 `ci-api-reference.md` 提取为 `openapi.yaml` paths |
| Phase D2 | springdoc-openapi | 注解生成 + CI 子集校验与 Markdown 对齐 |
| Phase D3 | CI 契约测试 | Schemathesis / Dredd 对 OpenAPI 做回归 |

**原则**：Markdown 为 **source of truth** 直至 springdoc 覆盖 CI 全量接口；之后 OpenAPI 生成 Markdown 片段或 CI 校验两者一致。

---

## 9. 维护流程

1. **新增/变更 API 的 PR** 必须更新：
   - CI 相关 → `ci-api-reference.md`
   - 其他 → `rest-api-overview.md` 索引行
2. **Deprecated API** 必须更新 `errors-and-conventions.md` 废弃表
3. **发布说明** 在 `plan/ci-integration-plan.md` 或 CHANGELOG 引用 API 变更
4. 季度 review：对照 Controller grep 结果查漏

---

## 10. 验收标准

- [x] `docs/api/README.md` 可导航至 CI 与 REST 文档
- [x] CI 集成所需接口均有请求/响应/错误说明
- [x] REST 全平台 API 有分组索引
- [ ] OpenAPI 文件（Phase D1）
- [ ] 域级详细参考 `domains/*.md`（按需）

---

## 修订记录

| 日期 | 说明 |
|------|------|
| 2026-05-31 | 初版：分层设计、目录结构、模板、OpenAPI 路线 |
