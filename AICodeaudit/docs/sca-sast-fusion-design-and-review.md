# SAST + SCA 融合方案与系统适配审查

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

> 版本：2026-06-09（产品决策更新，PR 功能暂不纳入）  
> 状态：设计稿 + 现状差距审查（**SCA 尚未实现**）  
> 关联：[code-audit-full-flow.md](./code-audit-full-flow.md) · [scan-async-architecture.md](./scan-async-architecture.md) · [development-goals.md](./development-goals.md) · [ci-integration.md](./ci-integration.md) · [ci-cd-design.md](./ci-cd-design.md)

---

## 1. 文档目的

本文档汇总以下内容，并基于 **AICodeaudit 当前代码与架构** 做专业审查，标出欠考虑或与现状冲突之处：

1. **产品决策（已确认）**：SCA 作为 SAST 扫描的一部分（**PR 变更监控暂不纳入**，见 §1.2）  
2. **前端页面方案**：SAST + SCA 融合的信息架构与核心页面设计  
3. **SAST 漏洞入库**：现有 `vulnerabilities` 表数据从哪来  
4. **SCA 漏洞情报与入库**：业界通用做法及在本系统的建议路径  
5. **系统适配审查**：与现有实现的对照、风险与落地优先级

---

## 1.1 产品决策（已确认）

以下为产品方明确的方向，后续架构与前端设计 **以此为准**，并覆盖初版文档中「SCA 独立引擎 / 独立任务」的假设。

| 决策 | 含义 | 对架构的影响 |
|------|------|--------------|
| **D1：SCA 是 SAST 扫描的一部分** | 用户触发一次「代码审计 / 扫描任务」时，在同一任务流水线内完成 SAST 与 SCA，而非两个独立产品入口或两个互斥的 `audit_tasks` | 扩展 `ScanPipelineWorker` 阶段，而非新增 `engine=SCA` 平行任务；单一 `taskId`、单一进度条、统一门禁与导出 |

### D1 细化：统一扫描流水线（目标形态）

在现有 `ScanPipelineWorker` 上增加 SCA 阶段，**一次任务、一条 audit_task 记录**：

```mermaid
flowchart LR
  A[POST /api/scan-tasks] --> B[单一 audit_task]
  B --> C[PREPARE]
  C --> D[PARSE_CALLGRAPH?]
  D --> E[SAST_SCAN]
  E --> F[SCA_SCAN]
  F --> G[PERSIST]
  G --> H[COMPLETED]

  H --> I[(同一 taskId 快照)]
  I --> J[SAST 漏洞]
  I --> K[SCA 组件 / CVE]
```

| 维度 | 设计约定 |
|------|----------|
| 用户感知 | 「开始扫描」一次完成源码审计 + 组件分析 |
| 任务模型 | 沿用 `audit_tasks`；`engine` 仍表示 SAST 引擎（INTERNAL/CODEQL）；SCA 为 **流水线阶段**，可用 `progress_stage=SCA_SCAN` 或 `result_summary.sca` 表达 |
| 开关 | 项目级 `enableSca`（默认开）；与 `skipCallGraph` 类似，可 `skipSca` |
| 落库 | 同一 `audit_task_id` 关联 SAST 与 SCA 结果；删除/快照按 **task** 而非按 engine 清表 |
| 与 R2/R4 的关系 | 统一任务后，**不再**需要「SAST/SCA 双任务并行」；`projectBusy` 互斥语义保持不变 |

### 1.2 暂不纳入：PR 变更监控（原 D2）

产品决定 **当前阶段不做 PR/MR 增量监控**（依赖 diff、基线对比、PR 门禁、PR 变更 Tab 等）。以下内容 **仅作后续参考**，不进入 P0–P2 排期：

- CI `baselineRevision`、task 间 diff、增量 Gate（GOV-1 / CI-12）
- 前端「PR 变更」Tab、漏洞列表 `delta=added` 筛选
- Webhook `scan.pr.delta`、GitHub Check Run 评论装饰

现有 CI 仍可按 [ci-integration.md](./ci-integration.md) 做 **全量扫描 + 全量门禁**（`revision` + `taskId`），与 SCA 首版无冲突。

---

## 2. 当前系统事实（审查基线）

| 维度 | 现状 |
|------|------|
| 产品定位 | SAST（内置 Neo4j 规则 + CodeQL）→ 调用图/污点 → Dify RAG + AI 缺陷复核 |
| SCA | **无**（无依赖解析、无 CVE/OSV 同步、无 SBOM） |
| 漏洞表 | MySQL `vulnerabilities`，由 SAST 扫描写入 |
| 扫描入口 | `POST /api/scan-tasks` / `ingest` → `ScanPipelineWorker` |
| 引擎枚举 | `audit_tasks.engine`：`INTERNAL` \| `CODEQL` |
| 任务阶段 | `QUEUED → PREPARE → PARSE_CALLGRAPH? → SAST_SCAN → PERSIST → COMPLETED` |
| 质量门禁 | `GatePolicyService` + `POST /api/projects/{id}/gate/evaluate`（仅基于 SAST 漏洞） |
| CI | 幂等键 `projectId + revision + engine`；导出须带 `taskId` |
| 前端 | React 19 + Ant Design；部分页面用 MUI；多条审计路由未进侧边栏 |

---

## 3. 前端融合方案（设计稿）

### 3.1 设计目标

| 目标 | 说明 |
|------|------|
| **一次扫描、两类结果**（D1） | SAST + SCA 在同一扫描任务内完成；UI 并列展示，而非两次独立触发 |
| 统一风险视图 | 漏洞列表用 `source: SAST \| SCA` 区分，支持联合筛选与导出 |
| 项目为中心 | 以项目/版本为工作单元，一次进入完成配置、扫描、复核、报告 |
| 保留 AI 差异化 | SAST：调用图 + AI 复核；SCA：可选可达性/利用链 AI 辅助 |
| 治理闭环 | 质量门禁、CI、SBOM 导出统一入口（**全量**判定，不含 PR 增量） |

### 3.2 建议导航结构

```
安全概览          /dashboard
项目管理          /projects                    ← 提升为一级入口
漏洞中心          /vulnerabilities             ← SAST + SCA 统一
组件风险          /components                  ← 【新增】
AI 审计           /ai-audit
规则与策略
  ├ SAST 规则     /sast-rules
  ├ SCA 策略      /sca-policies                ← 【新增】
  └ 质量门禁      /gate-policies               ← 整合现有 gate API
集成
  ├ 代码仓库      /repositories
  └ CI/Webhook    /integrations
系统监控 / 系统管理 / 系统设置                   ← 保留
```

### 3.3 核心页面：项目安全工作台 `/projects/:projectId`

```
┌──────────────────────────────────────────────────────────────────┐
│  ← 返回   payment-service / v2.1.0          [系统: 支付中台]     │
│  语言: Java  |  引擎: INTERNAL+CodeQL  |  上次扫描: 2h前          │
├──────────────────────────────────────────────────────────────────┤
│  工作流 Step:  ● 配置 ──● 扫描 ──○ AI 审计 ──○ 复核 ──○ 报告     │
├──────────────────────────────────────────────────────────────────┤
│  Tab: [概览] [扫描 SAST+SCA] [漏洞] [AI审计] [报告]               │
└──────────────────────────────────────────────────────────────────┘
```

| Tab | 内容 | 与现有代码关系 |
|-----|------|----------------|
| 概览 | 最近一次扫描：SAST + SCA 摘要、门禁结果 | 新建；Dashboard 仍为占位数据 |
| 扫描 SAST+SCA | **单一「开始扫描」**；子区：源码审计（AST/调用图）+ 组件依赖树/CVE/SBOM | 包装 `CodeAuditPage` + SCA 子面板（同任务进度） |
| 漏洞 | 统一列表 + AI 复核；筛选 SAST/SCA | 增强 `ProjectVulnerabilityList` |
| AI 审计 | RAG + 对话 | 包装 `AIAudit`（项目 scope） |
| 报告 | 联合 MD/PDF | 扩展 `MarkdownReportPanel` |

### 3.4 路由合并建议

| 现有路由/页面 | 融合后 |
|---------------|--------|
| `/defect-audit` | 并入 `/projects/:id` 漏洞 Tab |
| `/file-upload` | 并入 SAST Tab |
| `/audit-tasks` | 并入扫描历史 |
| `SystemProjects`「开始审计」 | 跳转项目工作台（对齐 FLOW-3） |

### 3.5 视觉规范

| 维度 | SAST | SCA |
|------|------|-----|
| Tag | `[SAST]` 蓝 `#1890ff` | `[SCA]` 紫 `#722ed1` |
| 位置语义 | `UserService.java:42` | `log4j-core@2.14.0` |

---

## 4. SAST 漏洞数据如何进入数据库（已实现）

### 4.1 存储

- **表**：MySQL `vulnerabilities`（JPA 实体 `Vulnerability.java`）
- **关联**：`project_id`、`audit_task_id`（任务快照，见 `schema.sql` P0 迁移）

### 4.2 主路径：扫描流水线（现状 + D1 目标）

**现状（已实现）：** 仅 SAST 阶段。

**目标（D1）：** 在同一 `ScanPipelineWorker.run` 内于 SAST 之后增加 `SCA_SCAN` 阶段（见 §1.1）。

```mermaid
flowchart TB
  A[POST /api/scan-tasks] --> B[ScanPipelineService 创建 audit_tasks]
  B --> C[AuditTaskProcessor 异步执行]
  C --> D[ScanPipelineWorker.run]
  D --> E{overwrite?}
  E -->|true| F[deleteByProjectId 清漏洞 + 清 Neo4j]
  E -->|false| G[保留历史快照]
  F --> H[PARSE_CALLGRAPH 可选]
  G --> H
  H --> I{engine}
  I -->|INTERNAL| J[SastRuleNeo4jEngine]
  I -->|CODEQL| K[CodeQlEngine]
  J --> L[SAST 落库]
  K --> L
  L --> M[SCA_SCAN 待建设]
  M --> N[组件/CVE 落库 待建设]
  L --> O[(vulnerabilities SAST)]
  N --> P[(component_vulnerabilities SCA)]
```

### 4.3 两条引擎差异

| 步骤 | INTERNAL | CODEQL |
|------|----------|--------|
| 输入 | JAR/ZIP → Neo4j 调用图 | 源码目录 |
| 规则源 | `sast_rules` 表 | `codeql_rules` + SARIF |
| 特有字段 | `hit`（污点）、`slink`（规则 pattern）、`call_graph`（Neo4j JSON） | `call_graph`（构造供 AI 用）、默认 `hit=true` |
| 落库 | `SastRuleNeo4jEngine.saveScanResultToDatabase` | `CodeQlEngine` 循环 `addVulnerabilityReturnId` |

### 4.4 统一写入服务

所有扫描落库经 `VulnerabilityServiceImpl.addVulnerabilityReturnId(dto, auditTaskId)`：

- 按「类名.方法名.类型」生成唯一 `name`（项目内去重）
- 绑定 `audit_task_id`

### 4.5 其他数据来源

| 来源 | API/机制 |
|------|----------|
| 手工创建 | `POST /api/vulnerabilities` |
| AI 更新 | `updateVulnerabilityAiAuditResult`（`HitDefectAuditOrchestrator`） |
| 状态变更 | `updateVulnerabilityStatus` |
| 重扫覆盖 | `prepareProjectRescan` → `vulnerabilityService.deleteByProjectId` |

### 4.6 查询策略

`getVulnerabilitiesByProjectId`：优先取 **最近一次成功** `audit_tasks` 的 `audit_task_id` 快照，而非项目下全部历史记录。

---

## 5. SCA 漏洞数据库数据从哪来（待建设）

### 5.1 结论

**本系统当前没有 SCA 漏洞入库链路。** 下文为业界标准做法及建议集成方式。

### 5.2 两层数据模型

**层 A — 全局漏洞情报库（与项目无关）**

| 数据源 | 内容 | 同步方式 |
|--------|------|----------|
| NVD | CVE、CVSS、CPE | 官方 JSON Feed / API |
| OSV | 生态包名 + 版本范围 → CVE | `osv-vulnerabilities` bulk 或 API |
| GitHub Advisory | npm/Maven/Go 等 | GraphQL / 导出 |
| 商业库（可选） | 增强情报 | 厂商 API |

**层 B — 项目扫描结果（与项目/任务相关）**

```mermaid
flowchart LR
  A[锁定文件 / SBOM] --> B[依赖解析 Syft 等]
  B --> C[组件清单]
  C --> D[Grype / OSV-Scanner / Dependency-Check]
  E[NVD/OSV 情报库] --> D
  D --> F[SCA Findings]
  F --> G[(project_components + component_vulnerabilities 或扩展 vulnerabilities)]
```

### 5.3 典型引擎集成（推荐 Grype + Syft）

```bash
syft dir:./project -o cyclonedx-json > sbom.json
grype sbom:sbom.json -o json > sca-findings.json
# 后端解析 JSON → 落库
```

### 5.4 SCA 单条记录建议字段

| 字段 | 示例 |
|------|------|
| `source` | `SCA` |
| `type` | `CVE-2021-44228` |
| `severity` | `CRITICAL`（来自 CVSS 映射） |
| `file` / 组件坐标 | `pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0` |
| `description` | Log4Shell 描述 |
| `recommendation` | 升级至 ≥ 2.17.1 |
| `call_graph` | **引入路径 JSON**（非源码调用链） |

### 5.5 漏洞情报库（NVD / OSV 等）如何获取数据

SCA 匹配依赖 **两层数据**：① 全局 CVE/ advisory 情报；② 项目 SBOM 与版本的交集。  
**首版建议：不在 Java 后端自建全量 NVD 镜像**，由扫描引擎（Grype / OSV-Scanner）维护本地漏洞 DB；平台只解析扫描结果并按需补 CVE 元数据。

#### 5.5.1 三种获取路线

| 路线 | 做法 | 优点 | 缺点 | 适合 AICodeaudit |
|------|------|------|------|------------------|
| **A. 引擎托管 DB（推荐 P1）** | 安装 Grype/OSV-Scanner，执行 `db update` 或扫描时自动拉库 | 零自研同步；Maven/npm 映射已做好；Docker 友好 | 情报版本与引擎绑定；UI 查 CVE 详情需二次查询 | **首选**（JDK 8 后端不碰 35 万+ CVE 同步） |
| **B. 平台自建镜像** | 定时 Job 调 NVD API + OSV bulk → 写入 MySQL/独立库 | UI/API 可任意查 CVE；不依赖 Grype 进程 | 开发量大；CPE↔PURL 映射难；Rate limit / 存储 | P2+ 若有「组件/CVE 中心」强需求 |
| **C. 混合** | A 负责扫描匹配；B 仅同步 **展示用** 元数据（description、CVSS、链接） | 扫描稳、展示全 | 两套数据需版本对齐 | 组件风险中心上线时 |

```mermaid
flowchart TB
  subgraph 路线A推荐
    U[grype db update / 扫描时更新] --> V[(Grype 内置 SQLite ~数百MB)]
    V --> W[grype sbom:... -o json]
    W --> X[后端解析 findings 落库]
  end

  subgraph 路线B可选
    N1[NVD API 2.0 增量] --> S[(cve_records)]
    N2[OSV GCS bulk] --> S
    S --> Y[自研匹配或仅展示]
  end
```

#### 5.5.2 各数据源获取方式

##### NVD（美国国家漏洞库）

| 方式 | 入口 | 更新频率 | 说明 |
|------|------|----------|------|
| **REST API 2.0（官方推荐）** | `https://services.nvd.nist.gov/rest/json/cves/2.0` | 实时查询；镜像用 `lastModStartDate` 增量 | 分页 `startIndex` + `resultsPerPage`（建议 ≤2000）；**申请 API Key** 提高限额（[申请页](https://nvd.nist.gov/developers/request-an-api-key)） |
| **JSON 2.0 文件 Feed** | [NVD Data Feeds](https://nvd.nist.gov/vuln/data-feeds) | `modified`/`recent` 约 2h；按年 feed 约 1 天 | `nvdcve-2.0-{year}.json.gz`、`nvdcve-2.0-modified.json.gz`；读 `.meta` 判断是否有变更再下载 |
| **CPE Match Feed** | 同页 CPE 相关 feed | 与 CVE 同步 | 将 **CPE** 映射到产品版本；Maven 坐标需中间层转换（Grype/Dependency-Track 已做） |

**API 增量镜像伪流程（路线 B）：**

```text
1. 记录 last_successful_sync（ISO8601）
2. GET /rest/json/cves/2.0?lastModStartDate={last}&lastModEndDate={now}&resultsPerPage=2000&startIndex=0
3. 循环 startIndex 直到 totalResults 取完
4. 解析 vulnerabilities[].cve → 写入 cve_records（id, cvss, description, published, cpeMatch…）
5. Header 带 apiKey: {NVD_API_KEY}
```

**注意：** NVD 侧重 **CVE + CPE**；Java **Maven GAV** 直接查 NVD 效率低，通常经 OSV / GitHub Advisory / Grype 聚合层。

##### OSV（开源漏洞库，按生态包名+版本）

| 方式 | 入口 | 说明 |
|------|------|------|
| **Bulk 全量** | `https://osv-vulnerabilities.storage.googleapis.com/` | 按生态分目录（如 `Maven/`、`PyPI/`、`npm/`）；适合离线打包 |
| **单条 API** | `POST https://api.osv.dev/v1/query` | body: `{"package":{"name":"…","ecosystem":"Maven"},"version":"2.14.0"}` |
| **Batch** | `POST https://api.osv.dev/v1/querybatch` | 一次多包，适合扫描后批量 enrichment |

OSV 与 SCA **高度契合**（purl/ecosystem + 版本范围），Java 生态建议 **Maven OSV + NVD CVSS** 组合。

##### GitHub Advisory Database

| 方式 | 说明 |
|------|------|
| GraphQL API | `securityAdvisories`；需 GitHub Token |
| 导出 | 部分工具从 GHSA 同步；Grype DB 已含 GHSA |

##### 引擎预置库（路线 A 实际用的「漏洞库」）

| 引擎 | 库从哪来 | 更新命令 | 离线 |
|------|----------|----------|------|
| **Grype** | Anchore 维护的聚合 DB（含 NVD、GHSA、部分 OSV 等） | `grype db update` | 可 `db import` 拷贝 `~/.cache/grype/db` 或挂载 volume |
| **OSV-Scanner** | 内置 OSV 数据 / 在线 API | `osv-scanner --download-db`（版本以官方为准） | 支持本地 DB 路径 |
| **OWASP Dependency-Check** | 内置 H2 + NVD CPE 数据 | `--updateonly` 拉 NVD/CPE | `data/` 目录可打包 |

#### 5.5.3 推荐实施方案（对齐 D1 + Docker 部署）

**P1（扫描能用）：**

1. Docker 镜像或 sidecar 内置 **Grype + Syft**（与 CodeQL runner 模式类似）。  
2. 启动或每日 Cron：`grype db update`（需 outbound 网络；配置 `NVD_API_KEY` 可选加速 Dependency-Check 类工具，Grype 自有源）。  
3. `ScanPipelineWorker` SCA 阶段：`syft` → `grype` → 解析 JSON → `component_vulnerabilities`。  
4. **不在 MySQL 存全量 CVE**；findings 里已有 CVE ID、severity、fix version。

**P2（UI 要查 CVE 详情）：**

1. 按需 **OSV API / NVD API** 补 description（带缓存表 `cve_metadata`，TTL 7 天）。  
2. 或每周 Job 同步 OSV Maven bulk 进 `osv_advisories`（仅 advisory 索引，体量可控）。

**配置项（`.env.example` 扩展建议）：**

```bash
# SCA 漏洞情报（路线 A）
GRYPE_DB_AUTO_UPDATE=true
GRYPE_DB_CACHE_DIR=/var/lib/aicodeaudit/grype-db
# 路线 B/C 可选
NVD_API_KEY=
OSV_API_BASE=https://api.osv.dev
VULN_INTEL_SYNC_CRON=0 3 * * *
```

#### 5.5.4 离线 / 内网（air-gap）

| 步骤 | 操作 |
|------|------|
| 1 | 外网机执行 `grype db update`，打包 `GRYPE_DB_CACHE_DIR` |
| 2 | 或下载 [OSV bulk](https://google.osv.dev/)（如 `Maven/all.zip`、`npm/all.zip`） |
| 3 | 内网通过 **组件风险 → 离线导入** 上传 zip（`POST /api/vuln-intel/import`） |
| 4 | 可选：配置 `VULN_INTEL_NVD_API_KEY` 后点击 **NVD 补全**（`POST /api/vuln-intel/enrich-nvd`）写入 CVSS |
| 5 | 文档约定：**情报库版本号**写入系统监控页，与扫描结果一并审计 |

**已实现（组件风险页）：**

- `vuln_intel_entries`：OSV bulk 本地镜像（在线 sync 或离线上传）
- `cve_metadata`：NVD API 2.0 按需缓存（7 天 TTL）
- 配置项：`vuln.intel.nvd.api-key`、`vuln.intel.nvd.enrich.max-cves`（0=不限）

与审查项 **R22** 对齐：Release 包可含「漏洞库快照日期」，与 CodeQL bundle 同级。

#### 5.5.5 自建 MySQL 镜像表结构（路线 B，P2+ 可选）

仅在需要「组件风险中心 / CVE 全文检索」时建设：

| 表 | 来源 | 主键 | 核心字段 |
|----|------|------|----------|
| `cve_records` | NVD API/Feed | `cve_id` | cvss_v3, description, published, modified, refs_json |
| `osv_advisories` | OSV bulk | `osv_id` | ecosystem, package_name, affected_ranges_json, aliases(cve) |
| `cve_metadata_cache` | 按需 API | `cve_id` | 展示缓存、fetched_at |

**不建议**在 P1 用 MySQL 存全量 NVD CPE 配置项（体积与索引成本高）；匹配交给 Grype/OSV-Scanner。

#### 5.5.6 与扫描结果的衔接

```text
Grype JSON finding
  ├── vulnerability.id          → CVE-2021-44228
  ├── vulnerability.severity      → Critical（映射到 CRITICAL/HIGH/…）
  ├── vulnerability.description → 可选，或后续 NVD 补全
  ├── artifact.name/version     → log4j-core / 2.14.0
  └── matchDetails                → 引入路径 → 存 call_graph 或 dependency_path_json

平台 project 层表 component_vulnerabilities
  ├── audit_task_id, project_id
  ├── purl, cve_id, severity, fixed_version
  └── intel_source: grype | osv（记录匹配来源，非全局库版本）
```

全局情报库版本（Grype DB build 时间）建议写入 `audit_tasks.result_summary.sca.intelDbVersion`，便于问题追溯。

---

## 6. 专业审查：相对当前系统的欠考虑与冲突

> 以下按 **严重程度** 排序，供架构与排期决策使用。

### 6.1 架构与数据模型（高）

| # | 问题 | 现状 | 建议 |
|---|------|------|------|
| R1 | **复用 `vulnerabilities` 表存 SCA 会字段语义冲突** | 表结构面向源码：`file`(类名)、`line`、`method_name`、`call_graph`(Neo4j)、`hit`(污点) | 优先 **分表**（`components` + `component_vulnerabilities`）+ 视图/API 层合并；若强复用则加 `source`、`cve_id`、`purl` 且明确 nullable 规则 |
| R2 | **`overwrite=true` 会删全项目漏洞** | `prepareProjectRescan` 调用 `deleteByProjectId`，不区分引擎 | SCA 与 SAST 分任务快照后，删除应 **按 engine/source** 或仅删同任务类型；否则 SAST 重扫会清掉 SCA 结果 |
| R3 | **`audit_tasks.engine` 仅表示 SAST 引擎** | 仅 `INTERNAL` / `CODEQL` | **按 D1**：不新增 `engine=SCA`；SCA 用 `progress_stage` / `result_summary`；幂等键仍为 `projectId:revision:engine`（一次任务含 SCA） |
| R4 | **项目级互斥** | 同时只能一个 pending/running 任务 | **按 D1**：SAST+SCA 串行在同一 worker 内，**无需**双任务并行；注意 SCA 拉长单任务耗时与 `timeout_seconds` |
| R5 | **Schema 与实体不一致** | `schema.sql` 未声明 `hit`、`slink`、`method_name` 等列，但 JPA 实体已有 | 融合前补齐迁移脚本；避免生产依赖 `ddl-auto` 隐式改表 |
| R6 | **漏洞命名规则不适用于 CVE** | `VulnerabilityNaming.buildBaseName(file, methodName, type)` | SCA 应用 `组件名+CVE` 或 `purl+advisory_id` 去重 |

### 6.2 扫描输入与项目配置（高）

| # | 问题 | 现状 | 建议 |
|---|------|------|------|
| R7 | **主流程偏 JAR/字节码，SCA 需要清单文件** | `ProjectConfig.fileUuid` + 上传 zip/jar；Git 拉取有但 SCA 未定义从哪读 `pom.xml`/`lock` | 项目配置增加 **包管理器类型**、锁定文件路径；Git 模式从仓库根解析，非仅制品 |
| R8 | **CI ingest 面向制品上传** | `POST /api/scan-tasks/ingest` 传 artifact | SCA CI 需支持 **源码 tarball + lock 文件** 或 **预生成 SBOM 上传** |
| R9 | **CodeQL 路径 skip 调用图，SCA 完全不需要 Neo4j** | `shouldParseCallGraph` 对 CODEQL 返回 false | SCA 阶段应 **零 Neo4j 依赖**，避免误走 PARSE_CALLGRAPH |
| R10 | **仅 Java 字节码调用图成熟** | 内置引擎依赖 Neo4j Method 节点 | SCA 应 **语言无关**（Maven/npm/pip/Go）；前端「语言」字段不能沿用 SAST 语义 |

### 6.3 AI、RAG 与缺陷审计（高）

| # | 问题 | 现状 | 建议 |
|---|------|------|------|
| R11 | **批量 AI 审计依赖 `call_graph` + 污点 `hit`** | `GET /api/ai-audit/hit-defects`；门禁可选 `requireHit` | SCA 漏洞 **无 call_graph 语义**；需独立 prompt（组件上下文 + 引入路径 + 是否实际引用）或跳过 AI 批量 |
| R12 | **RAG 知识库面向源码章节** | `RagKnowledgeBaseService` 按项目源码生成 MD | SCA 报告章节（SBOM 摘要、许可证）应 **独立模板**，不要强行走同一 RAG 流水线 |
| R13 | **FLOW-1/2 未实现：SAST 与 RAG 无自动串联** | 见 `development-goals.md` | 先完成 SAST 编排再叠 SCA；否则「融合工作台」Step 条会长期断裂 |

### 6.4 治理、CI 与门禁（中）

| # | 问题 | 现状 | 建议 |
|---|------|------|------|
| R14 | **门禁仅统计 SAST 严重度** | `GatePolicyConfig`: maxCritical/maxHigh、`ignoreTypes`、`requireHit` | 扩展：`maxCriticalCve`、`blockLicenses`、`ignoreCveIds`；评估时 **合并** 同一 task 内 SAST+SCA **全量**结果 |
| R15 | **GOV-1 基线 diff 未实现** | roadmap 已列；`GatePolicyConfig.baselineRevision` 已有字段 | **首版 SCA 不依赖**；PR/版本 diff 留待 [ci-cd-design.md](./ci-cd-design.md) Phase 3 / GOV-1 |
| R16 | **导出格式** | SARIF/CSV/JSON（SAST） | SCA 需 **CycloneDX、SPDX、VEX**；统一导出 API 需 `format` + `source` 参数 |
| R34 | **上传物需含 lock 文件** | CI 示例 `zip` 全仓库 | 全量 SCA 仍要求制品/源码包内包含 **pom.xml、lock 文件** 等；与是否 PR 无关 |
| R17 | **Webhook** | `ScanTaskWebhookNotifier` 扫描完成 | 需明确 payload 含 `engine`/`scanKind`；或 `unified.scan.completed` |

### 6.5 前端与 UX（中）

| # | 问题 | 现状 | 建议 |
|---|------|------|------|
| R18 | **导航分散，RBAC 与侧边栏不一致** | `/defect-audit`、`/audit-tasks` 有 menuKey 但不在侧栏 | P0 整合工作台时 **同步改 Layout + 权限 seed** |
| R19 | **Ant Design + MUI 混用** | `SystemProjects` 等用 MUI | 新 SCA 页统一 Ant Design，避免第三套视觉 |
| R20 | **Dashboard 假数据** | 硬编码统计 | 融合概览依赖真实 API；SCA 指标需新后端聚合 |
| R21 | **`DefectAudit` 内 mock 数据** | `detectionResults` 等为静态常量 | 接 API 前不宜作为 SCA+SAST 概览模板 |

### 6.6 运维、合规与部署（中）

| # | 问题 | 现状 | 建议 |
|---|------|------|------|
| R22 | **漏洞情报库离线/ air-gap** | Docker 部署文档齐全，无 OSV/NVD 镜像说明 | 见 **§5.5.4**：Grype DB 离线包 / OSV bulk；Release 附带 `vuln-db` 快照日期 |
| R23 | **License 商业授权** | `LicenseGuard.requireValid()` 包裹扫描 | SCA 引擎与情报同步是否计入授权 **需产品定义** |
| R24 | **JDK 8 后端约束** | `pom.xml` enforcer | 选型 Grype/Syft 等以 **CLI/Docker 调用** 为主，避免 Java 17+ 依赖进 core |
| R25 | **情报库体量与 MySQL** | 业务库 MySQL | 全量 OSV 建议 **独立表空间/库** 或专用 SQLite/Postgres；评估索引与归档 |
| R26 | **扫描超时** | 默认 `timeout_seconds=1800` | CodeQL 已重；SCA 全量 DB 首次匹配可能慢，需 **分阶段超时** 配置 |

### 6.7 原方案中易被忽略的产品点（中低）

| # | 问题 | 说明 |
|---|------|------|
| R27 | **可达性 vs 存在性** | SCA 默认「有 CVE 即报」；与 SAST `hit` 不等价；需 **可达性分析**（可选，依赖 SAST 调用图）单独标注 |
| R28 | **间接依赖 vs 直接** | UI 依赖树需 depth/directOnly 筛选；门禁常只对 direct 或 runtime scope |
| R29 | **许可证与 CVE 不同治理链** | 原方案 Tab 合并；实际 **许可证违规** 可能不进 `vulnerabilities`，需 `license_findings` |
| R30 | **误报/例外** | GOV-2/3 未实现；SCA 常见「暂不修复/风险接受」需绑定 **CVE + 组件 + 过期时间** |
| R31 | **多模块 Monorepo** | 单 `projectId` 对应单 artifact；SCA 常需 **子模块/多 lock 文件** |
| R32 | **容器/镜像 SCA** | 当前 ingest 是 jar/zip；镜像扫描（Trivy）是 **另一条输入管道** |

---

## 7. 修订后的落地优先级（对齐 D1，不含 PR）

结合 [development-goals.md](./development-goals.md) 与上述审查：

| 阶段 | 后端 | 前端 | 前置条件 |
|------|------|------|----------|
| **P0** | 补齐 schema 迁移；**按 task 快照清理**（替代按 project 全删，Fix R2）；`ScanStage.SCA_SCAN` 占位 | 项目工作台 + **单次扫描**进度 UI（预留 SCA 阶段）；FLOW-3 | 无 |
| **P1** | `ScanPipelineWorker` 内 **SCA_SCAN**（Grype/Syft）；**`grype db update` 或挂载离线 DB**；组件/CVE 分表 | 扫描 Tab 内 SCA 子区；进度条含 SCA 阶段 | P0 |
| **P2** | CVE 元数据按需缓存（OSV/NVD API）；CycloneDX 导出；可选 OSV Maven bulk 入库 | 组件风险中心；CVE 详情抽屉 | P1 |
| **P3** | 许可证策略；SCA 可达性（可选）；GOV-1 版本 diff（**含 PR 场景时再启用**） | SCA 策略页 | P2 |

**不建议**：

- 在未 Fix R2（按 task 删快照）前，混用 `overwrite=true` 全量清表与多 task 快照查询。  
- 首版为 PR 增量单独开 API/Tab（已明确不做，见 §1.2）。

---

## 8. 推荐数据架构（修订版，对齐 D1）

```
┌─────────────────────────────────────────────────────────────┐
│  全局层（定时同步，只读为主）                                  │
│  cve_records · osv_advisories · license_spdx                  │
└─────────────────────────────────────────────────────────────┘
                              ↑ 匹配
┌─────────────────────────────────────────────────────────────┐
│  任务快照层（单一 audit_task_id，D1）                          │
│  vulnerabilities (SAST)                                       │
│  project_components · component_vulnerabilities (SCA)       │
└─────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────┐
│  API 聚合层                                                   │
│  GET /api/vulnerabilities?taskId= & source=                   │
│  POST /api/projects/{id}/gate/evaluate（同一 task 全量）      │
└─────────────────────────────────────────────────────────────┘

【后续可选】PR / 版本 diff 层（scan_diffs）— 见 §1.2，当前不建设
```

---

## 9. 开放决策（实施前仍须确认）

以下 **已由产品确认**，自本列表移除：扫描编排（D1 统一流水线）；PR 增量监控 **明确不做**（§1.2）。

仍待确认：

1. **SCA 引擎**：Grype+Syft（推荐：漏洞 DB 由 `grype db update` 维护，见 §5.5）vs OWASP Dependency-Check vs OSV-Scanner-only  
2. **表策略**：分表 + 聚合 API（推荐）vs 单表 + `source` 字段  
3. **情报库路线**：P1 仅路线 A（引擎 DB）vs 尽早启动路线 B（自建 NVD/OSV 镜像）  
4. **AI 范围**：SCA 是否走 Dify 批量审计，还是仅 SAST  
5. **离线部署**：Grype DB 离线包更新周期（建议随 Release 或季度）  
6. **授权**：SCA 是否作为 License 独立模块计费/验签  

---

## 10. 相关代码索引

| 模块 | 路径 |
|------|------|
| 扫描流水线 | `backend/.../scan/ScanPipelineWorker.java` |
| SAST 落库 | `backend/.../audit/SastRuleNeo4jEngine.java` |
| CodeQL 落库 | `backend/.../audit/codeql/CodeQlEngine.java` |
| 漏洞服务 | `backend/.../service/impl/VulnerabilityServiceImpl.java` |
| 门禁 | `backend/.../gate/GatePolicyService.java` |
| 表结构 | `backend/src/main/resources/schema.sql` |
| 前端扫描 | `frontend/src/utils/scanTaskProgress.ts` |
| 缺陷审计壳 | `frontend/src/pages/DefectAudit.tsx` |

---

## 11. 变更记录

| 日期 | 说明 |
|------|------|
| 2026-06-09 | 初版：融合前端方案 + SAST/SCA 数据链路 + 32 项系统适配审查 |
| 2026-06-09 | 产品决策：D1 SCA 作为 SAST 扫描流水线一部分；D2 PR 变更监控；修订优先级、审查项 R33–R35、前端 Tab |
| 2026-06-09 | 新增 §5.5：NVD/OSV/Grype 漏洞情报获取路线、离线方案与表结构建议 |
