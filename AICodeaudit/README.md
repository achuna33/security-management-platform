# 随影·代码审计系统（AICodeaudit）

**随影·代码审计系统** — 内置 SAST、调用图分析与 RAG 知识库；AI 两大作用：为 SAST 补充调用链上下文、以技能（SKILL）驱动代码审计。

---
## 闲言碎语


🌟系统90% Vibe Coding 的 。 希望越来越好用。

演示环境（无AI能力）：部署与访问方式请私下联系维护者获取（仓库内不放公网地址与真实账号口令）


---

## 产品简介

AICodeaudit 将 **内置 SAST → Neo4j 调用图 / 污点分析 → AI 审计（技能引擎直连模型）** 串成一条链路：AI 为 SAST 补充调用链上下文，并以技能（SKILL）驱动代码审计；RAG 知识库为**本地索引**（项目配置页按文件分块构建），不依赖外部向量服务。

> **CodeQL**：已有扫描链路雏形（项目选引擎 → 执行 → SARIF 落库），但运维治理、任务队列、稳定性等尚未补齐，**暂不建议作为生产主扫描引擎**。详见 [CodeQL 集成现状](docs/codeql-integration-status.md)。

推荐流程：项目配置 → **发起扫描**（内置 SAST）→ **AI 审计**（技能驱动，补充调用链上下文）→ **漏洞审计**（查看 AI 结论）。详见 [代码审计全流程](docs/code-audit-full-flow.md)；逐页的图文操作说明（含界面截图）见仓库首页的 [README](../README.md)。

**开发协作**：任务台账为仓库根目录 `TODO.md`。**待办完成即更新台账（强制）**——验收通过后必须回写状态、验证结果和「提交记录」；只合代码不回写视为未完成。详见 [`CONTRIBUTING.md`](../CONTRIBUTING.md)。

---

## 核心能力

- **项目管理**：Git 拉取、分支管理、源码 / 字节码上传
- **SAST**：内置规则引擎（主路径）；CodeQL 为实验性接入，见 [集成现状](docs/codeql-integration-status.md)
- **调用图**：Neo4j 存储方法级调用关系，支撑链路追踪
- **RAG 知识库**：本地索引，按文件分块生成可检索片段（项目配置页构建 / 重建）
- **AI 审计**：以技能（SKILL）驱动代码审计——为 SAST 补充调用链上下文，基于调用图与 RAG 批量复核
  - 发现同流口径（TODO-159）：巡检（Agent 自由审计）发现与 SAST 发现落在同一条漏洞流，`discoverySource ∈ {SAST, LLM, HYBRID}`（双源同 sink 合并行）——台账/导出/统计按来源可查，来源可追溯
- **商业授权**：RSA 签名 `.lic`，生产环境强制验签

---

## SAST 与污点追踪

内置 SAST 是平台当前**主扫描路径**（引擎 `INTERNAL`）。整体分两阶段：**调用图构建 → 规则匹配 + 跨方法污点验证**。详见 [代码审计全流程](docs/code-audit-full-flow.md) 附录 A。

```mermaid
flowchart LR
  Upload[上传 ZIP/JAR] --> Parse[调用图解析]
  Parse --> Neo4j[(Neo4j CALLS 图)]
  Neo4j --> Rules[SAST 规则多跳匹配]
  Rules --> Chains[候选调用链]
  Chains --> Taint[跨方法污点追踪]
  Taint --> Vuln[(vulnerabilities + hit)]
```

### 1. 调用图（Call Graph）

扫描任务启动后，`CallGraphParseService` 解压项目包，逐文件解析 Java 源码或反编译字节码，提取方法间的 `CALLS` 关系写入 Neo4j：

- 节点：`:Method`（类名、方法名、行号、`logicalId` 等）
- 边：`-[:CALLS]->`（调用者 → 被调用者）
- 支持 `.java` 直读与 `.class` 反编译；Spring Boot 包路径（`BOOT-INF/classes/`）自动适配

调用图供 SAST 规则做**多跳 Cypher 查询**，也为前端展示调用链、后续 AI 审计提取代码块提供基础。

### 2. SAST 规则匹配

规则存于 MySQL `sast_rules`，每条含 **Sink 方法签名**（`pattern`）、类型、严重级别等。`SastRuleNeo4jEngine` 对每条启用规则：

1. 在 Neo4j 上执行 Cypher：从任意调用者 `(x:Method)` 出发，匹配被调用者 `(z:Method)` 的 `logicalId` 是否符合 Sink 模式（正则 `=~`）
2. **逐步扩展跳数**（2-hop → 4-hop → …），收集所有深度的候选链
3. 按真实方法 ID 链去重，**只保留每条链的最深版本**（根节点为入口调用者）

命中结果以 `relationship`（如 `v->x->z`）和各级 Method 节点返回，序列化后写入漏洞表的 `call_graph` 字段。

### 3. 污点追踪（Taint Tracking）

规则匹配只找到「谁调用了 Sink」，尚不能确认不可信数据是否沿链传入。因此匹配后进入 **`TaintTrackingCoordinator`**（默认方案 v2，可配置切换 v1）：

| 步骤 | 说明 |
|------|------|
| 沿链逐跳 | 按 `call_graph` 中的方法序列，从 ZIP 内读取对应类（`.java` 或反编译 `.class`） |
| 方法内 CPG | `DefaultCodeParser` 解析源码 → `CPGFlowService` 构建方法级控制/数据流子图 |
| 污点源 | Web 入参（`request.getParameter` 等）、上一跳传入的已污染形参索引 |
| 污点传播 | 两遍扫描：先填充变量/方法级污点表，再判断数据流边是否被污染 |
| 跨跳传递 | 若本跳污点到达调用 Sink 的实参，将 `taintedArgIndices` 传给下一跳；否则链中断 |
| 判定 | 整条链全部跳通过 → `hit=true`；任一跳失败 → `hit=false` |

**`hit` 语义**：静态污点是否从 Source 经调用链到达 Sink。`hit=true` 的漏洞默认进入后续 **AI 缺陷审计**（`GET /api/ai-audit/hit-defects`）；如需同时审计 `hit=false` 的结果，可在审计开始前的项目设置中启用“将静态污点未命中的漏洞也送入 AI 审计”。

污点追踪完成后**一次性落库**，避免中间态暴露给用户。

### 4. 能力与局限

| 方面 | 现状 |
|------|------|
| 语言 | 以 **Java** 为主（源码 / 字节码） |
| 规则 | 基于 Sink 签名的图查询 + 可配置规则库，非 CodeQL 式查询语言 |
| 分析精度 | 方法内为轻量 AST/正则 + 数据流近似，跨方法为逐跳参数传递；**非完整 IFDS/指针分析** |
| 误报 / 漏报 | 复杂表达式、反射、多态、框架封装等场景可能不准 |
| CodeQL | 独立路径，**不走**上述 Neo4j 规则与污点引擎（见 [CodeQL 集成现状](docs/codeql-integration-status.md)） |

关键实现：`SastRuleNeo4jEngine`、`StainTrackingEngine` / `StainTrackingEngineV2`、`CPGFlowService`、`MethodCallGraphService`。

---

## 技术栈

| 组件 | 技术 |
|------|------|
| 前端 | React 19、Vite、Ant Design |
| 后端 | Spring Boot 2.7、MySQL、Neo4j |
| 扫描 | 内置 SAST（主）；CodeQL 实验接入（docker / local，未完善） |
| AI | 自建技能引擎直连模型提供商；RAG 为本地索引（无外部向量服务） |

---

## 快速开始

**前置**：Docker 20.10+、Compose v2、git。

```bash
cp .env.example .env          # 生产环境请修改默认密码
chmod +x install.sh start.sh stop.sh status.sh
./install.sh --profile core   # 仅代码审计
# ./install.sh                # 默认剖面（同 core，兼容旧名 full）
./start.sh                    # 日常启动
```

| 平台 | 安装 | 启动 | 停止 |
|------|------|------|------|
| macOS / Linux | `./install.sh` | `./start.sh` | `./stop.sh` |
| Windows | `install.bat` | `start.bat` | `stop.bat` |

| 服务 | 地址 |
|------|------|
| AICodeaudit | http://localhost:8081 |

管理员账号：`admin` / `123456`（2026-11-10 起生效，已写入数据库，请勿擅自更改）。Docker 首次部署未设 `ADMIN_INITIAL_PASSWORD` 时，初始密码见启动日志。

AI 审计不依赖独立服务：在后台 **设置 → 模型与密钥** 填写 Endpoint 与 API Key，由 backend 内置的自建 Agent 直连模型供应商。

**License**：Docker 部署须先在 `/license` 上传 `.lic` 再登录。签发见 [tools/license-generator/README.md](tools/license-generator/README.md)。

更多安装选项见 [docs/installation.md](docs/installation.md) · [docs/docker.md](docs/docker.md) · [docs/install-native.md](docs/install-native.md)。

---

## 仓库结构

```
AICodeaudit/
├── backend/          # Spring Boot API
├── frontend/         # React 管理界面
├── docs/             # 设计与流程文档
├── tools/            # License 签发等
├── install/          # Docker / 裸机安装脚本
├── docker-compose.yml
└── .env.example
```

---

## 文档

| 文档 | 说明 |
|------|------|
| [代码审计全流程](docs/code-audit-full-flow.md) | SAST → 调用链 → AI 审计 |
| [API 文档](docs/api/README.md) | REST / CI 接口 |
| [CI 集成](docs/ci-integration.md) | GitHub Actions / GitLab CI |
| [安装总览](docs/installation.md) | Docker vs 本机 |
| [开发路线图](docs/development-goals.md) | 阶段与优先级 |
| [CodeQL 集成现状](docs/codeql-integration-status.md) | 成熟度、缺口与补齐计划 |
| [Go 语言代码审计能力建设方案](docs/go-language-support-design.md) | Go Worker、Neo4j 调用链、规则与污点证据建设路线 |
| [Java 高精度静态分析引擎架构](docs/java-high-precision-static-analysis-architecture.md) | 类型、别名、上下文敏感数据流与框架语义的完整演进方案 |
| [PHP 商业级代码审计引擎可执行建设方案](docs/php-commercial-grade-sast-execution-guide.md) | 对标商业 PHP SAST 的架构、规则、污点追踪、里程碑与验收方案 |
| [后端 README](backend/README.md) | 本地 Maven 启动 |
| [历史文档索引](../docs/历史文档索引.md) | Dify 时代设计与台账（已归档，仅追溯） |

---

## 本地开发

```bash
sh install/native/check-prereqs.sh
sh install/native/setup-local.sh
cd backend && mvn spring-boot:run          # 端口 8082
cd frontend && npm install && npm run dev  # 端口 5173
```

---

## 许可证

应用代码许可见 [backend/README.md](backend/README.md)。商业使用须持有厂商签发的 `.lic` 授权。
