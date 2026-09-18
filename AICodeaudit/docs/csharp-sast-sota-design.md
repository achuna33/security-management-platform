# C# SAST：SOTA 技术 × 平台结合方案

| 项目 | 内容 |
|---|---|
| 文档名称 | C# SAST SOTA + worker-v1 / Neo4j 结合方案 |
| 适用系统 | AICodeaudit（CSHARP_SAST 引擎、csharp-analysis-worker、Neo4j CALLS、AI 缺陷审计） |
| 设计版本 | V1 |
| 编写日期 | 2026-09-12 |
| 状态 | 骨架（编排接入以 `csharp-sast-engine-design.md` 为准） |
| 关联文档 | **`docs/csharp-sast-engine-design.md`（2026-09-18 正式设计，含路由/PR 计划）**<br>`docs/csharp-facts-schema-v1.json`<br>`docs/php-sast-sota-neo4j-design.md`（分层铁律对标）<br>`contracts/worker-v1/api.md` |

> 查阅 C# 扫描引擎如何接入编排、fail-closed 路由与 PR 拆分，请打开 **[csharp-sast-engine-design.md](./csharp-sast-engine-design.md)**。本文只保留 SOTA 技术骨架。

---

## 1. 目标与原则

### 1.1 目标

在不推翻现有 `:Method` / `[:CALLS]` 多语言图模型的前提下，落地跨平台 C# / .NET 商业级静态审计：

1. **可解释**：调用链可在 Neo4j / 前端 by-file 查看；
2. **可证明**：Worker 内完成 Source→Sink 值流证明，产出五档 verdict；
3. **多制品**：覆盖 `.cs`、`DLL`、`ASPX`、Classic `.asp`；
4. **可演进**：图层只存关系索引，分析精度迭代不强迫改 Neo4j 边类型。

### 1.2 分层铁律

```text
Neo4j  = 方法级调用图索引 + 多跳候选收窄 + UI / AI 取码锚点
Worker = 多 IR 解析 + 符号/调用图 + 值流污点 + 五档 verdict
AI     = 对 hit/CANDIDATE 做复核与利用合理性判断，不得替代污点证明
```

### 1.3 论文 / 工程对标

| 来源 | 关键技术 | 落点 |
|---|---|---|
| F4F (OOPSLA’11) | 框架生命周期规格 | Specs YAML 入口模型 |
| SharpChecker (2017) | CFG + 库摘要 | Worker 污点 + 摘要表 |
| IFDS vs 符号污点 (ISP RAS’17) | 少 Source 时 IFDS | L2 工作表 / IFDS 风格污点 |
| Roslyn TaintedDataAnalysis | IOperation 污点 | L1 源码基线 |
| ScriptGard / deDacota / SAFELI | ASP.NET / MSIL | L3 DLL + L4 ASPX |
| Infer# | CIL→分析 IR | L3 dnlib（不用 Infer 替换主引擎） |
| OWASP Noir | WebForms / Classic ASP 表面 | L4 组合解析；L5 独立 ASP 管线 |

---

## 2. 总体架构

```text
ScanPipeline → CsharpStaticAnalysisEngine
  → CsharpAnalysisWorkerClient (worker-v1 HTTP / CLI)
  → csharp-facts-v1
  → CsharpFactImportService
  → CsharpCallGraphPersistenceService (Neo4j, GRAPH_SOURCE=CSHARP_WORKER)
  → CsharpFindingPersistenceService (UnifiedFinding + 五档闸门)
```

| 约定 | 值 |
|---|---|
| 引擎码 | `CSHARP_SAST` |
| 语言码 | `csharp`（别名 `cs` / `c#`） |
| Worker 端口 | `18088` |
| 契约 | `worker-v1`，`/result` 含 `facts` 信封 |
| 运行时 | .NET 8，Linux Docker 跨平台 |

### 2.1 分析管线

| 层 | 输入 | 技术 | 产出 |
|---|---|---|---|
| L0 | 目录树 | 清单识别 | `project`、扫描模式 |
| L1 | `.cs` | Roslyn 语法/语义 | `symbols`、浅层 findings |
| L2 | L1 CFG | IFDS/工作表污点 + YAML 规格 | `findings` + `trace` |
| L3 | `bin/*.dll` | dnlib | `assemblies`、`il` 符号/调用、IL findings |
| L4 | `.aspx/.ascx/.master` | 标记 + code-behind 组合 | `pages`、`routes` |
| L5 | `.asp` | VBScript 混合词法 + include 图 | `aspIncludes`、`aspFindings` |

扫描模式：`SOURCE` | `BINARY` | `HYBRID` | `LEGACY_WEB`。

### 2.2 跨平台边界

- Linux Docker 完整支持：SDK 风格 C#、dnlib DLL、ASPX/ASP 源码/标记解析。
- 不依赖 Windows IIS / .NET Framework 预编译；WebForms 以标记 + code-behind + bin DLL 分析。
- `CodeBehind` 路径在 Linux 上做大小写不敏感回退。

---

## 3. Facts 契约

见 `docs/csharp-facts-schema-v1.json`。`logicalId`：

- 源码：`csharp:相对路径#Type.Method`
- IL：`csharp-il:Assembly::Type::Method`
- Classic ASP：`asp:相对路径#procName`（可选）

`auditDialect`：`csharp-logical-v1`。

---

## 4. 里程碑

| 里程碑 | 内容 |
|---|---|
| M0 | 本文档 + facts schema |
| M1 | Worker 骨架 + L0/L1 |
| M2 | Orch Client/Engine/Import/Persistence + compose |
| M3 | L2 污点 + Core/MVC 规格 |
| M4 | L3 dnlib DLL / HYBRID |
| M5 | L4 ASPX + L5 Classic ASP |
| M6 | 评测 fixtures + CI 门禁脚本；CodeQL C# 仅对照 |

---

## 5. 明确不做（一期）

- 完整 ASP.NET Framework 运行时 / ViewState 符号执行
- 值流 DFG 写入 Neo4j
- 用 Infer# 替换自研污点主引擎
- Classic ASP 与 C# 共用同一类型系统

---

## 6. 评测样例清单

见 `csharp-analysis-worker/tests/fixtures/`：

1. `sdk-webapi` — ASP.NET Core Web API（SOURCE）
2. `webforms-demo` — ASPX + code-behind（LEGACY_WEB）
3. `hybrid-bin` — 含 `bin/*.dll` 说明的混合包（HYBRID / BINARY）
4. `classic-asp` — Classic ASP include + Request 污点（LEGACY_WEB）
