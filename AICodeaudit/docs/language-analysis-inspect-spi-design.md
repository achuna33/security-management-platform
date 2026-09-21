# 语言分析 Inspect SPI

| 项目 | 内容 |
|---|---|
| 文档名称 | 语言分析 Inspect SPI |
| 状态 | TODO-030 S1 契约（2026-09-20） |
| 实现 | `LanguageInspectService`、`EngineInspectService`、`GET /api/code-audit/inspect/capabilities`、`GET /api/code-inspect/*` |
| 前端 | `CodeAuditPage` `supportedTabs` 门控 |

## 1. 原则

1. **Server 聚合、前端消费**：Tab 是否可拉数以 `supportedTabs` 为准；无 capabilities 响应时才用扩展名兜底，且兜底不得宽于下表。
2. **项目级 capabilities + 文件级过滤**：`supportedTabs` 按项目语言声明。Java 的 `cpg=true` 表示该项目 *可以* 出属性图，不等于每个条目都能出。归档内 `.java` 由前端关掉 CPG 拉取；端点对归档 `.java` 返回 200 + `success=false`。
3. **失败不冒充成功**：引擎不可用 → HTTP 200 + 可读降级文本（或 `success=false`），不抛 500 当「已分析」。
4. **缺端点就关 Tab**：不在 worker 上补假 inspect。Go 无语法树/CPG inspect；JS/C# 无 worker inspect。

## 2. 能力位

| id | 含义 |
|---|---|
| `ast.dump` | Go worker 结构树 |
| `symbol.at` | Go 跳转定义（需 Server 图消歧） |
| `inspect.ast` / `inspect.syntax_tree` / `inspect.call_graph` / `inspect.cpg` | PHP worker-v2 同步检视 |
| `callgraph.file.read` | Server 读 Neo4j Method/CALLS（不依赖 worker） |
| `analysis.runs` | worker 分析运行（非 Tab） |

前端 Tab 字段：`code` / `ast` / `antlr`（语法树） / `cpg` / `callGraph` / `goToDefinition`。

## 3. 语言 × Tab 矩阵

| 语言 | code | ast | antlr | cpg | callGraph | goToDefinition | 来源 |
|---|---|---|---|---|---|---|---|
| Java 家族 | 是 | 是（JVM 门面） | 是（JVM 门面） | 是（仅 `.class` 或**单文件** `.java`） | 是（Neo4j；`.class` 可 by-class） | 是（java 符号启发式） | `source=server-jvm-facade` |
| Go | 是 | worker `ast.dump` 可达时 | 否 | 否（页可降级展示一跳调用子图，不叫 CPG） | 是（Neo4j by-file） | worker `symbol.at` 可达时 | ast：`source=engine` |
| PHP | 是 | worker `inspect.ast` | worker `inspect.syntax_tree` | worker `inspect.cpg` | Neo4j；未命中可 worker 按需单文件 | 否 | `source=engine` |
| JavaScript/TS | 是 | 否 | 否 | 否 | 是（Neo4j by-file，若已落图） | 否 | 无 inspect 端点 |
| C# | 是 | 否 | 否 | 否 | 是（Neo4j by-file，若已落图） | 否 | 无 inspect 端点 |

Worker 不可达时：Go/PHP 的 ast/antlr/cpg/goToDefinition 为 false；`callGraph` 仍可为 true（图读在 Server）。

## 4. HTTP

| 路径 | 职责 |
|---|---|
| `GET /api/code-audit/inspect/capabilities?projectId=&languageHint=` | 聚合 `supportedTabs` |
| `GET /api/code-inspect/ast\|syntax-tree\|cpg\|call-graph` | Tab 数据 |
| `GET /api/code-inspect/structure\|file-content` | 制品 IO（仍归 Server） |

降级：PHP worker down → 200 + `engineUnavailable=true` + 注释文本。归档 `.java` CPG → 200 + `success=false` + 说明选 `.class`。

## 5. 非目标（本 SPI 不承诺）

- 把 Java 交互分析迁入 `java-analysis-worker`
- 为 Go/JS/C# 新增 `inspect.*` 端点
- 归档内 `.java` 真 CPG
- 与 `Neo4jController` 去重 Cypher（O-02）
