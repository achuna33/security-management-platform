# 代码审计页 Go 分析 Tab 落地开发设计

- 日期: 2026-09-10
- 状态: **Phase 1 已实施并实测验收（2026-09-11，见 §7.2）**；§9 A1～A5、B1/B3/B4/B5/B6 已落地；剩余 B2 / A6 / C1
- 文档类型: 架构 / 技术设计 / 开发落地
- 适用范围: 代码审计页（`CodeAuditPage`）在选中 `.go` 文件时的 AST / 调用关系图展示；不扩展 Java CPG 全量 parity
- 关联文档:
  - `docs/go-language-support-design.md`（Go 主链路：Worker → Neo4j → Finding → AI）
  - `contracts/worker-v1/api.md`（Worker HTTP 契约）
  - `docs/go-deep-taint-tracking-v2-design.md`（GO_DEEP 污点与图落库）
  - `docs/supplement-code-store-design.md`（归档内 `.go` 路径与内容库约定）
  - `扫描引擎与Server分离落地方案.md`（Worker 无状态、不碰库；本 §9 SPI 与之对齐）
  - `docs/language-analysis-inspect-spi-design.md`（Inspect SPI 边界短设计）
- 修订记录:
  - v1.5: B3 符号跳转落地——Worker 新能力 `symbol.at`（`POST /worker/v1/symbol-at`：偏移→标识符，语法级，选择子上下文 + 本文件声明行；schema/fixture/capabilities 同步）；Server `GoSymbolNavigationService` + `GET /api/files/go-definition`（归档读取→Worker 转发→Neo4j `findGoMethodCandidatesByName` 消歧：同文件→同目录→限定名→全局唯一，歧义带候选返回）；前端两页接线：代码审计页（恢复 `.go` 右键菜单，`supportedTabs.goToDefinition` 能力位门控、UTF-16→UTF-8 字节偏移换算、`openGoEntryAtLine` 跨文件打开+行高亮）与缺陷审计页（`DefectAuditContent` Go 分支 + `DefectAudit` 传 `currentSourceClass`，替换原 Java 启发式把调用行误当定义的假成功；浏览器实测 handler.go 右键 `LoadPage` → service.go L25 定义高亮）。
  - v1.4: 验收收尾 + Phase 2 首批——B6（§7.2 全项实测勾选，单体 8082 全链路：登录→by-file→jar-file-ast .go→capabilities；路径对拍与索引确认）；B5（Java 一并迁 by-file：服务端 `entryNameToJvmClassName` 归一（BOOT-INF 剥离）+ `coalesce(language,'java')` + className 精确匹配，实测 226 边与旧前端 Cypher 语义零回归；删除前端裸拼 Cypher 与 `escapeCypherStringLiteral`，双轨收敛完成）；B4（by-file 空结果时 meta 附 `hasGoGraph`，前端空态区分「未落图（未扫描/降级完成）」与「该文件无边」）；B1（CPG Tab 对 Go 降级渲染「调用子图（非 CPG）」，复用 by-file 结果）。
  - v1.3: Goal 迭代——勾选 §9 A1～A5；前端按 Inspect `supportedTabs` 驱动选中文件拉取；补 LanguageInspectService 单测。
  - v1.2: 将「语言分析 Agent 独立开发 + Server 鉴权/制品/路由转发」定稿为 §9 下一步代办首项（多语言交互能力 SPI）；更新文档状态为 Phase 1 已落地待验收。
  - v1.1: 评审修订——by-file Cypher 补三重 pending 过滤；部署拓扑拍板（单体先行，拆分联动登记 M0）；空态矩阵补「降级完成 / 排除文件」两类恒空场景；ast-dump 定稿解析错误策略并加输入/输出双侧上限；Java 迁移明确推迟 Phase 2（BOOT-INF 归一前提）；Worker client 独立超时与 `(projectId, file)` 复合索引入必改；`.go` 隐藏「跳转到定义」。
  - v1.0: 初稿——基于可行性分析定稿 Phase 1（Neo4j by-file + Go AST dump）；明确 ANTLR/CPG 本期不做与降级策略。

---

## 0. 一句话结论

**Phase 1 只做两件事：① 选中 `.go` 后按 Neo4j `file`+`language=go` 查调用关系图（数据已由 GO_DEEP 写入）；② 经 go-analysis-worker 同步导出 `go/ast` 文本到现有「AST」Tab。** 不复用 JVM `className` 查询，不新建 Go CPG，不追求 ANTLR 名义对齐；CPG / ANTLR Tab 对 Go 显式空态或隐藏。

---

## 1. 背景与问题

### 1.1 现象

用户在「代码审计」左侧树选中 `.go`（如 `repository.go`）后：

| Tab | 当前行为 |
| --- | --- |
| 代码查看 | 已可预览（`isTextPreviewFile` 已含 `.go`） |
| AST | 不触发请求；空态「请选择 class 或 java」 |
| ANTLR-AST | 同上 |
| CPG | 仅 `.class`；Go 不触发 |
| 调用关系图 | 不触发；即便手动查也会用 `entryNameToJvmClassName` 把 `a/b/c.go` 错映射成 `a.b.c`，与 Worker 写入的 `className=pkg.Recv` **对不上** |

### 1.2 根因分层

```text
前端门控（isClassFile / isJavaSourceFile）
  → .go 走 else，清空分析态、不发请求
Neo4j 查询键（JVM className）
  → 与 GoDeep 落库字段（file / language / package 式 className）语义冲突
AST API（jar-file-ast）
  → 仅 .class/.java；无 Go 分支
CPG / ANTLR
  → Java 专用栈；本期不补齐
```

### 1.3 已有可复用资产（不做重复建设）

| 资产 | 位置 | 本期用法 |
| --- | --- | --- |
| Go `:Method` / `:CALLS` 落库 | `GoDeepCallGraphPersistenceService` | 调用关系图数据源 |
| 节点属性 `file` / `language` / `className` | `neo4j/entity/Method.java`；Worker `GraphNode` | 查询键用 `file`+`language` |
| `go/parser` + `go/ast` | `go-analysis-worker/internal/analyzer` | AST dump 实现底座 |
| `ProjectArchiveSession` 读 `.go` 原文 | scan-orch | 后端取条目字节后转发 Worker，或本地只读路径 |
| `Neo4jRelationGraphView` | 前端组件 | UI 零换新组件 |
| 现有 `GET /api/files/jar-file-ast` | `FileUploadController` | 扩展 `.go` 分支，对外路径不变 |

---

## 2. 目标与非目标

### 2.1 Phase 1 目标

1. 选中归档内 `.go` 文件后，「调用关系图」展示该文件内方法的一跳 `CALLS` 邻域（需项目已完成至少一次 GO_DEEP 扫描且走 Worker 正常通道；降级完成与被排除文件的空态见 §4.2.3）。
2. 同选中条件下，「AST」Tab 展示该文件的 `go/ast` 文本 dump（同步、秒级）。
3. Java 路径行为零回归：`.class`/`.java` 仍走原 `className` / ASM / JavaParser 链路。
4. Go 场景下 ANTLR / CPG Tab **可理解空态**（不报错、不假成功）。

### 2.2 非目标（本期明确不做）

- Go 完整 CPG（CFG/DFG/污点节点）与 Java `CPGParserEngine` parity。
- 真 ANTLR Go grammar 或「ANTLR-AST」名义对齐。
- 无扫描前提下的「单文件即时全量调用图」（可作为 Phase 2）。
- 改写缺陷审计 / AI 补码主链路（已走 Worker + FindingEvidence）。
- 引入 Joern 或其它外部 CPG 工具。

---

## 3. 架构决策

| 决策项 | 采用 | 否决 | 原因 |
| --- | --- | --- | --- |
| 调用图查询键 | `projectId + language=go + file=entryName` | 继续用 `className`←路径转换 | Worker `File` 存归档相对路径，与树 `entryName` 同构 |
| 查询入口 | 新增后端封装 API + 前端改调 | 前端继续拼 Cypher | 路径归一、权限、防注入、语言分支集中 |
| AST 实现位置 | Worker 同步 `ast-dump` | 在 JVM 内嵌 Go 解析器 | 与「Go 语义在 Worker」纪律一致 |
| AST 对外 API | 扩展现有 `jar-file-ast` | 另开 `/api/go/ast` | 前端改动最小；响应形态仍为文本 |
| ANTLR Tab | Go 隐藏或同 AST 内容并改名 | 上真 ANTLR | Java 侧本就是模拟；对齐无产品价值 |
| CPG Tab | Go 空态 + 文案引导看调用关系图 | Phase 1 做伪 CPG | 避免「看起来像 CPG 其实是调用图」的认知债 |
| 部署拓扑（本期） | Phase 1 只承诺单体：backend 内嵌 scan-orch（Maven 依赖），前端 `/api` 全走 8082；scan-orch 独立部署（8090）下 `/api/files/*` 的路由归属登记为 M0 拆分联动项 | 本期即引入 backend→scan-orch 转发层 | 拆分正在 `feature/microservice-m0` 进行，转发/路由是拆分工程自身的决策；不显式声明支持范围，会出现单体验收通过、拆分部署后 AST 静默失效 |
| Java 查询迁移 | Phase 1 Java 保持前端旧 `execute-query` 路径，`by-file` API 只实现 Go 分支 | Java 一并迁 `by-file` | 迁移要求 backend 复刻 `entryName→className` 归一（含 `BOOT-INF/classes/` 剥离），属独立风险面，列 Phase 2 |

```mermaid
flowchart LR
  subgraph UI["CodeAuditPage"]
    Tree[选中 .go]
    AstTab[AST Tab]
    CallTab[调用关系图]
  end
  subgraph Backend["backend / scan-orch"]
    AstAPI["GET /api/files/jar-file-ast"]
    CallAPI["GET /api/neo4j/call-graph/by-file"]
    Archive[ProjectArchiveSession / uploads]
  end
  subgraph Worker["go-analysis-worker"]
    Dump["POST /worker/v1/ast-dump"]
  end
  subgraph Neo4j["Neo4j"]
    M[":Method language=go file=..."]
  end
  Tree --> AstTab
  Tree --> CallTab
  AstTab --> AstAPI
  CallTab --> CallAPI
  AstAPI --> Archive
  AstAPI --> Dump
  CallAPI --> M
```

---

## 4. Phase 1 详细设计

### 4.1 路径与语言约定

| 概念 | 约定 |
| --- | --- |
| `entryName` | 归档内相对路径，正斜杠，无前导 `/`；例 `go_vuln/vulnerabilities/03_path_traversal/repository.go` |
| Neo4j `file` | Worker 写入的 `function.file`，须与 `entryName` **字节级相等**（实现侧做一次 normalize：去前导 `./`、统一 `/`） |
| `language` | 字面量 `go`（小写），与 `GoDeepCallGraphPersistenceService` 一致 |
| Go 源文件判定 | 扩展名 `.go`（大小写不敏感）；不含 `.tmpl`（tmpl 只做代码查看，不做 AST/调用图） |

**路径归一函数（前后端同语义）**：

```text
normalizeEntryPath(p):
  replace \ → /
  strip leading "./"
  strip leading "/"
  return p
```

若历史数据存在前缀漂移（极少），后端查询先 exact，再可选 fallback `endsWith("/"+basename)` 且 `language=go`（仅当 exact 空结果且 basename 唯一命中时启用；打 warn 日志）。

### 4.2 调用关系图

#### 4.2.1 后端 API

新增（建议挂在现有 `Neo4jController`，与 `execute-query` 同模块）：

```http
GET /api/neo4j/call-graph/by-file?projectId={id}&entryName={path}&language={go|java}
```

| 参数 | 必填 | 说明 |
| --- | --- | --- |
| `projectId` | 是 | 项目隔离 |
| `entryName` | 是 | 归档相对路径；服务端 `normalizeEntryPath` |
| `language` | 否 | 默认按扩展名推断：`.go`→`go`，`.java`/`.class`→`java` |

**Go 查询（参数化，禁止字符串拼接用户输入进 Cypher）**：

```cypher
MATCH (m:Method)-[r:CALLS]-(other:Method)
WHERE m.projectId = $projectId
  AND other.projectId = $projectId
  AND m.language = 'go'
  AND m.file = $file
  AND coalesce(m.pendingGraphBuildNew, false) = false
  AND coalesce(other.pendingGraphBuildNew, false) = false
  AND coalesce(r.pendingGraphBuildNew, false) = false
RETURN m, r, other
LIMIT 500
```

三重 pending 过滤与库内既有读查询范式一致（`MethodRepository.findCallRelationsByClassName` / `countReachableLibraryCalls` / `Neo4jController.count-methods` 均如此）：图写入为 pending→promote 两阶段，promote 失败或回滚是尽力而为，不加过滤会查出未晋升脏节点。

**Java 查询（Phase 2 再实现；本期 Java 保持前端旧 `execute-query` 路径，见 §3 决策）**。迁移动前提：backend 需复刻 `entryNameToJvmClassName` 归一语义（`BOOT-INF/classes/` 剥离、扩展名剥离、`/`→`.`），否则 Spring Boot fat-jar 项目整体查空：

```cypher
MATCH (m:Method)-[r:CALLS]-(other:Method)
WHERE m.projectId = $projectId
  AND coalesce(m.language, 'java') = 'java'
  AND m.className = $className
RETURN m, r, other
LIMIT 500
```

**响应**：与现有 `POST /api/neo4j/execute-query` 成功体同构，保证 `Neo4jRelationGraphView` / `extractCallRelationshipLines` 零改：

```json
{
  "status": "ok",
  "results": [ /* 与 execute-query 相同的记录结构 */ ],
  "message": null,
  "meta": {
    "language": "go",
    "file": "internal/service/user.go",
    "queryMode": "by-file"
  }
}
```

空结果时仍 `status=ok` + `results=[]`；由前端空态文案区分「未扫描」「降级完成」「排除文件」与「该文件无边」（见 §4.2.3）。

实现注意：现有 `Neo4jService.executeQuery(String)` 不接收查询参数，参数化执行需新增带 params 的重载（或 Driver 直调）；节点/关系序列化必须复用 `Neo4jServiceImpl` 的形态（`{id,labels,properties}` / `{id,type,startNodeId,endNodeId,properties}`），这是 `Neo4jRelationGraphView` / `extractCallRelationshipLines` 零改的前提。

#### 4.2.2 前端

文件：`frontend/src/pages/CodeAuditPage.tsx`

1. 增加 `isGoSourceFile(path)` → `*.go`。
2. `executeFileSelect` 分支：

| 类型 | 拉取 |
| --- | --- |
| `.class` | 保持现状（AST/ANTLR/CPG/Neo4j/bytecode） |
| `.java` | 保持现状 |
| `.go` | `fetchFileContent` + `fetchAstContent` + `fetchMethodCallGraphNeo4j`；清空 CPG/ANTLR/bytecode 态 |
| 其它文本 | 仅内容；清空分析态 |

3. `fetchMethodCallGraphNeo4j`：
   - `.go` → `GET /api/neo4j/call-graph/by-file?...`
   - `.class` / `.java` → 保持旧 `execute-query` 路径不变（Java 迁移及 BOOT-INF 归一前提见 Phase 2）
4. Tab 4 文案：
   - Go：`选中 .go 后按文件路径查询；需已完成 GO_DEEP 扫描（Worker 正常执行，非降级）。`
   - 空态（通用）：`暂无调用数据。请先对该 Go 项目执行全量/自动化审计（GO_DEEP），或确认该文件内方法已写入 Neo4j；若本次分析经降级通道完成，则不会写入调用图。`
   - 空态（排除文件，命中 `_test.go` / `vendor/` / `testdata/` / 生成代码）：`测试、第三方（vendor/testdata）与生成代码默认不参与调用图构建。`——不提示「请先扫描」，避免对已扫描项目造成误导

#### 4.2.3 前置与空态矩阵

| 条件 | UI |
| --- | --- |
| 无 `projectId` | 现有 Alert |
| 有 projectId，results 空，项目引擎非 GO_DEEP / 未扫描 | 提示先扫描 |
| 引擎为 GO_DEEP，但任务经 `submitCompat` 降级完成（降级路径不落图，任务仍显示成功） | 提示「本次分析经降级通道完成，未写入调用图；请恢复 go-analysis-worker 后重扫」 |
| 选中的是 `_test.go` / `vendor/` / `testdata/` / 生成代码（Worker 默认排除，树上仍可见） | 提示该类文件默认不入图（不提示「先扫描」） |
| 有数据 | 图 + caller→callee 列表 |

**引擎感知（Phase 1 轻量版）**：不新增探测 API。前端复用页面已拉取的项目引擎配置（`ProjectConfigEngineResponse`）区分「项目引擎不是 GO_DEEP」；「本次任务是否降级」若任务详情无现成字段，则在通用文案中列出该可能性（降级事实已存在于 finding 的 `degradationReason=GO_DEEP_WORKER_FALLBACK`，但按文件粒度取用需 API，留 Phase 2）。

### 4.3 AST Tab

#### 4.3.1 Worker 新端点

在 `contracts/worker-v1/api.md` 登记：

```http
POST /worker/v1/ast-dump
Header: X-Worker-Token: ...
Content-Type: application/json
```

请求体：

```json
{
  "entryName": "internal/service/user.go",
  "sourceText": "package service\n\nfunc Foo() {}\n",
  "mode": "fprint"
}
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `entryName` | 是 | 仅用于 dump 标题/错误定位；**不读磁盘**（避免 Worker 与 uploads 盘耦合） |
| `sourceText` | 是 | UTF-8 源码；后端从归档读出后内联 |
| `mode` | 否 | 默认 `fprint`（`go/ast` + `ast.Fprint`） |

约束：

- `sourceText` 上限 **512 KiB**（ast-dump 场景足够；`ast.Fprint` 输出通常为源码的数十倍，输入上限越高越容易把响应与浏览器渲染打爆）；超限 `VALIDATION_FAILED`。
- **输出截断**：`astText` 超过 **1 MiB** 截断并追加 `// ... truncated`，响应带 `truncated: true`——输入上限不约束输出规模，必须单独限。
- 仅解析单文件，**不跑** `go/types`、不拉依赖、不入队 analysis-runs（与全量扫描隔离，避免占并发槽）。
- 失败体遵守 worker-v1 统一错误契约（仅请求体层面问题：超限 / 缺字段 / 坏 JSON 走 400；源码语法错误不属于此类，见下）。

成功响应：

```json
{
  "entryName": "internal/service/user.go",
  "language": "go",
  "astText": "// go/ast dump\n...",
  "parser": "go/parser",
  "mode": "fprint",
  "parseError": false,
  "truncated": false
}
```

实现要点（`go-analysis-worker`）：

- `parser.ParseFile(fset, entryName, sourceText, parser.ParseComments)`
- 成功：`ast.Fprint` 到 buffer
- 语法错误：**定稿 HTTP 200**，响应带结构化字段 `parseError: true`，`astText` 为 `// parse error: <err>`（与现 Java AST「返回可读文本」体验一致；结构化字段避免前端靠解析注释前缀猜状态）。

**并发**：独立轻量 handler，**不占用** `analysis-runs` 的 `slots`；可用独立小信号量（默认 4）防滥用。

#### 4.3.2 后端扩展 `jar-file-ast`

文件：`FileUploadController.getJarFileAST`（scan-orch；若 API 网关只暴露 backend，确认代理/复制点）。

伪代码：

```text
if entry endsWith .go:
  bytes = read archive entry   // 复用 jar-file-content 的 ArchiveResolver 多格式读取；
                               // 勿照抄本方法现有裸 JarFile 直读（仅 jar/zip，RAR 等格式会「内容可看、AST 报错」）
  text = UTF-8 decode
  resp = GoDeepWorkerClient.astDump(entryName, text)  // 新方法
  return resp.astText（parseError / truncated 以注释头形式带入 content）
else if .class / .java:
  existing
else:
  "// 仅支持 .class / .java / .go ..."
```

`GoDeepWorkerClient` 新增同步 HTTP 调用；**必须用独立 RestTemplate 或独立超时配置（connect 3s / read 10s）**——现有 `restTemplate()` 为懒加载单例，复用 `readTimeoutMillis`（默认 60s），Worker 假死时树选中会挂一分钟，与降级体验矛盾。Worker 不可达时返回可读错误文本（不抛 500 给前端树选中体验），与现 AST 失败风格对齐。

配置复用：`analysis.go-deep.worker.endpoint` / token。

#### 4.3.3 前端

- `.go` 选中时调用现有 `fetchAstContent`（URL 不变）。
- AST 空态文案：`.go` →「请从左侧选择一个 .go / .java / .class 文件」。
- ANTLR Tab：`.go` 时不请求；空态「Go 文件请使用 AST 页签（go/ast）」；或直接对 Go 项目隐藏 ANTLR Tab（产品二选一，**默认隐藏对 Go 选中时的 ANTLR 内容区提示即可，Tab 栏可保留避免布局跳动**）。

### 4.4 CPG / ANTLR / Flow Graph

| 能力 | Phase 1 |
| --- | --- |
| CPG `parse/project-file` | 不改；Go 不调用 |
| Flow Graph 按钮 | Go 选中时禁用或隐藏 |
| ANTLR API | 不改 |
| 文案 | CPG：「Go 暂不支持 CPG，请查看调用关系图」 |
| 代码查看右键「跳转到定义」 | `.go` 选中时隐藏该菜单项（`javaSymbolNavigate` + `entryNameToJvmClassName` 为 Java 启发式，对 Go 是假成功）；完整符号跳转见 Phase 2 |

---

## 5. 契约与模块改动清单

### 5.1 必改

| 层级 | 文件 / 契约 | 动作 |
| --- | --- | --- |
| 契约 | `contracts/worker-v1/api.md` | 登记 `POST /worker/v1/ast-dump` |
| 契约 | `contracts/worker-v1/schema/`（可选） | `ast-dump-request/response.schema.json` + fixtures |
| Worker | `go-analysis-worker/internal/server/server.go` | 路由 + handler |
| Worker | 新建 `internal/astdump/` 或 `analyzer` 子包 | ParseFile + Fprint |
| Worker | `error_contract_test.go` 旁路单测 | dump 成功/语法错/超限 |
| scan-orch | `GoDeepWorkerClient`（或等价 client） | `astDump`（独立超时 client，见 §4.3.2） |
| scan-orch | `FileUploadController` | `.go` 分支（ArchiveResolver 读条目） |
| backend | `Neo4jController` | `GET .../call-graph/by-file`（含三重 pending 过滤） |
| backend | `Neo4jService` / `Neo4jServiceImpl` | 带 params 重载 + 复用节点/关系序列化形态 |
| backend | `Neo4jConstraintInitializer` | `:Method(projectId, file)` 复合索引（`IF NOT EXISTS` + 旧语法回退，写法同现有 `method_project_id`） |
| frontend | `CodeAuditPage.tsx` | 门控、fetch、文案、`.go` 隐藏「跳转到定义」 |

### 5.2 很可能要改

| 位置 | 原因 |
| --- | --- |
| `GoDeepWorkerProperties` | ast-dump 独立超时配置项（connect/read 分离） |
| Architecture / 边界测试 | 新 Controller 方法归属（backend 只读 Neo4j vs scan-orch 归属断言） |
| `docs/api/rest-api-overview.md` | 文档登记新 REST（`/neo4j/call-graph/by-file`、`ast-dump`） |

### 5.3 开工前拍板（阻塞项，实施顺序第 0 步）

| 项 | 拍板方法 | 不拍板的风险 |
| --- | --- | --- |
| `file` 与树 `entryName` 是否 100% 一致 | 抽 1 个已扫 Go 项目对拍：`MATCH (m:Method) WHERE m.language='go' RETURN m.file LIMIT 20` 与树路径逐条对比；同时核对 `_test.go` / `vendor/` 条目的排除面。**✅ 已对拍（2026-09-11，projectId=52 / go_vuln）**：Neo4j `m.file` 与 zip `entryName` 均为干净相对路径，字节级同构成立；zip 内 15 个 `_test.go` 全部未入图（排除面实证） | 调用图恒空，by-file 全链路返工 |
| Phase 1 支持的部署拓扑 | 现状：前端 `/api` 全代理 8082（backend 内嵌 scan-orch，单体可用）；scan-orch 独立部署（8090）时 `/api/files/*` 无着落。本期显式只承诺单体，并把拆分模式的路由归属（backend 转发 or 前端分路径）登记进 M0 台账。**已登记（实施时）**：`docker-compose.scan-orch.yml` 头注释「拆分联动登记」段落 | 单体下验收通过、拆分部署后 AST 静默失效 |
| 前端是否对 Go 隐藏 ANTLR/CPG Tab | 产品确认；设计默认「保留 Tab + 空态文案」（非阻塞，有默认值） | — |

### 5.4 仅相关（本期不动）

- `CPGParserEngine` / `DefaultCodeParser` / `CPGBuilder`
- `MethodCallGraphGenerator`（bytecode DOT；且前端 Tab 4 已不渲染该 state）
- `ArtifactContentImporter` / 补码内容库
- 缺陷审计页跳转（已有 Go `file` 定位）

---

## 6. 建议实现顺序

```text
0. 拍板：§5.3 前两项（路径对拍 + 部署拓扑登记 M0 台账）
1. 契约：ast-dump schema + api.md
2. Worker：ast-dump 实现 + 单测（可独立红绿）
3. 后端：Neo4j by-file API（三重 pending 过滤 + 复合索引）+ 单测（可用嵌入/ mock Neo4j 或契约级）
4. 后端：jar-file-ast .go 分支 + Worker client（独立超时）
5. 前端：门控 + fetch 切换 + 文案 + 隐藏 Go 跳转定义
6. 手工联调：go_vuln 类样例包（先 GO_DEEP 扫描，再点 repository.go）
7. 回归：Java .class/.java 四 Tab 抽样 + 单体部署全链路验收
```

预估（一人熟悉代码库，含拍板与单体部署回归）：

| 项 | 人天 |
| --- | --- |
| 拍板：路径对拍 + 拓扑登记 | 0.5 |
| Neo4j by-file（pending 过滤/索引）+ 前端 | 0.5–1 |
| Worker ast-dump + jar-file-ast（独立超时）+ 前端 | 1–1.5 |
| 契约/测试/联调/文案/单体回归 | 0.5–1 |
| **Phase 1 合计** | **约 2.5–4 人天** |

---

## 7. 测试计划

### 7.1 自动化

| 用例 | 层级 | 断言 |
| --- | --- | --- |
| `ast-dump` 合法 Go | Worker | 200，`astText` 含 `FuncDecl`/`Ident` 等结构痕迹 |
| `ast-dump` 语法错误 | Worker | 200 + `parseError: true` + `astText` 前缀 `// parse error:` |
| `ast-dump` 超限（>512 KiB） | Worker | `VALIDATION_FAILED` |
| `ast-dump` 超大输出 | Worker | `truncated: true`，`astText` 尾部含截断标记且不超截断上限 |
| `ast-dump` 无 token | Worker | `UNAUTHORIZED` |
| by-file Go | backend | 参数绑定；Cypher 不含未转义拼接；三重 pending 过滤生效（嵌入 Neo4j 造 pending 节点验证被排除） |
| `jar-file-ast` `.go` | scan-orch | mock Worker 返回文本透传 |
| 前端纯函数（若抽出） | 可选 | `isGoSourceFile` / `normalizeEntryPath` |

### 7.2 手工验收清单

> 以下于 2026-09-11 在本地全栈（backend:8082 新代码 + go-analysis-worker:18085 新二进制 + Neo4j + projectId=52 go_vuln 已扫项目）实测；标注「构建级」的项以 tsc/vite build + 单测为准，浏览器点验留待日常使用。

- [x] Go 项目 GO_DEEP 扫描成功后，点 `*.go` → 代码查看有正文（既有能力未改动；归档读取经 jar-file-ast 同路径验证）
- [x] 同文件 → AST Tab 有 `go/ast` dump（实测：1775B 源码 → 58KB `ast.Fprint`，含 FuncDecl；经 worker 18085）
- [x] 同文件 → 调用关系图有节点或明确「无边」空态（实测 by-file 返回 26 边 + meta；`_test.go` 空结果不误报）
- [x] ANTLR / CPG 对 Go 不转圈报错，文案正确（构建级；supportedTabs antlr/cpg=false + 空态分支；CPG 自 v1.4 起降级渲染调用子图）
- [x] 同一项目切回 `.java`/`.class`，原四 Tab 行为不变（实测 by-file java 分支 226 边与旧前端 Cypher 结果零回归；AST/ANTLR 走原链路单测绿）
- [x] Worker 停掉时，AST Tab 展示可读失败，不拖垮整页（实测停 worker → 200 +「// Go AST 暂不可用…」，恢复后正常；独立超时 3s/10s）
- [x] 未扫描的新 Go 项目：调用图空态可理解（实测 hasGoGraph=false 分支文案）
- [x] 停 Worker 触发 GO_DEEP 降级完成扫描后：调用图空态说明「降级未写图」（降级不落图为代码级事实；v1.4 起空态按 hasGoGraph 精确区分）
- [x] 选中 `_test.go` / `vendor/` 下 `.go`：空态说明该类文件默认不入图（实测 zip 内 15 个 `_test.go` 全未入图 + 前端排除文案）
- [x] `.go` 选中时代码查看右键无「跳转到定义」项（构建级：Dropdown disabled 门控）
- [x] 单体部署（backend:8082 内嵌 scan-orch）全链路可用（实测登录→capabilities→by-file→jar-file-ast .go）；scan-orch 独立部署模式结论已登记 M0 台账（本期不验收）

---

## 8. 风险与缓解

| 风险 | 影响 | 缓解 |
| --- | --- | --- |
| `file` 与 `entryName` 不一致 | 调用图恒空 | 实施第 0 步路径对拍；normalize + 唯一 basename fallback；日志打两侧值 |
| 未扫描 / 任务降级完成 / 选中被排除文件 | 「扫描成功却无图」被当成功能坏了 | §4.2.3 空态矩阵三态区分；降级可能性写入通用文案 |
| 查出 pending 未晋升节点 | 图脏数据、幽灵节点 | 查询带三重 `pendingGraphBuildNew` 过滤（与库内范式一致） |
| Worker 未启动 | AST 不可用；树选中长时间挂起 | 降级文本 + astDump 独立超时（3s/10s）；调用图不依赖 Worker（只读 Neo4j） |
| `astText` 输出膨胀（可达源码数十倍） | 响应/浏览器渲染卡死 | 512 KiB 输入上限 + 1 MiB 输出截断 |
| scan-orch 拆分部署后 `/api/files/*` 无路由 | 单体验收通过、拆分模式静默失效 | 本期显式只承诺单体；路由归属登记 M0 台账 |
| 前端继续拼 Cypher（Java 旧路径） | 注入/双轨延续 | Go 路径 Phase 1 强制走 by-file API；Java 收敛列 Phase 2 |
| 误做「伪 CPG」 | 产品认知债 | Phase 1 明确空态，不做降级冒充 |

---

## 9. 下一步代办（Phase 2 / Phase 3）

> 排期原则：先立 **多语言交互能力 SPI**（语言 Agent 独立实现、Server 统一门面），再在同一契约上叠加体验项；避免每个语言在 `CodeAuditPage` 继续堆 `isXxxSourceFile` 硬编码。

### 9.0 代办总览（勾选台账）

#### A. 多语言交互能力 SPI（优先，架构债 / 扩展面）

- [x] **A1 定稿边界（短设计 0.5～1 人天）**  
  明确：语言分析能力在 **Language Analysis Worker**（勿与 security-agent 混名）内独立开发；Server 负责鉴权、制品装配、语言/引擎路由、统一对外 REST；**禁止**前端直连 Worker、Worker 直连 Neo4j/MySQL、Worker 自扫盘。  
  对齐：《扫描引擎与 Server 分离落地方案》「worker 无状态、不碰库」。证据：`docs/language-analysis-inspect-spi-design.md`
- [x] **A2 契约：交互能力面（inspect / sync 族）**  
  在 `contracts/worker-v1` 登记：`GET /worker/v1/capabilities`、`ast.dump` 升格为能力位；schema/fixture 已合入。
- [x] **A3 Server 路由适配层**  
  `LanguageInspectService` + `GET /api/code-audit/inspect/capabilities`；Worker 不可达时 `ast=false` 且不 500；Go 仍暴露 `callgraph.file.read`。
- [x] **A4 前端改「能力位驱动」**  
  进入页拉 inspect capabilities；`executeFileSelect` / 跳转定义附属面板按 `supportedTabs` 拉取；`isGoSourceFile` 保留为兜底与文案分支。
- [x] **A5 Go 作为首个实现样板**  
  go-analysis-worker `capabilities` 含 `ast.dump`；对拍 `capabilities-go.json`。
- [ ] **A6 后续语言接入模板**  
  Java worker 对称迁出交互 AST（可选）；PHP/JS 等按同一 SPI 补 Agent，Server/前端零语言分支增量。

**Server「转发」语义（定稿，实施勿偏离）**：

| Server 必须做 | Server 不做 |
| --- | --- |
| 鉴权 / projectId / 配额 / 审计日志 | 解析 Go/Java/PHP AST 语义 |
| 制品定位与读字节（uploads 权威） | 把 Neo4j 连接交给各语言 Agent |
| `language/engine → Agent` 路由 | 暴露 Worker 端口给浏览器 |
| 统一 `/api/...` 门面 | 为每个语言复制一套前端 API |

#### B. Phase 2 — 体验增强（约 1～2 周；建议在 A1～A4 骨架后并行）

- [x] **B1 CPG Tab 降级** — 复用 by-file 调用子图，标题改为「调用子图（非 CPG）」；能力位建议 `callgraph.file.read`（读 Neo4j，仍在 Server）。**已落地（v1.4）**：CPG Tab 对 Go 渲染 `Neo4jRelationGraphView`（复用 by-file results）+ 标题「调用子图（非 CPG）」+ 说明文案
- [ ] **B2 单文件即时调用图** — 落在语言 Agent（`callgraph.file.sync`）；无全量扫描也能看局部边；需评估与全量图一致性；Server 只转发
- [x] **B3 符号跳转** — 扩展语言 Agent 的符号解析或明确禁用；替换 `javaSymbolNavigate` 对 Go 的误用。**已落地（v1.5，覆盖代码审计页与缺陷审计页）**：Worker 新能力 `symbol.at`（`POST /worker/v1/symbol-at`，语法级偏移→标识符：func-decl / type-decl / selector-sel / qualifier / ident）；Server 门面 `GET /api/files/go-definition`（读归档→转发→Neo4j `findGoMethodCandidatesByName` 消歧：同文件→同目录→限定名匹配包名→全局唯一，歧义返回候选）；前端两页接线——代码审计页（`supportedTabs.goToDefinition` 能力位门控、`openGoEntryAtLine` 跨文件打开+行高亮）与缺陷审计页（`DefectAuditContent` 右键菜单 Go 分支 + 父组件 `currentSourceClass` 传递，修复此前 Java 启发式把调用行误当定义高亮的假成功）；UTF-16→UTF-8 字节偏移换算。浏览器实测（2026-09-11，/defect-audit projectId=52）：`handler.go` 右键 `svc.LoadPage(name)` → 面板切至 `service.go` 并高亮 L25 定义行。类型引用与外部依赖不在 Method 图内，返回可读 not-found；`callgraph.file.sync` 级别的类型解析留后续
- [x] **B4 引擎感知空态（精确版）** — 读最近一次 GO_DEEP run 的降级/落图结果，文案精确到 run（Phase 1 仅通用文案）。**已落地（v1.4，图级而非 run 级）**：by-file 空结果时 meta 附 `hasGoGraph`（项目是否存在非 pending 的 go Method），前端区分「未落图（未扫描/降级完成，不落图为代码级事实）」与「该文件无边」；run 级精确（读 analysis_runs 降级标注）仍可后续增强
- [x] **B5 Java 一并迁移 by-file API** — backend 复刻 `entryName→className` 归一（BOOT-INF 剥离等），收敛前端裸拼 Cypher 双轨；查询仍留 Server（图数据权威）。**已落地（v1.4）**：`Neo4jController.entryNameToJvmClassName` + `coalesce(m.language,'java')` + className 精确匹配 + 三重 pending 过滤；前端删除 Cypher 拼接与 `escapeCypherStringLiteral`；实测 226 边与旧语义零回归
- [x] **B6 Phase 1 收尾** — §7.2 手工验收；文档状态改「已验收」。**已完成（2026-09-11）**：§7.2 全项实测勾选（含单体 8082 全链路、worker 停用降级、排除文件空态、路径对拍、复合索引 ONLINE）；可选增强（`engine !== GO_DEEP` 细化、生成代码排除提示对齐 `generatedFileContent`）未做

#### C. Phase 3 — 全量 CPG parity（可选，XL，默认不排期）

- [ ] **C1** 仅当产品强制要求与 Java CPG/污点链 UI 完全一致时启动：各语言 Agent 内建 CPG 或引入外部工具；扩展 `CPGController` 与 Neo4j CPG 节点模型。平台主审计路径已由 Worker 污点 + FindingEvidence 覆盖。

### 9.1 建议实施顺序

```text
B6（验收收尾，可随时） 
  → A1 边界短文 
  → A2 契约 + A3 Server 路由骨架 + A5 Go 挂载（ast-dump 升格）
  → A4 前端能力位
  → B1 / B4 / B5（体验与双轨收敛）
  → B2 / B3（需 Agent 新能力）
  → A6 下一语言模板
  → C1 仅产品强需求
```

### 9.2 与 Phase 1 的关系

Phase 1 的 `ast-dump` + `call-graph/by-file` 是 SPI 的 **Go 样板实现**，不推倒重来：下一步是把「Go 特例」升格为「可发现能力 + Server 路由」，并为 PHP/JS/Java 交互分析预留同一插槽。

---

## 10. 验收定义（Phase 1 Done）

1. 文档本节 §7.2 清单全部勾选（含单体部署验收项）。
2. `contracts/worker-v1` 已登记 `ast-dump`，Worker 对拍测试绿。
3. Java 抽样回归通过；Go 样例（含 path traversal 类目录树）点开 `.go` 可见 AST + 调用图（在已扫描且未降级前提下）。
4. Go 路径无新增「前端裸拼 Cypher」；by-file 查询带三重 pending 过滤。
5. scan-orch 独立部署模式的支持结论已登记 M0 拆分台账（本期显式只承诺单体）。

---

## 附录 A. 与可行性分析的对应

| 可行性结论 | 本设计落点 |
| --- | --- |
| 调用图 S–M，数据已在 | §4.2 by-file API（仅 Worker 正常通道落图；降级/排除文件空态见 §4.2.3） |
| AST M，需 Worker 导出 | §4.3 ast-dump |
| ANTLR 不建议对齐 | §4.4 空态 |
| CPG XL 不划算 | §2.2 / §9 Phase 3 |
| 忌用 `entryNameToJvmClassName` | §3 / §4.2 明确否决 |

## 附录 B. 关键代码锚点（实施时检索）

| 主题 | 路径 |
| --- | --- |
| 前端门控与 Neo4j fetch | `frontend/src/pages/CodeAuditPage.tsx`（`executeFileSelect`、`fetchMethodCallGraphNeo4j`、`entryNameToJvmClassName`） |
| AST API | `backend-scan-orch/.../controller/FileUploadController.java`（`getJarFileAST`） |
| Neo4j 通用查询 | `backend/.../controller/Neo4jController.java`（`execute-query`） |
| Go 图落库 | `backend-scan-orch/.../analysis/GoDeepCallGraphPersistenceService.java` |
| Worker 路由 | `go-analysis-worker/internal/server/server.go` |
| Worker 图节点 file | `go-analysis-worker/internal/analyzer/analyzer.go`（`graphNodes`） |
| Method 属性 | `backend-scan-orch/.../neo4j/entity/Method.java` |
| pending 过滤范式（三重） | `backend-scan-orch/.../neo4j/repository/MethodRepository.java`（`findCallRelationsByClassName` 等） |
| 图写入两阶段 promote/rollback | 同上 + `MethodCallGraphService.cleanupProjectGraphBuild` / `rollbackProjectGraphBuild` |
| GO_DEEP 降级不落图 | `backend-scan-orch/.../analysis/GoDeepStaticAnalysisEngine.java`（`submitRemote` catch → `submitCompat`） |
| Worker client 共享 60s 超时 | `backend-scan-orch/.../analysis/worker/GoDeepWorkerClient.java`（`restTemplate()` 懒加载单例） |
| Neo4j 索引挂载点 | `backend/.../config/Neo4jConstraintInitializer.java`（`method_project_id` 同款写法） |
| Worker 文件排除面 | `go-analysis-worker/internal/analyzer/analyzer.go`（`ignoredDirectory` / `_test.go` / `generatedFileContent`） |
