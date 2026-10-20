# PHP 引擎 Neo4j 图数据库能力专项迭代计划（三期 M-G 系列）

> **历史说明（2026-10）**：Dify 已从运行时/安装/打包链拆除，本文档为当时设计留存，DIFY/DSL/Dataset/Console 相关内容不代表当前实现。

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP 引擎 Neo4j 图能力专项迭代（三期 M-G 系列） |
| 上位文档 | `php-sast-phase3-execution-plan.md`（三期总纲）；分层铁律见 `php-sast-sota-neo4j-design.md`：**Neo4j = 方法级调用图索引 + 多跳候选收窄 + UI/AI 取码锚点**（值流证明永远在 Worker，图不承载 taint 语义） |
| 编写日期 | 2026-09-13 |
| 修订日期 | 2026-09-16（M-R2a CALLS 边增强规格交叉引用） |
| 台账 | TODO-037 ～ TODO-041（M-G1 ～ M-G5）；037～041 `[x]` |
| 目标 | 把 PHP 图从「调用关系存档」升级为「可查询、可分析、可演进的语义图谱」：语义分层模型、可达性/路径查询服务、多跳候选收窄接入、图增量维护与演变审计、前端图体验 |

## 2. 现状锚点（2026-09-14 回写：M-G1～M-G5 已实现）

> 立项时快照已过时。下表为 M-G1～M-G5 代码交付后的实面。PHP 采用「图候选 + Worker 验证」方案，
> 因而不强行接入面向 Java/Go 的 `SastRuleNeo4jEngine`；生产级 Neo4j 等价性、性能和真实项目抽查仍需环境化验收。

| 能力 | 现状 | 锚点 | 缺口 |
|---|---|---|---|
| 节点/边模型 | `:Method` + `CALLS`（含 **polymorphic** + **primary/targetsCount/aggregated**）+ **`:PhpFile`/`:PhpClass`/`:PhpRoute`** 与六关系边 | `PhpCallGraphPersistenceService` + `PhpCallGraphEdgeBuilder` + `PhpSemanticGraphPersistenceService`；TODO-037 ✅；**TODO-043 ✅** | 见 `php-sast-mr2a-calls-edge-enhancement.md` |
| 查询端点 | by-file + **`/php/entry-chains` `/php/paths` `/php/neighborhood`** + semantic-neighborhood + graph-diff + graph-stats | `PhpGraphQueryService` + `PhpGraphSnapshotService` + `Neo4jController`；TODO-038/040 ✅ | 真实 Neo4j 性能基线仍需环境化验收 |
| 多跳候选收窄 | `PhpGraphCandidateService` 按启用 PHP 规则提取 sink 方法候选，Worker 以候选白名单验证并回传 `entryReach` | `PhpStaticAnalysisEngine` + `PhpAnalysisWorkerClient` + Worker `TaintEngine`；TODO-039 ✅ | 不进入 `SastRuleNeo4jEngine`，保持图只收窄、不判定 |
| 图维护 | 全量 graphBuild 隔离；增量按 affectedFiles 删除/重写 Method/CALLS 与语义子图；每代保存完整 snapshot | `PhpCallGraphPersistenceService` + `MethodCallGraphService` + `PhpGraphSnapshotService`；TODO-040 ✅ | 真实 Neo4j 等价性/性能基线待环境化验收 |
| 图分析 | 可达性在 worker 内存；**读侧可查** entry-chains（含 OPTIONAL PhpRoute）；graph-stats 提供 label/关系规模与 fan-in/fan-out 热点 | `TaintEngine` + M-G2 API | 真实 Laravel 入口链与 10 万行性能基线仍待环境化验收 |
| 前端 | RelationGraphQuery PHP 工作区消费入口链、路径、邻域、语义节点、graph-diff 和 graph-stats；ReactFlow 渲染 polymorphic 虚线；finding 展开面板展示 entryReach 节点链 | `RelationGraphQuery.tsx` + `Neo4jRelationGraphView.tsx` + `neo4jRelationGraphUtils.ts`；TODO-041 ✅ | 真实 Laravel 截图锁定仍可补强 |

## 3. 里程碑总览

```text
M-G1 语义分层图模型        （TODO-037）✅
M-G2 图查询服务与 API      （TODO-038）✅ 三查询+多态过滤；§5.1.5 图分析统计为残余
M-G3 多跳候选收窄接入      （TODO-039）✅
M-G4 图增量维护与演变审计  （TODO-040）✅
M-G5 前端图体验            （TODO-041）✅
M-R2a CALLS 边增强          （TODO-043）✅ 规格+代码 → php-sast-mr2a-calls-edge-enhancement.md
```

依赖：M-G1 → M-G2 → M-G5；M-G3 依赖 M-G2（查询原语已就绪）；M-G4 独立可先行。
## 4. M-G1：语义分层图模型（TODO-037）

### 4.1 范围

在既有 `:Method`/`CALLS` 之上补齐语义层（写入均为批量 MERGE、graphBuildId 隔离同现有纪律）：

1. **`:File` 节点**：`{path, language:'php', projectId, graphBuildId}`；`(:File)-[:CONTAINS]->(:Method)`——by-file 查询从全表扫 lineage 变 O(1) 索引定位；文件级污点面聚合（该文件 findings 数）挂属性。
2. **`:Class` 节点**：`{fqcn, name, file, abstract, isInterface, projectId, graphBuildId}`；关系边 `(:Class)-[:EXTENDS]->(:Class)`、`(:Class)-[:IMPLEMENTS]->(:Class)`、`(:Class)-[:USES_TRAIT]->(:Class)`、`(:Method)-[:DECLARED_IN]->(:Class)`——**M-P1 的多态层级（interfacesOf/implementorsOf/childrenOf）从 worker 内存固化进图**，跨 run 可查、UI 可视、AI 可锚。
3. **`:Route` 节点**：`{framework, httpMethod, uri, action, file, line}`；`(:Route)-[:ROUTES_TO]->(:Method)`——五框架路由入口（含 Symfony #[Route]/CI4 $routes）入图，入口可达性有了图上一等公民表达。
4. **多态边元数据补全**：原计划 `primary` + `targets[]`。**实现规格已升级**（2026-09-16）：`primary` / `targetsCount` / 扇出 20 真边 + 溢出聚合边，见 `php-sast-mr2a-calls-edge-enhancement.md`（TODO-043，代码未落地）。

### 4.2 设计要点

- worker facts 已具备全量数据（symbols 含 class/interfaces/traits、routes、calls.alternateCallees）——**纯 Java 侧消费扩展**（PhpCallGraphPersistenceService.buildGraph 产 File/Class/Route 节点行 + CONTAINS/EXTENDS/IMPLEMENTS/USES_TRAIT/DECLARED_IN/ROUTES_TO 边行，走既有 `CallGraphProjectAccumulator` 单写者管道），worker 零改动。
- 节点量级评估：10 万行项目 Class≈1.2k、File≈500、Route≈百级——图膨胀可控（分层铁律不破：全是结构事实，无值流）。

### 4.3 验收

- ✅（2026-09-13 收口）真实 Laravel 项目落图 Cypher 抽查全命中：Contracts 接口 IMPLEMENTS 实现闭包（Paddle/Stripe→PaymentGateway）、Route→Method 入口边（/pay/handle→PayController::pay）、File CONTAINS 计数与 facts 一致（24/24）、DECLARED_IN=24、EXTENDS=3、索引 5 条幂等就绪；既有 by-file 契约测试不回归（15 例全绿）+ 门禁 PASS。
- 实施附注：节点标签定名 PhpFile/PhpClass/PhpRoute（与平台实体 File/Class 潜在冲突规避）；两个实机根因修复（Interface_ 符号输出断链、className 展示字段误用）已回写 worker 与服务层。

## 5. M-G2：图查询服务与 API（TODO-038，依赖 M-G1）

### 5.1 范围

新增 `PhpGraphQueryService` + Neo4jController 暴露（全部 `?projectId=` 隔离 + graphBuildId 最新有效图）：

1. **反向入口可达性**：`GET /api/neo4j/php/entry-chains?method={logicalId}&maxHops=8`——方法到全部入口（Route/控制器公开方法/Command handle/ShouldQueue）的调用链集合（AI 审计「这个 sink 谁能触达」一问即答；亦可反查某入口影响的全部方法面）。
2. **两方法间路径**：`GET /api/neo4j/php/paths?from={logicalId}&to={logicalId}&maxHops=8`——`MATCH p = allShortestPaths((a)-[:CALLS*..8]->(b))` 封装，供 finding 证据链补强与调试。
3. **N 跳邻域**：`GET /api/neo4j/php/neighborhood?method={logicalId}&hops=2&direction=both`——前端关系图页的展开查询原语。
4. **多态感知查询**：邻域/路径查询默认并 polymorphic 边，`?polymorphic=false` 可过滤——多态扇出不再与确定性边混淆。
5. **图分析服务**（同 service 内，供内部调用）：入口可达集（`applyReachability` 的图算版——worker 与 Java 双实现一致性以 fixtures 锁定）、热点方法 Top（fan-in/out）、项目图规模统计（节点/边按 label 计数，系统管理页透出）。

### 5.2 验收

- ✅（2026-09-13 收口）`PhpGraphQueryService` + `Neo4jController` 三端点落地：
  - `GET /api/neo4j/php/entry-chains?projectId=&method=&maxHops=8&polymorphic=true`——反向 CALLS 链 + OPTIONAL `:PhpRoute` 标注；
  - `GET /api/neo4j/php/paths?projectId=&from=&to=&maxHops=8&polymorphic=true`——`allShortestPaths`；
  - `GET /api/neo4j/php/neighborhood?projectId=&method=&hops=2&direction=both|out|in&polymorphic=true`——N 跳邻域。
- 纪律：全部参数化 Cypher（不走 execute-query 透传）；`pendingGraphBuildNew` 三侧过滤（同 by-file）；`maxHops`/`hops` 帽 **1..8**；`polymorphic=false` 仅确定性边。
- 单测：`PhpGraphQueryServiceTest`（参数绑定 / hops 上下限 / direction 子句 / polymorphic 透传 / allShortestPaths）。
- **补充收口（2026-09-14）**：`GET /api/neo4j/php/graph-stats?projectId=&limit=` 已提供节点/边按 label/type 聚合与 fan-in/fan-out 热点；真实 Laravel 入口链实机抽查与 10 万行 <500ms 性能基线仍需环境化验收。

## 6. M-G3：多跳候选收窄接入（TODO-039，依赖 M-G2）✅

### 6.1 范围

一期方案 §1.3.5 挂账的「图候选 + Worker 验证」路径落地（分层铁律：**图只收窄，不判定**）：

1. **图侧候选**：对 worker 产出的 PROVEN finding，sink 方法沿 CALLS 向上 K 跳（默认 4）取「入口可达方法集」候选（复用 M-G2 entry-chains 原语）——finding 证据 envelope 增加 `entryReach` 字段（入口链 Top3 快照），NOT_REACHABLE 判定从 worker 单源变为「worker 值流 + 图入口链」双源交叉（不一致时保守取可达，消除 worker 入口识别盲区如非常规框架入口）。
2. **规则多跳服务**：`SastRuleNeo4jEngine` 的 PHP 语言槽——按 sast_rules 规则的 sink 图定位（php sink 方法名匹配）产出候选 sink 方法集下发给 worker 复核（`candidateSinkMethods` 请求字段已存在）——为 M-Q4 规则市场提供图加速路径（规则匹配先图后码）。
3. **AI 取码锚点增强**：PHP finding 的 Dify 审计帧（CallChainFrame）附带图邻域上下文（caller 链 Top5 方法签名，经 M-G2 邻域查询）——AI 复核可解释性增强，复用既有 audit 链路。

### 6.2 验收

- ✅ `PhpGraphCandidateService` 读取启用 PHP 规则并查询 `:Method` sink 候选，`PhpStaticAnalysisEngine` 将
  `candidateSinkMethods` 发送给 Worker；候选为空或图查询失败时自动回退 Worker 完整扫描。
- ✅ Worker 仅在候选范围内做值流验证，并在 finding 及 `php-call-graph/v1` envelope 中透传 `entryReach`。
- ✅ PHP 保持独立候选服务，不接入 `SastRuleNeo4jEngine` 的 Java/Go 规则执行路径，符合“图只收窄、不判定”分层纪律。
- 残余：真实 Laravel/ThinkPHP 项目的候选命中率、耗时和 AI 帧邻域上下文需在 Neo4j/Worker 联调环境补测。

## 7. M-G4：图增量维护与演变审计（TODO-040，可先行）✅

### 7.1 范围

1. **受影响子图替换**：增量 run（changedFiles 非空）不再「跳过重写」（TODO-030 的保守策略）而是**精准子图更新**——按受影响闭包文件删除并重写其 `:Method`/`:File` 子图 + 受影响 CALLS 边（both ends 之一在受影响集），Class/Route 语义层同批维护；graphBuildId 语义从「全量代际」演进为「世代 + 子图事务」。
2. **图 diff 审计**：`GET /api/neo4j/php/graph-diff?projectId=&fromBuild=&toBuild=`——两代图间新增/消失/变更的节点与边（方法增删、调用关系变化、多态扇出变化），作为「代码改动 → 调用结构演变」的审计视图（漏洞回归分析：修复后某边消失即断链证明）。
3. **约束与索引治理**：`:Method(logicalId, projectId)` 唯一约束、`:File(path)`/`:Class(fqcn)`/`:Route(uri)` 索引（幂等 `CREATE INDEX IF NOT EXISTS`，沿 `Neo4jConstraintInitializer` 先例）；大项目图清理策略（超过 N 代 graphBuildId 保留最近 K 代）。

### 7.2 验收

- ✅ 增量 facts 按 `affectedFiles` 删除全部相关 `CALLS` 边后删除方法节点，再写入新 Method/CALLS；
  语义层同步替换 File/Class/Route 子图，空 accumulator 支持删除文件。
- ✅ 每次全量/增量图写入后捕获完整当前图快照，`graph-diff` 返回节点/边新增、删除和修改摘要。
- ✅ 单测覆盖删除顺序、空 accumulator、快照捕获与 diff；真实 Neo4j 的全量/增量等价性和耗时基线仍待 CI/实机补测。

## 8. M-G5：前端图体验（TODO-041，依赖 M-G2）✅

### 8.1 范围

1. **多态边差异化**：callGraph tab 与关系图页中 `polymorphic` 边虚线/标签（「多态 N 实现」聚合悬浮）、主边实线——消除「为什么有两条到不同实现的边」的困惑。
2. **语义层导航**：关系图查询页（RelationGraphQuery.tsx）PHP 增加 Class 视图（接口→实现树、trait 使用图）与 Route 视图（入口→方法链）——基于 M-G1 语义层与 M-G2 查询 API。
3. **入口链可视化**：finding 证据面板的 `entryReach`（M-G3）渲染为可展开链路图（复用 reactflow 既有组件）。
4. **by-file 图增强**：CodeAuditPage callGraph tab 显示方法所属 Class 层级与文件聚合视图。

### 8.2 验收

- ✅ `RelationGraphQuery.tsx` 已接入 entry-chains、paths、neighborhood、semantic-neighborhood 和 graph-diff；
  semantic 查询支持 `Method`/`PhpClass`/`PhpRoute`/`PhpFile`。
- ✅ 结构化路径结果转换为 ReactFlow 节点/边，polymorphic 边使用橙色虚线；普通 Cypher 图查询保持兼容。
- ✅ 前端 `tsc --noEmit` 与 `npm run build` 通过。
- `entryReach` 已在漏洞列表展开面板中按节点/箭头/Route 元数据渲染；真实 Laravel 截图锁定仍属于后续体验增强。

## 9. 排期与风险

| 批次 | 内容 | 人日 |
|---|---|---|
| 第 1 批 | M-G1 → M-G4（并行） | 8 + 9 |
| 第 2 批 | M-G2 | 8 |
| 第 3 批 | M-G3 → M-G5 | 7 + 6 |

合计 ≈38 人日。启动条件：三期存量（Q0/Q2 批次）合入主干；Neo4j 测试容器可用（门禁已有）。

| 风险 | 应对 |
|---|---|
| 语义层写入放大图体积 | 节点量级评估（§4.2）；分层铁律审查——语义层全是结构事实不含值流 |
| 子图替换一致性缺陷（漏删/幽灵边） | 等价性 CI（替换 vs 全量重建 diff 为空）+ 保守回退开关（失败即全量重建） |
| 多跳查询大图性能 | maxHops 帽 + 索引先行（M-G4 索引可前置）+ 查询超时熔断 |
| NOT_REACHABLE 双源口径漂移 | fixtures 双实现一致性锁定；不一致取可达（保守不漏报） |
| execute-query 透传安全 | 新查询端点全部参数化封装，不走透传 |

## 10. 完成定义

1. 真实 Laravel 项目的图含 File/Class/Route 语义层且与 facts 一致；
2. ~~entry-chains/paths/neighborhood 三查询 API 上线且性能达标~~（✅ API 已上线；性能/实机抽查见 §5.2 残余）；
3. PHP findings 携带图入口链证据（entryReach），AI 邻域上下文和实机抽查列为残余；
4. 增量子图替换与 graph-diff 可用（✅ 代码/单测；全量等价性 CI 与性能基线待补）；
5. 前端多态边/Class/Route 查询视图与 finding entryReach 节点链展开交付（✅）；
6. 全程分层铁律不破（图无值流语义）、门禁绿、台账逐项回填。
