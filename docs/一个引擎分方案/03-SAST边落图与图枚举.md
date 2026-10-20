# S3 · SAST 边落图与图枚举（∪ 图基座）

| 字段 | 值 |
|------|----|
| 台账 | TODO-071 |
| Phase | 1（可与 S2 并行） |
| 依赖 | S1（链身份/方法键归一化） |
| 承接 | KD3 前半（SAST 边先落图 → 构造保证）、INV-4 终态的图侧前提 |
| 状态 | Draft |
| 硬约束 | backend-scan-orch 仅 JDK 8 |

## 1. Overview

把各语言引擎的调用图边与 finding 污点链**带来源地**物化进 Neo4j，形成 ∪ 图黑板基座：节点身份对齐 S1 的 canonical method key，边带 `origin/ruleVersion` 溯源；在此之上提供**图枚举服务**——对任一 sink 做有界简单路径枚举（环折叠、链上限、覆盖标注），输出 S1 的 `AuditChain`。本方案只写图与读图，不改任何审计行为；枚举结果的首个消费者是 S5。

## 2. 背景与问题

- 现状 Neo4j 已有各语言调用图（`Neo4jService`、`MethodCallGraphService`、各语言 CallGraphPersistenceService、`*GraphCandidateService` 消费它做候选），但：
  1. 边无来源/规则版本溯源——分不清引擎实测边与启发式桥接边（`InterfaceImplementationBridgeProperties`、`ReflectionCallGraphSettings` 产生的就是启发式边）；
  2. finding 的污点链没有作为一等边物化——链在关系库证据里，图上未必连通；
  3. 没有面向 sink 的路径枚举 API——候选服务只取邻域，不枚举链。

## 3. Goals / Non-Goals

**Goals**
- G1 边溯源模型：Neo4j 边属性 `origin ∈ {SAST_SEEDED}`（本方案只落 SAST 边；LLM_PROPOSED 留 S4）+ `engine` + `ruleVersion` + `heuristic`（桥接/反射启发式标记）。
- G2 身份桥：图节点键与 S1 `file#method(params)` 完全对齐（存量图一次性迁移脚本 + 增量写路径改造）。
- G3 finding 污点链物化：引擎产出的 finding 链边确保入图（与启发式图不一致时以引擎链为准落 `SAST_SEEDED` 边）。
- G4 枚举服务 `UnionGraphChainEnumerator`：simple-path 有界枚举 → `AuditChain`（含 BOUNDED 标注），确定性输出。

**Non-Goals**
- 不改 LLM 审计链路（S5 才切消费）。
- 不做新边入图（S4）。
- 不改 `*GraphCandidateService` 现有行为（候选逻辑演进归 S6 邻域源统一）。

## 4. 设计

### 4.1 图模型变更（Neo4j）

```
(:Method {key, file, method, paramTypes, line})          // key = S1 canonical
(:Method)-[:CALLS {origin, engine, ruleVersion, heuristic, evidenceJson}]->(:Method)
(:EntryPoint {type, ref})-[:EXPOSES]->(:Method)          // HTTP_ROUTE/MQ_LISTENER/CRON/CLI/RPC，来自引擎入口识别
```

- 写路径：各语言 CallGraphPersistenceService 写边时补 `origin=SAST_SEEDED, engine, heuristic`；finding 持久化钩子（`FindingEvidencePersistenceService` 同事务侧）把污点链边 upsert 入图（存在则只补属性，不重复建边）。
- 存量迁移：`scripts/`（或 Java 启动迁移器，对齐既有 `UploadRootStartupMigrator` 模式）一次性回填节点 key 对齐 + 边属性；迁移前后抽样比对枚举结果。

### 4.2 枚举服务（新增 `analysis/chain/graph/`）

```
UnionGraphChainEnumerator.enumerate(sinkKey, bounds):
    bounds: maxDepth(默认 12)、maxChains(默认 200)、maxBranchPerNode(默认 25)、timeBudgetMs
    反向 BFS 收集可达子图 → 枚举 入口/边界节点→sink 的 simple paths（访问集去环）
    输出: List<AuditChain>（S1 模型，origin=SAST_SEEDED）
          coverage = 搜索空间穷尽 ? COMPLETE : BOUNDED(触界类型: depth|chains|branch|time)
    确定性: 同图同 bounds 同输出（边/节点按 key 字典序遍历）
```

- 入口归属：路径起点若命中 `EntryPoint.EXPOSES` 则 entry.type/ref 填充，否则 `INTERNAL`。
- 性能护栏：Neo4j 查询按 sink 邻域分页拉取；枚举在应用侧做（避免 Cypher 递归失控）；超预算立即截断并如实标注 BOUNDED。

### 4.3 与 S1/S5 的接口

- 枚举输出即 `AuditChain`（chainId 由 S1 归一化生成）。
- S5 将以 `enumerate(sink)` 替换 S2 的「注入清单」作为枚举层事实源；本方案交付的**确定性 + 溯源**是该替换的前提。

### 4.4 前端增量（AICodeaudit/frontend，2026-09-24 补充）

图可视化基建已存在（`pages/CPGVisualizationPage.tsx`、`pages/RelationGraphQuery.tsx`、`components/Neo4jRelationGraphView.tsx` + `ReactFlowShell.tsx`），本方案只加**边的溯源表达**，不新建图组件：

1. **边样式按 origin 区分**：`SAST_SEEDED` 实线（现状样式，保持零视觉回归）；为 S4 的 `LLM_PROPOSED` 预留虚线 + 小徽标（本方案仅落样式常量与图例词条，S4 启用）。
2. **heuristic 边标记**：`InterfaceImplementationBridge` / `ReflectionCallGraphSettings` 产生的启发式桥接边加「H」角标（tooltip 说明启发式来源），与实测边可辨——这是「断链风险可视化」的起点，运营能看出哪些连接是猜的。
3. **溯源筛选**：图查询面板（`RelationGraphQuery.tsx`）增加按 `origin / engine / ruleVersion / heuristic` 过滤；`Neo4jBrowser.tsx` 原始查询入口不动。
4. **迁移对比不进前端**：存量迁移的比对报表由后端脚本输出（PR-2 验收材料），前端不承载。

## 5. 实施顺序

- **PR-1**：图模型属性 + 写路径补溯源（先 Java Deep + PHP 两引擎，C#/Node/Go 跟进）+ 单测。
- **PR-2**：存量迁移脚本 + 回放比对（抽样 3 项目，迁移前后 `*GraphCandidateService` 输出一致）。
- **PR-3**：finding 污点链物化钩子 + UnionGraphChainEnumerator + 确定性/有界性单测 + INV-4 图侧预演测试（对 seeded 图：SAST 链 ⊆ 枚举结果）。
- **PR-4**：前端增量（§4.4：边样式常量与图例、H 角标、溯源筛选）。

## 6. 验收标准

- [ ] 图侧 INV-4 预演：任一已物化 finding 的 SAST 链 chainId 集合 ⊆ `enumerate(sink)` 结果（≥3 个真实项目、每项目 ≥10 finding 抽测）。
- [ ] 枚举确定性：同输入重跑输出逐字节一致（单测）。
- [ ] BOUNDED 如实标注：构造触界用例（深度/链数/分支/时间四种界各一）。
- [ ] 迁移不回归：`*GraphCandidateService` 候选输出迁移前后一致；扫描全流程冒烟通过。
- [ ] 前端：SAST_SEEDED 边样式与现状零视觉差异；heuristic 角标与溯源筛选可用（截图对照）。
- [ ] 台账回写 TODO-071。

## 7. 风险与对策

| 风险 | 对策 |
|------|------|
| 存量图节点键与 canonical 对不齐（历史命名差异） | 迁移脚本带 report-only 模式先出差异清单；差异项挂 `aliasOf` 关系而非硬改键 |
| finding 链物化与启发式图冲突（图说无此边、引擎链说有） | 以引擎链为准落 SAST_SEEDED 边并保留原图边属性——图允许平行语义边，枚举时 SAST_SEEDED 优先 |
| 枚举爆炸（框架超深调用） | bounds 四界 + BOUNDED 标注是**特性不是缺陷**（母方案 KD3：覆盖标注让截断诚实） |
| Neo4j 写放大 | 边 upsert 幂等（key+target 唯一）；迁移一次 + 增量跟随扫描事务 |

## 8. 关联

- 前置：S1。后继：S4（LLM 边入同一图）、S5（枚举切源）、S6（邻域源）。
- 既有：`docs/审计节点集群部署方案.md`（图存储容量规划随本方案 PR 评审同步）。

## 9. TODO-153 补章：sink 候选键口径（2026-10-20）

图枚举的 sink 候选桥接原取「存量链末边 `to.method` 裸值」（§4 遗留口径），对 worker v2
FILE_METHOD 节点（method=方法名、身份在 file#method）会拿错键导致枚举空。TODO-153/PR-B 起：

- sink 候选一律取 **terminal 口径规范键**（`ChainIdentity.terminalKey`：terminalKey 字段 →
  末边 to 规范键 → sink），与 S1 chainId 身份口径、∪ 图节点键（迁移后 key=logicalId）三方一致；
- 枚举结果携带 `GraphEnumerationResult`（折叠前全量/实际枚举 sink 键/零链产出 sink/跨 sink
  聚合覆盖）；聚合 BOUNDED 传染代表元——触界信息不再被等价类折叠吞掉（coverageNote 不再
  误报「COMPLETE（枚举空间已穷尽）」）。

## 10. TODO-153 补章：自证审计（INV-4 真校验）

「∪ 图枚举 ⊇ SAST 链」此前是构造保证的自证命题——枚举结果直接当期望集，从不检查存量链是否
真的被枚举到。TODO-153/PR-B 起 `ChainEnumerationAuditor` 对每条存量 SAST 链做**节点序列后缀
包含**对拍（SAST 链是 source→…→sink、枚举链是 entry→…→sink，后缀关系而非相等），缺失五分类
（IDENTITY_UNRESOLVED / SINK_NOT_IN_GRAPH（含被 cap 与零链产出）/ ENUM_BOUNDED /
NO_ENTRY_REACHABLE / IDENTITY_MISMATCH）并记 `CHAIN_ENUM_MISSING_SAST` 事件；缺失链标
BOUNDED(SAST_CHAIN_NOT_ENUMERATED) 并入期望集兜底——**绝不静默，也绝不伪造进图**。
