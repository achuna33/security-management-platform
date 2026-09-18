# PHP CALLS 边能力增强设计（M-R2a / TODO-043）

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP CALLS 边能力增强（主目标 / 多态备选 / 扇出溢出） |
| 上位文档 | `php-sast-callchain-residual-closure-plan.md`（M-R）；分层铁律见 `php-sast-sota-neo4j-design.md` |
| 并列文档 | `php-sast-neo4j-graph-iteration-plan.md` §4.1 第 4 条（原「primary/targets 补全」由本文取代） |
| 编写日期 | 2026-09-16 |
| 文档性质 | **实现规格**：开发按本文落地；**2026-09-16 代码已落地**（EdgeBuilder + MERGE + 快照 + 前端 + 单测） |
| 台账 | TODO-043 |

### 1.1 目标

把 PHP `(:Method)-[:CALLS]->(:Method)` 从「仅 `polymorphic` 布尔」升级为可区分主目标、多态备选与扇出溢出的结构索引，并保证元数据真正写入 Neo4j、快照与关系图 UI。

### 1.2 非目标

- Worker 污点传播、`maxCallDepth`、`$fn` 字面量解析（M-R3）
- AI Prompt 图邻域（M-R2b）
- HTTP worker 降级（M-R2c）
- 全量/增量等价 CI 与查询 SLA 脚本（M-R1；快照字段须为 M-R1 预留）
- 改 Java / Go 调用图语义；仅允许共享 MERGE 增加可空属性

### 1.3 分层铁律

图上只存调用结构：`callType` / `line` / `confidence` / 本文新增的边形态属性。禁止 `argumentMap`、污点 kinds、sanitizer 名单。

---

## 2. 现状与缺口

| 层 | 现状 | 缺口 |
|---|---|---|
| Worker facts | `calleeLogicalId` + `alternateCallees` + `polymorphic` | 不强制改；`targetsCount` 可选 |
| 写图 `buildGraph` | 主边一条 + 备选各写一条 `polymorphic=true`，无扇出帽 | 无 `primary` / `targetsCount` / 溢出聚合 |
| `edgeRows` | 只 copy `polymorphic` | 新属性进不了 accumulator |
| `MethodRepository.batchMergeCallRelationships` | ON CREATE 写 `polymorphic`；**ON MATCH 不更新**；无 `callType`（PHP 写的是 `callType`，Cypher 用 `dispatchType`） | 新属性落库失败；二次 MERGE 可能丢多态标记 |
| 快照 | CALLS 只采 `polymorphic` | M-R1 规范化 diff 看不到新契约 |
| 前端 | 仅 `polymorphic` → 橙色虚线 | 无法区分主边 / 备选 / 溢出 |

相对 2026-09-14 M-R 原文「扇出 &gt;20 只留 1 条聚合边」：**本文锁定更强口径**——先保留最多 20 条真实 Method→Method 可达边，溢出再聚合。避免 Neo4j 入口链 / 邻域查询丢掉前 20 个实现。

---

## 3. 锁定契约

### 3.1 计数

对每条已解析调用（`callerLogicalId` 与 `calleeLogicalId` 均非空）：

```text
targets = unique([calleeLogicalId] ∪ alternateCallees)  // 去空、去与主目标重复
n = |targets|
```

Java 侧计算即可，不强制 Worker 改 schema。

### 3.2 边形态

| 条件 | 写出的 CALLS | 端点 | 属性 |
|---|---|---|---|
| `n = 1` | 1 条主边 | caller → 主目标 | `primary=true`；不写 `polymorphic` 或 `false`；`targetsCount=1` |
| `2 ≤ n ≤ 20` | 1 条主边 + `n-1` 条备选 | 主目标 / 其余 logicalId | 主边同上且 `targetsCount=n`；备选 `primary=false`、`polymorphic=true`、`targetsCount=n` |
| `n > 20` | **20 条真边**（主目标 + 备选共 20）+ **1 条溢出聚合边** | 真边 → 真实 Method；聚合边 → 合成 Method | 真边规则同上 `targetsCount=n`；聚合边见下表 |

**溢出聚合边**

| 字段 | 值 |
|---|---|
| `aggregated` | `true` |
| `primary` | `false` |
| `polymorphic` | `true` |
| `targetsCount` | `n`（全量目标数，含已展开的 20） |
| `targetsSample` | 未展开的溢出 logicalId，最多 20 个，稳定排序后截断 |
| 被调方 | 合成节点，见 §3.3 |

扇出帽 **20** 与 Worker `SymbolIndex::publicMethodTargets($cap = 20)` 对齐。污点仍按 facts 的 `alternateCallees` 传播（本切片不改 Taint）。

### 3.3 合成溢出节点

| 字段 | 规则 |
|---|---|
| `logicalId` | `php:poly-overflow:{callerLogicalId}#{line}`（line 缺省为 0） |
| `language` | `php` |
| `name` | `多态溢出 (n-20)` |
| `file` | **caller 的 file**（从 caller 符号 / logicalId 解析）。保证增量 `replaceProjectCallGraphFiles(affectedFiles)` 能随 caller 文件删除，避免幽灵节点 |
| `synthetic` | `true`（节点属性；禁止当作可审计方法） |

合成节点必须先进入 `nodes` 再写边，否则 `MATCH (b:Method {id})` 丢边。

### 3.4 旧图兼容（读侧）

| 图上状态 | UI / 查询解释 |
|---|---|
| 无 `primary` 且无 `polymorphic` | 确定性主边 |
| 仅 `polymorphic=true` | 备选虚线（M-G5 回退） |
| `aggregated=true` | 溢出聚合 |

`?polymorphic=false` 仍过滤 `coalesce(r.polymorphic,false)=false`：备选与溢出边一并隐藏。行为保持，文档写明即可。

---

## 4. 模块与落库

### 4.1 深模块缝

在 `PhpCallGraphPersistenceService.buildGraph` 抽出 `PhpCallGraphEdgeBuilder`（名称以实现为准）：

- **接口**：`build(index) → { extraNodes, edges }` 或直接填充 graph 的 nodes/edges
- **实现**：计数、去重、20 帽、合成节点、三类边属性
- **调用方**仍只调 `buildGraph`；测试优先打 Builder / `buildGraph`

Worker / facts schema **不强制**变更。

### 4.2 `edgeRows`

在现有 `copy(..., polymorphic)` 上增加：

`primary`、`targetsCount`、`aggregated`、`targetsSample`、`callType`

并将 `callType` 同步写入 `dispatchType`（共享 Cypher 已有 `dispatchType`），避免 PHP 调用类型继续落空。

### 4.3 共享 MERGE（必改，兼容 Java/Go）

`MethodRepository.batchMergeCallRelationships`：

- **ON CREATE** 增加：`rel.primary`、`rel.targetsCount`、`rel.aggregated`、`rel.targetsSample`、`rel.callType`
- **ON MATCH** 同样更新上述字段 + 现有 **`polymorphic`**（现状 ON MATCH 未写 `polymorphic`，属缺陷，本次一并修）
- 空值策略：`CASE WHEN r.pendingGraphBuildId IS NOT NULL THEN rel.x ELSE coalesce(r.x, rel.x) END`，Java/Go 不传新字段时不覆盖、不抹掉

禁止为 PHP 新开一套 MERGE，以免双写管道分叉。

### 4.4 快照

`PhpGraphSnapshotService` 的 CALLS `RETURN` 增加：`r.primary`、`r.targetsCount`、`r.aggregated`（`targetsSample` 可选；若列表导致快照膨胀，M-R1 规范化 diff 可只比 `aggregated`+`targetsCount`+端点）。

---

## 5. 前端

`neo4jRelationGraphUtils.ts` 的 `pushEdge`（及 entry-chains 合成边属性透传）：

| 判定顺序 | 样式 |
|---|---|
| `aggregated === true` | 橙色虚线；label `多态 N`（N=`targetsCount`）；data 带 `targetsSample` |
| `primary === false` 或 `polymorphic === true` | 橙色虚线（现有备选） |
| 其余 | 绿色实线 |

旧数据无 `primary` 时走 `polymorphic` 回退。`Neo4jRelationGraphView.tsx` 若未旁路 utils，则无需重复逻辑。

漏洞列表 `entryReach` **不在本切片**（finding envelope，非 Neo4j CALLS）。

---

## 6. 切片与验收

| ID | 内容 | 验证 |
|---|---|---|
| S1 | EdgeBuilder：三类边 + 合成节点 | `PhpCallGraphPersistenceServiceTest`：n=1 / 2–20 / &gt;20 |
| S2 | edgeRows + MERGE 可空更新 | 断言 rel map 含新键；Cypher 含 ON CREATE/ON MATCH 字段 |
| S3 | 快照投影 | 查询字符串或 snapshot 行含新字段 |
| S4 | 前端三类样式 | utils 单测或构建期类型检查 + 手工对照 |
| S5 | 文档与代码一致 | 本文 + M-R §4 已对齐 |

验收清单：

- [ ] n=1：`primary=true`，`targetsCount=1`，无备选
- [ ] 2≤n≤20：1 主 + n-1 备选，同一 `targetsCount`
- [ ] n&gt;20：真边恰好 20 + 1 聚合边；合成节点 `file` 等于 caller file；`targetsSample` 不含已展开 id
- [ ] CALLS 无 `argumentMap`
- [ ] Java/Go 不传新字段时 MERGE 不报错、不强制写 false
- [ ] `polymorphic=false` 查询仍隐藏备选与溢出
- [ ] 增量替换 caller 文件后溢出节点不残留（与 affectedFiles 绑定 file）

---

## 7. 风险

| 风险 | 应对 |
|---|---|
| 共享 Cypher 影响 Java/Go | 可空 coalesce；不新增 NOT NULL |
| 合成节点漏删 | `file` = caller file，走既有按文件删 Method |
| `targetsSample` 撑爆关系属性 | 帽 20；快照可不采全列表 |
| 只改 Java 边 map、不改 MERGE | 属性进不了图；S2 必须包含 Cypher |

---

## 8. 触及文件（开发批次）

| 路径 | 动作 |
|---|---|
| `backend-scan-orch/.../php/PhpCallGraphPersistenceService.java` | 边构造 / edgeRows |
| 新建 `.../php/PhpCallGraphEdgeBuilder.java`（推荐） | 扇出与合成节点 |
| `backend-scan-orch/.../neo4j/repository/MethodRepository.java` | MERGE 属性 |
| `backend-scan-orch/.../php/PhpGraphSnapshotService.java` | 快照字段 |
| `backend-scan-orch/.../php/PhpCallGraphPersistenceServiceTest.java` | 三类边 |
| `frontend/src/utils/neo4jRelationGraphUtils.ts` | 样式与透传 |
| `docs/php-sast-callchain-residual-closure-plan.md` §4 | 已由本文取代口径，保持交叉引用 |

不改：`TaintEngine.php`、`SymbolIndexer.php`（除非事后要在 facts 冗余 `targetsCount`）。
