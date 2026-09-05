# Mapper 调用方链逐条污点追踪 · 影响面评估

> 评估日期：2026-09-05
> 评估范围：检测器通道（`artifact-detector+taint-v2`）下，一个漏洞对应多条 mapper 调用路径时，污点引擎只追踪主链的问题，以及"逐条追踪"方案的性能与 verdict 分布影响。

---

## 1. 结论先行

- **现状根因**：污点引擎对每个检测器漏洞**只喂主链一条链行**，`mapperCallerGraph.chains` 里的其余路径从未进入引擎，所以 `totalChains` 恒为 1。
- **推荐方案（方案 A）**：把 `mapperCallerGraph.chains` 逐条构造成链行喂给 `parseDetailed`，**所有链行统一使用主链的 vulnKey**，使它们聚合进同一个 `ChainTraceSummary`（totalChains=N、快照 N 条、strongest-wins 合并 verdict）。
- **影响面**：改动集中在 `ScanPipelineWorker` 一处（约 40-60 行）+ 一个 feature flag + 链数上限（对齐已有的 10）；引擎、落库、查询接口、前端**零改动**。
- **性能开销**：单链成本 ≈ 每跳一次 CPG 构建，增量 = 检测器漏洞数 ×（链数−1）；有并行执行器、3600s 超时与部分结果保留兜底，风险可控，但建议加开关灰度。
- **verdict 分布影响**：strongest-wins 意味着任一调用方路径走通即坐实，预期部分 NOT_REACHABLE/CANDIDATE 升级为 PROVEN——这是设计意图（sink 被任一入口污染即成立），但需单项目灰度验证升级比例。

---

## 2. 现状链路与"只有 1 条链"的根因

### 2.1 实测样本

漏洞 **AVUL-SAST-00011063**（SQL 注入，sink：`xml.select:L70`）：

| 字段 | 值 |
|---|---|
| analysisRunId | `148:INTERNAL:latest` |
| algorithmVersion | `artifact-detector+taint-v2` |
| ruleCode | ARTIFACT-SQL-TAINT |
| score | 0.83 |
| totalChains | **1** |
| chains（快照） | [] |
| callGraph.mapperCallerGraph.chains | **7 条（未截断）** |

7 条调用路径的入口互不相同（`UserController.getUserBySearch`、`goUserManagePage`、`UserServiceImpl.getList` 等）。

### 2.2 数据链路

```
ArtifactFindingCallGraphResolver      ← 落库期图展开
  └─ row.put("mapperCallerGraph", callerGraph.toMap())   （约 234 行）
        ↓ 生成 7 条自包含 chain（每条自带 relationship + 节点属性）
ScanPipelineWorker.applyArtifactTaintTracking            （约 857-907 行）
  └─ chainRows.add(primaryCallGraphRow(row))             （约 869 行）
        ↓ ★ 只取主链一行，其余 6 条被丢弃
TaintTrackingCoordinator.parseDetailed
  └─ 按 buildTaintVulnKey 聚合（约 1117 行）
        ↓ key = 链首节点 className+name+line
ChainTraceSummary (totalChains=1)
```

### 2.3 三个根因要点

1. **入口收窄**：`applyArtifactTaintTracking` 只调 `primaryCallGraphRow(row)`，多链信息在喂引擎前就被丢掉。
2. **key 结构**：`buildTaintVulnKey` 以链首节点为 key——即使把 7 条都喂进去，7 个不同入口天然是 7 个不同 vulnKey，不聚合到同一个 summary 就会变成 7 个"漏洞"的追踪结果，与主通道口径不一致。
3. **展开位置**：多链是**落库期的图展开产物**（`ArtifactFindingCallGraphResolver`），引擎自始至终不知道它们存在。

另：`EVIDENCE_CALLGRAPH_MAX_CHAINS = 10`（约 1013 行）已为"链数上限"提供先例。

---

## 3. 推荐方案 A：多链喂引擎 + 统一主链 vulnKey

### 3.1 核心思路

- 从 `mapperCallerGraph.chains` 逐条构造链行（每条 chain 是自包含 record，构造可行）。
- **所有链行的 vulnKey 统一覆盖为主链 key**，使 7 条链聚合进同一个 `ChainTraceSummary`：
  - `totalChains = 7`，`chains` 快照 7 条（上限 `MAX_CHAIN_SNAPSHOTS = 10`）；
  - verdict 按 strongest-wins 合并，与主通道（`SastRuleNeo4jEngine`）多链口径完全一致。
- `lookupTaintHit` / `lookupConfidence` / 落库查找全部按主 key 走，**现有回写与查询逻辑零改动**。
- **前端零改动**：`matchChainsToPaths` 按 entryNode 匹配，7 个入口互不相同，天然一一对应。

### 3.2 改动点清单（文件 + 位置）

| # | 位置 | 改动 | 估计 |
|---|---|---|---|
| 1 | `ScanPipelineWorker.applyArtifactTaintTracking`（约 857-907 行） | 主链行之外，遍历 `mapperCallerGraph.chains`，逐条构造链行并统一覆盖主链 vulnKey 后加入 `chainRows` | 40-60 行 |
| 2 | 同上 | 链数上限：超过 10 条时截断（对齐 `EVIDENCE_CALLGRAPH_MAX_CHAINS`），截断时记日志 | 几行 |
| 3 | 配置项 | 新增 feature flag（如 `artifact.taint.multi-chain.enabled`，默认关） | 几行 |
| 4 | `TaintTraceQueryService` / 相关单测 | 补充多链聚合用例（totalChains=7、快照数、strongest-wins verdict） | 测试代码 |

**不需要改动**：`TaintTrackingCoordinator`、`ChainTraceSummary`、`UnifiedFinding.chains`、`persistArtifactFindingEvidence`、`/api/taint-trace/vuln/{vulnNo}`、前端所有组件。

### 3.3 被否决的备选

- **方案 B（每条链独立 vulnKey）**：会产生 7 个 summary，落库/查询/前端匹配全部要按"漏洞→多 summary"重构，且与主通道口径分裂。否决。

---

## 4. 性能开销估算与保护

### 4.1 成本模型

- 单链污点追踪成本 ≈ 每跳一次 `CPGFlowService.buildAndSaveFlowGraphFull`（CPG 构建），实测链均 3-4 跳。
- 增量成本 = 检测器漏洞数 ×（链数 − 1）× 单链成本。
- 以 11063 为例：从 1 链变 7 链，该漏洞追踪成本约 ×7。

### 4.2 已有保护

- 污点追踪已有并行执行器，链间可并行；
- 3600s 超时 + 部分结果保留（超时后已完成的链不丢）；
- `MAX_CHAIN_SNAPSHOTS = 10` 限制快照体积。

### 4.3 建议新增保护

1. **feature flag 默认关闭**，按项目灰度开启；
2. **链数硬上限 10**，超出截断并记 warn 日志（链数异常高的漏洞通常是工具类方法，截断损失可接受）；
3. 灰度期观察单次扫描的污点阶段耗时与超时率。

---

## 5. verdict 分布影响

### 5.1 合并语义

多链聚合同一 summary 后，verdict 按 strongest-wins 合并：

- **任一链走通（SINK_CONFIRMED）→ 整洞 PROVEN，置信度 100%**；
- 无确认链时，summary 置信度为多链合并口径，可能拉低单链偏高的分数（如主链 0.83 但旁路全断）；
- 评分公式不变，既有校准样本集不受影响。

### 5.2 预期分布变化

| 变化方向 | 场景 | 预期 |
|---|---|---|
| NOT_REACHABLE/CANDIDATE → PROVEN | 主链因引擎局限断掉、旁路调用方路径干净走通 | 增加 |
| 单链高分 → 多链合并分 | 主链虚高、旁路均未确认 | 小幅下降 |
| PROVEN 总量 | sink 被任一入口污染即成立（设计意图） | 上升 |

### 5.3 风险与对策

- **风险**：PROVEN 数量上升可能被误读为"误报变多"。实际上这是召回修正——sink 被任一入口污染即成立是安全检测的正确语义。
- **对策**：先单项目灰度，对账灰度前后 verdict 分布与人工抽查确认率，再全量。

---

## 6. 数据局限声明

- 本次评估**无法直连数据库做全量链数分布统计**：MySQL（`localhost:3306/aicodeaudit`）认证失败（1045）；`/api/taint-trace/overview` 需鉴权（403），仅 `/api/taint-trace/vuln/{vulnNo}` 免鉴权。
- 因此"链数分布""受影响漏洞总量"只有单点样本（11063：7 链），全量影响面需在灰度期用实际扫描数据补齐。

---

## 7. 分期与验收标准

### 分期

- **P1（本次范围）**：方案 A 改动 + flag + 上限 + 单测，flag 默认关。
- **P2（灰度）**：单项目开启 flag 重扫，对账 verdict 分布与耗时。
- **P3（全量）**：灰度达标后默认开启。

### 验收标准

1. 灰度项目中，多链检测器漏洞的 `totalChains == 前端展开的调用路径数`（对账一致）；
2. `chains` 快照条数 = min(totalChains, 10)，每条快照带入口、进度、置信度；
3. 前端路径展开列表中每条路径能匹配到对应快照并展示置信度；
4. 污点阶段耗时不超既有 3600s 超时，超时率无显著上升；
5. verdict 分布变化可解释（抽查 PROVEN 升级的漏洞确认旁路真实走通）。
