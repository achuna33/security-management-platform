# PHP 多文件调用链路弱项收口设计（M-R 生产认证）

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP 多文件调用链路弱项收口设计（M-R） |
| 上位文档 | `php-sast-neo4j-graph-iteration-plan.md`（M-G1～M-G5）；分层铁律见 `php-sast-sota-neo4j-design.md` |
| 并列文档 | `php-commercial-grade-sast-execution-guide.md`；`contracts/feature-flags.md`；**M-R2a 实现规格** `php-sast-mr2a-calls-edge-enhancement.md` |
| 编写日期 | 2026-09-14 |
| 修订日期 | 2026-09-16（M-R2a 扇出口径改为「20 真边 + 溢出聚合」，详见实现规格） |
| 文档性质 | **仅设计**（M-R 总纲）；M-R2a 代码落地以 `php-sast-mr2a-calls-edge-enhancement.md` 为准 |
| 建议台账 | TODO-042 ～ TODO-046（见 §10） |

### 1.1 目标

把 M-G 收口后仍挂在「环境化验收 / 产品残余 / 引擎精度」上的弱项，收敛为可验收的 **M-R 生产认证收口** 方案，使多文件调用链路从「近生产」提升到「可认证」。

### 1.2 分层铁律（不可破）

- **Neo4j** = 方法级调用图索引 + 多跳候选收窄 + UI / AI 取码锚点
- **Worker** = 值流证明（污点 / Sanitizer / verdict / trace）
- 图**不承载** taint 语义，不写入 `argumentMap` / flows 边

### 1.3 本设计明确排除（非目标）

| 非目标 | 归属 |
|---|---|
| 规则市场 UI / 运营面板 | 三期 M-Q3 |
| 常驻引擎 / 全局增量耗时 &lt;30% | 三期 M-Q4 |
| 合规报告 | 三期 M-Q6 |
| Yii URL rules / CI3 路由配置全覆盖 | 框架精度 backlog（本轮仅登记已知限制） |
| 将 `analysis.php.worker.http-enabled` 全局默认翻为 `true` | 须 M-R1 在 php-deep 栈跑绿后再评估 |

---

## 2. 现状锚点与弱项清单

### 2.1 已交付（M-G1～M-G5，2026-09-14）

| 能力 | 现状 |
|---|---|
| Worker 跨文件符号 + 跨方法污点 | `SymbolIndex` / `TaintEngine`（深度默认 8、`entryReach`） |
| 调用图写入 | Method/CALLS（含 `polymorphic`）+ PhpFile/PhpClass/PhpRoute 六关系边；全量隔离 + 增量子图替换 + 快照/diff |
| 图候选收窄 | `PhpGraphCandidateService` → Worker `candidateSinkMethods`；envelope 透传 `entryReach` |
| 查询 API | `/php/entry-chains` `/php/paths` `/php/neighborhood` `/php/semantic-neighborhood` `/php/graph-stats` `/php/graph-diff` |
| 前端 | RelationGraph PHP 工作区；polymorphic 虚线；漏洞面板 `entryReach` |

### 2.2 本轮弱项 → 里程碑

| ID | 弱项 | 里程碑 | 解决方式 |
|---|---|---|---|
| W1 | Neo4j 全量 vs 增量等价性、查询性能未环境验收 | **M-R1** | 可复现 CI/脚本 + SLA 门禁表 |
| W2 | CALLS 缺强制 `primary` / `targets` 元数据；扇出无帽 | **M-R2a** | 实现规格 `php-sast-mr2a-calls-edge-enhancement.md`（20 真边 + 溢出聚合；代码未落地） |
| W3 | AI 审计帧无图邻域上下文 | **M-R2b** | `CallChainAuditContext` 邻域块 + Prompt 段落 |
| W4 | HTTP worker 全局默认关；探活/降级标注不完整；feature-flags 与实装表述易混 | **M-R2c** | php-deep 固化路径 + 探活 TTL + 降级枚举；文档对齐 |
| W5 | 深度/扇出硬帽；`$fn` 等二阶动态仍弱 | **M-R3** | 候选场景自适应深度 + 扇出聚合；`$fn` 字面量第一刀 |

```text
M-R1 图等价性与查询性能认证     （TODO-042）
M-R2a 多态边元数据与扇出聚合     （TODO-043）
M-R2b AI 图邻域上下文           （TODO-044）
M-R2c HTTP Worker 生产路径固化   （TODO-045）
M-R3  深度自适应 + 二阶动态第一刀 （TODO-046）

依赖：M-R1 可先于或并行于 M-R2；M-R2a/b/c 可并行；M-R3 建议在 M-R2a 契约稳定后启动。
```

```mermaid
flowchart LR
  subgraph MR1 [M-R1 图认证]
    Equiv[全量vs增量等价CI]
    Perf[查询性能基线]
  end
  subgraph MR2 [M-R2 产品补齐]
    Poly[多态边 primary targets]
    AI[Context 图邻域]
    HTTP[php-deep HTTP 固化]
  end
  subgraph MR3 [M-R3 引擎精度]
    Depth[自适应深度扇出]
    Dyn[二阶动态第一刀]
  end
  MR1 --> MR2 --> MR3
```

---

## 3. M-R1：图等价性与性能认证（TODO-042）

### 3.1 目标

用可复现脚本证明：增量子图替换与同 revision 全量重建在业务图上等价；读侧查询在 10 万行合成图上满足 SLA。

### 3.2 等价性流程

1. 准备合成或固定 fixture 项目（含跨文件 CALLS、多态边、Route、vendor 噪声）。
2. **全量扫描 A** → 记录 `graphBuildId=full-A`，捕获 snapshot。
3. 修改 1～N 个业务文件 → **增量扫描** → `graphBuildId=incr-B`，捕获 snapshot。
4. 对**同一最终 revision** 再跑 **全量重建 C** → `graphBuildId=full-C`。
5. 规范化 diff：`incr-B` vs `full-C`（或对 incr 后再 full 的最终图）**节点/边集合为空差**。

### 3.3 规范化 diff 规则

忽略以下元数据差异（不计入失败）：

- `graphBuildId`
- `updatedAt` / `createdAt` / 时间戳类属性
- 纯展示缓存字段（若有）

必须一致：

- Method / PhpFile / PhpClass / PhpRoute 节点业务键（`logicalId` / `path` / `fqcn` / route 键）
- CALLS 与六类语义边的端点对 + 业务属性（`polymorphic`、`callType`、`confidence`；落地 M-R2a 后含 `primary` / `targetsCount` / `aggregated`）
- vendor 路径下 **0** 个业务 Method 节点；finding **无** HIGH 来自 vendor

实现建议：在 `PhpGraphSnapshotService` 增加「规范化投影」辅助（开发批次），或在脚本侧对 snapshot JSON 做 canonicalize 后再 diff。

### 3.4 查询性能 SLA（锁定）

| 项 | 要求 |
|---|---|
| 数据规模 | 约 10 万行合成 PHP 项目写入 Neo4j 后压测 |
| 端点 | `entry-chains` / `paths` / `neighborhood` / `graph-stats` |
| 参数帽 | `maxHops≤8`；`neighborhood.hop≤2`；单 `projectId` |
| SLA | **p95 &lt; 500ms** |
| 超时 | 保持现有服务侧参数帽与熔断；不因压测放开 hops |

### 3.5 交付物（开发批次）

| 交付物 | 说明 |
|---|---|
| `scripts/ci/php-neo4j-graph-equiv.sh` | 等价性流程；失败非零退出；有 Neo4j 时可作为 `php-sast-gate` 可选档 |
| `scripts/ci/php-neo4j-query-perf.sh`（或扩展既有 `php-sast-perf-baseline.sh`） | 查询 SLA 报告；数字回写 commercial guide / 本设计附录 |
| 真实项目抽查清单 | Laravel skeleton + 注入 fixture：`entry-chains` 与 Worker `entryReach` 交叉；不一致时保守取可达（既有策略），用 fixture 锁定 |

### 3.6 验收

- [ ] 规范化 graph-diff 为空，脚本可复现
- [ ] 10 万行查询 p95 &lt; 500ms 有基线数字回写文档
- [ ] vendor 断言通过
- [ ] 真实 Laravel 抽查清单至少完成一次并记录结果（可人工，不挡 CI）

---

## 4. M-R2a：多态边元数据与扇出聚合（TODO-043）

> **实现规格（2026-09-16 锁定）**：`docs/php-sast-mr2a-calls-edge-enhancement.md`。下文为总纲摘要；与规格冲突时以规格为准。

### 4.1 边属性契约（锁定）

写图服务：`PhpCallGraphPersistenceService` + `PhpCallGraphEdgeBuilder`（消费 Worker `calls[]` / `alternateCallees`）。

| 边形态 | 属性 |
|---|---|
| 主目标边 | `primary=true`；`polymorphic` 省略或 `false`；`targetsCount` = 该调用点解析目标总数 `n` |
| 备选边 | `primary=false`；`polymorphic=true`；`targetsCount=n` |
| 扇出 **`n > 20`** | **最多 20 条真实 Method→Method 边**（主目标 + 备选）+ **1 条溢出聚合边**：`aggregated=true` + `targetsCount=n` + `targetsSample`（未展开 id，最多 20）+ `primary=false` + `polymorphic=true`；被调方为合成节点 `php:poly-overflow:{caller}#{line}`，`file` = caller 文件以便增量删除 |

说明：

- 相对 2026-09-14 初稿「&gt;20 只留 1 条聚合边」已废止：只聚合会丢掉 Neo4j 对前 20 个实现的可达性。
- Worker 污点仍按 `alternateCallees` 传播，本切片不改 Taint。
- `targetsCount` 由 Java 对 unique(主目标 ∪ alternateCallees) 计算；不强制改 Worker schema。
- 共享 `MethodRepository` MERGE 必须 ON CREATE/ON MATCH 写入新属性，且 Java/Go 空字段不覆盖；并补 ON MATCH 更新 `polymorphic`、PHP `callType`→图属性。

### 4.2 前端展示规则

| 边 | UI |
|---|---|
| `primary=true` | 实线 |
| `primary=false` 且非聚合 | 虚线（对齐现有 polymorphic 橙色虚线） |
| `aggregated=true` | 虚线 + 标签「多态 N」；悬停展示 `targetsSample` |

触及：`neo4jRelationGraphUtils.ts`、`Neo4jRelationGraphView.tsx`、`RelationGraphQuery.tsx`。

### 4.3 验收

完整清单见实现规格 §6。摘要：

- [ ] 单测覆盖 n=1 / 2–20 / &gt;20（20 真边 + 1 聚合）
- [ ] MERGE 可空更新；快照含新字段
- [ ] 前端可区分三类边；既有 by-file / entry-chains 不回归
- [ ] 分层铁律：仍无值流属性写入 CALLS

---

## 5. M-R2b：AI 图邻域上下文（TODO-044）

### 5.1 契约（锁定）

**扩 `CallChainAuditContext`，不扩 `CallChainFrame`**（降低跨模块序列化与帧合并风险）。

建议字段：`phpGraphNeighborhood`（结构化，可 JSON 友好）：

```text
phpGraphNeighborhood:
  sinkLogicalId: string
  callers: string[]          # ≤5，入边 caller logicalId / 签名
  entryReachSummary: string  # 来自 finding envelope 的入口链摘要（可空）
  source: "entryReach" | "neo4j" | "both" | "none"
```

`AuditPromptBuilder` 在 PHP 方言下追加固定段落「## 图邻域（调用方 Top5 / 入口可达）」；`source=none` 时不追加或写「（图邻域不可用）」。

### 5.2 填充顺序

在 `CallChainCodeExtractor.buildContext`，当 `language=php` 且可解析 sink `logicalId`：

1. 优先解析 finding / `php-call-graph/v1` envelope 中已有 **`entryReach`** → 填 `entryReachSummary`
2. 再调 `PhpGraphQueryService.queryNeighborhood(projectId, sink, hops=1, direction=in, polymorphic=true)` → Top5 callers
3. Neo4j 不可用或查询失败 → **静默跳过**，不阻断 AI 审计（`source` 相应降级）

### 5.3 验收

- [ ] Mock `PhpGraphQueryService`：prompt 含邻域段
- [ ] Neo4j 抛错时审计链路仍成功
- [ ] 非 PHP 语言零行为变化

---

## 6. M-R2c：HTTP Worker 生产路径固化（TODO-045）

### 6.1 配置矩阵（锁定）

| 环境 | `analysis.php.worker.enabled` | `analysis.php.worker.http-enabled` | 说明 |
|---|---|---|---|
| 本地 `application.properties` | `true`（出厂主路径） | **`false`** | 无 HTTP worker 的开发机不误打 |
| `docker-compose.php-deep.yml` | 随栈开启 | **`true`**（`ANALYSIS_PHP_WORKER_HTTPENABLED=true`） | 生产推荐栈 |
| `application-docker.properties` | ENV 覆盖 | ENV 默认 `false`，php-deep overlay 覆写为 true | 与 compose 对齐 |

**不**在本轮将全局默认 `http-enabled` 翻为 `true`；须 M-R1 在 php-deep 栈性能/稳定性跑绿后再评估。

### 6.2 运行时行为（开发批次）

| 行为 | 要求 |
|---|---|
| 探活 | `capabilities` 结果缓存 TTL **60s**，避免每次扫描冷探 |
| 优先级 | HTTP 可用 → HTTP；失败 → CLI 兜底 |
| 降级标注 | `degraded=http_to_cli`（HTTP 失败走 CLI）；`degraded=regex`（Worker 全不可用，既有红线：无 HIGH、不产合成图） |
| 任务/finding | 降级原因可观测（日志 + 既有 degraded 字段通道） |

触及：`PhpAnalysisWorkerClient`、`PhpWorkerProperties`。

### 6.3 feature-flags 建议条文（开发回写时用，本设计轮不改文件）

见 **§11.3**。

### 6.4 验收

- [ ] php-deep 栈文档与 compose 一致声明 HTTP 优先
- [ ] 探活缓存与降级标注单测/集成可观测
- [ ] 全局 `http-enabled=false` 行为不变
- [ ] `contracts/feature-flags.md` 与实装表述一致（开发批次回写）

---

## 7. M-R3：深度自适应 + 二阶动态第一刀（TODO-046）

### 7.1 深度 / 扇出（锁定）

| 侧 | 规则 |
|---|---|
| Worker 默认 | `MAX_CALL_DEPTH = 8`（不变） |
| 有非空 `candidateSinkMethods`（M-G3） | 允许请求字段 `maxCallDepth`，帽 **1..12**；`effectiveMaxDepth = min(12, 8 + extra)`，`extra` 由候选规模启发式（候选越少可略加深） |
| 无候选 | 强制 ≤8 |
| Neo4j 读侧 | **仍 1..8**；不随污点加深（防大图爆炸） |
| 扇出 | 图侧按 M-R2a 聚合；污点 may 集前 20 |

### 7.2 二阶动态 — 本轮第一刀

| 形态 | 策略 |
|---|---|
| `$fn = 'foo'; $fn(...)` | 跟踪字面量赋值 → 解析目标；可 PROVEN/MEDIUM |
| `$fn` 非字面量 / 不可解析 | **CANDIDATE**（文档化），替换「整段跳过」 |
| `ReflectionMethod::invoke` / `call_user_func_array` | 补齐缺测 fixture，不新开引擎架构 |
| Yii URL rules / CI3 路由配置 | **已知限制**，本轮不关闭 |

### 7.3 Vendor

业务扫描任意路径段排除已落地；M-R1 等价脚本断言 vendor 下 0 Method / 0 HIGH。本里程碑不重复改 PathScanner，仅回归确认。

### 7.4 验收

- [ ] 候选收窄场景污点深度可达 12（请求帽内）；无候选仍 8
- [ ] Neo4j 查询帽回归测试仍为 1..8
- [ ] `$fn` 字面量 fixture 贯通；非字面量 CANDIDATE
- [ ] Reflection / call_user_func_array 缺测补齐且门禁绿

---

## 8. 开发批次触及文件清单（本设计轮不改）

### 8.1 M-R1

- 新建 `AICodeaudit/scripts/ci/php-neo4j-graph-equiv.sh`
- 新建或扩展 `AICodeaudit/scripts/ci/php-neo4j-query-perf.sh` / `php-sast-perf-baseline.sh`
- 可选：`PhpGraphSnapshotService.java`（规范化 diff 辅助）
- 可选：gate 脚本挂钩

### 8.2 M-R2a

完整清单见 `php-sast-mr2a-calls-edge-enhancement.md` §8。摘要：

- `PhpCallGraphPersistenceService.java` + 推荐新建 `PhpCallGraphEdgeBuilder.java`
- `MethodRepository.java`（共享 MERGE CALLS）
- `PhpGraphSnapshotService.java`
- `PhpCallGraphPersistenceServiceTest.java`
- `frontend/src/utils/neo4jRelationGraphUtils.ts`

### 8.3 M-R2b

- `backend/.../audit/ai/CallChainAuditContext.java`
- `backend/.../audit/ai/CallChainCodeExtractor.java`
- `backend/.../audit/ai/AuditPromptBuilder.java`
- `backend/.../service/PhpGraphQueryService.java`（只调用，契约已有）
- 对应单测

### 8.4 M-R2c

- `backend-scan-orch/.../worker/PhpAnalysisWorkerClient.java`
- `backend-scan-orch/.../worker/PhpWorkerProperties.java`
- `docker-compose.php-deep.yml`（已 true，仅文档/行为对齐）
- `contracts/feature-flags.md`（回写）

### 8.5 M-R3

- `php-analysis-worker/src/Taint/TaintEngine.php`
- `php-analysis-worker/src/Symbol/SymbolIndexer.php`（及 AST 提取若需）
- Worker 请求契约 / Java client 透传 `maxCallDepth`
- fixtures + `TaintEngineFactsTest` 等

---

## 9. 建议排期（开发批次，约 12～15 人日）

| 批次 | 内容 | 人日 |
|---|---|---|
| 第 1 批 | M-R1 等价 + 查询 SLA 脚本与文档数字回写 | 3～4 |
| 第 2 批 | M-R2a + M-R2b + M-R2c | 5～6 |
| 第 3 批 | M-R3 深度自适应 + `$fn` 第一刀 | 4～5 |

启动条件：M-G1～M-G5 已合入当前工作分支；Neo4j 测试环境可用。

### 9.1 风险与应对

| 风险 | 应对 |
|---|---|
| 增量漏删导致等价失败 | 规范化 diff 失败即修子图替换；保留「失败回退全量重建」开关 |
| 查询 SLA 不达标 | 先查索引（`Neo4jConstraintInitializer` PHP 索引）；再缩默认 hops；禁止放开 maxHops |
| 聚合边与污点 may 集口径漂移 | 文档明确：图聚合 ≠ 污点截断；污点仍前 20 |
| AI 邻域拖慢审计 | 邻域 hops=1 + Top5；超时/失败静默 |
| HTTP 探活抖动 | 60s TTL + CLI 兜底 + `degraded=` 可观测 |

---

## 10. 建议台账

| 台账 | 里程碑 | 状态（设计时） |
|---|---|---|
| TODO-042 | M-R1 图等价性与查询性能认证 | 待开发 |
| TODO-043 | M-R2a 多态边 `primary`/`targetsCount`/溢出聚合 | **代码已落地**（2026-09-16；规格 `php-sast-mr2a-calls-edge-enhancement.md`） |
| TODO-044 | M-R2b AI `phpGraphNeighborhood` | 待开发 |
| TODO-045 | M-R2c HTTP 探活/降级/flags 对齐 | 待开发 |
| TODO-046 | M-R3 `maxCallDepth` + `$fn` 第一刀 | 待开发 |

---

## 11. 对其它文档的回写

> **2026-09-16**：M-R2a 规格已交叉写入 neo4j 迭代计划 §2/§3/§4.1 与 commercial guide §1.2。其余条目仍待开发批次回写。

### 11.1 `docs/php-sast-neo4j-graph-iteration-plan.md`

- 节点/边模型缺口 → **已回写**：指向 `php-sast-mr2a-calls-edge-enhancement.md`
- §3 已追加 M-R2a 规格行
- 查询/图维护/图分析性能与等价缺口 → 仍指向 **M-R1**（未落地）
- 前端截图残余 → 非 M-R2a 阻塞项

**§6.2 / §10**「AI 邻域」仍为残余，指向 **M-R2b**。

### 11.2 `docs/php-commercial-grade-sast-execution-guide.md`

**§1.2 调用图写入行** → **已回写** M-R2a 规格路径 + M-R1 性能缺口。其余：

| 行 | 建议「差距」列 |
|---|---|
| AI 审计 / by-file | entryReach 已有；**图邻域 Prompt → M-R2b**；截图非阻塞 |
| HTTP Worker | CLI 默认；**php-deep HTTP 固化与降级标注 → M-R2c** |
| 跨方法深度 | 默认 8；**候选场景 ≤12 → M-R3** |

### 11.3 `contracts/feature-flags.md`

`analysis.php.worker.http-enabled` 行建议改为：

| 字段 | 建议值 |
|---|---|
| 默认值 | `false`（**application 全局**）；php-deep overlay / `ANALYSIS_PHP_WORKER_HTTPENABLED=true` 为**生产推荐** |
| 配置入口 | properties/ENV；`docker-compose.php-deep.yml` |
| 退役/收敛 | M-R1 认证通过且 php-deep 稳定性达标后评估并入统一 worker 路由；全局默认翻 true 须单独变更单 |
| 最晚收敛 | 由「M-Q4」改为「**M-R2c / M-R1 后评估**，不晚于 M-Q4」 |

`analysis.php.worker.enabled` 行：若 registry 仍写默认 `false` 而 `application.properties` 出厂为 `true`，建议脚注「以 application 出厂为准；registry 历史默认仅作灰度登记」。

---

## 12. 本设计文档完成定义

1. 五项弱项（W1～W5）均有里程碑、契约与验收标准。
2. 非目标与已知限制已写明，避免范围蠕变。
3. 开发触及文件、排期、台账、跨文档回写建议齐全，可独立交接。
4. **不含**任何代码、脚本、配置或其它文档的实际修改（本文件除外）。

---

## 13. 附录：关键决策一览（锁定）

| 决策点 | 选定方案 |
|---|---|
| 等价性 | 同 revision：增量世代 vs 全量重建，规范化 diff 为空 |
| 查询 SLA | 10 万行，四端点 p95 &lt; 500ms；maxHops≤8，hops≤2 |
| 多态边 | `primary` + `targetsCount`；`n>20` → **20 真边 + 1 溢出聚合**（见 `php-sast-mr2a-calls-edge-enhancement.md`） |
| AI 邻域 | Context.`phpGraphNeighborhood`；不改 Frame；失败静默 |
| HTTP | 全局 false；php-deep true；探活 60s；`http_to_cli` / `regex` |
| 深度 | 默认 8；有候选可至 12；Neo4j 读侧仍 1..8 |
| 二阶第一刀 | `$fn` 字面量可解析；非字面量 CANDIDATE；Yii/CI3 不关 |
