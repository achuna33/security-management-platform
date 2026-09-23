# PHP 引擎未解决问题清单

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP 引擎未解决问题清单 |
| 适用系统 | AICodeaudit PHP_SAST、php-analysis-worker、Neo4j 图、缺陷审计、AI 审计 |
| 编写日期 | 2026-09-17 |
| 状态 | 现状快照（随 M-R / M-Q 里程碑推进需回填） |
| 关联文档 | `php-commercial-grade-sast-execution-guide.md`（总纲与完成定义）<br>`php-sast-callchain-residual-closure-plan.md`（M-R 收口设计）<br>`php-sast-neo4j-graph-iteration-plan.md`（M-G 系列）<br>`php-sast-contextual-call-chain-design.md`（上下文调用链 S1～S3）<br>`php-sast-phase2-execution-plan.md`（二期状态） |

---

## 2. 总体判断

| 阶段 | 状态 | 说明 |
|---|---|---|
| 一期（Worker 接线、污点、规则、Laravel/ThinkPHP） | ✅ 已完成 | TODO-021～023 收口；2026-09-12 达成一期完成定义 |
| 二期（多态、五框架、增量/分片、规则外置、精度） | ✅ 已完成 | TODO-025～030/032 收口 |
| 三期 Neo4j 图能力（M-G1～M-G5 + M-R2a） | ✅ 代码已落地 | TODO-037～041、TODO-043 |
| **M-R 生产认证收口（TODO-042～046）** | ⚠️ 大部分未完成 | 见 §3 |
| **三期运营面（M-Q1/Q3～Q6）** | ❌ 未做 | 见 §5 |
| **框架精度 backlog** | ⚠️ 已知限制登记 | 见 §4 |

**一句话**：分析内核与图能力已接近可用；当前主要缺口在 **Neo4j 生产认证**、**HTTP 生产路径未全局启用**、**框架路由精度** 与 **三期运营/规模化**。

---

## 3. M-R 生产认证（最高优先级）

来源：`php-sast-callchain-residual-closure-plan.md` 弱项 W1～W5 → 里程碑 M-R1～M-R3。

### 3.1 里程碑总览

| 台账 | 里程碑 | 状态 | 摘要 |
|---|---|---|---|
| TODO-042 | M-R1 图等价性与查询性能认证 | **部分完成**（根台账 TODO-035） | 规范化 diff 单测 + CI 脚本入库；10 万行 p95 需 live Neo4j |
| TODO-043 | M-R2a 多态边 `primary`/`targetsCount`/溢出聚合 | **已完成** | 2026-09-16 代码落地 |
| TODO-044 | M-R2b AI `phpGraphNeighborhood` | **基本已完成** | 代码已落地；真实项目联调待补 |
| TODO-045 | M-R2c HTTP 探活/降级/flags 对齐 | **部分完成** | 探活缓存与降级已有；全局 HTTP 默认仍关 |
| TODO-046 | M-R3 `maxCallDepth` + `$fn` 第一刀 | **部分完成** | 深度帽与字面量 `$fn` 已有；启发式与边角待补 |

依赖建议：M-R1 可先于或并行 M-R2；M-R3 建议在 M-R2a 契约稳定后深化。

---

### 3.2 M-R1 / TODO-042 — Neo4j 图等价性与性能认证（待开发）

**目标**：用可复现脚本证明增量子图替换与同 revision 全量重建在业务图上等价；读侧查询在约 10 万行合成项目上满足 SLA。

**缺失交付物**：

| 交付物 | 说明 | 当前状态 |
|---|---|---|
| `scripts/ci/php-neo4j-graph-equiv.sh` | 增量 vs 全量规范化 graph-diff 为空 | ✅ 入库；默认跑 `PhpGraphSnapshotServiceTest`；live 需 `PHP_GRAPH_*` |
| `scripts/ci/php-neo4j-query-perf.sh`（或扩展 `php-sast-perf-baseline.sh`） | 四端点 p95 报告 | ✅ 入库；无 `PHP_GRAPH_BASE_URL` 时 SKIP，不宣称 10 万行 SLA |
| 真实 Laravel 抽查清单 | `entry-chains` 与 Worker `entryReach` 交叉验证 | ⚠️ 未环境化验收 |

**锁定 SLA**：

| 项 | 要求 |
|---|---|
| 数据规模 | 约 10 万行合成 PHP 项目写入 Neo4j |
| 端点 | `entry-chains` / `paths` / `neighborhood` / `graph-stats` |
| 参数帽 | `maxHops≤8`；`neighborhood.hop≤2` |
| 性能 | **p95 < 500ms** |

**验收 checklist**：

- [x] 规范化 graph-diff 为空，脚本可复现（乱序同图 `totalChanges=0`）
- [ ] 10 万行查询 p95 < 500ms，数字回写文档（脚本已入库，待 live Neo4j）
- [ ] vendor 路径下 0 个业务 Method 节点；finding 无 HIGH 来自 vendor
- [ ] 真实 Laravel 抽查至少完成一次并记录结果

---

### 3.3 M-R2a / TODO-043 — 多态边元数据（已完成）

**已实现**：

- CALLS 边：`primary` / `targetsCount` / `aggregated` / `polymorphic`
- 扇出 `n > 20`：最多 20 条真实边 + 1 条溢出聚合边
- 触及：`PhpCallGraphEdgeBuilder`、`MethodRepository` MERGE、前端 polymorphic 虚线

规格：`php-sast-mr2a-calls-edge-enhancement.md`

---

### 3.4 M-R2b / TODO-044 — AI 图邻域上下文（基本已完成）

**已实现**：

- `CallChainAuditContext.phpGraphNeighborhood` 字段
- `CallChainCodeExtractor.buildPhpGraphNeighborhood`：优先 `entryReach`，再 Neo4j 邻域 Top5 callers
- `AuditPromptBuilder`：PHP 方言下追加「## 图邻域（调用方 Top5 / 入口可达）」
- Neo4j 失败静默跳过，不阻断 AI 审计

**残余**：

- [ ] 真实 Laravel/ThinkPHP 项目上的候选命中率、耗时与 Prompt 质量联调
- [ ] 文档台账（`php-sast-callchain-residual-closure-plan.md` §10）仍标「待开发」，需回填为已完成/部分完成

---

### 3.5 M-R2c / TODO-045 — HTTP Worker 生产路径（部分完成）

**已实现**：

| 能力 | 锚点 |
|---|---|
| capabilities 探活缓存 TTL 60s | `PhpAnalysisWorkerClient.CAPABILITIES_CACHE_TTL_MS` |
| HTTP 失败 → CLI 兜底 | `degraded=http_to_cli` |
| Worker 全不可用 → 正则降级 | `degraded=regex`（§10.1 红线：无 HIGH、不产合成图） |
| php-deep overlay | `docker-compose.php-deep.yml`：`http-enabled=true`，memory **1536m**（防 1GiB zip OOM） |

**仍缺 / 未决策**：

| 项 | 说明 |
|---|---|
| 全局 `http-enabled` 默认 | 仍为 **`false`**；须 **M-R1 跑绿** 后再评估全局翻 `true` |
| php-deep 全栈稳定性认证 | HTTP 主路径在生产推荐栈上的长期稳定性未验收 |
| `contracts/feature-flags.md` | 与实装表述的最终对齐（部分已写，待 M-R1 后收敛） |

**配置矩阵（锁定）**：

| 环境 | `analysis.php.worker.enabled` | `analysis.php.worker.http-enabled` |
|---|---|---|
| 本地 `application.properties` | `true` | **`false`** |
| `docker-compose.php-deep.yml` | 随栈开启 | **`true`** |
| `application-docker.properties` | ENV 覆盖 | ENV 默认 `false`，php-deep overlay 覆写 |

---

### 3.6 M-R3 / TODO-046 — 深度自适应 + 二阶动态第一刀（部分完成）

**已实现**：

| 能力 | 说明 |
|---|---|
| 默认深度 | Worker `MAX_CALL_DEPTH = 8` |
| 有图候选时加深 | Java `PhpStaticAnalysisEngine`：候选非空时 `maxCallDepth=12` |
| CLI / HTTP 透传 | `--max-call-depth` / body `maxCallDepth` |
| `$fn = 'foo'` 字面量 | 可解析目标，fixture 在 `MaxCallDepthAndDynamicFnTest` |
| `$fn` 非字面量 | 产出 **CANDIDATE**（设计如此，替换「整段跳过」） |
| `entryReachTruncated` | Worker 标记 + Java `UnifiedFinding` 消费 |

**仍缺 / 已知限制**：

| 项 | 说明 |
|---|---|
| 候选规模启发式 | ✅ 2026-09-18 已实现：候选 ≤10 → 深度 14，其余 → 12（Java `resolveRequestedMaxCallDepth` + Worker `ABSOLUTE_MAX_CALL_DEPTH=14`，双侧测试覆盖） |
| 显式深度解钳 | ✅ 2026-09-21 T-01（TODO-055）：无图候选时显式 `--max-call-depth` 亦可至 14（此前钳回 8 静默失效） |
| 条件升档 | ✅ 2026-09-21 T-01：`depthEscalation` 开关（CLI `--depth-escalation` / HTTP body / Java `analysis.php.worker.depth-escalation`，默认关、php-deep overlay 开）——Phase B 触帽丢弃前沿非空时加深 +4 重跑（8→12→14） |
| entryReach 三值 | ✅ 2026-09-21 T-01：finding 增 `entryReachStatus ∈ {reachable, truncated, isolated}`；truncated 用无帽反向 BFS 取回真实链，消灭「PROVEN 落库但 entryReach=[]」 |
| `__invoke` 边角 | ✅ 2026-09-21 T-02（TODO-056）：`$obj($tainted)` 接收者类型已知时解析 `__invoke`（fixture `closure/invoke-object.php`） |
| Reflection / `call_user_func_array` | ✅ 2026-09-21 T-03（TODO-057）：字面量目标合成真实调用（`reflection-invoke` / `call-user-func-array-literal` fixture PROVEN）；动态目标（名称受污点控制）CANDIDATE + `dynamicDispatch` 分诊元数据 |
| Neo4j 读侧深度 | **仍 1..8**（防大图爆炸，刻意不变）；T-07 已补 `hopsCap`/`truncated` 诚实回显（三端点 meta + 前端钳制提示） |
| Yii URL / CI3 路由 | **本轮不关闭**，登记为框架 backlog（§4） |

**验收 checklist**：

- [x] 候选收窄场景污点深度可达 12；无候选仍 8（`MaxCallDepthAndDynamicFnTest`）
- [x] 显式请求 12（无候选）生效；缺省仍 8（T-01 解钳回归）
- [x] 升档开启时 9 跳 PROVEN 检出；关闭时与现状一致（`testDepthEscalationReachesDeepSinkWithoutExplicitDepth` / `testDefaultCapStillMissesDeepSink`）
- [x] `$fn` 字面量 fixture 贯通；非字面量 CANDIDATE
- [x] Reflection / `call_user_func_array` fixture 补齐且门禁绿（`vanilla/dynamic-fn/`）
- [x] Neo4j 查询帽回归测试仍为 1..8（`PhpGraphQueryServiceTest` 16 用例绿）

---

## 4. 框架与引擎精度 backlog

来源：二期 M-P2、M-R3、commercial guide §1.2 / §4.2。

| 项 | 现状 | 影响 |
|---|---|---|
| **Yii URL rules** | 未全覆盖 | 非常规入口可能漏识别 → `NOT_REACHABLE` 或空 `entryReach` |
| **nullsafe 调用丢边** | ✅ TODO-065 已收口（2026-09-23，批次 A）：`NullsafeMethodCall`/`NullsafePropertyFetch` 图侧归一为普通 instance 边（`to` 不带 `?`，ADR-1），可达性不再误降 `isolated`；`ExtractCache` 引擎版本 bump v4 | 批次 B ✅ 批次 C ✅（2026-09-23）：闭包形参 ADR-2（pushClosureScope/runClosure 注入）、enum 符号 ADR-3（kind='class'+isEnum，parent=null，interfaces 仅显式 implements）——三批全部收口；残余仅登记项（enum 合成方法 cases()/from() 断链、isEnum Java 图侧不透传、knownGraphBlindSpots 输出） |
| **CI3 路由配置** | `Routes.php` 解析有限 | 靠控制器入口兜底，配置驱动路由可能漏 |
| **Symfony annotation** | 优先 `#[Route]` attribute | 注释路由兼容有限 |
| **`__invoke` 边角** | ✅ T-02 已收口（2026-09-21）：`$obj($tainted)` 解析 `__invoke` 目标 | — |
| **二阶动态** | ✅ T-03 已收口（2026-09-21）：数组对/`'Cls::m'` 存变量/Reflection 字面量合成；`$$var`、`$fn` 不可解析、Reflection 动态维持 CANDIDATE（+`dynamicDispatch` 元数据分诊） | 剩余：`use function` 导入短名、非字面量反射参数 |
| **闭包形参** | ✅ T-02 已收口（2026-09-21）：closureOf 注册表 + pseudo-callee 合成 + HOF 表（array_map 等 6 族）+ 属性闭包跨方法 | 剩余：数组字面量内嵌闭包（`['k'=>fn]` 整组赋值形态）不经槽位绑定 |
| **深度帽截断** | ✅ T-01 已收口（2026-09-21）：解钳 + 条件升档 + `entryReachStatus` 三值 | 关升档时 9 跳仍漏检（性能保守，默认关） |
| **净化包装误报** | ✅ T-05 已收口（2026-09-21）：参数档位返回摘要（`return intval($x)` 包装判净、透传保真） | 交叉参数敏感（`pick($a,$b)` 只看 $b）仍保守透传 |
| **Source 遮蔽粒度** | ✅ T-04 已收口（2026-09-21）：按调用文件命名空间判定（同 ns 遮蔽、跨 ns 不遮蔽、全局定义仍全项目遮蔽） | — |
| **合成评测集 ≠ 真实召回** | 210 样例 `--strict PASS` | 100% 表征已建模形态，**不等同真实项目召回率** |
| **include 作用域内联** | ✅ TODO-066 已收口（2026-09-23）：函数内 include 模板局部污点传入、被包含文件顶层 return 流回；字面量路径白名单求值（`IncludePathResolver` 双侧共享）、环防去重+深度帽 4、图侧档案化不建 CALLS（ADR-C） | 残余：`extract($data)` 变量展开、include_path 流语义、变量路径图侧结构关系（登记不修） |

---

## 5. 三期运营面（M-Q 系列，整体未做）

来源：`php-commercial-grade-sast-execution-guide.md` §19、§4.2。

| 里程碑 | 内容 | 状态 |
|---|---|---|
| **M-Q1** | SCA 联动收口（Composer 依赖与 SAST 联动） | ❌（窄切口已落地：ThinkPHP CVE-2018-20062 情报 + mergeTask 与签名去重；完整 M-Q1 仍开放） |
| **M-Q2** | 路径敏感、闭包 byref、静态属性槽等精度深化 | ✅ TODO-032 已收口 |
| **M-Q3** | 规则市场 UI / 运营面板 | ❌ |
| **M-Q4** | 规模化：50 万行、常驻引擎、并发解析、全局增量耗时 **<30%** | ❌ |
| **M-Q5** | AI 协同增强 | ❌ |
| **M-Q6** | 合规报告 | ❌ |

**M-Q4 架构级约束（当前阻塞规模化）**：

- Worker 侧 `php -S` 进程模型，无 pcntl 常驻引擎
- Java 侧 `completedResults` 为单实例 `ConcurrentHashMap`，**水平扩副本前需改造**
- 全局增量 <30% 依赖常驻引擎，属 M-Q4 首项

---

## 6. 产品与交互残余

来源：`php-sast-contextual-call-chain-design.md`、`commercial guide` §15。

### 6.1 上下文调用链（S1～S3）

| 切片 | 状态 | 说明 |
|---|---|---|
| **S1** CLI 接受 zip/phar | ✅ | `CliApplication` + `ZipArtifactExtractor` 共用 HTTP 管线 |
| **S2** `entryReach` → `relationship` + `mapperCallerGraph.chains` | ✅ | `PhpFindingPersistenceService.toFindingCallGraphJson` |
| **S2** 空链文案 | ✅ | 无 `relationship` 时统一「暂无调用链数据」 |
| **S3a** 根路径 / `.php` hop 硬化 | ✅ | `FileUploadController.looksLikeArchiveEntryHint`、前端 `language=php` |
| **S3b** AI `php:` 帧取码 | ✅ | `CallChainCodeExtractor.resolvePhpMethodBlock` |

**可选小补丁（非阻塞）**：

- Worker `entryReachTruncated: true` 与 `mapperCallerGraph.truncated` 映射——Worker 侧已写标记，前端截断展示可继续增强（T-01 起另有 `entryReachStatus` 三值可消费）

### 6.2 其他 UI / 能力位

| 项 | 状态 |
|---|---|
| AST tab / 跳转定义（by-file） | ❌ 按能力位关闭；PHP 仅开放 callGraph tab |
| 真实 Laravel 截图 / 体验锁定 | ⚠️ 非阻塞，未完成 |
| 规则管理页 PHP tab | ✅ 已完成（§15.5） |
| 关系图页 PHP 工作区 | ✅ M-G5 已完成 |
| 漏洞列表 `entryReach` 侧栏 | ✅ 已完成 |

---

## 7. 架构性非目标（短期不解决）

分层铁律见 `php-sast-sota-neo4j-design.md`：

| 非目标 | 说明 |
|---|---|
| k-CFA / 上下文敏感 | `capabilities.contextSensitive=false`，产品定义不上 |
| 完整堆 / 指针分析 | 一期/二期非目标 |
| PHP 接入 `SastRuleNeo4jEngine` | 走 `PhpGraphCandidateService` + Worker 验证 |
| LLM 替代污点证明 | AI 仅复核 PROVEN/CANDIDATE |
| CALLS 边承载值流 | 禁止 `argumentMap` / flows 边写入 Neo4j |
| 正则作为主扫描方案 | Worker 不可用时降级兜底（无 HIGH、不产合成图） |

---

## 8. 部署与运行注意事项

| 场景 | 风险 / 建议 |
|---|---|
| **出厂默认** | `worker.enabled=true`，`http-enabled=false` → **CLI 为主路径** |
| **zip 制品扫描** | 须 Worker 内解压（S1 已修）；勿在 Java 侧预解包 |
| **生产推荐** | 叠加 `docker-compose.php-deep.yml`（HTTP + 1536m memory） |
| **大 zip OOM** | 旧 512m 配置下接近 1GiB 解压可能 OOM，`finally` 不跑 → `/tmp` 泄漏 |
| **Worker 不可用** | 正则降级：`callGraph` 空 → 缺陷页「暂无调用链数据」 |
| **评测 vs 真实** | `eval/php-sast` 210 样例达标；真实项目验证见 TODO-021（已做 Laravel/ThinkPHP 骨架），大规模回归仍依赖 M-R1 |

---

## 9. 建议优先级与排期

| 优先级 | 内容 | 预估 |
|---|---|---|
| **P0** | M-R1：等价性 CI + 查询 SLA + 真实项目抽查 | 3～4 人日 |
| **P1** | M-R2c：php-deep 全栈 HTTP 认证 → 评估 `http-enabled` 全局默认 | 含于 M-R2 批次 |
| **P2** | M-R3：Reflection fixture、深度启发式、`__invoke` 边角 | 4～5 人日 |
| **P3** | 框架 backlog：Yii URL、CI3 路由 | 滚动 |
| **P4** | M-Q 运营面：规则市场、常驻引擎、SCA、合规报告 | ≈80 人日（三期总纲） |

```text
M-R1（图认证）──┬──> M-R2c（HTTP 全局默认决策）
                └──> 文档/台账回填

M-R2a ✅ ──> M-R3（深度/动态深化）

M-Q 系列：独立于 M-R，按产品排期
```

---

## 10. 文档与台账同步项

以下文档段落与代码实面存在滞后，实施 M-R 后应回填：

| 文档 | 需更新处 |
|---|---|
| `php-sast-callchain-residual-closure-plan.md` §10 | TODO-044/045/046 状态 |
| `php-sast-neo4j-graph-iteration-plan.md` §2 | 「性能基线待环境化验收」→ M-R1 结果 |
| `php-commercial-grade-sast-execution-guide.md` §1.2 | AI 邻域、HTTP、深度行 |
| `contracts/feature-flags.md` | `http-enabled` 收敛时间与全局默认策略 |

---

## 11. 附录：关键代码锚点

| 能力 | 路径 |
|---|---|
| PHP 扫描主引擎 | `backend-scan-orch/.../analysis/PhpStaticAnalysisEngine.java` |
| Worker 客户端 | `backend-scan-orch/.../analysis/worker/PhpAnalysisWorkerClient.java` |
| 调用链落库投影 | `backend-scan-orch/.../analysis/php/PhpFindingPersistenceService.java` |
| 图候选收窄 | `backend-scan-orch/.../analysis/php/PhpGraphCandidateService.java` |
| 污点引擎 | `php-analysis-worker/src/Taint/TaintEngine.php` |
| zip 解压 | `php-analysis-worker/src/Artifact/ZipArtifactExtractor.php` |
| AI 图邻域 | `backend/.../audit/ai/CallChainCodeExtractor.java` |
| php-deep 叠加 | `docker-compose.php-deep.yml` |

---

## 12. 变更记录

| 日期 | 变更 |
|---|---|
| 2026-09-17 | 初版：汇总 M-R 残余、框架 backlog、M-Q 运营面、S1～S3 与部署注意事项 |
