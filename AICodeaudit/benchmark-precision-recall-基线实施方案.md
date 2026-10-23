# benchmark precision/recall 基线实施方案（TODO-076 收尾 + TODO-162/A4 实施母方案）

> **状态**: 可开工（2026-10-23 就绪度评估）：离线确定性口径零外部阻塞；LLM 口径代码侧可先行、首次录制依赖模型环境（B 计划降级已内置）；多语言种子语料为唯一人工依赖（标注 4–6 人日）。
>
> **权威关系（本节为开工前置裁决，2026-10-23）**: 本文件是基准/评测轨道的**实施母方案**，统一离线 SAST 口径与 LLM record/replay 口径的实施细节；**需求定义与验收标准以《开发设计方案-AI能力六项问题整改.md》§5 A4（台账 TODO-162）为权威**，两文互引、不另立第二套指标口径。台账登记以 TODO-162 为主，交付时同步勾销 TODO-076 的两项残留（多语言种子语料、harness 真跑）。
>
> **实施现状注记（2026-10-23 下午更新：PR-B'~E 代码级完成，详见 TODO.md 台账 TODO-162 进度二）**:
> - **PR-B' [完成]**：`BenchmarkTaintEngineRunner`（真解析器+单方法污点核，六类 sink 建模）+ `BenchmarkGraphBaselineGateTest`（manifest 哈希防漂移/阈值门禁 0.05/类目活性/回退明细）+ 首版 golden `baseline.json`（P=0.667/R=0.058/tp6-fp3-fn97-tn92，浅链口径）。
> - **PR-C [完成]**：ci.yml `benchmark-regression` job（纯 JVM 无服务依赖；观察期 continue-on-error 两周后转硬门禁）。
> - **PR-D [基建完成]**：`BenchmarkReplayClient`（record/replay 夹具，INV-A3 字节级一致/未命中显式失败/模型漂移失败/API Key 永不入夹具；类位于 `backend/src/test`，物理不进生产 jar）+ 控制器 sampleVersion/export 端点 + 前端覆盖口径卡/样本版本/导出按钮。**四指标 harness 真跑待 M0 首录**。
> - **PR-E [完成]**：`eval/benchmark-seeds/` 45 例（规则外 53–60%）+ schema + README（双人复核 SOP）+ `BenchmarkSeedCorpusTest` 5 例结构锁。
> - **验证**：backend 全量 2474/0/0 BUILD SUCCESS；CI job 本地逐步模拟绿；前端 tsc 无新错 + vite build ✓。
>
> **实施现状注记（2026-10-23 首记，保留）**: 原 §4 三个 PR 中——PR-A（抽样+入库+解析）**实质完成**（198 例分层样本 + 全量 2740 行 CSV + seed=42 manifest 已入 `backend-scan-orch/src/test/resources/benchmark/`）；PR-B **半完成**（regex-Sink 口径 runner 已跑通并有基线快照断言：2026-10-19/198 例/seed=42，precision≈0.42、recall≈0.13——但为内联阈值，非 baseline.json golden；图引擎口径未做）；PR-C（CI 门禁）未做。A4 增量（replay 夹具/四指标 replay/多语言语料）未做。既有资产：`BenchmarkMetrics`（四组指标+召回增量负值如实落档）、`BenchmarkReport.tsx`（双模式对比表+四组指标+G5 结论数字）、`/api/ai-audit/benchmark/latest` 均已落地（TODO-076 进度，2026-09-24）。
>
> 2026-10-19 勘察（保留）：OWASP Benchmark 1.2 完整语料在本地 `.tmp/benchmarks/BenchmarkJava/`（2740 用例源 + `expectedresults-1.2.csv`），推翻了"语料未入库"的旧前提。

## 1. 语料资产（已入库）

- **入库现状**：分层抽样 198 例（`benchmark/cases/`）+ 全量 `expectedresults-1.2.csv`（2740 条标注：1415 true / 1325 false，11 个 category——pathtraver/hash/xss/crypto/ldapi/securecookie/trustbound/cmdi/weakrand/weakhash/xpath）+ `sample-manifest.json`（seed=42，抽样可复现）
- 本地全量源：`.tmp/benchmarks/BenchmarkJava/src/main/java/org/owasp/benchmark/testcode/BenchmarkTest*.java`（供全量口径切换，不入库）

## 2. 入库策略（已执行，决策记录）

原评审三选一，**已按选项 b 执行**：按 category×label 分层抽 198 例（每格 n≥9，统计代表性够、CI 分钟级）；抽样脚本一次性生成、seed 固定；CSV 全量入库供 a（全量）/c（CI 下载）切换。

## 3. 口径体系（与 A4 对齐，指标不双轨）

同一 runner 支持三种口径，报告统一 **bySource 双口径**（SAST/LLM 分列，复用 TODO-159 的 `discoverySource` 三值）：

| 口径 | 对象 | 指标 | 环境 |
|------|------|------|------|
| **regex-Sink** | 轻量正则 Sink 检测器 | precision/recall/F1 + per-category confusion | 纯离线（已落地） |
| **图引擎** | `SastRuleNeo4jEngine` 完整管线（testcontainers Neo4j） | 同上；顺带量化"regex Sink 能力"与"Source 分类过宽" | 离线 + Neo4j 容器 |
| **LLM（巡检 vs 守门人）** | GATEKEEPER vs PLAN+ROAM，replay 夹具下 ×3 遍 | **四指标：召回 / 误报 / 超集合规 / 成本**（定义见 `docs/一个引擎分方案/08-*.md`，`BenchmarkMetrics` 已实现） | 离线 replay（首录需模型） |

口径声明纪律：对外材料只能引用报告页数字；基线定位是**回归门禁（防退化）**，不作为对外精度宣称（OWASP 用例为合成代码，与真实仓库分布有偏差）。

## 4. Runner 设计（`BenchmarkPrecisionRecallRunner`，scan-orch）

1. 逐用例：以用例文件为单文件项目走最小管线（或直接 `SastRuleNeo4jEngine.executeForTaskDetailed` + 测试容器 Neo4j）产出 finding 集
2. 判定：用例命中任一 finding=报出（true positive 候选），与 csv 的 real 值比对
3. 汇总：总体+按 category 的 precision/recall/F1/confusion matrix → JSON
4. **golden 阈值**：`benchmark/baseline.json` 入库（按 category 的指标 + confusion matrix + 样本清单哈希）；runner 产出与 baseline 比对，阈值回退即红
5. 引擎口径开关：regex-Sink / 图引擎同一 runner 切换（LLM 口径见 §5）

## 5. LLM record/replay 夹具（并入自 A4 设计要点 2）

- **录制层**：`AuditLlmClient` 装饰器（位于 `src/test`，物理不进生产 jar，**禁止生产开启**），录制 `request hash → response` 到测试夹具目录，条目含 `model id + snapshot id`；开关 `benchmark.replay.mode` / `benchmark.replay.dir`（JVM 系统属性，缺一即纯透传）登记 `contracts/feature-flags.md`（测试/harness 专用）
- **replay 语义（INV-A3）**：夹具命中时离线运行，同输入两次结果**字节级一致**；不命中则明确失败（不允许静默穿透到 live）
- **四指标 replay 跑**：夹具就绪后离线跑 GATEKEEPER vs PLAN+ROAM ×3 遍，产出召回/误报/超集合规/成本——G5（自由巡检 vs 守门人的召回差）**正负都落档**
- **确定性风险（开工必验项）**：byte-identical 依赖供应商低温/固定 seed 输出——选录制模型前先验证同一请求重放三次输出稳定，否则改用"结构等价"（解析后 JSON 规范化比对）并在 baseline 注明口径
- **环境门槛 B 计划**：模型额度/中转站不稳定时，离线口径（§3 前两行 + 本节 replay）仍可在 CI 全量跑；live 冒烟降为周级任务（`nightly-benchmark.yml`，可选），不作为放量门槛

## 6. 多语言种子语料（并入自 A4 设计要点 3，唯一人工依赖）

- Java：OWASP 198 例（已有）；**Go / PHP / Node 各 ≥15 例人工标注**，必须含规则外类别（业务逻辑、框架误用、越权），占比 ≥30%
- `labels.schema` 已有 `source` 字段区分规则同源/独立标注（防"语料与规则同源→指标虚高"，A4 风险 R6）
- 标注 SOP：双人复核，标注一致性 ≥95%（验收口径）；入库目录与 schema 校验单测随语料交付

## 7. 实施批次（按就绪度重排，替代原 3-PR 计划）

| 批次 | 内容 | 前置 | 就绪度 |
|------|------|------|--------|
| ~~PR-A~~ | 抽样脚本 + 语料/标注入库 + csv 解析器 | — | **已完成**（2026-10-19） |
| **PR-B'** | 图引擎口径 runner（Neo4j testcontainers）+ 首版 `baseline.json`（数值入库前人工评审） | 无 | 零阻塞 |
| **PR-C** | CI `benchmark-regression` job（PR 必跑，离线口径）+ 阈值门禁 + 按 category 回退明细报告格式 | PR-B' | 零阻塞 |
| **PR-D** | replay 录制装饰器 + 夹具目录 + 四指标 replay runner + `BenchmarkReport.tsx` 增补（巡检 vs 守门人对比、scope 口径、样本版本、JSON 导出） | PR-C（复用 baseline 比对骨架）；**首录需模型环境** | 代码可先行，首录依赖 M0 |
| **PR-E** | 多语言种子语料（Go/PHP/Node）+ 标注 SOP 落档 + bySource 双口径入报告 | 标注人力（4–6 人日） | 人工依赖 |

CI 纪律（A4 §9）：基准 job 先 `continue-on-error` 观察两周再转硬门禁；阈值调整必须走 PR 并记录理由。

## 8. 风险与边界

- 单文件用例的调用链浅（入口→sink 1-2 跳），对图引擎偏简单——precision 数据可信度高于 recall 覆盖度；报告注明"浅链基准"口径
- Neo4j 依赖：CI 用 testcontainers（与 Flyway P3 冒烟共用 MySQL/Neo4j service 方案）
- OWASP 合成语料分布偏差——基线用于回归门禁，不对外宣称精度（§3 口径纪律）
- **byte-identical 依赖供应商确定性**（§5 开工必验项）——不满足则降级结构等价口径
- **语料与规则同源偏差**——规则外类别 ≥30% + 独立标注 + bySource 双口径三重缓解
- 基准 job 单次耗时目标：<15 分钟（离线口径）

## 9. 台账与连带收益

- 台账登记以 **TODO-162**（A4）为主；交付时同步回写 TODO-076（勾销"多语言种子语料/harness 真跑"残留）。估算 12–16 人日（语料标注占 4–6）。
- **连带收益**：PR-D 的 replay 夹具即 **W5（TODO-170 运行时收敛/删 NATIVE）的硬前置**——replay 等价裁判就绪后即可按 W5 四个 PR 推进内核收敛；建议 PR-B'→C→D 连续排期以最快解锁 W5。
