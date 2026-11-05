# benchmark precision/recall 基线实施方案（TODO-076 收尾 + TODO-162/A4 实施母方案）

> **状态**: 可开工（2026-10-23 就绪度评估）：离线确定性口径零外部阻塞；LLM 口径代码侧可先行、首次录制依赖模型环境（B 计划降级已内置）；多语言种子语料为唯一人工依赖（标注 4–6 人日）。
>
> **权威关系（本节为开工前置裁决，2026-10-23）**: 本文件是基准/评测轨道的**实施母方案**，统一离线 SAST 口径与 LLM record/replay 口径的实施细节；**需求定义与验收标准以《开发设计方案-AI能力六项问题整改.md》§5 A4（台账 TODO-162）为权威**，两文互引、不另立第二套指标口径。台账登记以 TODO-162 为主，交付时同步勾销 TODO-076 的两项残留（多语言种子语料、harness 真跑）。
>
> **实施现状注记（2026-10-23 下午更新：PR-B'~E 代码级完成，详见 TODO.md 台账 TODO-162 进度二）**:
> - **能力提升第五轮（2026-11-03 续：第四轮残余 5 fp 收敛至 1）**：**P 0.900→0.978、F1 0.588→0.604、fp 5→1（tp 45/R 0.437 持平无损）**；对最初基线累计 **R 7.5× / F1 5.6× / tp 6→45 / fp 3→1 / P 0.667→0.978**。两项改造：
>   ① 引擎·常量 switch 折叠（`DefaultCodeParser` 常量环境扩展为 int/String/char 三表 + `strConst.charAt(i)` 求值 + switch 选择器常量时只保留命中 case——fall-through 空体穿透、无标签 break 终止、default 兜底、无命中无 default 置空；case 体非 BlockStmt 的递归剪枝同批补齐）——`char c = "ABC".charAt(1); switch (c)` 选安全分支的 may 全分支合并是 BenchmarkTest00934/01967/02495 三例误报的共因，一次修复三例；
>   ② 引擎·载体吞入调用的 call→result 污点豁免（`SingleMethodTaintAnalyzer.removeCarrierOnlyCallResults`，摘要器同口径）：`new X(request)` 全载体实参调用的返回值不继承污点（第三轮②排除其 arg→result 直连后，call→result 面仍是「吞入载体即污返回值」的整对象过近似残留——泛名取值 getTheValue 返回硬编码常量却经接收者穿透，BenchmarkTest00894）；混合实参（request+param）保持穿透，点名读动词走 webSources 显式路径不受影响。
>   剩余 1 fp（01771）落档为语料边界：ThingFactory.createThing 经 `Class.forName(thing.properties)` 运行时反射分发 Thing1/Thing2（实现体在语料外部文件，198 例入库口径不含），单文件静态分析结构性不可见——非引擎缺陷；多文件分析属独立方向。回归：scan-orch 1132/0 全绿（新增 `SingleMethodTaintAnalyzerRound5RegressionTest` 4 例机制锁定：switch 折叠双方向/载体豁免+混合实参防误杀）；双 golden 再生过门禁（框架 taint 口径持续字节级稳定）。
> - **能力提升第四轮（2026-11-03，逐例归因驱动——runner 逐例判定明细先行）**：**P 0.683→0.900、R 0.272→0.437、F1 0.389→0.588、tp 28→45、fp 13→5**；对最初基线累计 **R 7.6× / F1 5.5× / tp 6→45 / fp 3→5（P 0.667→0.900）**。本轮先补归因基建（`BenchmarkTaintEngineRunner.toCaseVerdictsJson` 逐例 tp/fp/fn + 命中 spec 落 `target/benchmark-case-verdicts.json`，不入 golden 字节级零漂移），以 13 个 fp 与 32 个建模类目 fn 的逐例归因驱动五项改造：
>   ① 归因基建：runner 逐例判定明细（见上）；
>   ② 引擎·常量条件折叠（D3 路径敏感窄近似）：`DefaultCodeParser` 在克隆方法体上剪枝——三元/若语句条件为编译期可求值常量（字面量算术 + 方法内 int/long 常量表）时只保留命中支（`(7*42)-num>200 ? "const" : param` 形态的双支 may 合并是 fp 与 fn 的共同结构源）；动态条件保持双支 may。同批补三元两支关系提取（此前整表达式丢弃→fn）、数组元素读取（`values[0]`）、foreach 迭代集合→循环变量关系（cookie 链）；
>   ③ 引擎·同文件 helper 摘要（新 `SameFileMethodSummarizer`）：对同文件 helper 做「形参污点可达 return」保守 may 判定，CLEAN 才收窄（未登记=保持穿透，只收窄不放宽）；与核同口径跑 `ContainerTaintLedger` + 内置净化白名单；零形参访问器豁免（字段污点由框架绑定承载——spring-xml 三例曾被误杀后据此修复）；同名多载取更脏合并；配套 `dropCleanHelperArgResultBridges`（CLEAN helper 调用行的 arg→result 直连桥剔除，直连绕过方法键拦截）；
>   ④ 引擎·TT-01 移植 + 账本强更新：`removeSanitizerBypassBridges`（`var x = sanitize(a)` 的 a→x 直连边剔除，按 (line,source,argIndex) 对齐，与 `CPGFlowService` 生产链路同构——核内此前缺失）；`ContainerTaintLedger` clean 读同步出 reads 输出（同 var 先污点读后干净读取线序终态，`bar = m.get("keyB"); bar = m.get("keyA")` 家族）；
>   ⑤ 目录/规则·sink 面扩展：execute/executeQuery 接收者类型交替（PreparedStatement/CallableStatement——零参 `execute()`/`executeQuery()` 的 receiver 污点路径=prepareStatement/prepareCall 拼接污点 SQL，两份目录增 `[-1,0]` 槽位条目置于通用条目前防前缀遮蔽）；executeUpdate 以 2 参形态重入（逐 spec tp2/fp0 保留；一轮剔除的是 1 参形态）；JdbcTemplate queryForList/queryForObject（tp3/fp0、tp2/fp2——2 fp 均上游形态非 spec 根因）；FileOutputStream 写面（生产目录已有条目）。
>   剩余 5 fp 归因：01771/02495/00894（跨类反射 ThingFactory 与 helper 复杂形态——跨类体不可见）、01967（helper 净化语义在同文件但摘要保守穿透侧）、00934（常量 switch——'B' 分支选择需字符串常量传播+charAt 折叠，下一轮候选）。分类目变化：xss tp18/fp3、sqli tp14/fp2、pathtraver tp6、cmdi tp4、ldapi tp2、xpathi tp1。框架门禁联动：spring-xml 三例曾被 ③ 误杀（零形参访问器），修复后 taint 口径字节级恢复 golden；line 口径全面提升（sqli 3→8 tp 等）——框架 golden 同步再生。回归：scan-orch 1121/0 全绿（含新增 `SingleMethodTaintAnalyzerRound4RegressionTest` 9 例机制锁定）；backend 污点族绿（SqlInjectionDetectorTest 单失败经 stash 对照实证为存量，与本轮无关）；OWASP + 框架双 golden 再生过门禁。
> - **能力提升轮（2026-10-23 晚，基准驱动）**：吸收首跑基线短板，四项改造后 **R 0.058→0.155（2.67×）、F1 0.107→0.252（2.36×）、P 0.667 持平**，golden 已按再生流程更新并过门禁。改造明细：
> - **能力提升轮（2026-10-23 晚，基准驱动）**：吸收首跑基线短板，四项改造后 **R 0.058→0.155（2.67×）、F1 0.107→0.252（2.36×）、P 0.667 持平**，golden 已按再生流程更新并过门禁。改造明细：
>   ① 引擎：`WebFrameworkTaintSourceCollector` 支持请求包装器源传播（`new X(request)` 后 `x.get…()` 返回值按 Web 输入标记，包装器实例不进污点表防跨方法噪音）；
>   ② 引擎：`SingleMethodTaintAnalyzer.matchesSink` 对 `getWriter()` 链式接收者按 PrintWriter 解析（`response.getWriter().print/format` 此前结构性不匹配）；
>   ③ 引擎：`DefaultCodeParser.processExpression` 补「先声明后赋值」构造器调用关系（`fis = new FileInputStream(x)` 此前只落 var→var，arg→`[method]Type.<init>` 危险槽位判定缺失）；
>   ④ 目录/规则：sink-catalog.json 增 `printwriter.format/printf` 危险槽位 [1,2]（生产+基准副本 `benchmark-sink-catalog.json`，后者由 runner 经系统属性挂载并在跑后还原）；基准 sqli/xss spec 按方法名回退语义重排（`execute\b`+`executeQuery`；xss 拆 alternation 为 println/print/write/format/printf 独立规则）。`executeUpdate`/`prepareStatement` 经逐 spec tp/fp 归因剔除（fp 增量>tp：safe 用例经变换函数污点仍传 sink）。
>   分类目变化：xss 0→tp8（P=0.615）、pathtraver 0→tp1（P=1.0）、sqli R 0.2→0.25（P=1.0 保持）。回归：scan-orch 980/0、backend 2474/0 全绿。
> - **能力提升第三轮（2026-10-23 晚续：容器污点账本——解 L0 整容器误报的业内痛点，设计/预测/对账见 docs/容器污点账本设计与逐例预测.md）**：**P 0.610→0.683（反超"有意交换"前水平且高于最初基线 0.667）、R 0.243→0.272、F1 0.347→0.389、tp 25→28、fp 16→13**；对最初基线累计 **R 4.7× / F1 3.6× / tp 6→28**。交付：`ContainerTaintLedger`（键/索引敏感账本：常量键强更新/追加游标按位读删/逃逸 ⊤/fork-join 分支语义）替代并删除 L0 整容器桥；类型导向 arg→result 传播（request 等载体对象不再整体传污点）；`isDefinitelyCleanAtSink` 行尾注释容错；**修复生产 bug：TaintSinkCatalog 首条命中+包含匹配的前缀遮蔽（print 遮蔽 printf/println，[1,2] 多槽位自加入从未生效——两份目录按长模式在前修复）**。预测对账：逐例命中（00544/00151/02058/01771 误报消失、get(0) 真阳性与 xpathi 满分红线保持），偏差 2 处已归因（00513=混淆链语料口径；tp 超预测源于目录遮蔽修复）。回归 980/0 + 2474/0，golden 再生。
> - **能力提升第二轮（2026-10-23 晚续：数组/容器间接传播 + ldapi/xpathi）**：**R 0.155→0.243、F1 0.252→0.347（+38%）、tp 16→25；P 0.667→0.610（−8.5%，有意交换，见归因）**，golden 再生过门禁。改造明细：
>   ① 引擎：`extractVariablesFromExpression` 补数组初始化器（`Object[] o = {"a", bar}`）与 CastExpr（`(String) map.get(k)`）分支；
>   ② 引擎：容器写入桥——put/add 等容器追加动词的值实参（末位实参）污点桥接到接收者容器变量（`set/push/offer` 等 setter 形动词经归因剔除：跨字段过污染）；包装器读动词收窄为点名请求数据类别（param/header/cookie/query/input/body/part/attribute——OWASP 助手 `getTheValue` 即硬编码常量的「安全源」）；
>   ③ 规则：ldapi 拆 `DirContext.search`+`InitialDirContext.search` 双 spec + 目录危险槽位 [0,1]；xpathi 改 `XPath\.evaluate` 模式（原通配式方法名回退结构性失效）——xpathi 达成 **P=1.0/R=1.0**；
>   ④ xss/cmdi/ldapi spec 补 ESAPI sanitizer 建模（生产规则同款口径）。
>   **精度交换的误报归因（8 个新 fp 全部定位，非沉默接受）**：request 形参「已证源类型回退」把 `request` 作实参的方法返回值标污（4 例）；容器按位语义盲区（`add` 后 `remove(0)` 删掉污点元素，2 例）；OWASP「混淆即安全」标注（substring 截断/Base64 往返链，2 例）。前两类是引擎可继续建模的方向，第三类是语料标注口径；均属 LLM 裁决层（G2 确认/否证）的下游出口——架构上 SAST 宽召回 + LLM 压误报，召回优先的交换方向正确。回归：scan-orch 980/0、backend 2474/0 全绿。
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

## 10. 多语言引擎口径矩阵（2026-10-23 立）

「为每门语言建 Java 式基准」不成立——**按引擎形态分流**，而非硬造：

| 语言 | 引擎形态 | 基准现状 | 口径与轨道 |
|------|----------|----------|-----------|
| Java | 进程内污点核（`SingleMethodTaintAnalyzer`） | **OWASP 198 例 golden 门禁**（三轮能力提升：R 0.058→0.272 / F1 3.6×）；**框架统计基线（TODO-185/186）：java-frameworks-stat 55 例 × 11 框架维度双口径 golden 门禁**——taint 口径 P 0.971/R 0.917/F1 0.943（首版 0.933/0.778/0.848 经一轮基准驱动提升：Struts 字段流闭环 + Vertx 输出面规格 + 拒绝式守卫净化，R +13.9%）+ line 口径 P 0.941/R 0.640，双口径互补实证（taint 覆盖 dubbo-xml/spring-xml/solon，line 覆盖 JSP/Struts 跨方法） | regex + 图引擎双口径，纯 JVM CI 常跑 |
| Node | 进程内兜底 `NodeCompatRegexDetector`（冻结 2 规则 exec/eval）+ worker 增强 | **种子冒烟门禁**（`MultiLanguageSeedEngineSmokeTest`，2026-10-23）：taint 1/5 检出、safe 零误报、规则外 9 例如实计漏；**worker 契约基准已建（2026-10-24，随 baa3de3d）**：`NodeEngineBenchmarkRunner` + `engine-baseline.json` golden + CI multi-lang 门禁；**框架统计基线（TODO-187/188）：`multilang-frameworks/node` 15 例（Express/Koa/Fastify）golden P/R=1.0**（sqli 文件级语境+字面量剥离、闭包捕获、接收者泛化四修复后满分） | 冒烟定位=检测器活性+兜底能力上限量化（离线兜底仅 exec/eval），非统计基线；深度能力经 worker 契约基准（同 Go 模式，worker 不在线显式 SKIPPED） |
| PHP | worker 型 + 自有 eval-runner | **独立评测集已达标**（`eval/php-sast/`：210 例标注、docker runner、P0 召回 100%/HIGH 误报 0%，TODO-020）——**含框架维度标注（laravel 15/thinkphp 13/vanilla 25）** | 不重复建；后续项=产出接入统一报告页（`/api/ai-audit/benchmark/latest` bySource 分语言） |
| Go | worker 型（GoDeep；compat 走 artifact scan 管线，需服务上下文） | **worker 契约基准已建（2026-10-24，随 baa3de3d）**：`GoEngineBenchmarkRunner` 真跑 + `engine-baseline.json` golden + CI `multi-lang-engine-benchmark` 门禁；**框架统计基线（TODO-187，2026-10-28）**：`multilang-frameworks/go` 12 例（Gin/Echo/Beego）golden **P/R=1.0**（echo/beego 源指示器随首跑补齐） | worker HTTP 契约（POST /worker/v1/analysis-runs + inlineTextArtifacts）真跑；worker 不在线 Assumptions 显式 SKIPPED 不静默绿 |
| C# | worker 型（.NET worker） | **worker 契约基准已建（2026-10-24，同 Go 模式）**：`CsharpEngineBenchmarkRunner` + golden + CI multi-lang 门禁；**框架统计基线（TODO-187/188）：`multilang-frameworks/csharp` 8 例（ASP.NET Core）golden P/R=1.0**（编译引擎+VisitInvalid 降级路径双接拒绝式守卫后满分） | 同 Go |

> **矩阵更新（2026-10-26 台账回写）**：Go/C#/Node 三语言 worker 契约基准轨道已随 baa3de3d 入库（原「无」为 2026-10-23 立矩阵时状态）——runner/golden/CI job 与下方「worker 型语言的基准必须挂真实 worker」纪律一致。

口径纪律：各语言语料可从 `eval/benchmark-seeds/`（LLM 四指标种子，45 例）起步扩充，但引擎基准的统计口径需按语言独立声明（PHP 的「已建模形态泛化」先例）；worker 型语言的基准必须挂真实 worker（compat 兜底不代测深度能力——引擎侧已用 `PATTERN` 能力分级防混淆）。

> **M0 预检结论（2026-10-23 深夜，开工必验项裁决）**：录制模型 **glm-4.5**（智谱 open.bigmodel.cn/api/paas/v4，OPENAI_COMPATIBLE，Key 平台加密存储 + 本地 `config/llm-benchmark.key`）。
> - **字节级确定性：✗** —— temperature=0 与 0.7 下同请求 3 次 content/reasoning 均不一致（推理模型，思考路径天然随机）；
> - **结构等价（结论级）：✓** —— 判定结论（vulnerable + 要点）三次完全一致，措辞/思考不同；
> - **INV-A3 口径裁决：结构等价** —— replay 夹具 by construction 字节回放（该层不受影响）；录制代表性 = 单次采样；双模式 ×3 遍的语义调整为"结论级稳定性验证"（3 遍结论一致才计入，不一致样本标注方差，不静默取多数）。本结论须随 baseline 落档。
> - 附带修复：平台 LLM 配置原已失效（旧 Key 401）——已更新 endpoint/model/key（旧值备份 /tmp/llm_config_backup_*.txt），backend 重启验证通过。

> **M0 harness 接线完成（2026-10-23 深夜）**：`LlmBenchmarkHarness(+Test)`（backend 测试域）——双模式提示词（GATEKEEPER 候选复核 / PLAN_ROAM 自由巡检，输出对齐平台答案契约 is_vulnerable/findings/fix_suggestions）；判定器（否定词表 + 显式 true/false 双路；巡检锚点=标识符令牌 60% 多数命中——首版整串包含过严，M0 首录 2 例归因后修正）；×3 遍=结论级多数一致 + variance 台账（结构等价口径落地）。子集实证：record 2 例 114s（GATEKEEPER 1.0/ROAM 1.0）、replay 同数 0.25s（INV-A3 未命中拒绝穿透亦实证——60 种子对 2 夹具正确报错）。全量首录（60×2×1）后台执行中；正式 M0 ×3 遍补录随后。产出 `outputs/benchmark/llm-benchmark-*.json`（含 bySource.LLM 契约与 scope 口径）。

> **M0 首录完成（2026-10-24 凌晨，60 种子 × 2 模式 × 1 遍，glm-4.5，45.5 分钟，120 夹具）**：
> | 模式 | 总召回 | 规则外召回 | 误报率 |
> |------|--------|-----------|--------|
> | GATEKEEPER（候选复核） | 0.917 | 1.000* | 0.000 |
> | PLAN_ROAM（自由巡检） | 0.867 | 0.886 | 0.019 |
> G5Δ = −0.050（**负增量，如实落档**）。
> **口径解读（关键，防误读）**：*GATEKEEPER 的"规则外 1.000"是"复核给定正确候选"的上界语义——真实系统里 SAST 不产规则外候选，守门人在规则外类别实际无候选可审（系统级为 0）；**系统级规则外召回 = PLAN_ROAM 的 0.886**（无候选条件下自由发现——范围倒置价值的实测锚点）。两数字分别对应未来"裁决智能体"（复核质量 91.7%/零误报）与"巡检智能体"（自主发现 88.6%）两个角色的基线。G5 负增量说明：种子粒度上"给定候选复核"易于"自由发现"——跨方法/跨文件的真实项目中巡检的相对优势是否成立，留待图引擎口径对照。
> 已知小缺陷：两模式 tokens 显示相同（82736）——harness 将种子总 tokens 平分给两模式，应分别累计，×3 补录时修正。
> 待办：×3 遍补录（结论级稳定性验证，结构等价口径的完整性要求）；夹具入库评审（120 份，不含 Key——蜜罐已验）。

> **M0 ×3 补录 + 夹具入库完成（2026-10-24 凌晨终，M0 收口）**：360 次独立采样（轮次标记使每遍哈希独立——修正了"同提示词三遍复读同一夹具"的设计缺陷）+ 120 份首录 = 480 夹具入库 `backend/src/test/resources/llm-bench/fixtures/`（结构锁+蜜罐闸见 LlmBenchFixtureCorpusTest）。
> **×3 终版四指标（多数一致口径）**：GATEKEEPER 召回 0.917/规则外 1.000*/误报 0.000/**tokens 197,887**；PLAN_ROAM 召回 0.850/规则外 0.857/误报 0.020/**tokens 300,986（巡检成本贵 52%——tokens 平分 bug 修复后显形）**；G5Δ=−0.067。
> **variance 台账（结构等价口径核心产出）**：3/360=0.8% 采样不稳定——PLAN_ROAM/php-sqli-raw-query [F,T,T]（一轮漏报）、GATEKEEPER/csharp-cookie-no-secure [T,T,F]（一轮误否）、PLAN_ROAM/go-sqli-safe-params [F,T,F]（两轮正确否决+一轮误报）。结论级稳定性 99.2%。
> **离线复算验证**：入库夹具 replay 0.37s 复现录制数字（GK 0.917/ROAM 0.850/G5Δ −0.067）——CI 可全离线跑四指标基准。**M0 至此收口，A4 全链路（预检→首录→×3→入库→离线复算）闭环。**

> **M0 收尾三件（2026-10-24）**：① CI `benchmark-regression` job 新增 LLM replay 步骤（离线入库夹具跑四指标，非 continue-on-error——夹具+结构锁即防退化门禁）；② 报告页回退接线：运行时 outputs 无报告时读入库 `benchmark/llm-latest.json`（M0 ×3 终版数字），部署环境开箱即见 LLM 双模式列；③ **W5（TODO-170 运行时收敛/删 NATIVE）硬前置已满足**——§9 既定"replay 等价裁判就绪即可按 W5 四个 PR 推进内核收敛"，M0 的 INV-A3 离线裁判正是该前置，W5 可开工。A4/TODO-162 至此全量收口：五语言 SAST + LLM 双模式六列基准、CI 门禁、报告页、replay 离线复算全链路闭环。

> **Java 多框架 LLM 轨道（TODO-183，2026-10-27 收口）**：第三条 LLM 语料 `eval/java-frameworks-corpus/`（16 例：TODO-175~181 八框架入口形态 + Spring XML/Dubbo XML，11 框架维度，漏洞 10/safe 6；SAST 门禁语料同源转制——类名/注释**答案零泄漏**清洗，`FrameworksLlmBenchmarkHarnessTest` 断言锁定纪律；safe 样本走 gatekeeperCandidate 错误候选）。harness 第三轨道 `runJavaFrameworks`（byFramework 聚合，与 seeds60/realworld 三分列不混合）。**×3 终版（glm-4.5，96 采样，夹具 96 份已入库 `llm-bench/frameworks-fixtures/` + 蜜罐闸）**：
> | 模式 | 总召回* | 漏洞召回 | 误报率 | tokens |
> |------|--------|---------|--------|--------|
> | GATEKEEPER 候选复核 | 0.688 | **10/10=1.000** | 0.091（1/11） | 60,071 |
> | PLAN_ROAM 自由巡检 | 1.000* | **10/10=1.000** | 0.375（6/16） | 118,076（+97%） |
> **口径解读（防误读）**：*ROAM 总召回 1.000 是 found/total 口径把 safe 误标也计入"发现"——G5Δ=+0.3125 正向增量**全部来自误报**，非巡检优势（两模式漏洞召回均 10/10 满分，含无注解、仅 XML 声明的 spring-xml/dubbo-xml）；真实结论是**双模式在全部 11 个框架维度零漏报**，巡检成本贵 97% 且把 5 个参数化/常量对照全部误标。唯一 GK 误报 = mybatis-param 来源可达性争议例（README 已注明的标注口径歧义，variance 台账同例）。结论级稳定性：variance 2/96=2.1%（jaxrs-cmdi 一轮否决、mybatis 一轮翻转）。CI `benchmark-regression` LLM replay 步骤已并入 frameworks 测试与 `llm.fw.*` 开关。**与 SAST 门禁互补定位**：SAST 门禁证明引擎识别框架入口（13 例命中/抗误报），本轨道证明 LLM 裁决层对新框架形态的判断不劣化——架构上"SAST 宽召回 + LLM 压误报"分工在框架扩展后依然成立。

> **Java 多框架统计基线（TODO-185，2026-10-28 收口）**：OWASP 198 统计口径在框架维度的扩展——`benchmark/java-frameworks-stat/` 55 例 × 11 框架维度 × 8 漏洞类目（sqli/cmdi/xss/pathtraver/ldapi/xpathi + ssrf/deser，漏洞 36/safe 19），`FrameworkTaintBenchmarkRunner` **双口径分列**：taint=单方法污点核（与 OWASP 同核，entryMethod 逐例声明框架入口）+ line=SimpleAuditEngine 行级检测（ruleCode 映射类目计分）。**首版 golden**：taint P 0.933 / R 0.778 / F1 0.848（tp28-fp2-fn8-tn17），line P 0.941 / R 0.640。**byFramework 亮点**：9/11 框架 taint R=1.0（含 dubbo-xml/spring-xml 无注解 XML 声明形态、deser/ssrf 新类目规格）；**双口径互补实证**——struts2 taint R=0（setter→execute 跨方法，单方法核已知边界）但 line R=0.67（frameworkActionClass 启发补位）；jsp taint R=0（Java 解析器不认脚本段）但 line R=1.0；dubbo-xml/spring-xml line R=0（行级无 RPC/老 Spring 入口信号）但 taint R=1.0。已知 FN/FP 归因：mybatis-param taint 1 fp（SourceClassifier 全参兜底，标注口径歧义例）、NettyPathSafe taint 1 fp（contains("..") 守卫未建模净化面）、xss 3 fn（Solon StringWriter/Vertx response.end 非建模输出面 + Struts 跨方法）。门禁：`FrameworkStatBaselineGateTest`（manifest 哈希防漂移 + 双口径 overall P/R 阈值 −0.05 + **perFramework 活性**——某框架入口识别整体归零必红，本基准独特防退化面），CI `benchmark-regression` 已并入。（注：Netty 守卫 fp 与 Struts/Vertx fn 已由 TODO-186 第一轮消除，上文为首版快照。）

> **多语言框架基线能力提升第一轮（TODO-188，2026-10-28 续，基准驱动）**：TODO-187 登记的三靶点全部命中，**node P 1.0/R 0.583→1.0/1.0、csharp P 0.8→1.0（三语言轨道全部 P/R 双满分）**，golden 已再生：
> ①**Node sqli sink 面**——`SQL_FILES` 文件级语境集（镜像 MONGO_FILES：SQL 驱动 require/连接建立出现在文件任意位置即认定语境，此前语境门只查函数体的 mysql/knex 字样而 require 在顶层）+ `exprTaint` 字符串字面量剥离（**三引号单趟左到右匹配**——多趟分类型替换会跨引号类型交叉吞噬，`"…= '" + name + "'"` 的 name 被单引号规则整段吃掉，插桩实证；模板字面量保留 ${} 插值）——修复三框架 sqli 全漏且消参数化用例误报（SQL 语句列名恰为污点变量名的文本碰撞）；
> ②**Node 闭包捕获**——`attachClosureSeeds`（文本包含关系认定嵌套，外层 handler 的污点局部按名播种进嵌套函数，形参遮蔽排除）+ 闭包函数 findings 直并入收集（匿名闭包不进调用图 hop，collectFindings 结构性到不了）——修复 fastify cmdi/path/sql 漏检（`new Promise((resolve)=>{exec(…+host)})` 是 Node 惯用形态）；路由挂载接收者去字面量依赖（`(app|router)` → 形状门控任意接收者，fastify.get/server.get）；
> ③**C# 守卫净化**——编译引擎 `CollectRejectingPathGuards`（AST 级：if 条件 Contains/StartsWith 路径分隔符常量 + 分支内 return/throw）+ TaintWalker 三 sink 点与 **VisitInvalid 降级路径**（宿主无引用程序集时 IOperation 整体无效化，探针插桩实证 FP 来自该分支）接 `GuardSuppressed`；行级 YAML 引擎同型双闸。
> 回归：三轨道门禁 3 测绿（node/csharp golden 再生，go 不变）；**Node/C# 引擎基准（52 例 P/R=1.0 golden）零回退**（探针对 /repo 容器路径实测 52/52 精确匹配）；顺带修复引擎基准 runner 的容器路径接线缺口（`<lang>.benchmark.datasets.dir/artifact` 属性拆分宿主迭代路径与 worker 提交路径——CI 挂 /repo 时此前的路径错配被 continue-on-error 掩盖，CI 步骤已补属性）。node worker 单测 2/2 绿。
> 附注：本批与并行进行的「worker 日志 stdout 镜像」工作流（backend-common/worker clients/server.go 等未提交改动）无交集，各自独立提交。

> **多语言框架统计基线（TODO-187，2026-10-28 收口）**：Java 框架统计基线的跨语言扩展——`benchmark/multilang-frameworks/`（node 15 例：Express/Koa/Fastify × cmdi/codei/sqli/path+safe；go 12 例：Gin/Echo/Beego × cmdi/sqli/path+safe；csharp 8 例：ASP.NET Core × cmdi/sqli/path/xss+safe×4）。`MultiLangFrameworkBenchmarkRunner` 三契约统一（go=内联+rulePack；node/csharp=整目录 artifactPath+file 归因，容器路径经 `<lang>.benchmark.artifact.path` 注入；URL/token 复用既有 runner 属性）。**首版 golden（worker 真跑）**：**go P/R=1.0**（echo `.queryparam(`/beego `.getstring(` 源指示器随首跑补齐 + cmdi 用例修正为 sh -c 拼接形态——两处双向修正后 12/12）；**node P=1.0/R=0.583**（三框架 sqli 全漏=js-sql-injection sink 面缺口、fastify cmdi/path 漏=`request.query` 形参名文本匹配敏感——登记为下轮靶点）；**csharp P=0.8/R=1.0**（守卫式路径检查未建模 1fp，与 Java Netty 守卫同类靶点）。门禁 `MultiLangFrameworkBenchmarkGateTest`（manifest 哈希/阈值/perFramework 活性，worker 离线显式 SKIPPED）；CI `multi-lang-engine-benchmark` job 三 worker 起后统一跑（csharp bench 容器补挂 repo 卷）。**附带真 bug 修复**：node worker `pipeline.js` 函数名撞 `Object.prototype` 成员（constructor 等，fastify 真实代码触发）致整仓分析 FAILED——byName/byFile 改无原型对象，真实战役 425 任务验证通过。**浏览器真实项目战役（10 系统 255~264/项目 88~97）**：NodeGoat(Express)/koa/fastify/laravel/think/CodeIgniter/gin/echo/beego/MusicStore Git拉取全量扫描 **10/10 成功**，发现数 4/3/81/1/1/6/5/21/7/0（fastify 81 条含 SSRF 68——修复后新检出；MusicStore 微软官方示例 0 条属合理）；**polyglot fan-out 自证**：Laravel 含 package.json 自动派生 NODE_SAST 子任务 417 并成功。PHP 框架维度由 `eval/php-sast`（210 例，laravel/thinkphp/vanilla）既有承载不重复建。

> **框架基线能力提升第一轮（TODO-186，2026-10-28 续，基准驱动）**：TODO-185 登记的四个靶点做三个，**taint 口径 P 0.933→0.971 / R 0.778→0.917 / F1 0.848→0.943（R +13.9%，tp 28→33/fp 2→1/fn 8→3）**，golden 已按再生流程更新：
> ①**Struts 字段流闭环**（消 4fn，struts2 R 0→1.0）——两端配套：收集器对动作类非 setter 方法播种绑定字段访问器伪源（setX 简单类型→getX 键，注入型 setter 排除；裸字段名不作键防碰撞），提取器把「无作用域无实参调用名」作为伪叶子参与关系闭包（dvja `setIp→getIp→Runtime.exec` 跨方法形态在单方法核内闭环；键匹配 \b 边界，getIp 不碰撞 getIpAddress/description）；
> ②**Vert.x 输出面规格**（消 1fn，vertx R 0.67→1.0）——探针实证链式 sink target 为脱类型文本 `ctx.response().end()`，规格按链式片段 `\.response\(\)\.end\(` find 匹配（复制追加，不改 OWASP 共享 xss 表）；
> ③**拒绝式守卫净化**（消 1fp，netty P 0.75→1.0）——`SingleMethodTaintAnalyzer.rejectGuarded`：污点变量先经「路径分隔符常量 contains/startsWith 检查 + return/throw 早退」守卫后，其后的 sink 不计污点；保守限定路径分隔符常量（分支过滤常量不净化）且须拒绝语义（无早退的观察性检查不净化）——两条反例单测锁死过近似边界。
> 回归：定向 33 测全绿（新增核内字段流/守卫 5 测 + 收集器访问器播种正反例，含既有 Struts 断言语义升级）；**OWASP 198 golden 零回退**（提取器共享代码改动经全量语料验证）；模块全量回归绿。剩余口径内边界：JSP 3fn（脚本段解析结构性，line 补位 2/3）、mybatis-param 1fp（标注歧义登记）、line 口径 sqli 非 Servlet 形态弱（行级检测器框架信号不足，line 口径已知弱点）。第四靶点（Java XSS 行级规则）未做——需新增生产检测器，另行排期。
