# 污点追踪当前问题综合审计(TT 台账)

> **状态**:部分已整改(2026-09-03 引擎整合 + 可信度机制 + P1 修复,见第 0 节;其余仍开放,对应 `TODO-007`)
> **分析日期**:2026-09-03
> **分析方法**:源码静态审查(V1/V2 引擎、CPG 基础设施、集成链路、前端)+ 既有文档台账交叉核对 + 运行日志(error.log / audit.log)
> **关联文档**:[taint-tracking-algorithm-analysis.md](./taint-tracking-algorithm-analysis.md) · [taint-tracking-v2-defects.md](./taint-tracking-v2-defects.md) · [bug-taint-source-first-hop-only.md](./bug-taint-source-first-hop-only.md) · [sast-chain-break-architecture-redesign.md](./sast-chain-break-architecture-redesign.md) · [java-default-engine-interprocedural-taint-ai-audit-solution.md](./java-default-engine-interprocedural-taint-ai-audit-solution.md)
> **影响范围**:`audit/cpg/**` · `audit/cpg/taint/**` · `audit/cpg/taintv2/**` · `audit/taint/**` · `audit/detector/**` · `controller/TaintController` · `neo4j/service/TaintGraphService` · `frontend/src/pages/TaintTrackingPage.tsx`

---

## 0. 修复进展(2026-09-03 整改:引擎整合 + 可信度机制 + P1 修复)

**已解决**(详见根目录 `更新日志.md` [未发布] 段):

| 问题 | 修复方式 |
|------|----------|
| TT-01 多跳链无 Sanitizer 判定 | 新增 `TaintSanitizerRegistry`(通用白名单 ∪ 规则正则),两遍传播拦截净化调用 + 剔除净化实参的 D-IV 直连边 |
| TT-05 解析失败权威 NOT_REACHABLE | 解析降级(类名 UnknownClass)标记证据不完整 → INCONCLUSIVE |
| TT-06 void Sink 签名提取失败 | 类型前缀剥离改 `lastIndexOf(' ')`,泛型类型含空格不再剥错;补 void Sink 回归测试 |
| TT-10 mock 链路假数据 | 删除 `TaintController`/`DefaultTaintTracker`/`TaintAnalyzer`/`TaintTracker` 与前端 `TaintTrackingPage` |
| TT-11 clear 误删 SAST 调用图 | 随 TT-10 删除 `TaintGraphService`(含 `clearTaintGraphData`);`CPGParserEngine.clearCPG` 去重 |
| TT-12 谎报日志 | `buildAndSaveFlowGraphFull` 日志改为 debug 且如实描述;TaintGraphService 死方法删除 |
| TT-14 version 配置陷阱 | 版本切换整体拆除,`TaintTrackingVersion`/`Properties.version`/配置项删除 |
| TT-15 多代并存/复制漂移 | V1 引擎删除(防御移植 V2);`audit/rule/` 死链整包删除;空包与过时文档清理 |
| TT-16 超时全量丢弃 | 超时返回已完成链路部分结果 + 全局降级原因,未完成链按 CANDIDATE |
| TT-21 ai_audit_result 落库超长 | 列扩 MEDIUMTEXT(三表)+ 防御性截断(线上故障止血) |
| 落库查找键错位(2026-09-03 新发现) | 引擎记录键 `类名:方法:行号` vs 落库查表键 `file路径:方法:行号` 不一致,判定查空回落默认 CANDIDATE + 静态兜底 45%(前端表现为「候选 · 45%」);落库侧改多候选键依次尝试(file 键在前、className 键兜底),`legacyTaintLookupKeys` + `TaintTrackingReport.lookup*` 多键版本 |
| 跨跳绑定弱(2026-09-03 加强) | B2 类名失配软化续链(降信)+ B3 同类 this 调用 + B4 回退跳净化对齐 + B1 重载消歧 + B5 弱绑定类型校验;Phase A 断因枚举/逐跳诊断/扫描级分布日志;项目55实测贯通簇 691→1301(+88%) |
| 裸调用实参索引收集缺失(2026-09-03 根治) | 同类裸调用 arg 关系 target 无类前缀无点号("doPost()"),带点后缀永不匹配 → EMPTY_INDICES 3363/3856;`matchesSinkCallTarget` 补无点号形态;实测 EMPTY_INDICES→0、判定键 402→2725、Sink 命中 20→447、PROVEN 20→530 |
| TT-19 部分 | 新增可信度公式测试、净化/void Sink 行为测试;`add(0)` 拐棍与 isContinue-only 断言仍待系统性补强 |

**同时落地的新能力——可信度机制**:按"入口基础分(真 Web 50 / ASSUMED 30)+ 完成链路占比加分,任一链贯通确认命中直接 100%"计算 `confidence_score`,落库并在缺陷审计详情、项目漏洞列表、AI 审计提示词(`engineConfidence`)、逐跳诊断(confidence/propagatedHops/totalHops)中展示。TT-03(非 Web 入口封顶 CANDIDATE)由此获得量化缓解(30% 基础分),但 verdict 封顶与 source 可配置化仍未根治。

---

## 1. 总览

平台当前**并存四代污点追踪实现**,生产默认引擎为 V2(`application.properties:23` `audit.taint-tracking.version=v2`)。V2 本质是"AST 关系上的字符串级启发式接力"(半 AST 半字符串匹配),不是真正的数据流分析。

| 实现 | 位置 | 状态 |
|------|------|------|
| V0 规则引擎 | `audit/rule/` + `audit/taint/`(`DefaultTaintTracker`、`TaintAnalyzer`) | `audit/rule/` 整包无生产引用(死链);`TaintAnalyzer.java` 纯死代码;`DefaultTaintTracker` 仅被 `/api/taint/*` mock 链路调用;顶层残留空包 `code_audit_backend/taint/` |
| V1 引擎 | `audit/cpg/StainTrackingEngine.java` | 仍在生产可达路径(version 回退时);无诊断能力(`diagnoseChain` 仅支持 V2) |
| V2 引擎 | `audit/cpg/taintv2/` | 当前默认,接入主 SAST 管线 / 附加检测管线 / 诊断 API 三条路径 |
| 语言检测器 | `audit/detector/`(PHP/Go/Java 共 8 个) | 行级正则模拟,与 V2 语义不互通 |

**结论摘要**:最严重的五类问题——
① Sanitizer 完全没有建模,已净化的链路照样报 PROVEN(TT-01);
② Source 识别只认 Web 入口,非 Web 入口的真实漏洞结论被永久封顶在 CANDIDATE(TT-03);
③ 解析失败静默降级成"权威不可达"造成不可见漏报(TT-05);
④ 独立污点页面 `/api/taint/*` 整条是 mock,且 clear 按钮会误删 SAST 调用图(TT-10/TT-11);
⑤ 缺少单链超时/环检测,全局超时后全量丢弃已算完的结果(TT-16)。

---

## 2. 问题清单总表

| 编号 | 类别 | 描述 | 严重度 |
|------|------|------|--------|
| TT-01 | 误报 | 多跳链不做 Sanitizer 判定,已净化链路仍 PROVEN | 🔴 高 |
| TT-02 | 误报 | 单方法路径 sanitizer 流程不敏感;规则把部分过滤当完全净化 | 🟠 中 |
| TT-03 | 设计 | Source 仅 Web,非 Web 入口结论永久封顶 CANDIDATE,无法 PROVEN | 🔴 高 |
| TT-04 | 误报 | 同名变量并集 + 下标降级硬编码 0 + 非 SQL sink 自动确认,可构造假 PROVEN | 🔴 高 |
| TT-05 | 漏报 | 解析失败静默降级为权威 NOT_REACHABLE | 🔴 高 |
| TT-06 | 漏报 | void Sink 签名提取必然失败(文档 D-I,仍开放) | 🔴 高 |
| TT-07 | 漏报 | 表达式覆盖缺口:Cast/括号/三元/数组下标/foreach/字段读侧 | 🟠 中 |
| TT-08 | 漏报 | 返回值污点无法跨跳回传;两遍传播非不动点,乱序/循环 def-use 断链 | 🟠 中 |
| TT-09 | 误报 | 容器/接收者对象级污点激进启发,误报放大 | 🟠 中 |
| TT-10 | 工程 | `/api/taint/*` 独立链路是 mock:假漏洞数据、纯内存、跨项目串扰 | 🔴 高 |
| TT-11 | 工程 | `/api/taint/clear` 误删整个 SAST 调用图(破坏性操作) | 🔴 高 |
| TT-12 | 工程 | 污点图不落 Neo4j 但日志谎称已保存;CPGNeo4jService 清理被注释 | 🟠 中 |
| TT-13 | 工程 | 各引擎证据链不统一;CodeQL 硬编码 `hit=true` 污染污点命中语义 | 🟠 中 |
| TT-14 | 工程 | version 非法值静默回退 V1;env 覆盖无日志;配置注释与默认值矛盾 | 🟠 中 |
| TT-15 | 工程 | V1/V2 约 150 行复制已漂移;V0 死代码链拖住类型无法删除 | 🟠 中 |
| TT-16 | 性能/稳定 | 无 hop 上限/环检测/单链超时;全局 3600s 超时全量丢弃;串行路径无超时 | 🔴 高 |
| TT-17 | 性能/稳定 | 超时不取消遗留任务,与 `TaintArtifactSession.close()` 存在 ZipFile 竞态 | 🟠 中 |
| TT-18 | 性能 | 每跳每链重复全文件 JavaParser 解析;单把 zipFile 锁串行化;O(n²) 模式 | 🟠 中 |
| TT-19 | 质量 | 测试只断言 `isContinue`;存在 `add(0)` 测试拐棍;`diagnoseChain` 零测试 | 🟠 中 |
| TT-20 | 质量 | 增量扫描影响域外的旧污点结论不刷新(漏更新) | 🟡 低 |
| TT-21 | 运维 | `ai_audit_result` 列超长,污点证据 JSON 落库反复失败(error.log 实况) | 🔴 高 |
| TT-22 | 能力 | 8 个语言检测器为行级正则模拟,sanitizer 靠命名约定,系统性误报/漏报 | 🟠 中 |

---

## 3. 算法层问题详情

### TT-01 多跳链不做 Sanitizer 判定(🔴 高,误报最大来源)

`StainTrackingEngine.trackSingleResult` 构造的 `TaintSinkSpec`(含 `sanitizerPattern`)**只在链长==1 分支**传入 `SingleMethodTaintAnalyzer`;多跳 while 循环只调 `CPGFlowService.buildAndSaveFlowGraphFull(...)`,该方法**无任何 sanitizer 逻辑**(全文件 grep 证实)。

- 证据:`audit/cpg/StainTrackingEngine.java:172-209`(单方法分支) vs `:210-264`(多跳分支);V2 同构(`audit/cpg/taintv2/StainTrackingEngineV2.java:325-391`)。
- 后果:source → helper(内部已 `htmlEscape`/参数化)→ sink 的链,V1/V2 仍给出权威 PROVEN。
- 台账对照:`taint-tracking-algorithm-analysis.md` D2"缺少 Sanitizer 建模",仓库根 `drafts/findings.md` 会话四建议的 SanitizerRegistry **至今未落地**。

### TT-02 单方法路径 sanitizer 语义不可靠(🟠 中)

- **流程不敏感**:`sanitizerFound` 是方法级全局标志,方法内任意位置出现一次 sanitizer 调用(与 sink 无数据关系、甚至在 sink 之后)即判 SANITIZED(`audit/cpg/taint/SingleMethodTaintAnalyzer.java:143-145`)。该分支还在 `assumedSource` 判定之前返回——启发式 source + 偶遇 sanitizer 输出权威阴性,与 `TaintEvidenceVerdictPolicy` 的"启发式不得成为权威结论"设计注释自相矛盾。
- **规则把部分过滤当完全净化**:`analysis/rule/DefaultSastRuleCatalog.java:237,318` 把 `replace("\n")`/`stripControlChars`(只删 CRLF)列为 sanitizer;`:87,97` 把 `startsWith("/safe")` 列为路径 sanitizer(可被 `/safe/../` 绕过)。
- **`isDefinitelyCleanAtSink`**(`SingleMethodTaintAnalyzer.java:327-358`)用逐行正则找 sink 前"最后一次文本赋值",无视控制流:`if (c) s = "safe";` 未执行也判干净。

### TT-03 Source 只认 Web,非 Web 入口结论封顶(🔴 高,设计缺陷)

- Source 双轨硬编码:`audit/parser/WebFrameworkTaintSourceCollector.java:42-63`(注解简单名白名单,不校验包名,不认识 JAX-RS/Struts)+ `:103-123`(Servlet 读取方法);`audit/cpg/taintv2/V2TaintSourceInitializer.java:21-31`(Request 类型)。
- 链首非 Controller 时(RPC/gRPC、MQ 消费者、定时任务、main、反序列化 gadget),`applyChainEntrySources` 回退"全参假定污点"并打 `assumedTaintSource`(`V2TaintSourceInitializer.java:106-114`);该标记沿链累积(`StainTrackingEngineV2.java:363`),`TaintEvidenceVerdictPolicy.resolveFinal` 对其最多给 CANDIDATE(`audit/cpg/taint/TaintEvidenceVerdictPolicy.java:11-22`)。
- **后果:非 Web 入口的真实漏洞在 V2 下设计上就无法 PROVEN。**(对照 `taint-tracking-v2-defects.md` D3,当时的修复是"回退全参",但结论封顶问题仍在;`bug-taint-source-first-hop-only.md` §6 亦标"链入口非 Web 层 — 未处理"。)
- 反序列化无真正的 source 模型:测试里 `readValue(request.getInputStream(), …)` 能过只因 `getInputStream` 恰在 Web 读取名单。
- 方法体遍历遗漏 `switch`/`do-while`/`synchronized`/labeled/lambda 体/匿名类/局部类(`WebFrameworkTaintSourceCollector.java:331-428`),这些形态里的 Web 输入全部漏报。
- 重载匹配失败时取第一个候选继续(`WebFrameworkTaintSourceCollector.java:229`)。

### TT-04 跨跳传递双重启发,可构造假 PROVEN(🔴 高)

- **实参下标错位**:`collectTaintedArgIndices` 的下标来自"当前方法体内任意一个与下一跳**同名**的调用点"(`audit/cpg/CPGFlowService.java:487-497, 620-693`);重载、多同名调用点、Neo4j 调用图 logicalId 与实际调用点签名不对应(泛型擦除/桥方法)时错位,直接被当作下一跳形参下标使用(`V2TaintSourceInitializer.java:63-68`)。
- **下标降级硬编码 0**:精确收集失败时第二轮把污点记到 `argIndex >= 0 ? argIndex : 0`(`CPGFlowService.java:668-688`)。
- **同名变量并集**:上一跳调用方实参变量名与下一跳形参名做同名匹配(`V2TaintSourceInitializer.java:73-86`),再与下标并集(`:120-132`)——三重并集系统性过污染。
- **非 SQL sink 自动确认**:`TaintSinkArgumentPolicy.isConfirmedHit` 非 SQL 族一律 `return true`(`audit/cpg/taint/TaintSinkArgumentPolicy.java:12-17`),与单方法路径的 `TaintSinkSpec.dangerousArgumentIndices` 槽位语义互相矛盾;槽位表本身硬编码且 `contains` 子串匹配(`TaintSinkSpec.java:51-90`),未列出的 sink(SSRF/SpEL/OGNL/模板注入)单方法路径永远 INCONCLUSIVE——能力被硬编码清单封顶。
- **链续接按方法名**:sink 无类信息时仅方法名匹配即续链并放行(`CPGFlowService.java:492-497, 519`)。
- 组合后果:`jdbcTemplate` 先被"容器传播"整体标污,后续常量 SQL 调用被降级记为 0 号参数污染 → SQL sink 确认 → 假 PROVEN,且 `incompleteTaintBinding` 不会置位、不会降级为 CANDIDATE。

### TT-05 解析失败静默降级为权威 NOT_REACHABLE(🔴 高)

- JavaParser 失败 → `extractClassName` 返回 `"UnknownClass"`(`audit/parser/DefaultCodeParser.java:193-200`)→ `matchesMethodFilter` 前缀要求全部 `continue`(`CPGFlowService.java:565-578`)→ `isContinue=false` → `resolveFinal` 给出**确定性阴性** NOT_REACHABLE,而非 INCONCLUSIVE。新 JDK 语法、反编译产物解析失败即整链静默漏报。
- Dummy 包装体解析失败仅 `log.warn` 返回空关系(`DefaultCodeParser.java:561-563`),同样落 NOT_REACHABLE。
- `SingleMethodTaintAnalyzer.java:128-131` 把"sink 正则没匹配上"与"真的没有 sink"混为一谈,均为权威阴性。

### TT-06 void Sink 签名提取失败(🔴 高,文档 D-I 仍开放)

无返回值调用(`response.sendRedirect`、`out.println`、`session.setAttribute`、`stmt.execute(sql)`、`Runtime.exec` 链式)签名提取必然失败(见 `taint-tracking-algorithm-analysis.md` §7.3),这族 sink 漏报率极高。

### TT-07 表达式覆盖缺口(🟠 中)

| 场景 | 结论 | 证据 |
|------|------|------|
| Cast/括号/三元/数组访问 | 提取不到变量 → 漏报 | `DefaultCodeParser.java:1412-1469` 只处理 5 类表达式 |
| foreach | 不生成 `iterable → 循环变量` 关系 → 漏报 | `DefaultCodeParser.java:955-1001` |
| 字段读侧 | 键为 `"this.name"` 与污点表键 `"name"` 不匹配 → 污点丢失 | `DefaultCodeParser.java:1432-1434` |
| 集合元素 | 键格式两遍扫描不一致(`dao.query` vs `dao.query()`),`variableClassMap` 第一遍为空 | `CPGFlowService.java:185, 283-299, 602-607` |
| 字段/静态跨方法传播 | 不追踪(文档 §3.2 未解决表) | — |

### TT-08 返回值污点与不动点缺陷(🟠 中)

- 数据流只建 `arg→method` 与 `method→targetVar`(`DefaultCodeParser.java:1247-1261`),链式跟踪纯线性:`dao.exec(svc.wrap(id))` 这类"经下一跳返回值回到当前跳"的路径无法覆盖。
- "第一遍传播 + 第二遍建图"是两次线性扫描(`CPGFlowService.java:198-256`),非不动点,乱序/循环 def-use 断链(对照 `SingleMethodTaintAnalyzer.java:74` 单方法路径有多轮实现,两路径语义不一致)。

### TT-09 对象级污点激进启发(🟠 中)

- `commands.add(tainted)` 把整个 receiver `commands` 标污(`CPGFlowService.java:408-415`,注释自述为防断链保守手段);实参内联 Web 读取 → 接收者整体标污(`WebFrameworkTaintSourceCollector.java:171-192`)。对象级污点沿任意字段/方法调用扩散,误报放大。
- vulnKey = 链首 `className:name:line`(`StainTrackingEngineV2.java:280`),同入口多链按 `strongerVerdict` 强者合并(`audit/cpg/taint/TaintTrackingReport.java:72-84`),单链否定结论可能被吞;且 strength 序把 SANITIZED 排在 INCONCLUSIVE 之上,权威阴性可压过启发式阳性。

---

## 4. 工程链路问题详情

### TT-10 `/api/taint/*` 独立链路是 mock(🔴 高)

前端 `TaintTrackingPage.tsx` 是**孤儿页面**(路由 `/taint-tracking` 存在、`appMenuConfig.ts:5-6` 注明"由工作流内跳转访问",但全前端无任何 `navigate('/taint-tracking...')`),其调用的:

- `POST /api/taint/analyze` → `DefaultTaintTracker.analyzeProject`(`audit/taint/DefaultTaintTracker.java:362-420`)返回**写死的模拟 SQL 注入**(注释原文"模拟分析结果"),任何项目点分析都得到同一个假漏洞;
- 结果纯内存、零持久化(`controller/TaintController.java:33-56` 从不调 `saveTaintPaths` 等),重启即失;`@Service` 单例的实例字段(HashSet/ArrayList)并发请求互相污染;`getTaintSources` 忽略 projectId,跨项目串数据;
- `GET /graph` 返回的是 AST 调用图冒充污点图(`neo4j/service/TaintGraphService.java:189-241`);
- 页面"路径"按钮永远无数据(mock 漏洞的 paths 为 null);分析进度条是纯前端 `setInterval` 假进度;`severity: CRITICAL` 前端无映射落灰色;
- `TaintGraphService` 写侧(`saveTaintPaths/saveTaintSources/saveTaintVariables/getTaintGraphByProjectId/deleteAllTaintGraphs`)全部无生产调用方(死代码)。

**真正消费污点数据的 UI** 在别处:`DefectAuditContent.tsx:255`(taint-hit 过滤)、`ProjectVulnerabilityList.tsx:153`、`settings/SastSettings.tsx:185-211`(逐跳诊断,调 `/api/sast/chain-diagnostics?...&taint=true`)。

### TT-11 `/api/taint/clear` 误删 SAST 调用图(🔴 高,破坏性)

`TaintController.java:148-156` → `TaintGraphService.clearTaintGraphData` → `methodRepository.deleteByProjectId(projectId)`(`TaintGraphService.java:247-250, 172-175`)。而 `SastCallChainQueryService.java:279-286` 的规则查询正依赖 `MATCH (root:Method)-[:CALLS*..]->(sink:Method)`——在污点页点一次"清除结果",**该项目的 SAST 调用链基础数据被清空,后续规则扫描查不到链**。同时 `DefaultTaintTracker.reset()` 清全局内存,影响所有项目。

### TT-12 污点图不落库但日志谎称已保存(🟠 中)

```java
// audit/cpg/CPGFlowService.java:738-739(V1/V2 每一跳都走这里)
//cpgNeo4jService.saveCPGToNeo4j(cpgGraph, projectId);
log.info("Flow graph saved to Neo4j for project {}", projectId);
```

- 方法名带 "Save" 但保存被注释,每次 hop 都打误导性 INFO;真实持久化的只有 MySQL 里的 `hit/proofStatus/callGraph` JSON 快照(`FindingEvidencePersistenceService`)。
- `neo4j/service/CPGNeo4jService.java:33-34` 的清理同样被注释,手动 CPG 构建接口会重复堆脏节点。
- 仍写 Neo4j 的仅剩 `buildAndSaveFlowGraph`(6 参旧版),调用方只剩手动接口 `CPGFlowController`;`CPGFlowController.java:157` 还硬编码了开发者本机绝对路径。

### TT-13 引擎间证据链不统一(🟠 中)

| 引擎 | 污点来源 | EvidenceStep | 落库 |
|------|----------|--------------|------|
| INTERNAL_FAST(内置) | Coordinator V1/V2 | 有 | FindingEvidencePersistenceService |
| JavaDeep / GoDeep | worker 语义分析 | 有 | 同上 |
| PHP | `PhpTaintPatternDetector` 单文件正则 | **无** | 直接 addVulnerabilityReturnId |
| CodeQL | SARIF | **无** | 直接落库,且**硬编码 `hit=true`**(`audit/codeql/CodeQlEngine.java:161-173`,注释"让 AI 审查可立即触发") |
| 附加检测器(Java/Jar) | Coordinator 多跳 | **无**(只回写 hit 布尔,`ScanPipelineWorker.java:821-873`) | 不经 FindingEvidencePersistenceService |

后果:PHP/CodeQL/附加检测器的漏洞在前端一律"无传播路径/无证据链";CodeQL 的 `hit=true` 让"污点命中"过滤器失真。附加检测管线只消费 legacy `parse()` 布尔,V2 的 PROVEN/CANDIDATE/INCONCLUSIVE 三态在该管线被丢弃。

### TT-14 版本切换配置陷阱(🟠 中)

- `TaintTrackingVersion.fromConfig` 对任何非 "v2" 值(拼错的 `v-2`、`true`)一律返回 V1(`audit/cpg/taintv2/TaintTrackingVersion.java:10-15`),配置错误不失败、静默降级旧引擎;
- `AUDIT_TAINT_TRACKING_VERSION` 环境变量优先于 properties 且无日志(`TaintTrackingProperties.java:23-29`);
- `application.properties:21` 注释仍写"v1=…(默认)"与 `:23` 实际值 `v2` 矛盾;
- 回退 V1 后设置页诊断面板直接不可用(返回 `UNSUPPORTED_VERSION`,`TaintTrackingCoordinator.java:51-55`);
- `TaintHopOptions.v1()` 返回 null 作 V1 信号(`TaintHopOptions.java:21-23`),null-sentinel API 易误用。

### TT-15 多代并存与复制漂移(🟠 中)

- V1/V2 的 `collectChainWorks/buildChainWork/trackSingleResult` 近乎逐行复制(`StainTrackingEngine.java:101-265` vs `StainTrackingEngineV2.java:213-392`),已漂移:V1 有 `entryName.lastIndexOf('.')` 格式防御、V2 没有;任何污点修复要改两处。
- `audit/rule/` V0 整包死链但反向拖住 `audit/taint` 的类型(`TaintVariable` 被 13 个规则类 import)无法删除;`audit/taint/startAutoAudit-and-StainTrackingEngine-parse.md` 描述的旧流程与现行代码顺序相反,已过时误导。
- 引擎核心靠十几个编号补丁(D*/H*/P*/F*)点状修补维持正确性(见 `CPGFlowService.java` 全文注释);架构重构文档自认仓库有 **4 处独立签名匹配实现**,"污点引擎里大概率复现了同一类 boolean/Boolean 断链 bug,只是还没被发现"。

---

## 5. 性能与稳定性问题详情

### TT-16 无终止性保障(🔴 高)

- **无 hop 上限、无环检测、无单链超时**:链长完全由上游 Neo4j 查询限制决定,A→B→A 回环被重复分析(`StainTrackingEngineV2.java:325-391`);
- **全局 3600s 硬超时全量丢弃**:`TaintChainParallelExecutor.java:72-77, 119-126` 超时抛异常 → `SastRuleNeo4jEngine.java:226-230` 整个污点阶段降级 `TAINT_TRACKING_FAILED`,已算完的结果全部丢弃(全有或全无);大项目数千链 × cores/2 并行极易触发;
- **串行路径完全无超时**:`parallelism<=1 || tasks.size()==1` 时直接 for 循环(`TaintChainParallelExecutor.java:94-99`),单条病态链可无限占用扫描线程。

### TT-17 超时与资源关闭竞态(🟠 中)

`invokeAll` 超时只 `latch.await` 返回 false,**不 interrupt/cancel 已提交任务**;随后异常导致 `TaintArtifactSession.close()` 关闭 ZipFile,遗留任务继续 `synchronized(zipFile)` 使用已关闭的 zip(`TaintArtifactSession.java:95-123`),可能产生 ZipException/竞态。

### TT-18 重复解析与串行化(🟠 中)

- 每跳每链 `new DefaultCodeParser()` 并对整份源文件做多次完整 JavaParser 解析(`analyzeDataFlow` 内部 `extractImportMap` + `parseFields` + Dummy 包装各解析一次;`V2TaintSourceInitializer.java:51`、`WebFrameworkTaintCollector.java:131-132`、`CPGFlowService.java:124` 各自再来一遍)——**方法级无解析缓存**;
- 所有类加载共享单一 `zipFile` 锁,并行链在此排队;嵌套归档负查找对每个未命中 FQN 全量重扫;
- `String.matches` 在不动点循环里逐键编译正则(`SingleMethodTaintAnalyzer.java:195-199`);`CPGBuilder.findOrCreateVariableNode` 线性扫 + 变量名判等(跨方法同名合并为同节点,产生假数据流边)、`CPGGraph.findNodeById` O(n);
- 多跳路径每跳构建的全量 CPGGraph 节点/边**从不被消费**(只读 `isContinue/taintedArgIndices`),纯开销。

---

## 6. 质量保障与运维问题详情

### TT-19 测试薄弱(🟠 中)

- 断言普遍只查 `isContinue` 布尔,不校验 `taintedArgIndices/taintedArgVarNames` 精确值(`TaintTrackingV2MultiHopTest.java:121` 等);
- **测试拐棍**:`TaintTrackingMultiHopTest.java:87-90` 的 `if (incomingHop2.isEmpty()) incomingHop2.add(0);`——跳 1 真没产出下标时测试静默假设 `{0}` 仍通过,掩盖索引传递缺陷(对照仓库根 `drafts/findings.md` H10);
- V2 独有的 `diagnoseChain`(约 110 行,含 fallback/TAINT_BREAK 状态机)与 Coordinator 的 parse/parseDetailed 版本分发**零测试**(`TaintTrackingCoordinatorTest.java` 全部 mock 引擎只测诊断路由);
- `TaintTrackingMultiHopTest` 名不副实:不传 hopOptions,实际测的是 V1 数据流路径。

### TT-20 增量扫描旧结论不刷新(🟡 低)

`IncrementalScanResultMerger.java:102-131` 只按文件影响域删/留基线;若在链中间方法内新增 sanitizer 而该方法未被算入 impact 集,域外旧 PROVEN 不会刷新(漏更新而非误删)。全量/覆盖扫描会清空漏洞但 `finding_evidence` 按 analysisRunId 累积、无清理任务。

### TT-21 `ai_audit_result` 列超长落库失败(🔴 高,当前线上实况)

`backend/logs/error.log`(2026-09-03)中 `Data too long for column 'ai_audit_result' at row 1` 重复出现 15+ 次,栈落 `VulnerabilityServiceImpl.saveVulnerabilityAiAuditResult(VulnerabilityServiceImpl.java:214)`;关联 `audit.log:822` 显示该记录 preview 含 `taint_source_ok/taint_source_evidence` 长 JSON——**污点证据 JSON 过长导致 AI 审计结果反复落库失败**,是当前正在发生的生产故障。

### TT-22 语言检测器正则模拟缺陷(🟠 中)

共性:无跨函数参数传播(漏报)、文件级单作用域变量名串扰(误报)、sanitizer 白名单靠命名约定子串。代表性问题:

- `PhpTaintPatternDetector.java:54`:正则分支 `e\s*\(` 已吞括号再要求一个 `\(`,Laravel 逃生函数 `e($x)` **永远匹配不上** → 用了 `e()` 输出仍报 XSS;`:23-24` 不支持 `.=` 拼接赋值 → 链式拼接污点丢失;`:124-147` 全文件单作用域跨函数串污;`:213-222` 只剥 `//` 注释不剥 `#`/`/* */`;
- `GoDetectorSupport.java:19-23`:source 只认接收者名 `c|ctx|req|request|r`,命名为 `w/ginCtx` 的源全漏;`:24-26` 不支持 `a, err := ...` 多返回值;
- `GoSqlInjectionDetector.java:116-138`:行内任何 `+`(含 SQL 字面量 `"salary + bonus"`)都算动态构造;绑定参数行含 `+` 即跳过参数化豁免;
- `GoCommandInjectionDetector.java:60-97`:只认 `exec.Command("sh", "-c", cmd)` 精确形态,`append`/变量 flags 全漏;
- `GoPathTraversalDetector.java:92-99` / `GoSsrfDetector.java:150-157`:sanitizer 白名单是 `safeurl(`/`allowedfilepath(` 等臆想命名子串,`filepath.Clean`/`url.Parse`+host 白名单等真实写法不识别;
- `JavaDangerousApiDetector.java:274-280`:sanitizer 只有 4 个子串;`:234-260` 实参污点即把方法名全局标污(重载/同名全污染);
- `SqlInjectionDetector.java:127-138`:sanitizer 只认数值强转/三元字面量/数值注解,escape 类、switch/映射表白名单不认;
- `MyBatisSqlInjectionDetector.java:59-66`:白名单识别纯靠变量名含 `allow|white|valid|safe|order` 且调 `.contains()`。

---

## 7. 与既有台账的关系(仍开放的旧问题)

以下问题在既有文档中已记录、**至今标记开放**,本次审计确认仍未解决:

1. **void Sink 签名提取失败**(`taint-tracking-algorithm-analysis.md` §7.3 D-I)→ TT-06;
2. **链入口非 Web 层**(`bug-taint-source-first-hop-only.md` §6"产品/架构层未定义")→ TT-03;
3. **字段传播、同类辅助方法不展开、Sanitizer 建模、路径敏感、循环内污点不迭代**(`taint-tracking-v2-defects.md` §3.2 未解决表,V1/V2 均 ❌)→ TT-01/07/08/09;
4. **跨跳参数下标错误**(同上"最常见,仍开放")→ TT-04;
5. **泛型/装箱参数污点跨跳 golden 对比未跑**(`sast-chain-break-architecture-redesign.md` 未勾选项);
6. **生产链路(PRD Neo4j + V2 taint + evidence + AI)质量基线缺失**,Precision/Recall=1.0 是未跑生产链路的虚假信号(`java-default-engine-interprocedural-taint-ai-audit-solution.md` §4.10 QA-01);
7. **static/singleton 状态、动态目标、production-pipeline E2E 待完成**(同上文档头)。

---

## 8. 治理优先级建议

| 优先级 | 范围 | 对应问题 |
|--------|------|----------|
| **P0 止血** | 保护/下线 `/api/taint/clear` 与 mock 链路;修 `ai_audit_result` 落库超长(扩列或截断);version 非法值 fail-fast | TT-10、TT-11、TT-21、TT-14 |
| **P1 正确性** | 跨跳路径接入 Sanitizer 判定(SanitizerRegistry);解析失败改判 INCONCLUSIVE 而非 NOT_REACHABLE;修 void Sink 签名提取 | TT-01、TT-05、TT-06 |
| **P2 能力** | Source 模型可配置化,补 RPC/MQ/定时任务/反序列化入口,解开"非 Web 入口封顶 CANDIDATE"耦合;统一各引擎 EvidenceStep 产出 | TT-03、TT-13、TT-22 |
| **P3 架构与稳定性** | 收敛 4 处签名匹配实现;合并 V1/V2 复制代码并明确单一引擎;单链超时/环检测/hop 上限/部分结果保留;方法级解析缓存 | TT-15、TT-16、TT-17、TT-18 |
| **P4 质量** | 补 `taintedArgIndices` 精确断言与 diagnoseChain 测试;建生产链路质量基线;删除测试拐棍 | TT-19、TT-12、TT-20 |

---

*本文档由 2026-09-03 综合审计生成,任务入口见根目录 `TODO.md` TODO-007。修复后请在本表补充"修复状态"列并更新关联文档状态头。*
