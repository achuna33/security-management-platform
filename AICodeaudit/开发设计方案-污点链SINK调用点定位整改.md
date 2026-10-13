# 开发设计方案：污点链 SINK 调用点定位整改（治「最后一跳张冠李戴」）

> **实施记录（2026-10-12，代码已完成，待部署重扫验证）**
> - 后端（backend-scan-orch，5 文件）：`MethodCallGraphGenerator` 调用点行号收集（JavaParser `MethodCallExpr.getRange` / ASM `visitLineNumber` 滚动行号，含动态分派目标边与构造器委托）；`MethodCallGraphService.parseCallGraphFile` 接线填 `rel.line`；`MethodRepository` ON MATCH 补 `rel.line = coalesce(rel.line, r.line)` 回填；`SastCallChainQueryService` 两处 Cypher 投影 `relationships(path)` 边行号 + `pathNodesToRow` 给第 i≥1 节点挂 `properties.callSiteLine`（iterative 回退路径同步挂载）；`DefaultEngineFindingFactory` readPath 行号优先级修正（`line→startLine`，修复读不存在属性名的 bug）+ SINK 调用点合成（共享逻辑 sink 用「倒数第二跳文件 + 边行号」，SINK EvidenceStep 带 `callSiteLine/callSiteResolved`）。
> - 前端（3 文件）：`navigateCallChainHop` 优先消费 `callSiteLine`（含 SINK 跳特判：打开调用方文件高亮调用行）；`findMethodLineInCode` 兜底加词边界（`error(` 不再命中 `someError(`）；`defectLocation` sink 位置合成 + 带调用点行号的链优先于纯最长链；`CallSiteLineLocator` 补类级 static 字段类型解析（`private static final Logger log`）。
> - 验证：JDK8 mvn 编译通过；新增单测 11 项全绿（含 RuoYi 真实源码锚点：`importUser → Logger.error` 边携带第 500 行）；前端 tsc 通过、`.test.mjs` 3 项全绿；修复了本次引入的 `ArtifactFindingCallGraphResolverTest` mock 缺 key 的 NPE（生产代码同步加 `containsKey` 防御）。存量失败 2 类（`AuditChainContractConformanceTest` 黄金 fixture 缺 `vulnerabilityId/verdictInherited` 字段——TODO-070/095 遗留；`ProjectGraphMutationGuardTest` mockito 严格 stub）与本次无关。
> - **部署后待办**：重建 scan-orch 部署 → 重扫项目 68 验证（见 §6）。重扫会使受影响 finding 指纹迁移（§4.3），需在低峰期执行。

## 一、背景与问题（案例：AVUL-SAST-00015541）

RuoYi v4.6.1 审计中，漏洞「SysUserController.importData LOG_INJECTION」的 6 条合并链里有 4 条经过 `Md5Utils.md5`，其 SINK 调用点展示与链语义不符，误导审计人员对"最后一跳"的判断。定位错乱的根因是**链的 SINK 是全项目共享的逻辑方法节点**（如 `org.slf4j.Logger.error(String,Exception)`，图节点 id 11124）——它不是具体调用点，行号在五层连续丢失：

| 层 | 位置 | 丢失方式 |
|----|------|----------|
| 1 建图 | `MethodCallGraphGenerator.analyzeFile` | 只输出 `Map<caller, Set<callee>>`，CALLS 边 schema 有 `rel.line/callExpr` 槽位（Go/PHP 引擎填）但 Java 路径不产出 |
| 2 查询 | `SastCallChainQueryService.querySinkPathPage` | Cypher 只 `RETURN reverse(nodes(path))`，边被丢弃 |
| 3 契约 | `DefaultEngineFindingFactory.readPath` | 读 `properties.line`（节点 schema 只有 `startLine` 且 Java 图未填）→ sink 行号恒 null，`isFileBackedSink` 恒 false，漏洞主位置回退链首 SOURCE |
| 4 后端兜底 | `CallSiteLineLocator` | 静态字段 `log` 类型解析不了（只收参数+局部变量）→ 返回 0 |
| 5 前端兜底 | `findMethodLineInCode` | 方法名子串搜索（`error(` 命中任意含 error 的行）+ `selectLongestCallGraph` 最长链优先（旁路假链往往最长，默认置顶） |

## 二、方案概述（本次只做定位，不做假链剪枝）

行号随**边**走：建图层把调用表达式行号写上 CALLS 边 → 查询层投影边行号并挂到链节点（`callSiteLine`）→ 契约层把共享逻辑 sink 的主位置合成为「调用方文件 + 调用行」→ 消费端优先用真实行号、兜底收紧。

**明确不做**（用户决策）：不动 taint 引擎判定逻辑（"末跳方法体内污点入参验证"的假链剪枝，Md5Utils 类误报链继续靠链级评审「确认/否决」兜底）；不迁移存量历史数据（重扫自然回填）。

## 三、改动清单

### 3.1 建图层（backend-scan-orch）

- **`utils/MethodCallGraphGenerator.java`**：新增 `Map<String, Integer> edgeCallSites`（key：`callerId + NUL + calleeId`，value：调用表达式行号；同边多调用点保留首个）。`snapshotEdgeCallSites()/clearEdgeCallSites()/recordCallSite()` 参照 `edgeBindingHints` 模式。采集点：`collectCallsFromNode` 三类调用（MethodCall/ObjectCreation/MethodReference）、构造器委托、`addSourceImplementationTargets` 动态分派目标边（与直接调用同源同行）；ASM 两条路径（tree API 迭代 `LineNumberNode` 滚动 `currentLine`、visitor API 同理）。三个 `analyze*` 入口同步 clear。
- **`neo4j/service/MethodCallGraphService.java`**：`parseCallGraphFile` 构造 rel 时 `rel.put("line", callSiteLine)`（>0 才写）。
- **`neo4j/repository/MethodRepository.java`**：`batchMergeCallRelationships` 的 ON MATCH 分支补 `rel.line = coalesce(rel.line, r.line)`——历史批次首建无行号时，新批次带行号可回填（ON CREATE 分支已有 `rel.line = r.line`）。

### 3.2 查询层

- **`audit/SastCallChainQueryService.java`**：
  - `querySinkPathPage` 与 per-sink 链查询的 Cypher 各加 `pathLines` 投影：`[r IN reverse(relationships(path)) | r.line]`（reverse 后第 j 项即「节点 j 调用节点 j+1」的边）。消费侧 `containsKey` 防御（旧驱动/mock 缺 key 时按空处理）。
  - `pathNodesToRow(pathNodes, pathEdgeLines)` 重载：第 i≥1 节点 properties 挂 `callSiteLine`——**call_graph JSON 的增量字段**，旧消费方忽略未知 key，契约不破坏。
  - iterative 回退路径 `attachIterativeCallSiteLines`：按字母表变量交替序（node,rel,node,...）把 CALLS 边 line 挂到紧随其后的节点。

### 3.3 契约层

- **`audit/DefaultEngineFindingFactory.java`**：
  - `readPath`：节点行号读取 `line → startLine`；`callSiteLine` 单独入 `PathNode` 新字段。
  - SINK 调用点合成：`!isFileBackedSink(sink)` 且多跳且末跳 `callSiteLine>0` 时，sink 重定位为 `(倒数第二跳.file, callSiteLine, 倒数第二跳.methodName)`；`primaryLocation` 相应取合成 sink。`vulnerabilities.file/line`、EvidenceStep SINK 跳、`persistAuditChains` 的 sink MethodRef 随之修正。
  - `toStep` SINK attributes 带 `callSiteLine` + `callSiteResolved: true`（经 evidence_json 透传至 taint-trace API）。
  - XML 文件型 sink（如 `${params.dataScope}`，15628 类）自带 file/line，`isFileBackedSink` 为 true，不触发合成——行为不变。

### 3.4 消费端（frontend）

- **`pages/DefectAuditContent.tsx`**：
  - `navigateCallChainHop`：次高亮优先用下一跳 `properties.callSiteLine`；有值时不再请求后端 `calleeLogicalId` 定位、不走方法名兜底。
  - SINK 跳特判：点击最后一跳（共享逻辑 sink 无自有源码）时，打开**调用方（上一跳）文件**并高亮真实调用行——替代现状的"取不到源码的库类名"。
  - `findMethodLineInCode`：匹配加词边界（前一字符非 `[\w$]`），`log.error(` ✓ / `someError(` ✗。
- **`utils/defectLocation.ts`**：`nodeInfo` 读取 `callSiteLine`；`callGraphLocations` 在 sink 无自有位置且带 `callSiteLine` 时合成「调用方类 + 调用行」为 primary；`selectLongestCallGraph` 排序前置"末跳带 callSiteLine 的链优先"（最长假链不再默认置顶）。
- **`utils/CallSiteLineLocator.java`**（存量数据兜底增强）：`mergeFieldTypes` 补类级字段类型映射（局部变量优先），`log.error(...)` 的 receiver 类型可解析。

## 四、数据与兼容性

1. **call_graph JSON**：节点 properties 新增 `callSiteLine`（增量 key），Neo4j CALLS 边新增/回填 `line`。旧数据两者皆缺 → 全链路走现有降级路径（行为同现状，且兜底已收紧）。
2. **EvidenceStep**：SINK 跳 attributes 新增两个 key，透传无破坏。
3. **指纹迁移（重扫后）**：受共享逻辑 sink 影响的 finding，`vulnerabilities.file/line/methodName` 从「SOURCE 回退」变为「真实调用点」，v3 指纹随之变化。以 15541 为例：6 条链将按调用点拆为两类指纹（`SysUserServiceImpl|method:importUser` 与 `Md5Utils|method:md5`），旧 finding（`SysUserController|method:importData`）进入 absent/fixed-candidate 流程，新指纹建新条目。**这是定位修正的自然结果，但会产生一次性台账迁移噪音，建议低峰期重扫并对运营侧预告**。
4. **性能**：Cypher 多投影一列边行号；查询已按 sink 分页 + 路径限流，回归时观察耗时。

## 五、验证

| 项 | 方式 | 结果 |
|----|------|------|
| 行号采集（合成样例） | `MethodCallGraphGeneratorCallSiteTest`（2 项：行号正确 + 跨文件清空） | ✅ |
| 行号采集（真实源码锚点） | `MethodCallGraphGeneratorRuoYiSourceIT`：RuoYi `SysUserServiceImpl.java` 的 `importUser → Logger.error` 边 = 第 500 行（本地有扫描包才跑） | ✅ |
| SINK 合成/回退/文件型 sink | `DefaultEngineFindingFactoryCallSiteTest`（3 项） | ✅ |
| 静态字段定位 | `CallSiteLineLocatorStaticFieldTest`（2 项） | ✅ |
| 前端合成与链优先 | `defectLocation.callSite.test.mjs`（3 项） | ✅ |
| 全量回归 | backend-scan-orch mvn test：本次引入的 `ArtifactFindingCallGraphResolverTest` NPE 已修（5/5）；存量失败 2 类与本次无关（§ 实施记录）；frontend `tsc --noEmit` ✅ | ✅ |

## 六、部署与重扫验证（待执行）

1. 重建并部署 scan-orch（当前容器为旧构建）。
2. 重扫项目 68（RuoYi v4.6.1，INTERNAL_FAST）。
3. 验收点：
   - Neo4j 抽查：`(SysUserServiceImpl)-[CALLS {line:500}]->(Logger.error)` 边 line 有值；
   - 新 evidence 的 call_graph 节点带 `callSiteLine`；`vulnerabilities.file/line` 指向真实调用行；
   - 15541 的 importUser 链最后一跳定位 `SysUserServiceImpl:500`、md5 链定位 `Md5Utils:29`——各自准确；
   - 前端点击最后一跳打开调用方文件并高亮调用行；存量无行号链显示定位缺失而非乱猜；
   - XML 类 sink（15628）定位仍为 Mapper XML:84（回归确认）。
4. 台账迁移预告：15541 拆分后对新旧 finding 的链级评审记录（已否决 4 / 确认 2）需运营侧复核迁移。

## 七、关联

- 案例：AVUL-SAST-00015541（LOG_INJECTION）/ AVUL-SAST-00015628（SQL_INJECTION，回归面）
- 台账：TODO-125
- 后续（未立项）：假链剪枝——多跳链最后一跳用方法体级数据流（`SingleMethodTaintAnalyzer` + `TaintSinkSpec.dangerousArgumentIndices`）验证"污点确实流入 sink 危险参数槽位"，从源头消掉方法级污染假链。
