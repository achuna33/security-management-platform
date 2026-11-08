# 容器按位跨方法传递设计（TODO-209 / 方案 §4.1 J1）

| 字段 | 值 |
|------|----|
| 日期 | 2026-11-08 |
| 状态 | 步骤 1+2 已落地（2026-11-08，单测 10/10 + 回归 136/136）；步骤 3/4（接线+灰度）待续 |
| 实施修正 | 投影语义升级：初版"只传污键"被单测证伪（净键接收跳缺账→保守误污），改为**全键位视图**（净键显式入账=判净证据）——§2.2/§2.3 按此口径 |
| 前置 | docs/各语言引擎污点分析增强方案.md §4.1 J1；docs/容器污点账本设计与逐例预测.md（方法内账本先例）；摸底记录见本文 §1 |
| 命题 | 跨跳状态携带容器键位投影（只传污键集合），接收跳在实参绑定处重建账本切片——替代跨方法容器实参"escapeScan 置 ⊤ + 整体标污"的 L0 退化 |

## 0. 结论速览

- 现状结构性地缺三件东西：跨跳状态无键位字段（`CrossHopTaintState` 只有 indices/varNames/varTypes）、逐跳数据流不跑账本（`CPGFlowService` 全文件零 `ContainerTaintLedger` 引用）、账本 `scan()` 无法接受预置键位（种子只有变量名集合）。
- 主要收益是**精度**（跨方法容器只传污键——接收跳读干净键判净，消 FP）；边缘收益是召回（整容器判净场景的准确传播）。OWASP R 增量预期小（02114 本身已被方法内账本+同文件摘要正确处理），**验收锚点调整为专项 fixture + java-frameworks-stat 容器传参类目**，OWASP golden 守"不回退"而非"必升"。
- 实施带 feature flag（`audit.taint-tracking.container-hop.enabled` 默认 false），双 golden 对照灰度——与方案 §4.1 J2 同款纪律。

## 1. 摸底结论（2026-11-08，行号以当日工作区为准）

### 1.1 方法内账本（ContainerTaintLedger，537 行）

- 键位存储：Map 常量字符串键（只认 StringLiteralExpr）→ Boolean；List 整数下标序列（只认 IntegerLiteralExpr）；非常量键/位 → 容器 `top`（回退 L0）。
- `Container`（L165-172）：`sequence`/`keys`/`listMode`/`mapMode`/`top`；别名赋值共享实例；`join()` may 并集（序列长度分叉且有污点退 top）。
- 消费面：**仅两处** `scan → TAINT_MARKER 并种子` 模式——`SingleMethodTaintAnalyzer` L134/L138、`SameFileMethodSummarizer` L130/L134。fixpoint 语义零改动（读点物化为普通污点种子）。
- **`escapeScan`（L444-465）：任何方法调用实参出现已注册容器变量名 → `c.top = true`**——"逃逸宁可回退 L0 不产假干净"。这是 J1 的直接靶点。
- 未注册容器（如 `request.getParameterMap()`）账本完全不介入。

### 1.2 跨跳状态（CrossHopTaintState，57 行 @Value）

- 三字段：`taintedParamIndices` / `taintedArgVarNames` / `taintedArgVarTypes`；`fromHopResult` 是唯一构造入口（两调用点在 StainTrackingEngineV2 L589-592 诊断路径、L984-987 主路径）。
- `isEmpty()` 只查 indices/varNames（**加第四字段注意此处语义**）。
- **`crossHopKey`（StainTrackingEngineV2 L820-828）是内容寻址 memo 键**——容器投影字段必须进键，否则不同投影命中同一缓存。

### 1.3 绑定与提取

- 接收跳绑定（V2TaintSourceInitializer L77-127）：索引精确 → varNames 下标对齐 → 名字兜底（类型校验 B5）。容器实参现状：`pollutionSourceMap.put(paramName, paramType)` 整体标污，无键位概念；接收跳账本从零开始。
- 提取点（CPGFlowService L993-1084 `collectTaintedArgIndices`）：`taintedArgVarNames/varTypes` 的唯一填充点（L1035-1055 精确轮/L1060-1079 降级轮）。CPGFlowService 不跑账本——键位提取需要源码上下文（该方法在 `buildFlowGraphFromDataFlow` 解析方法体时可及）。

### 1.4 靶点形态核实（OWASP 02114）

BenchmarkTest02114 是**方法内**容器形态（put/add/remove/get 全在 helper `doSomething` 内，跨方法传递的是污点标量）——已被 SameFileMethodSummarizer 账本正确处理（safe 样本判净）。**J1 真正靶点是它的对偶**：容器本身跨方法传递（`map.put("k", t); dao.find(map)`）——现状 escapeScan 置 ⊤ + 接收跳整体标污：污键读正确但**干净键误污（FP）**；容器未注册时接收跳读点甚至不进账本（结构断链）。

## 2. 设计

### 2.1 数据结构扩展（携带）

```java
// CrossHopTaintState 新增第四字段
@Builder.Default Map<Integer, Set<String>> containerTaintedKeys = Collections.emptyMap();
// 实参下标 → 污键投影（Map 常量键；List 用 "0"/"1"... 下标字符串同口径）
```

同步三处：`fromHopResult`（新增重载或扩展参数）、`isEmpty()`（含投影判断）、`crossHopKey`（投影排序进键）。上游 `CPGGraph` 加对应字段（与 taintedArgVarNames 同生命周期：L31/L36 旁）。

### 2.2 键位提取（上一跳）

`ContainerTaintLedger` 新增公共 API：

```java
/** 对指定容器变量提取污键投影（线序终态）：污键集合（Map 键）/污位集合（List 下标字符串）；
    top 容器返回 null（≈整体污，投影无意义——保守信号）。未注册/非容器返回 null。 */
public static Set<String> extractTaintedProjection(MethodInfo method, String fullCode,
        Set<String> seedTainted, String containerVarName)
```

实现：复用 `scan` 的 walk 管线到**逃逸点前**（escapeScan 遇到目标实参调用时不置 ⊤ 而是先快照该容器键位——通过注入回调或在 scan 加 `captureBeforeEscape` 参数）。提取时机在 `buildFlowGraphFromDataFlow`（有 method/fullCode 上下文）：对 `collectTaintedArgIndices` 命中的每个实参变量，若账本注册且非 ⊤ → 投影随 varNames/varTypes 一起写入 CPGGraph。

**escapeScan 语义决策**（评审点）：上一跳仍置 ⊤（保守不变）——投影只用于接收跳精确化，不改变上一跳自身判定。这样上一跳 FP 面不变、接收跳 FP 收窄，方向单调。

### 2.3 切片重建（接收跳）

`ContainerTaintLedger.scan` 加重载：

```java
/** 容器预置切片：形参名 → 污键集合（预注入 Container.keys[污键]=true / sequence[污位]=true；
    与方法内 put 语句同语义参与后续强更新/线序）。 */
public static Map<String, String> scan(MethodInfo method, String fullCode,
        Set<String> seedTainted, Map<String, Set<String>> containerKeyPresets)
```

接线：`V2TaintSourceInitializer` 索引绑定处（L77-99）对携带投影的下标，除整体标污外把 `形参名→污键` 写入 per-hop presets；经 `TaintHopOptions`（或新参数）传到 `SingleMethodTaintAnalyzer.analyzeCore` L130 与 `SameFileMethodSummarizer.summarizeOne` L130 两个 scan 调用点（同口径）。

**保守约束**：接收跳**仍整体标污**（投影是额外精确化，不替代整体污点）——`get("clean")` 判净的路径是账本 decideGet 的干净读出污点集逻辑，需确认整体污点种子不压制账本干净读（现状：种子在 seeds 强集，decideGet 干净读会 remove——但 seeds 不可清除！**评审点 ②**：容器形参种子与预置切片的关系——建议形参不进 seeds（只进 presets + tainted），让干净键可被 decideGet 洗白）。

### 2.4 feature flag 与灰度

`TaintTrackingProperties` 加 `containerHopEnabled`（默认 false）。true 时启用提取+重建；false 路径零变化。灰度：OWASP 198 + java-frameworks-stat 双 golden 对照（flag on/off 各跑一轮），观察 P/R 双向。

## 3. 验收（冻结）

1. **专项 fixture**（预测表框架，实施前冻结逐例）：
   - `daoFind(map)` 跨方法：put("evil", t) + put("safe", 常量) → 接收跳 get("evil") 达 sink 判 PROVEN、get("safe") 判净（FP 消减主证）；
   - List 位序形态：`list.add(常量); list.add(t); list.remove(0)` → 接收跳 get(0) 污 / get(1) 净；
   - ⊤ 保守路径：非常量键 put → 投影 null → 接收跳整体污（不产假干净）；
   - 未注册容器：接收跳读点仍走通用传播（不回退）。
2. **基准**：OWASP golden P ≥ 现值-0.05 且 R 不降；java-frameworks-stat 补容器传参类目（≥4 例）后 flag on 全对。
3. memo 正确性：`crossHopKey` 含投影——不同投影不得同键（单测）。
4. flag off 全量回归零变化（scan-orch 全量绿）。

## 4. 工作量分解（评审通过后）

| 步 | 内容 | 量级 |
|----|------|------|
| 1 | 账本 API 两件（extractTaintedProjection + scan 预置重载）+ 单测 | 1 天 |
| 2 | CrossHopTaintState/CPGGraph/crossHopKey 字段三处同步 + fromHopResult 链路 | 0.5 天 |
| 3 | CPGFlowService 提取接线（buildFlowGraphFromDataFlow 源码上下文）+ V2TaintSourceInitializer 重建 + 两消费点同口径 + flag | 1~1.5 天 |
| 4 | 专项 fixture 预测表冻结 → 对账 → 双 golden 灰度 → java-frameworks-stat 类目 | 1 天 |

## 5b. 步骤 3 设计细化（2026-11-08 步骤 1+2 落地后的增量发现）

1. **isTainted 正则 FP 机制（关键）**：`SingleMethodTaintAnalyzer.isTainted` 对 RHS 表达式做词边界正则匹配（`.*\bm\b.*`）——`safe = m.get("safe")` 因 receiver `m` 整体在污点表而**被拉污**，账本层的净读判定会被传播层覆盖。**J1 完整 FP 收益需要第三件基础设施：净读出污点通道。**
2. **通道已存在（复用非新建）**：fixpoint 的 `cleanValues`（L200：`sourceTainted = isTainted(...) && !cleanValues.contains(source)`）——sanitizer 与同文件 CLEAN helper 摘要已在用。净读出污点 = 账本净读的**调用键文本**加入 cleanValues。
3. **剩一个口径对齐工作（步骤 3 收尾件）**：cleanValues 匹配 relation 的 sourceVariable 全文——需确认 `DefaultCodeParser.analyzeDataFlow` 对 `x = m.get("k")` 生成的 relation source 形态（`m.get("k")` vs `[method]m.get("k")` vs 其他），账本净读记录的调用键文本与其对齐（decideGet 处有 MethodCallExpr 可生成同口径键）。**这是易错细节，对齐错误 = 净读通道静默失效（FP 不消减但也不产 FN——方向安全）。**
4. **多跳路径接入点确认**：CPGFlowService（多跳主路径）现状零账本引用——接收跳容器读点全靠正则（污键净键皆污）。步骤 3 接线 = 接收跳 buildFlowGraphFromDataFlow 传播前跑 scan（带 presets）物化读点 + 净读键入其两遍传播的等价 clean 通道（CPGFlowService 的传播是独立实现，clean 通道需同款接入——两处同口径）。

## 5. 风险

- **评审点 ①**：escapeScan 置 ⊤ 与投影并存的双轨语义（本文 2.2 选择了"上一跳不变、接收跳精确化"的单调方向）。
- **评审点 ②**：容器形参"整体种子 vs 预置切片"的优先级——seeds 强集不可洗白与 decideGet 干净读的相互作用需在步骤 1 单测中先证。
- memo 键遗漏是最隐蔽的坑（不同投影命中同缓存产生不可复现判定）——步骤 2 必须先写 memo 单测再接链路。
