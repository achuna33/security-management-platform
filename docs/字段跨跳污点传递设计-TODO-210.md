# 字段跨跳污点传递设计（TODO-210 / 方案 §4.1 J2：D14 字段跨跳 + D6 作用域）

| 字段 | 值 |
|------|----|
| 日期 | 2026-11-08 |
| 状态 | 设计稿（摸底完成，待评审冻结后实施；实施前冻结逐例预测表——D14 族从 OWASP 58 例 fn 中人工标注） |
| 前置 | docs/各语言引擎污点分析增强方案.md §4.1 J2；TODO-209/J1 已落地（本设计大量复用其同构模板）；摸底记录见本文 §1 |
| 命题 | 跨跳状态携带**字段槽投影**（跳内"写侧证明"→ 接收跳"读侧消费"单向传递），并补齐 CFS 读侧 `this.field` 键归一（写侧已通、读侧断链的 D14 原点） |

## 0. 结论速览

- **D14 的断链点与 J1 前的容器不同**：写字段侧**已通**（`this.x = param` 的 relation 使 `x` 入 pollutionSourceMap——D-III 修复红利），断在两处：①CFS 读侧 `y = this.field` 精确键失配（键是裸 `x`，读的是 `this.field` 整串，CFS 无 SMTA 的 `\b` 正则兜底）——**即使单跳内也断**；②pollutionSourceMap 逐跳重建，字段污点随跳消亡（跨跳断）。
- **主收益是召回**（与 J1 的精度收益方向相反）：投影只携带**污字段**（不需要 J1 式全键位视图——字段未提及即无增污，单向加污无判净需求）；D6 遮蔽以"跳内最后写胜出、跨跳不回读"的单向语义回避完备性陷阱。
- 实施完全复用 J1 模板（flag/memo 键/提取层/预注入四件套同构），增量集中在：**CFS 读侧键归一**（不补则注入后读不回，等于没做）与**字段表来源**（ClassAnalysisContext 的 FieldInfo 权威表）。

## 1. 摸底结论（2026-11-08）

### 1.1 方法内字段 relations（与局部变量同构、无特殊标记）

- 写侧 `this.f = x` / `obj.f = x`：DCP L1193-1195 目标取**裸字段名**（receiver 丢弃——`this.f` 与 `obj.f` 折叠为 `f`）；display 带类型仅 fullCode 路径（类字段表 L529-533 预登记）。relation 形态 `x → String f`（fullCode）或 `x → f`（无 fullCode）。
- 读侧 `y = this.f`：source = FieldAccessExpr `toString()` 原文（`this.field`，**永不带类型前缀**）；裸读 `y = f` 与局部变量不可区分。
- getter 伪叶子（TODO-186，DCP L1651-1658）：无作用域无实参调用当访问器——现网唯一"写侧证明、读侧消费"字段流通道，但仅 Struts 绑定且单方法核内闭环。

### 1.2 单方法核 vs 中央跳引擎的字段能力差

| 引擎 | 写 `this.x=param` | 读 `y=this.x` | 跨跳 |
|---|---|---|---|
| SMTA（单方法核） | 入污点表（variableName 取裸名） | **`\b` 正则兜底命中**（`.*\bx\b.*` 匹配 `this.x`）——方法内通 | 零字段通道 |
| SFMS（同文件摘要） | helper 内字段写入摘要污点表 | 摘要只答"形参→return"，字段无进出通道 | "helper 写字段→入口读"断链 |
| CFS（中央多跳） | 入 pollutionSourceMap（L355-361） | **精确 containsKey 失配**（`this.field` ≠ 键 `field`）——单跳内即断 | 四件套无字段槽 |

- D14 原文（taint-tracking-algorithm-analysis.md L361-363）描述的是读侧断链；写侧入表是 D-III 后增量。
- SMTA 正则兜底同时是 D6 误继承放大器（字段名/局部名碰撞）；pollutionSourceMap 无净写杀污（L319 `if (!src1Tainted) continue`）。

### 1.3 可复用设施

- **字段权威表**：`parseFieldsFromCu`（DCP L224-288，FieldInfo name/type/static）→ ClassAnalysisContext 缓存 → 可作投影的类型来源与"是否本类字段"判定。
- **J1 同构模板**：CPGGraph 四件套字段 → `collectContainerProjection`（提取层，flag 门控）→ fromHopResult 四参 → 接收侧预注入（CFS L203-229 presets → 物化）→ memo 键（crossHopKey）。
- **OWASP fn 底账**：`target/benchmark-case-verdicts.json`（198 例 58 fn，无归因字段）——D14 族清单需预测表冻结时人工标注（方案 §4.1 J2 既有要求）。

## 2. 设计

### 2.1 数据结构（携带）

```java
// CrossHopTaintState 第五字段（J1 四件套同构）
@Builder.Default Map<String, Boolean> fieldTaintProjection = Collections.emptyMap();
// 本类字段名 → 污点（只含污字段——召回方向单向加污，与 J1 全键位视图的精度方向相反；
// 跨跳不回读本地字段污染=单向语义，D6 遮蔽的完备性陷阱由此回避）
```

同步三处：`fromHopResult` 五参重载、`isEmpty()`、`crossHopKey`（投影 TreeMap 进键——J1 防串台同款）。CPGGraph 加对应字段 `taintedFieldProjection`。

### 2.2 写侧证明（提取）

在 CFS `collectTaintedArgIndices` 同层（其后）新函数 `collectFieldProjection(cpgGraph, dataFlowRelations, pollutionSourceMap, 字段表)`：

- 扫本跳 relations 中"目标是字段表内字段名的 var→var 关系"（`param → String f` / `param → f`，f ∈ FieldInfo 名集）且源已污 → `projection.put(f, true)`；
- **跳内最后写胜出**：同名字段多次写按 relations 线序，末次污写覆盖（净写**不**覆盖——CFS 无净写杀污语义，保守单向：只增不杀；净写覆盖留给 D6 完整方案）；
- receiver 丢失（`this.f`/`obj.f` 折叠）：字段名匹配按**弱绑定降信**——投影命中的接收跳置 `incompleteTaintBinding`（M6 同通道，禁权威 PROVEN）；
- 字段表来源：fullCode 路径 ClassAnalysisContext；无 fullCode 跳不提取（保守）。

### 2.3 读侧消费（接收跳预注入 + CFS 读侧键归一）

1. **预注入**：V2TaintSourceInitializer 接收跳（或 CFS V2 分支内，J1 presets 同位）把 `fieldTaintProjection` 的污字段按裸名 `pollutionSourceMap.putIfAbsent(f, TAINT_UNKNOWN_TYPE)`；
2. **读侧键归一（关键增量，不补等于没做）**：CFS 的三处读判定（首遍 L307-309 varName1、二遍 P0-3、`isRelationSourceTainted`）对 `xxx.yyy` 形态的 source 增加归一：取末段（`this.field` → `field`）先查裸键——**仅当末段 ∈ 本跳字段表**（避免把 `a.b` 局部链误归一）；归一命中不降信（写侧投影已弱绑定降信，读侧不再重复扣）。

### 2.4 flag 与灰度

`audit.taint-tracking.field-hop-enabled`（TaintTrackingProperties.fieldHopEnabled，默认 false）。灰度同 J1：OWASP/框架双 golden flag on/off 对照；D14 族专项 fixture（`param → this.x（跳A）→ sink(this.x)（跳B）` 双方法形态）预测表先行。

## 3. 验收（冻结）

1. **专项 fixture**：跨方法字段写读（同文件双方法 + 双类两跳）污链贯通 PROVEN（弱绑定封顶 CANDIDATE——receiver 丢失降信）；净写字段不被投影（单向只增不杀的边界例）；`obj.f`/`this.f` 折叠口径例。
2. **CFS 读侧归一单测**：`y = this.x` 在预注入后可读回（修复前精确失配）——单跳内单测先证。
3. **OWASP**：D14 族（预测表人工标注的 fn 子集）R 增量落档，P ≥ 现值-0.05；flag off 双 golden 零变化。
4. **memo**：fieldTaintProjection 进 crossHopKey（J1 防串台单测同款）。

## 4. 工作量分解（评审通过后）

| 步 | 内容 | 量级 |
|----|------|------|
| 1 | CFS 读侧键归一（三处判定 + 字段表门控）+ 单测（**独立价值：单跳内字段读断链修复，不依赖跨跳**） | 1 天 |
| 2 | CrossHopTaintState/CPGGraph/crossHopKey 第五字段 + memo 单测 | 0.5 天 |
| 3 | 写侧提取（collectFieldProjection + 弱绑定降信）+ 接收跳预注入 + flag | 1 天 |
| 4 | D14 族预测表（58 fn 人工标注）→ 专项 fixture 对账 → 双 golden 灰度 | 1.5~2 天 |

## 5. 风险与评审点

- **评审点 ①**：投影只含污字段（单向加污）vs J1 全键位视图——方向选择依据是 D14 收益在召回（精度方向字段无判净需求），评审确认。
- **评审点 ②**：净写不覆盖（保守单向）——D6 完整作用域方案（SSA-like，阶段 C 远期）不并入本批；"跳内最后污写胜出"的线序口径与 relations 顺序稳定性挂钩。
- **风险**：`\b` 正则兜底是 SMTA 专利、CFS 补的是**受字段表门控的末段归一**（不是照搬正则——防 `a.b` 局部链误归一）；字段名/局部名同名的 D6 面在归一后仍存在（弱绑定降信兜底）。
