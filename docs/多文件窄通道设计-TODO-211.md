# 多文件/跨类窄通道设计（TODO-211 / 方案 §4.1 J3）

| 字段 | 值 |
|------|----|
| 日期 | 2026-11-08 |
| 状态 | 设计稿（摸底初核完成，待评审冻结后实施） |
| 前置 | 方案 §4.1 J3；摸底初核见台账 TODO-211（02495/00894 已收口、唯一 fp=01771 属语料边界）；J1/J2 四件套基建可复用 |
| 命题 | 两件窄事替代通用全程序分析：①反射/工厂常量窄链（制品内可索引时合成跳）；②跨类 helper 判净摘要（SameFileMethodSummarizer 语义跨文件扩展） |

## 0. 结论速览

- **收益场重定位**（摸底结论）：OWASP 单文件基准无 J3 可消增量（fp=1 是语料边界）；主战场=真实项目跨类/反射形态（jimureport 对照）+ 自造多文件 fixture。
- **跨文件加载基建已存在**：`TaintArtifactSession` 的类名索引/模糊检索/按条目加载（TODO-119 S1-S3 落地，补码循环在用）+ TODO-195 混淆类名消歧索引——J3 ② 不需要新建加载层，需要的是**分析编排层的扩展步骤**（引擎逐跳循环按链走，跨类摘要是链外扩展）。
- ①比 J1/J2 深：改引擎主循环（合成跳）；②是摘要器扩展（低风险）。建议 **②先做**（fp 消减方向、复用度高），①独立评审后做。

## 1. 窄通道②：跨类 helper 判净摘要（先做）

### 1.1 现状边界

`SameFileMethodSummarizer`（第四轮）：只登记"确认干净"的同文件 helper（全参种子 fixpoint + 净化拦截 + 容器账本）；类头注释明示"跨类反射/工厂不建模"。00894 的 `SeparateClassRequest.getTheValue` 形态靠第五轮"载体吞入豁免"个案处理（`removeCarrierOnlyCallResults`——全载体实参的 call→result 豁免），**通用形态**（跨类 helper 内部净化/常量返回）仍断。

### 1.2 设计

- **入口**：`SingleMethodTaintAnalyzer` fixpoint 中，目标为 `[method]callee(...)` 且按简名在**制品索引**可解析时（`TaintArtifactSession.listClassSimpleNames`/`fuzzyFindClassSourceEntries`——唯一命中防 TODO-195 混淆碰撞），在 CLEAN 摘要查同文件表 miss 后追加**跨文件查表**。
- **摘要构造**（离线，同构同文件版）：对链上跳（或链首）方法体内的跨类调用目标，加载目标类源码（`loadClassSourceByEntry`）→ 与 `summarizeOne` 同构（全参种子 fixpoint + 容器账本 + 净化拦截）→ 只收窄"确认干净"侧（判净登记，不做穿透——与第四轮方向一致）。
- **可达性收窄**（反误杀）：目标方法 private static 且四事实可达性（`PrivateMethodReachabilityProver` 适配跨文件版——"文件内零调用点"改为"制品内零调用点"，需制品级调用图查询——**评审点①**：制品级零调用查询成本 vs 只做判净不做出度分析）。
- **缓存**：跨类摘要按（projectId+类FQN+方法+源码哈希）记忆化（补码循环同款缓存纪律）。
- **flag**：`audit.taint-tracking.cross-file-hop-enabled`（默认 false，三形态同键）。

### 1.3 验收

自造多文件 fixture（主类 + helpers 类，≥6 例：跨类判净 3/跨类穿透保持 2/混淆简名 1）+ jimureport 对照（AVUL-SAST-00017416 族——desreport.util.l 死代码可达性收窄复用四事实）；OWASP 双 golden 零变化（单文件语料无跨类形态）。

## 2. 窄通道①：反射/工厂常量窄链（独立评审后做）

### 2.1 形态

`Class.forName(CONST)` / 工厂方法常量返回类型 / `thing.doSomething()` 接口分发——目标类名**常量可达**且在制品内可索引时，把目标实现方法合成一跳接续链（`trackSingleResult` 的 iterator 注入合成 entryName）。

### 2.2 风险与评审点

- **改引擎主循环**（比 J1/J2 的状态扩展深）：合成跳的 memo 键/链轨迹/断因（`ChainTrace` 合成跳标记 `SYNTHETIC_HOP` 防审计混淆）都要贯通——评审点② 是否值得（真实项目反射面 vs 实现复杂度）；
- 常量传播依赖（`Class.forName(PROP)` 的 PROP 是 `thing.properties` 配置加载——**运行时值**静态不可达——01771 原型即此，窄通道①对它也无效；有效面是字面量常量 `Class.forName("com.x.Impl")`）。
- 建议：①延后至 ②落地后按真实项目反射形态统计再决策（避免无度量盲调——方案 §2.4 纪律）。

## 3. 工作量分解（评审通过后）

| 步 | 内容 | 量级 |
|----|------|------|
| 1 | ②跨类查表入口 + 制品索引解析（唯一命中）+ flag | 1 天 |
| 2 | ②跨文件摘要构造（同构 summarizeOne + 缓存 + 四事实适配） | 1.5 天 |
| 3 | 多文件 fixture 预测表→对账 + OWASP 双 golden 零变化验证 | 0.5 天 |
| 4 | jimureport 真实对照（§3.4 衔接） | 1 天 |
| 5 | ①反射窄链——按真实形态统计决策后再排（可能不立项） | 待定 |

## 4. 关联

- 台账 TODO-211（摸底初核）/ TODO-193（第四/五轮摘要器与豁免先例）/ TODO-195（消歧索引）/ TODO-119（制品会话基建）
- 方案 §3.4（realworld 衔接）——J1/J2/J3 的 flag 收益验证共同依赖真实项目轨道
