# Bug：污点追踪仅在调用链首跳建立完整污点源，导致后续跳污点少定位与漏报

> **状态**：**部分修复**（生产默认 **V2**；V1 保留回退）— V2 见 [方案 2 §7](./taint-tracking-scheme-v2.md#7-已解决问题与解决方案)；回退 `audit.taint-tracking.version=v1` 时 §0.1 主路径漏报仍存在  
> **影响范围**：SAST 自动审计生产链路（`StainTrackingEngine` → `CPGFlowService`）  
> **相关文档**：[taint-tracking-algorithm-analysis.md](./taint-tracking-algorithm-analysis.md)、[污点追踪方案 2](./taint-tracking-scheme-v2.md)  
> **单测**：`backend/src/test/java/.../audit/TaintTrackingMultiHopTest.java`  
> **记录日期**：2026-05-23

---

## 0. 修复状态一览（必读）

| 类别 | 说明 |
|------|------|
| ✅ **已做（V1 默认路径）** | F1 Web 源 `put` 并集；H11 JNI 匹配放宽 + Sink 数据流回退 + 形参/Web 类型同步；H12 实参内 Web 扫描 + 内联实参接收者；多跳单测 8 例 |
| ✅ **已做（V2，`audit.taint-tracking.version=v2`）** | 首跳 Web/Request-only；跨跳 `indices ∪ varNames` 并集；`v2ChainEntry()` 语义；Sink 无跨跳信息时回退链入口；详见 [taint-tracking-scheme-v2.md §7](./taint-tracking-scheme-v2.md#7-已解决问题与解决方案) |
| ⚠️ **仍不满足（强调，主要指 V1 或两版共有）** | V1：首跳/后续跳策略**未对齐**；V2 未覆盖链入口非 Web；无 `StainTrackingEngine` E2E；`readValue` 等 — **见 §0.1、§0.2** |

### 0.1 仍不满足项（未修复 / 仅部分缓解）

> 以下为本 Bug 的**核心漏报路径**，修复 F1 后**仍然会触发**，请勿因「已有并集策略」误判为已关闭。

1. **结构性根因未动**  
   - 首跳仍为 `incoming=null` → 全形参污点；**第二跳起**仍仅 `incoming` 下标形参 + Web 并集。  
   - **无注解**、仅靠上一跳实参传入的形参（如 `execute(String token, String userId)` 中的 `userId`），若 `taintedArgIndices` 传错，**Web 并集无法补标** → 断链漏报（§5.1）。

2. **跨跳参数下标传递仍不可靠**  
   - `collectTaintedArgIndices` 精确模式失败时仍回退 `incoming=null`（全参），或传出错误 `{0}`。  
   - **未实现** §8.1-2「结合数据流推断下标」；单测 **未覆盖**「跳 1 乱序调用 → 跳 2 命中」全链（§5.1）。

3. **并集策略范围过窄**  
   - 仅加强 `WebFrameworkTaintSourceCollector` 写入（注解形参、`request.getXxx()` 等）。  
   - **不能**替代「上一跳污点实参 → 本跳形参」的映射；**不能**补 `readValue(request.getInputStream(), Dto.class)`（实参未扫描）。

4. **链入口与多层传递**  
   - Neo4j 链首节点非 Controller 时，真实 HTTP 源可能不在链上（§5.2）。  
   - 跳 3+ 仅依赖上一跳下标，跳 2→跳 3 传错仍漏报（§5.3）。

5. **数据流 / DTO 传播**  
   - 无注解 `LoginDTO dto` + `dto.getUsername()` 仍依赖数据流精度（§5.4），F1 **不保证** getter 链传播。

6. **验收标准未全部达成**  
   - §9 四项中仅部分场景有 `TaintTrackingMultiHopTest`，**无** `StainTrackingEngine` 集成测试、**无**实参乱序全链断言。

### 0.2 方案 2（V2）已解决问题与方案（摘要）

> 完整表格与实现细节见 **[污点追踪方案 2 · §7](./taint-tracking-scheme-v2.md#7-已解决问题与解决方案)**。配置：`audit.taint-tracking.version=v2`。

| 问题 | 方案要点 | 主要代码 |
|------|----------|----------|
| 首跳 `incoming=null` 导致全形参污点（误报） | `v2ChainEntry()` + `applyChainEntrySources`：仅 Web/注解/Request 形参 | `V2TaintSourceInitializer`、`TaintHopOptions` |
| `v2(empty())` 误判为后续跳 | `crossHopState == null` 表示首跳；`empty()` 回退 `v2ChainEntry()` | `TaintHopOptions`、`CPGFlowService` |
| 跨跳仅 `{0}` 漏掉 `userId` | `buildEffectiveIncomingIndices` + 按 `varName` 对齐形参 | `V2TaintSourceInitializer`、`StainTrackingEngineV2` |
| Sink 命中无 `taintedArgIndices` 即断链 | 下一跳 `crossHopState=null`（链入口策略） | `StainTrackingEngineV2` |
| 单测/编译阻塞 | `FieldAccessExpr.getScope()` 与 JavaParser 版本对齐 | `WebFrameworkTaintSourceCollector` |

**V2 单测**：`TaintTrackingV2MultiHopTest`、`V2TaintSourceInitializerTest`。

**V2 仍开放**：Neo4j 链首节点非 Web 层时零污点源（不做首跳全参回退）；无 ZIP 级 `StainTrackingEngineV2` E2E。

---

## 1. 摘要

当前污点追踪在**调用链首跳**将 `incomingTaintedParamIndices` 设为 `null`，等价于把该方法**全部形参**标记为污点源；从**第二跳起**仅把上一跳传来的 `taintedArgIndices` 对应形参作为初始污点源，再叠加 `WebFrameworkTaintSourceCollector` 的局部 Web 输入。

该设计在跨跳参数索引传递不准确、链入口非 Web 层、或污点在中间方法体内新产生时，会造成**污点源定位不足（少定位）**，进而使 `isContinue=false`、整条调用链判定为未命中，产生**漏报**。

**2026-05-23 部分修复（F1）**：`CPGFlowService` 将 Web 收集结果由 `putIfAbsent` 改为 `put`，使后续跳中带 `@RequestParam` 等注解、但不在 `incoming` 下标内的形参也能进入 `pollutionSourceMap`。**未改变**首跳/后续跳对 `incoming` 下标的依赖结构，§0.1 所列场景**多数仍会漏报**。

---

## 2. 背景：污点追踪在流水线中的位置

```
POST /api/sast-rules/auto-audit
  └─ SastRuleNeo4jEngine.executeSastRulesQuery
        ├─ Neo4j：按 SAST 规则匹配调用链（relationship: x->y->z）
        └─ StainTrackingEngine.parse
              └─ 对链上相邻方法对逐跳调用 CPGFlowService.buildAndSaveFlowGraphFull
                    └─ 每跳判定：污点能否传到 nextEntryName（下一跳方法调用）
```

- **Source（污点源）**：单方法内 `pollutionSourceMap`（变量名 → 类型）+ `pollutionMethod`（已污染的方法调用签名）
- **Sink**：非预定义枚举，而是 Neo4j 链上的**下一跳方法**（`nextClass` + `nextMethod`）
- **命中条件**：链上每一跳 `CPGGraph.isContinue == true`

---

## 3. 预期行为 vs 实际行为

### 3.1 预期行为

| 跳次 | 预期 |
|------|------|
| 任意跳 | 应识别该方法内所有真实不可信输入（HTTP 形参、注解绑定、体内 `request.getXxx()`、上一跳传入的污点实参等） |
| 跨跳 | 应准确将「上一跳 Sink 调用中被污染的实参」映射为「本跳对应形参」 |
| 全链 | 污点从入口（或链上最早的用户输入点）可沿数据流传到每一跳的 `nextEntryName` |

### 3.2 实际行为（含 F1 修复后）

| 跳次 | 实际 | F1 后变化 |
|------|------|-----------|
| **首跳** | `currentTaintedParamIndices = null` → **所有形参**进入 `pollutionSourceMap`，再合并 Web 收集器 | 无变化 |
| **后续跳** | **仅** `incoming` 下标形参 + Web 收集器结果写入 `pollutionSourceMap` | Web 改为 **`put` 并集**，带注解形参/体内 Servlet 读取可覆盖「不在 incoming 中」的漏标 |
| **跨跳** | 依赖 `collectTaintedArgIndices`；空则回退 `null`；错误下标则漏标 | 无逻辑变化；`StainTrackingEngine` 增加 `warn` 日志 |

**核心偏差（仍未消除）**：完整污点源建立能力**仍结构性绑定在首跳**；后续跳对**无注解形参**仍过度依赖「参数下标传递」。F1 仅缓解 **Web 可识别** 的后续跳源，**不解决** §0.1。

---

## 4. 已做修改（F1，2026-05-23）

### 4.1 F1：Web 污点源与 incoming 形参并集

**文件**：`backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/CPGFlowService.java`（约 122–133 行）

**改动**：

- 原：`pollutionSourceMap.putIfAbsent(web.getKey(), web.getValue())`  
  → 若 `incoming` 已写入同名变量，Web 收集器**无法**为「仅带 `@RequestParam`、不在 incoming 下标」的形参补源。
- 现：`pollutionSourceMap.put(web.getKey(), web.getValue())`  
  → 保证 `WebFrameworkTaintSourceCollector` 识别的变量（含注解形参、体内 `request.getParameter` 等）**一定**进入污点表。

**缓解场景**：

- 后续跳：`search(String keyword, @RequestParam String filter)`，`incoming={0}` 时 `filter` 仍可标污并传到 Sink。
- 后续跳：方法体内 `String extra = request.getParameter("q")` 赋值的局部变量（原有逻辑，F1 与单测用例 4 固化）。

**明确不缓解**：

- 无注解、仅承接上一跳实参的形参（§5.1）。
- `objectMapper.readValue(request.getInputStream(), Dto.class)`（§0.1-3）。
- 链首非 Web、跨跳下标错误、DTO getter 断链（§0.1）。

### 4.2 跨跳日志（非行为修复）

**文件**：`StainTrackingEngine.java`（约 210–217 行）

`argIndices` 为空时仍 `currentTaintedParamIndices = null`（下一跳全参），仅增加 `log.warn` 说明降级原因。**逻辑与修复前一致**，不属于闭环修复。

### 4.4 H11/H12（2026-05-23 代码修复）

| 项 | 文件 | 说明 |
|----|------|------|
| H11 | `CPGFlowService` | `matchesMethodFilter` 多级 JNI 匹配；`attemptSinkReachViaTaintedArgs` 数据流回退；`isRelationSourceTainted` 统一污点判定 |
| H12 | `WebFrameworkTaintSourceCollector` | `methodCallReadsWebInput` 递归扫描实参；内联 Web 实参接收者 `resolveReceiverName`；局部变量赋值改用 `put` |
| 单测 | `TaintTrackingMultiHopTest` | §6.1 两跳全链；`readValue`+`save(dto)`；三跳使用 hop1 传出 indices |
| 单测 | `WebFrameworkTaintSourceCollectorTest` | `readValue(getInputStream())` 标 `dto` |

### 4.3 单测：`TaintTrackingMultiHopTest`

**文件**：`backend/src/test/java/com/codeaudit/code_audit_backend/audit/TaintTrackingMultiHopTest.java`

| 用例 | 验证内容 | 与 Bug 关系 |
|------|----------|-------------|
| `testThreeHop_controllerToDao_paramOrderConsistent` | 3 跳，`incoming={0}` 传递 | 部分覆盖 §9-1 |
| `testArgIndexMismatch_sinkUsesSecondParam` | **仅跳 1** `isContinue` 与 `taintedArgIndices` 非空 | **未**验证跳 2 乱序全链（§5.1 **仍开放**） |
| `testSecondHop_webAnnotationNotInIncoming_shouldBeTainted` | F1 核心：后续跳 `@RequestParam` 不在 incoming | ✅ F1 |
| `testSecondHop_servletApiInBody_shouldBeTainted` | 体内 `getParameter` | ✅ 回归 |
| `testIncomingParamPropagation_correctArgIndex` | `incoming={1}` 传到 Sink | 下标正确时通过 |
| `testRegression_singleHop_incomingNull` | 首跳单跳不退化 | ✅ 回归 |

> **注意**：单测直接调用 `CPGFlowService`，**未**覆盖 `StainTrackingEngine` 读 ZIP、多类文件、Neo4j 链组装的端到端路径。

---

## 5. 根因分析（仍以未消除部分为主）

### 5.1 代码路径（当前）

**首跳初始化（未改）**

```java
Set<Integer> currentTaintedParamIndices = null;  // 首跳：全形参污点
```

`StainTrackingEngine.java`（约 150–151 行）

**每跳污点表初始化（F1 已改 Web 合并方式）**

```java
if (incomingTaintedParamIndices == null || incomingTaintedParamIndices.contains(i)) {
    pollutionSourceMap.put(parameterInfo.getName(), parameterInfo.getType());
}
// F1：并集策略 — 使用 put，保证 Web 注解形参等能补入 pollutionSourceMap
for (Map.Entry<String, String> web : parser.collectWebInputTaintSources(method, fullCode).entrySet()) {
    pollutionSourceMap.put(web.getKey(), web.getValue());
}
```

`CPGFlowService.java`（约 115–133 行）

**跨跳传递（未改）**

```java
if (argIndices != null && !argIndices.isEmpty()) {
    currentTaintedParamIndices = new HashSet<>(argIndices);
} else {
    log.warn("跨跳 argIndices 为空，回退全参污点（下一跳 incoming=null）...");
    currentTaintedParamIndices = null;
}
```

`StainTrackingEngine.java`（约 206–217 行）

### 5.2 结构性原因（仍存在）

```mermaid
flowchart TB
    subgraph partial [F1 已缓解]
        W[后续跳 Web/注解源 put 并集]
    end
    subgraph problem [仍未消除]
        H1[首跳: incoming=null 全参污点]
        H2[后续跳: 仅 incoming 下标形参]
        H3[跨跳: taintedArgIndices 传递]
        H1 --> H3
        H3 --> H2
        H2 --> D1{本跳能否传到 Sink?}
        W -.->|仅 Web 可识别| D1
        D1 -->|下标错/无注解形参| FAIL[isContinue=false 漏报]
        D1 -->|正确| OK[isContinue=true]
    end
```

### 5.3 加剧因素（关联已知问题）

详见 [taint-tracking-algorithm-analysis.md](./taint-tracking-algorithm-analysis.md)：

| 编号 | 问题 | F1 后影响 |
|------|------|-----------|
| D1 / D-IV | `argIndex` 精确/降级 | **仍会导致** §5.1 漏报 |
| D7 | `taintedArgIndices` 空 → `null` | **仍存在**，行为不稳定 |
| D-I | void Sink 签名 | **未在本 Bug 中修复** |
| Web 实参未扫 | `readValue(getInputStream(), …)` | **H12 已修复**（实参递归扫描） |

---

## 6. 复现场景与修复对照

| 场景 | 节 | F1 后 | 说明 |
|------|-----|-------|------|
| 跨跳下标错误，无注解形参 | §6.1 | ⚠️ **条件性** | H11 强化双下标收集 + 跳 2 全链单测；下标仍错时仍可能漏报 |
| 链入口非 Web 层 | §6.2 | ❌ **未处理** | 产品/架构层未定义 |
| 体内 `getParameter` + 多跳下标 | §6.3 | ⚠️ 跳 2 体内部份 ✅；跳 3 下标错仍 ❌ |
| 后续跳 `@RequestParam` 不在 incoming | §6.4 | ✅ **已缓解** | F1 + `testSecondHop_webAnnotationNotInIncoming` |
| 无注解 DTO + getter | §6.5 | ❌ **仍依赖数据流** | F1 不保证 |

### 6.1 跨跳参数下标错误（最常见）— ❌ 仍开放

```java
public void handle(@RequestParam String userId, @RequestParam String token) {
    service.execute(token, userId);
}
public void execute(String token, String userId) {
    sink(userId);  // incoming 误为 {0} → userId 仍可能漏标
}
```

### 6.2 链入口非 Web 层 — ❌ 仍开放

（见初稿 §5.2，无代码改动。）

### 6.3 中间方法体内新增污点 — ⚠️ 部分

跳 2 `request.getParameter`：**F1 单测已覆盖**。跳 3 下标传递错误：**仍可能漏报**。

### 6.4 后续跳 Spring 注解形参 — ✅ F1 已缓解

```java
public void search(String keyword, @RequestParam String filter) {
    searchDao.query(filter);  // incoming={0} 时 filter 仍可标污
}
```

### 6.5 无注解 DTO + getter — ❌ 仍开放

（见初稿 §5.4；需数据流或显式 DTO 源规则。）

---

## 7. 影响评估

（与初稿 §6 一致；F1 仅减少「后续跳 Web 注解/ Servlet 读取」类漏报，**不降低** §0.1 主路径漏报风险。）

---

## 8. 相关代码索引

| 组件 | 路径 | 说明 |
|------|------|------|
| 跨跳驱动 V1 | `audit/cpg/StainTrackingEngine.java` | 首跳 `null`、跨跳传递（**未改逻辑**） |
| 跨跳驱动 V2 | `audit/cpg/taintv2/StainTrackingEngineV2.java` | `v2ChainEntry` / `CrossHopTaintState` |
| 协调入口 | `audit/cpg/taintv2/TaintTrackingCoordinator.java` | `audit.taint-tracking.version` 路由 |
| 单跳污点表 | `audit/cpg/CPGFlowService.java` | **F1：`put` 并集**；V2 分支 `V2TaintSourceInitializer` |
| Web 污点源 | `audit/parser/WebFrameworkTaintSourceCollector.java` | 注解形参、Servlet API（实参扫描**未做**） |
| 实参下标 | `CPGFlowService.collectTaintedArgIndices` | 跨跳 `taintedArgIndices` |
| 多跳单测 V1 | `audit/TaintTrackingMultiHopTest.java` | F1 与部分回归 |
| 多跳单测 V2 | `audit/TaintTrackingV2MultiHopTest.java`、`cpg/taintv2/V2TaintSourceInitializerTest.java` | 首跳非全参、乱序两跳 |
| 落库 | `audit/SastRuleNeo4jEngine.java` | `taintHitMap` |

---

## 9. 建议修复方向与实施状态

### 9.1 短期（行为兜底）

| # | 方向 | 状态 |
|---|------|------|
| 1 | 每跳 Source 并集：`incoming` ∪ Web 源 | ✅ V1 **部分**（Web `put`）；✅ V2 **完成**（+ `varNames` 下标/名称，见方案 2 §7） |
| 2 | 下标失败时数据流推断下标 | ❌ V1 **未做**；⚠️ V2 **部分**（合并 varNames key，非全数据流推断） |
| 3 | 本地 Sink 回退 | ✅ **部分**（H11 `attemptSinkReachViaTaintedArgs`） |

### 9.2 中期（精度）

| # | 方向 | 状态 |
|---|------|------|
| 1 | 算法分析文档阶段 A（`argIndex`、void Sink 等） | ⚠️ 部分已在其他提交，**本 Bug 未闭环** |
| 2 | Web 收集器扫描方法调用**实参** | ✅ **H12 已完成**（赋值侧 + 内联实参接收者） |

### 9.3 长期（架构）

| # | 方向 | 状态 |
|---|------|------|
| 1 | 链入口 / 用户输入形参标注 | ❌ **未做** |
| 2 | 路径敏感 / Sanitizer | ❌ **未做** |

---

## 10. 验收标准

| 项 | 状态 | 备注 |
|----|------|------|
| ≥3 跳 `@RequestParam` → Service → Dao 稳定命中 | ⚠️ 部分 | `testThreeHop_*`；无 `StainTrackingEngine` E2E |
| 实参顺序与形参不一致仍能命中 | ⚠️ **部分** | V1：`testArgIndexMismatch`；V2：`TaintTrackingV2MultiHopTest.v2_twoHop_argOrderMismatch_*`；均无引擎 E2E |
| 链首为 Service、Controller 不在链 | ❌ **不满足** | 未实现/未文档化产品策略 |
| 回归 + 跨跳单测 | ⚠️ 部分 | `TaintTrackingMultiHopTest` 6 例；缺引擎级集成测试 |

---

## 11. 变更记录

| 日期 | 说明 |
|------|------|
| 2026-05-23 | 初稿：首跳/后续跳 Source 策略差异 |
| 2026-05-23 | **更新**：状态改为「部分修复」；新增 §0 修复一览与 §0.1 仍不满足强调；§4 已做修改（F1、单测）；§3.2/§6/§9/§10 与实施状态对齐；代码片段同步为 `put` 并集 |
| 2026-05-23 | **修复**：H11（`matchesMethodFilter`、Sink 数据流回退、`collectTaintedArgIndices` 抽取）；H12（Web 实参递归、内联接收者 `put`）；单测扩至 8 例 + `WebFrameworkTaintSourceCollectorTest` |
| 2026-05-29 | **文档**：新增 §0.2 V2 已解决问题摘要；§0/§8/§9/§10 与 [taint-tracking-scheme-v2.md §7](./taint-tracking-scheme-v2.md#7-已解决问题与解决方案) 对齐 |
