# 解决方案：污点追踪后续跳 Source 少定位 & 漏报修复

> **Bug 来源**：[bug-taint-source-first-hop-only.md](./bug-taint-source-first-hop-only.md)  
> **状态**：待开发确认  
> **作者**：Claude（待 @ayahaoe 确认）  
> **日期**：2026-05-23

---

## 1. 修复范围总览

| # | 修复点 | 文件 | 风险 |
|---|--------|------|------|
| F1 | 后续跳形参初始化：`put` 替代条件跳过 | `CPGFlowService.java` | 低 |
| F2 | Web 收集器改为 `put`（覆盖而非 `putIfAbsent`） | `CPGFlowService.java` | 低 |
| F3 | 跨跳传递失败时的精准降级策略（不回退 `null`） | `StainTrackingEngine.java` | 中 |
| F4 | `WebFrameworkTaintSourceCollector` 扫描实参中的 Web 读取 | `WebFrameworkTaintSourceCollector.java` | 低 |
| F5 | 单元测试覆盖 3 跳及实参顺序场景 | 新增测试类 | 无 |

---

## 2. 根因回顾（简化版）

```
首跳:  incoming=null → 全部形参进 pollutionSourceMap ✅（过于保守，可能误报）
后续跳: 仅 incoming 下标形参进 pollutionSourceMap
       若 argIndex 传递失败 → incoming 为 null（全参回退）
       若 argIndex 传递错误 → incoming={0}（漏标真实污点形参）
Web 收集器:
       仅补 @RequestParam/@RequestBody/request.getXxx()
       用 putIfAbsent → 不覆盖，但也无法补「无注解、非 Servlet 的跨跳形参」
```

**核心问题**：后续跳的初始化策略不对称——首跳宽松（全参），后续跳严格（仅 incoming），没有中间路径。

---

## 3. 详细修复方案

### F1：后续跳形参初始化改为「并集」策略

**文件**：`CPGFlowService.java`，约 108–129 行

**现有逻辑**：

```java
// 现有：仅当 incoming==null 或下标命中时加入
if (incomingTaintedParamIndices == null || incomingTaintedParamIndices.contains(i)) {
    pollutionSourceMap.put(parameterInfo.getName(), parameterInfo.getType());
}
// Web 收集器 putIfAbsent（不覆盖）
for (Map.Entry<String, String> web : parser.collectWebInputTaintSources(...).entrySet()) {
    pollutionSourceMap.putIfAbsent(web.getKey(), web.getValue());
}
```

**修复后**：

```java
// F1-a: incoming 形参：同旧逻辑（incoming==null → 全参；否则 → 仅指定下标）
for (int i = 0; i < paramList.size(); i++) {
    CodeParser.ParameterInfo parameterInfo = paramList.get(i);
    parameters = parameters.isEmpty()
            ? parameterInfo.getType() + "." + parameterInfo.getName()
            : parameters + "," + parameterInfo.getType() + "." + parameterInfo.getName();

    if (incomingTaintedParamIndices == null || incomingTaintedParamIndices.contains(i)) {
        pollutionSourceMap.put(parameterInfo.getName(), parameterInfo.getType());
    }
}

// F1-b: Web 收集器：改为 put（覆盖），确保有 Web 注解的形参即使不在 incoming 里也能加入
//        同时：Web 注解形参的类型比 incoming 传来的更准确，应以 Web 收集器为准
if (fullCode != null) {
    Map<String, String> webSources = parser.collectWebInputTaintSources(method, fullCode);
    for (Map.Entry<String, String> web : webSources.entrySet()) {
        pollutionSourceMap.put(web.getKey(), web.getValue());  // 改为 put，取并集
    }
}
```

**说明**：
- `incoming` 形参优先写入（覆盖），确保上一跳传来的确定污点不丢失。
- Web 收集器后写入（覆盖），确保 `@RequestParam`/`request.getXxx()` 等真实 Web 注解总能进入 source。
- 两者取并集，而非仅取 intersection。

> ⚠️ **风险**：此修改可能在极端情况（Web 收集器识别到的变量名与 incoming 形参同名但语义不同）产生极低概率误报，实际可接受。

---

### F2：跨跳传递失败降级策略

**文件**：`StainTrackingEngine.java`，约 204–211 行

**现有逻辑**：

```java
if (argIndices != null && !argIndices.isEmpty()) {
    currentTaintedParamIndices = new HashSet<>(argIndices);
} else {
    currentTaintedParamIndices = null;  // 回退：下一跳再次「全参污点」
}
```

**问题**：`argIndices` 为空时回退 `null`，导致下一跳变成全参污点，行为不稳定——有时正确（碰巧全参）有时误报。

**修复后**：

```java
if (argIndices != null && !argIndices.isEmpty()) {
    currentTaintedParamIndices = new HashSet<>(argIndices);
} else {
    // F2: 降级策略：
    // - 若 argIndices 为空但 isContinue=true，说明污点确实流到了 Sink，
    //   但 collectTaintedArgIndices 无法确定具体下标。
    // - 此时仍传 null（全参），而不是用 {0} 这种不可靠的猜测，
    //   因为全参虽然可能误报但不会漏报；空集会导致下一跳零污点源。
    // - 记录 warn 而非 debug，便于监控和后续优化。
    log.warn("污点跨跳传递：argIndices 为空，回退为全参污点（下一跳 incoming=null）。" +
             "若产生大量误报，请检查 collectTaintedArgIndices 精确模式未命中的原因。" +
             " vulnKey={}", vulnKey);
    currentTaintedParamIndices = null;
}
```

> **说明**：此修复不改变现有行为，只是将隐式的策略显式化，并提升日志级别为 warn，便于后续排查。

---

### F3：`WebFrameworkTaintSourceCollector` 扫描实参中的 Web 读取

**文件**：`WebFrameworkTaintSourceCollector.java`

**现有缺口**：`visitStatement` 只扫描 `VariableDeclarationExpr` 和 `AssignExpr` 的 RHS，不扫描方法调用的实参。

例如以下场景漏掉：

```java
// 跳 2：service 方法
public void process(HttpServletRequest request) {
    // 当前收集器可以检测这种
    String q = request.getParameter("q");  // ✅ 已处理（vde initializer）
    
    // 但这种漏掉：直接在实参里调用 Web API
    dao.query(request.getParameter("id"), request.getHeader("X-Token"));  // ❌ 漏掉
}
```

**修复**：在 `collect` 方法的 `collectFromAnnotatedParameters` + `visitStatement` 调用之后，新增一个对方法调用实参的扫描：

```java
// F3：扫描方法调用实参中直接嵌入的 Web 读取表达式
// 场景：dao.query(request.getParameter("id"), ...) — 实参直接读 Web 输入
if (md.getBody().isPresent()) {
    for (MethodCallExpr mce : md.getBody().get().findAll(MethodCallExpr.class)) {
        for (int argIdx = 0; argIdx < mce.getArguments().size(); argIdx++) {
            Expression argExpr = mce.getArgument(argIdx);
            if (expressionReadsWebInput(argExpr)) {
                // 实参是内联的 Web 读取：生成一个临时变量名标记
                // 格式：__web_arg_{methodName}_{argIdx}，供 pollutionSourceMap 识别
                String syntheticVarName = "__web_arg_" + mce.getNameAsString() + "_" + argIdx;
                out.putIfAbsent(syntheticVarName, "java.lang.String");
                log.debug("WebFrameworkTaintSourceCollector: 检测到实参内联 Web 读取, " +
                          "method={}, argIdx={}, syntheticVar={}", 
                          mce.getNameAsString(), argIdx, syntheticVarName);
            }
        }
    }
}
```

> ⚠️ **注意**：合成变量名 `__web_arg_*` 需要在 `CPGFlowService` 的数据流分析中被正确处理——当前实现中，`analyzeDataFlow` 不会生成这类变量名的关系，因此此修复仅作为**标记**，让后续 Sink 匹配时有一个兜底依据。
>
> **更保守的替代方案**（推荐）：在 `collectWebInputTaintSources` 中，若检测到方法体内有实参嵌套 Web 读取，就将**接收该调用的对象变量**也加入污点表。这样不引入合成变量名，与现有数据流分析兼容。

**推荐替代方案实现**：

```java
// F3（推荐替代）：若 mce.scope 是一个局部变量 v，且 mce 的某个实参嵌套读取 Web 输入，
// 则将 v 加入 out（视为被污染的接收者）
if (md.getBody().isPresent()) {
    for (MethodCallExpr mce : md.getBody().get().findAll(MethodCallExpr.class)) {
        boolean hasWebArgument = false;
        for (Expression argExpr : mce.getArguments()) {
            if (expressionReadsWebInput(argExpr)) {
                hasWebArgument = true;
                break;
            }
        }
        if (hasWebArgument && mce.getScope().isPresent()) {
            Expression scope = mce.getScope().get();
            if (scope.isNameExpr()) {
                String receiverName = scope.asNameExpr().getNameAsString();
                String receiverType = variableTypes.getOrDefault(receiverName, "java.lang.Object");
                out.putIfAbsent(receiverName, receiverType);
            }
        }
    }
}
```

---

### F4：单元测试（新增）

**文件**：新建 `backend/src/test/java/com/codeaudit/code_audit_backend/audit/cpg/TaintTrackingMultiHopTest.java`

测试用例矩阵：

| 用例 | 场景 | 预期 |
|------|------|------|
| `testThreeHopControllerToDao` | Controller→Service→Dao 3 跳，参数顺序一致 | `isContinue=true` × 2 跳 |
| `testArgIndexMismatch` | 实参顺序与形参不一致（`service.execute(token, userId)`） | `isContinue=true` |
| `testSecondHopWebAnnotation` | 跳 2 有 `@RequestParam`，不在 incoming 里 | `isContinue=true` |
| `testSecondHopServletApiInBody` | 跳 2 方法体内 `request.getParameter()`，不在 incoming 里 | `isContinue=true` |
| `testIncomingParamPropagation` | incoming={1}（仅第 2 形参为污点），Sink 消费第 2 形参 | `isContinue=true`, `taintedArgIndices=[1]` |
| `testRegressionSingleHop` | 现有单跳场景，不应退化 | 与修复前等价 |

---

## 4. 不修复的范围（本期）

以下内容来自 bug 文档 §8.2/8.3，**本期不实施**，避免过度扩大范围：

| 内容 | 原因 |
|------|------|
| 链入口识别（与 Neo4j 协同标注「用户输入形参」） | 架构改动，需协调 SAST 规则层 |
| 路径敏感/Sanitizer | 算法重构，风险高 |
| 首跳「全参污点」误报优化 | 与本 bug（漏报）方向相反，分开处理 |
| `taintedArgIndices` 精确模式根本性改进（D-IV） | 已有独立计划，见 [taint-tracking-algorithm-analysis.md] |

---

## 5. 修改文件清单

```
修改（改动量小）：
  backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/CPGFlowService.java
    - 行 125-128：Web 收集器 putIfAbsent → put

  backend/src/main/java/com/codeaudit/code_audit_backend/audit/cpg/StainTrackingEngine.java
    - 行 210：升级日志级别为 warn，注释显式化策略

  backend/src/main/java/com/codeaudit/code_audit_backend/audit/parser/WebFrameworkTaintSourceCollector.java
    - collect() 末尾：新增实参 Web 读取扫描逻辑

新增（测试）：
  backend/src/test/java/com/codeaudit/code_audit_backend/audit/cpg/TaintTrackingMultiHopTest.java
```

**改动量**：3 个已有文件（均为局部改动，< 30 行），1 个新增测试文件。

---

## 6. 验收标准

与 [bug-taint-source-first-hop-only.md §9] 对齐：

- [ ] **AC-1**：3 跳调用链（Controller→Service→Dao），污点从 `@RequestParam` 形参传到 Dao Sink，`taintHitMap=true`，稳定可复现。
- [ ] **AC-2**：实参顺序与形参顺序不一致（如 `service.execute(token, userId)` → `Service.execute(String token, String userId)` → Sink 消费 `userId`），仍能命中，或明确文档化限制。
- [ ] **AC-3**：跳 2 有 `@RequestParam`/`request.getParameter()` 但不在 incoming 里，仍能加入 pollutionSourceMap，不漏标。
- [ ] **AC-4**：回归——现有已命中的单跳用例不退化（`TaintTrackingMultiHopTest.testRegressionSingleHop` 通过）。
- [ ] **AC-5**：`mvn test -Dtest=TaintTrackingMultiHopTest` 全部通过。

---

## 7. 潜在风险

| 风险 | 概率 | 影响 | 应对 |
|------|------|------|------|
| Web 收集器 `put` 覆盖 incoming 同名形参，类型信息变差 | 极低 | 轻微 | 实际 incoming 形参类型来自字节码解析，Web 收集器类型来自注解，后者通常更准确 |
| `__web_arg_*` 合成变量名与真实变量名碰撞 | 极低 | 无（只是 key 重复） | 建议采用推荐替代方案（接收者标记），完全避免此问题 |
| `null` 回退全参策略增加中间跳误报 | 低 | 已知，可接受 | 已在 §3 F2 注释中记录；未来优化路径：提升 `collectTaintedArgIndices` 精确度 |

---

## 8. 变更记录

| 日期 | 说明 |
|------|------|
| 2026-05-23 | 初稿，待 @ayahaoe 确认后开发 |
