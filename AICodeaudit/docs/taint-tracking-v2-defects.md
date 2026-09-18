# 污点追踪方案 V2 缺陷分析

> **状态**：已修复（2026-05-29，D1–D6）  
> **分析日期**：2026-05-29  
> **关联文档**：[taint-tracking-scheme-v2.md](./taint-tracking-scheme-v2.md) · [bug-taint-source-first-hop-only.md](./bug-taint-source-first-hop-only.md)  
> **影响范围**：`StainTrackingEngineV2` · `V2TaintSourceInitializer` · `TaintHopOptions`

---

## 1. 总览

V2 方案在**跨跳污点传递**层面相比 V1 有实质性进步（`CrossHopTaintState` 携带下标 + 变量名、后续跳并集策略）。下文 D1–D6 曾阻塞生产默认切换，**已于 2026-05-29 修复**。

| 编号 | 描述 | 严重度 | 是否影响生产 | 修复状态 |
|------|------|--------|-------------|----------|
| D1 | `effectiveIncoming` 在引擎与初始化器中被三次重复计算，责任边界混乱 | 🟠 中 | 否 | ✅ 引擎只传原始下标，合并仅在 `V2TaintSourceInitializer` |
| D2 | mid-chain 空 crossHopState 回退 `v2ChainEntry()`，中间跳零源漏报 | 🔴 高 | **是** | ✅ `nextHopV1Fallback` → 下一跳 `hopOptions=null` |
| D3 | 链首非 Controller 时 `applyChainEntrySources` 无源，比 V1 漏报更多 | 🔴 高 | **是** | ✅ 零源时 warn + 全参回退 |
| D4 | 名称对齐 `containsValue` 实际覆盖率低，且是 O(n²) | 🟡 低 | 否 | ✅ 预建 `HashSet` |
| D5 | `TaintHopOptions.v2(empty)` 静默降级无日志，掩盖调用方错误 | 🟡 低 | 否 | ✅ 空 state 时 `warn` |
| D6 | V1/V2 分支对 `parameters` 类型修正逻辑分叉，后续维护风险 | 🟡 低 | 否 | ✅ `CPGFlowService.syncParamTypesToSourceMap` 共用 |

---

## 2. 各缺陷详情

### D1 — `effectiveIncoming` 被三次重复计算（🟠 中）

**文件**：`StainTrackingEngineV2.java:167-171` / `V2TaintSourceInitializer.java:55`

**现象**

引擎侧调用 `buildEffectiveIncomingIndices` 时，将 `crossHopState.getTaintedParamIndices()` 同时作为第一参数和第二参数（`crossHopState` 本身）传入：

```java
// StainTrackingEngineV2.java:167-171
Set<Integer> incomingIndices = V2TaintSourceInitializer.buildEffectiveIncomingIndices(
        crossHopState.getTaintedParamIndices(),  // ← crossHopState 自己的 indices
        crossHopState);                           // ← 整个 crossHopState（含同一份 indices）
```

`buildEffectiveIncomingIndices` 内部再次 `addAll(crossHopState.getTaintedParamIndices())`，导致同一份下标被 add 两次（Set 语义下结果无误，但逻辑重复）。这个合并结果作为 `incomingTaintedParamIndices` 传入 `CPGFlowService`，`applyInitialSources` 里**第三次**调用 `buildEffectiveIncomingIndices`，再次传入同一个 `crossHopState`：

```java
// V2TaintSourceInitializer.java:55
Set<Integer> effectiveIncoming = buildEffectiveIncomingIndices(incomingTaintedParamIndices, hop);
// incomingTaintedParamIndices 已是合并结果；hop 还是同一个 crossHopState
```

**根因**：引擎侧和初始化器侧各自调用了一次 `buildEffectiveIncomingIndices`，职责边界未明确——"谁来计算合并下标"没有唯一负责方。

**影响**：当前计算结果正确（Set 去重），但三条代码路径读同一个 `crossHopState`，未来修改任意一处容易漏掉另外两处。

**修复方向**

引擎侧不再提前计算，直接传原始 `crossHopState`；`applyInitialSources` 内部统一调用一次 `buildEffectiveIncomingIndices`，成为唯一合并点：

```java
// 引擎侧（修复后）
Set<Integer> incomingIndices = crossHopState == null
        ? null : crossHopState.getTaintedParamIndices();  // 只传原始下标

// applyInitialSources 内部（不变） — 唯一合并点
Set<Integer> effectiveIncoming = buildEffectiveIncomingIndices(incomingIndices, hop);
```

---

### D2 — mid-chain 空 crossHopState 回退 `v2ChainEntry()`，中间跳零源漏报（🔴 高）

**文件**：`StainTrackingEngineV2.java:189-193`

**现象**

当某跳 Sink 命中但 `collectTaintedArgIndices` 未收集到任何下标/变量名时（复杂表达式、`argIndex` 未记录等），`crossHopState.isEmpty()=true`，引擎将其重置为 `null`：

```java
if (crossHopState.isEmpty()) {
    log.warn("方案2：Sink 命中但未收集到跨跳参数信息，下一跳按链入口策略");
    crossHopState = null;  // 下一跳 → v2ChainEntry() → Web-only 源
}
```

下一跳因此进入 `applyChainEntrySources`（Web-only），而链中间的 Service/DAO 方法不含 `@RequestParam` / `HttpServletRequest`，导致 `pollutionSourceMap={}` → `isContinue=false` → 漏报。

**复现路径（3 跳链）**

```
跳 1：Controller.handle(@RequestParam String userId) → service.process(userId)
      collectTaintedArgIndices 成功：taintedArgIndices=[0], varNames={0:"userId"}
      crossHopState = {indices=[0], varNames={0:"userId"}}  ← 非空

跳 2：Service.process(String uid) → dao.runSql(uid)
      假设 uid 通过集合封装传递，argIndex 未被记录
      collectTaintedArgIndices 失败：taintedArgIndices=[], varNames={}
      crossHopState.isEmpty()=true → 重置为 null

跳 3：Dao.runSql(String sql)
      crossHopState=null → v2ChainEntry() → applyChainEntrySources()
      DAO 无 Web 注解 → pollutionSourceMap={} → isContinue=false
      ← 漏报，但实际 sql 来自 userId
```

**根因**：V2-B4 的降级策略（回退链入口策略）对 mid-chain 的非 Web 方法无效；本质上用链入口的"精准模式"替换了 V1 的"保守模式（全参）"，在跨跳元数据丢失时反而比 V1 更容易漏报。

**修复方向**

mid-chain 空 crossHopState 时不应回退 `v2ChainEntry()`，而应回退 V1 行为（`incoming=null`，全参污点）：

```java
if (crossHopState.isEmpty()) {
    log.warn("方案2：Sink 命中但未收集到跨跳参数信息，下一跳回退 V1 全参策略 sign={}, next={}",
             sign, nextEntryName);
    // 使用 hopOptions=null 让 CPGFlowService 走 V1 路径（全参污点）
    // 或者显式传 incomingIndices=null + hopOptions=v1()
    crossHopState = null;
    useV1FallbackNextHop = true;  // 新增标志
}
```

---

### D3 — 链首非 Controller 时比 V1 漏报更多（🔴 高，即 V2-B6）

**文件**：`V2TaintSourceInitializer.java:87-101`（`applyChainEntrySources`）

**现象**

V2 链首只接受 Web/注解/HttpServletRequest 形参作为污点源：

```java
private static void applyChainEntrySources(...) {
    for (...) {
        if (isHttpRequestParameterType(p.getType()) || webSources.containsKey(p.getName())) {
            pollutionSourceMap.put(p.getName(), p.getType());
        }
    }
    // 无 Web 注解、无 Request 形参 → pollutionSourceMap 为空
}
```

当 Neo4j SAST 规则匹配的链首节点是 Service 方法（如 `UserService.save(User user)`），`pollutionSourceMap={}` → 第 1 跳 `isContinue=false` → 整条链直接判定为未命中。

**V1 对比**：V1 链首 `incoming=null` → 全参污点，`userService.save` 的 `user` 形参被标污 → 链可以继续（可能误报，但不漏报）。

**常见触发场景**

- SAST 规则匹配 `Service → Repository` 链（SQL 注入最常见路径）
- RPC/gRPC 接口（形参无 `@RequestParam`）
- 内部调度方法（定时任务、消息队列消费者）

**修复方向**

在 `applyChainEntrySources` 中，若 Web/Request 源都收集完毕后 `pollutionSourceMap` 仍为空，记录 warn 并回退全参策略：

```java
private static void applyChainEntrySources(...) {
    // ... 原有 Web/Request 收集逻辑 ...

    // D3 修复：链入口无 Web 源时回退全参，避免比 V1 更多漏报
    if (pollutionSourceMap.isEmpty() && !paramList.isEmpty()) {
        log.warn("V2 链首无 Web/Request 源，回退全参污点（与 V1 行为一致）method={}",
                 method.getName());
        for (CodeParser.ParameterInfo p : paramList) {
            pollutionSourceMap.put(p.getName(), p.getType());
        }
    }
}
```

---

### D4 — 名称对齐 `containsValue` 覆盖率低且 O(n²)（🟡 低）

**文件**：`V2TaintSourceInitializer.java:75-81`

**现象**

```java
for (int i = 0; i < paramList.size(); i++) {
    CodeParser.ParameterInfo p = paramList.get(i);
    if (hop.getTaintedArgVarNames().containsValue(p.getName())) {
        pollutionSourceMap.put(p.getName(), p.getType());
    }
}
```

`containsValue` 是 O(n) 线性扫描，外层遍历形参列表（O(m)），整体 O(n×m)；在参数个数通常 < 10 的场景下可接受，但仍有优化空间。

更重要的是覆盖率问题：名称对齐只在**调用方局部变量名 == 被调方形参名**时才生效：

```
调用方：service.exec(userId)   → varName="userId"
被调方：exec(String userId)    → 形参名="userId" → ✅ 对齐成功
被调方：exec(String id)        → 形参名="id"     → ❌ 对齐失败（但 index 仍然有效）
```

生产代码中同名的情况是少数，名称对齐本质上只是 argIndex 精确传递失败时的极窄兜底。

**修复方向**：将 values 预先放入 `Set<String>` 以避免 O(n) 重复扫描：

```java
Set<String> taintedVarNameSet = new HashSet<>(hop.getTaintedArgVarNames().values());
for (int i = 0; i < paramList.size(); i++) {
    CodeParser.ParameterInfo p = paramList.get(i);
    if (taintedVarNameSet.contains(p.getName())) {
        pollutionSourceMap.put(p.getName(), p.getType());
    }
}
```

---

### D5 — `TaintHopOptions.v2(empty)` 静默降级无日志（🟡 低）

**文件**：`TaintHopOptions.java:27-31`

**现象**

```java
public static TaintHopOptions v2(CrossHopTaintState crossHopState) {
    if (crossHopState == null || crossHopState.isEmpty()) {
        return v2ChainEntry();  // 静默降级，无任何日志
    }
    return new TaintHopOptions(true, crossHopState);
}
```

若调用方因 bug 错误传入 `CrossHopTaintState.empty()`，工厂方法静默降级为 `v2ChainEntry()`，无 warn 日志。调试时无法区分"刻意用链首策略"和"因传参错误被迫降级"。

**修复方向**：加入 warn 日志：

```java
public static TaintHopOptions v2(CrossHopTaintState crossHopState) {
    if (crossHopState == null || crossHopState.isEmpty()) {
        if (crossHopState != null) {
            // crossHopState 非 null 但为空：可能是调用方错误，记录 warn
            log.warn("TaintHopOptions.v2() 收到空 crossHopState，回退为链入口策略");
        }
        return v2ChainEntry();
    }
    return new TaintHopOptions(true, crossHopState);
}
```

---

### D6 — V1/V2 分支形参类型修正逻辑分叉（🟡 低）

**文件**：`CPGFlowService.java`（V1 分支 L160-169，V2 分支无对应逻辑）

**现象**

V1 分支在合并 Web 源后，对 `pollutionSourceMap` 中已有条目做了一次类型修正（以解析结果中的实际类型覆盖 Web 收集器写入的类型）：

```java
// V1 分支（CPGFlowService.java:160-169）
for (int i = 0; i < paramList.size(); i++) {
    CodeParser.ParameterInfo p = paramList.get(i);
    if (!pollutionSourceMap.containsKey(p.getName())) continue;
    String existingType = pollutionSourceMap.get(p.getName());
    if (existingType != null && !existingType.equals(p.getType())) {
        pollutionSourceMap.put(p.getName(), p.getType());  // 以解析结果为准
    }
}
```

V2 分支依赖 `V2TaintSourceInitializer.syncParameterTypes` 实现等价功能，但两段逻辑独立演进，未来 V1 侧有修改时 V2 侧不会自动同步。

**修复方向**：将类型修正逻辑提取为 `CPGFlowService` 私有方法，V1/V2 分支共用：

```java
private void syncParamTypesToSourceMap(Map<String, String> pollutionSourceMap,
                                        List<CodeParser.ParameterInfo> paramList) {
    for (CodeParser.ParameterInfo p : paramList) {
        if (pollutionSourceMap.containsKey(p.getName()) && p.getType() != null) {
            pollutionSourceMap.put(p.getName(), p.getType());
        }
    }
}
```

---

## 3. V2 解决与未解决问题对照

### 3.1 已解决（V2 相比 V1 的实质进步）

| 问题 | V1 | V2 |
|------|----|----|
| 后续跳有 Web 注解形参却不在 incoming 里 | ❌（`putIfAbsent` 漏掉）| ✅（`put` 覆盖，已在 V1 修复中落地）|
| 跨跳只传下标，乱序实参漏标形参 | ❌ | ✅（`CrossHopTaintState` 同时传变量名）|
| `argIndex` 不完整时完全无兜底 | ❌ | ✅（名称对齐作为次级兜底）|
| 首跳全参污点导致误报 | ❌（always）| ✅（链首 Web-only，精准但有 D3 限制）|

### 3.2 未解决

| 问题 | V1 | V2 |
|------|----|-----|
| mid-chain 空状态漏报（D2） | ⚠️ 回退全参，不漏报但误报 | ❌ 回退 v2ChainEntry()，漏报更严重 |
| 链首非 Controller 漏报（D3） | ⚠️ 全参污点，链能继续 | ❌ 零源，整链直接丢弃 |
| 字段传播（`this.field = param`） | ❌ | ❌ |
| 同类辅助方法不展开 | ❌ | ❌ |
| Sanitizer 建模 | ❌ | ❌ |
| 路径敏感 | ❌ | ❌ |
| 循环内污点不迭代 | ❌ | ❌ |

---

## 4. 上线建议

| 条件 | 建议 |
|------|------|
| 2026-05-30 起 | 默认 `audit.taint-tracking.version=v2` |
| 回退 | 设置 `audit.taint-tracking.version=v1` 或 `AUDIT_TAINT_TRACKING_VERSION=v1` |

### 优先修复顺序

```
D2（mid-chain fallback 策略）→ D3（链首非 Web 回退）→ D1（重复计算重构）→ D5（日志）→ D4（性能）→ D6（代码组织）
```

---

## 5. 变更记录

| 日期 | 说明 |
|------|------|
| 2026-05-29 | 初稿：基于代码深度分析整理 D1–D6 缺陷，含修复方向 |
| 2026-05-29 | 实现 D1–D6；单测 `TaintTrackingV2MultiHopTest`、`V2TaintSourceInitializerTest` 更新 |
