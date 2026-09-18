# 污点追踪方案 2（Taint Tracking V2）

> **状态**：生产默认（与方案 1 并行，可通过配置回退 V1）  
> **配置项**：`audit.taint-tracking.version=v1|v2`  
> **关联 Bug**：[bug-taint-source-first-hop-only.md](./bug-taint-source-first-hop-only.md)

---

## 1. 目标

在**不替换、不破坏**现有 `StainTrackingEngine`（方案 1）的前提下，提供可开关的 **方案 2**，解决：

| 方案 1 问题 | 方案 2 策略 |
|-------------|-------------|
| 首跳 `incoming=null` → 全形参污点，误报高 | 首跳仅 **Web/注解/HttpServletRequest** 形参为污点源 |
| 后续跳仅 `incoming` 下标，漏无注解形参 | 每跳 **incoming ∪ Web ∪ 上一跳实参变量名→形参下标** 并集 |
| 跨跳仅传下标，丢失变量语义 | 传递 `Map<下标, 变量名>`（`CrossHopTaintState`） |
| 下标收集不全 | 沿用 H11 `argIndex` + 记录 `taintedArgVarNames` |

---

## 2. 架构

```
SastRuleNeo4jEngine
  └─ TaintTrackingCoordinator          # 按配置路由
        ├─ StainTrackingEngine         # V1（原实现，默认）
        └─ StainTrackingEngineV2       # V2（测试引擎）
              └─ CPGFlowService.buildFlowGraphFromDataFlow(..., TaintHopOptions.v2(...))
                    └─ V2TaintSourceInitializer（首跳/跨跳 Source 并集）
```

- **V1 代码路径**：`TaintHopOptions == null` 时 `CPGFlowService` 行为与改造前一致。
- **V2 代码路径**：`TaintHopOptions.v2ChainEntry()` / `TaintHopOptions.v2(crossHopState)` 启用 `V2TaintSourceInitializer`。

---

## 3. 配置

`application.properties` / 环境变量：

```properties
# v2（默认）
audit.taint-tracking.version=v2

# 回退方案 1
audit.taint-tracking.version=v1
```

环境变量：`AUDIT_TAINT_TRACKING_VERSION=v1` 可覆盖为 V1

---

## 4. 核心类型

| 类 | 职责 |
|----|------|
| `TaintTrackingVersion` | 枚举 V1 / V2 |
| `TaintTrackingProperties` | Spring 绑定 `audit.taint-tracking.version` |
| `TaintTrackingCoordinator` | 统一 `parse()` 入口 |
| `TaintHopOptions` | 单跳分析选项（是否 V2、跨跳状态） |
| `CrossHopTaintState` | 上一跳 `taintedArgIndices` + `index→varName` |
| `V2TaintSourceInitializer` | 构建 `pollutionSourceMap` 初始污点 |
| `StainTrackingEngineV2` | V2 链式驱动（ZIP/反编译/逐跳） |
| `CPGGraph.taintedArgVarNames` | 供下一跳按变量名辅助对齐 |

---

## 5. V2 单跳 Source 初始化规则

### 5.1 链上首跳（`TaintHopOptions.v2ChainEntry()`，`crossHopState == null`）

- **不**使用「全形参污点」。
- 合并：
  - `WebFrameworkTaintSourceCollector` 全部条目；
  - 形参类型为 `HttpServletRequest` / `ServletRequest` / `WebRequest`；
  - 带 Spring Web 绑定注解的形参（收集器已含，双重保障）。

### 5.2 后续跳（`TaintHopOptions.v2(crossHopState)`）

1. 使用 `buildEffectiveIncomingIndices(incoming, crossHopState)` 合并 **incoming 下标 ∪ crossHop 下标 ∪ varNames 的 key**，再标记形参（修复仅传 `{0}` 时漏掉 `userId`）；
2. `put` 合并 Web 收集器结果；
3. 对 `crossHopState.taintedArgVarNames` 每个 `(index, varName)`：若 `index < 形参个数`，强制标记该下标形参；
4. 若形参名与 `varName` 相同，按名对齐形参（跨跳实参顺序与形参顺序不一致时）。

### 5.3 跨跳传递（`StainTrackingEngineV2`）

- 首跳：`crossHopState = null`，使用 `v2ChainEntry()`；**不再**把 `CrossHopTaintState.empty()` 误判为首跳。
- 每跳结束后从 `CPGGraph` 读取 `taintedArgIndices` 与 `taintedArgVarNames` 构建下一跳 `CrossHopTaintState`。
- Sink 命中但 indices/varNames 皆空：记录 warn，下一跳 **回退 V1 全参**（`nextHopV1Fallback`，见 [taint-tracking-v2-defects.md D2](./taint-tracking-v2-defects.md)）。

---

## 6. 测试

| 测试类 | 说明 |
|--------|------|
| `TaintTrackingMultiHopTest` | V1 行为回归（`TaintHopOptions` 为 null） |
| `TaintTrackingV2MultiHopTest` | V2 `TaintHopOptions` + 首跳非全参、两跳乱序 |
| `V2TaintSourceInitializerTest` | `buildEffectiveIncomingIndices`、首跳 Web/Request 规则 |

启用 V2 后执行自动审计：将配置改为 `v2`，对比同一项目的 `taintHitMap` 与漏洞命中差异。

---

## 7. 已解决问题与解决方案

本节记录 **方案 2 实现与联调阶段** 发现并修复的缺陷，以及与 [bug-taint-source-first-hop-only.md](./bug-taint-source-first-hop-only.md) 的对应关系。

### 7.1 问题总览

| ID | 问题简述 | 根因 | 解决方案 | 验证 |
|----|----------|------|----------|------|
| V2-B1 | `v2(empty())` 被当成「后续跳」，首跳仍走跨跳并集逻辑 | `TaintHopOptions.v2` 将空 `CrossHopTaintState` 当作有效跨跳状态；`isChainEntryHop` 与 `empty()` 语义重叠 | 新增 `v2ChainEntry()`（`crossHopState == null` 表示首跳）；`v2(null\|empty)` 回退为 `v2ChainEntry()`；`CPGFlowService` 显式传 `isChainEntryHop()` | `V2TaintSourceInitializerTest.taintHopOptions_*` |
| V2-B2 | 跨跳仅传 `{0}` 时漏标 `userId`（形参顺序与上一跳实参不一致） | 后续跳只信任 `incomingTaintedParamIndices`，未合并 `taintedArgVarNames` 的下标 key | `buildEffectiveIncomingIndices`：`incoming ∪ crossHop.indices ∪ varNames.keySet()`；引擎侧传入合并后的 `incomingIndices` | `TaintTrackingV2MultiHopTest.v2_twoHop_argOrderMismatch_*` |
| V2-B3 | 首跳与后续跳 Source 规则在初始化层未区分 | `applyInitialSources` 未区分链入口，与 `TaintHopOptions` 状态不一致 | `V2TaintSourceInitializer.applyInitialSources(..., chainEntryHop)`：首跳 `applyChainEntrySources`（Web + Request 形参）；后续跳走并集分支 | `V2TaintSourceInitializerTest.chainEntry_onlyWebAndRequestParams` |
| V2-B4 | Sink 命中但未收集到跨跳参数时整条链中断 | `StainTrackingEngineV2` 在 `crossHopState.isEmpty()` 时 `break` | 记录 warn 并将 `crossHopState = null`，下一跳按 **链入口** 策略继续，而非中断 | 引擎日志 + 单跳行为（无独立 E2E） |
| V2-B5 | 工程无法编译，V2 单测无法执行 | `WebFrameworkTaintSourceCollector` 对 `FieldAccessExpr.getScope()` 误用 `Optional` API（与本项目 JavaParser 版本不符） | 改为 `Expression inner = fa.getScope()` 后直接判空 | `mvn test` 编译通过 |
| V2-B6 | 首跳无 Web 源时误用「全形参污点」与产品目标冲突 | 曾考虑链入口 `pollutionSourceMap` 为空时回退全参 | **明确不做**全参回退；首跳仅 Web/Request/注解形参；无 Web 的 Service 链入口仍可能零源（见 §7.2） | `TaintTrackingV2MultiHopTest.v2_chainEntry_doesNotTreatAllParamsAsTainted` |

### 7.2 各问题说明与实现要点

#### V2-B1：首跳 / 后续跳语义混淆

**现象**

- 单测或引擎若使用 `TaintHopOptions.v2(CrossHopTaintState.empty())` 分析 Controller 首跳，会进入「后续跳」分支：不按 Web-only 建源，且 `safeCrossHopState()` 返回空对象，与「链上第一个方法」语义不符。
- 与 Bug 文档 §3.2 中「首跳应限 Web 源、后续跳应并集」的设计不一致。

**方案**

```java
// 链上首跳
TaintHopOptions.v2ChainEntry();  // crossHopState == null

// 有上一跳污染信息
TaintHopOptions.v2(crossHopState);  // null 或 empty → 回退 v2ChainEntry()
```

- `CPGFlowService` 调用：`V2TaintSourceInitializer.applyInitialSources(..., hopOptions.safeCrossHopState(), hopOptions.isChainEntryHop())`。
- `StainTrackingEngineV2`：第一跳 `crossHopState == null` 时使用 `v2ChainEntry()`。

**涉及文件**：`TaintHopOptions.java`、`CPGFlowService.java`、`StainTrackingEngineV2.java`。

---

#### V2-B2：跨跳下标不完整导致漏报

**现象**

- Controller：`authService.execute(token, userId)`，上一跳收集到 `taintedArgIndices={0,1}` 与 `varNames={0→token, 1→userId}`。
- Service：`execute(String token, String userId)` 形参顺序与调用实参一致，但若引擎只传 `incoming={0}`，则 `userId` 形参未进 `pollutionSourceMap`，`jdbcDao.runSql(userId)` 断链。

**方案**

1. `V2TaintSourceInitializer.buildEffectiveIncomingIndices(incoming, crossHopState)` 合并三路下标。
2. 后续跳除按下标标形参外，还对 `varNames` 做：
   - 按下标强制标形参（`index < paramList.size()`）；
   - 按形参名与 `varName` 相等对齐（乱序场景）。

**涉及文件**：`V2TaintSourceInitializer.java`、`StainTrackingEngineV2.java`、`V2TaintSourceInitializerTest.java`、`TaintTrackingV2MultiHopTest.java`。

---

#### V2-B3：首跳 Source 策略落地

**现象**

- 方案 1 首跳 `incoming=null` → 全形参污点，误报高（见 Bug 文档 §3.2）。

**方案（V2 首跳 `chainEntryHop=true`）**

| 来源 | 是否进入 `pollutionSourceMap` |
|------|-------------------------------|
| `WebFrameworkTaintSourceCollector` 全部条目 | ✅ |
| 形参类型为 `HttpServletRequest` / `ServletRequest` / `WebRequest` 等 | ✅ |
| 无 Web、无 Request 的普通形参（如 `configToken`） | ❌ |
| 链入口无任何 Web/Request 源时回退「全形参」 | ❌（刻意不做，避免回到 V1 误报） |

---

#### V2-B4：Sink 命中但无跨跳元数据

**现象**

- 个别 Sink 命中路径未写出 `taintedArgIndices` / `taintedArgVarNames`，原逻辑直接 `break`，后续跳不再分析。

**方案**

- 记录 `warn`：`Sink 命中但未收集到跨跳参数信息，下一跳按链入口策略`。
- 置 `crossHopState = null`，下一跳等价于 `v2ChainEntry()`，避免整条 Neo4j 链误判为未命中。

**权衡**：可能在该跳降低精度（偏保守的 Web-only 源），优于直接中断。

---

#### V2-B5：JavaParser API 编译错误

**现象**

- `FieldAccessExpr.getScope().isPresent()` / `.get()` 编译失败（本仓库 `javaparser-core` 下 `getScope()` 返回 `Expression`）。

**方案**

- 与 `DefaultCodeParser` 一致：`Expression inner = fa.getScope(); if (inner != null && inner.isNameExpr()) { ... }`。

**涉及文件**：`WebFrameworkTaintSourceCollector.java`（V1/V2 共用，修复后 V1 单测亦可编译运行）。

---

#### V2-B6：链入口非 Web 层（已知限制，非本次闭环）

**现象**

- Neo4j 链首节点为 `InternalService.run(...)` 且无 `@RequestParam` / `HttpServletRequest` 时，`pollutionSourceMap` 为空 → `isContinue=false` → 漏报。

**当前策略**

- 不恢复 V1 式「首跳全参污点」。
- 产品侧建议：保证链排序以 Controller 为入口，或后续单独做「链入口 Web 回溯」。

---

### 7.3 与方案 1 / Bug 文档的对应

| Bug 文档 §0.1 项 | V1（`version=v1` 回退） | V2（默认） |
|------------------|------------|----------------------------------------|
| 首跳全形参污点 | ❌ 仍存在 | ✅ 首跳 Web/Request/注解 only |
| 后续跳仅 `incoming` 下标 | ⚠️ F1 Web 并集缓解 | ✅ incoming + varNames 下标/名称并集 |
| 跨跳乱序实参 | ⚠️ H11 部分 | ✅ `buildEffectiveIncomingIndices` + 按名对齐 |
| 链首非 Controller | ❌ | ❌（见 V2-B6） |
| `readValue` 实参未扫描 | ⚠️ H12 部分 | ⚠️ 同 H12，未单独增强 |

启用 V2 后，Bug 文档 §0.1 中 **1、2、3（并集范围）** 在测试路径上已有关闭或显著缓解的单测；**4～6** 仍开放，需结合 §7.2 V2-B6 与 E2E 验收推进。

---

## 8. 上线建议

1. 测试环境 `audit.taint-tracking.version=v2` 跑回归项目集；
2. 对比 V1/V2 命中差集（漏报/误报）；
3. 稳定后将默认改为 `v2`，保留 `v1` 回滚开关；
4. 后续可将 V2 逻辑下沉为默认并删除重复引擎（非本阶段范围）。

---

## 9. 变更记录

| 日期 | 说明 |
|------|------|
| 2026-05-23 | 初版：方案说明 + 并行引擎 + 配置开关 |
| 2026-05-23 | 修复 V2-B1～B5：见 §7；新增 `V2TaintSourceInitializerTest` |
| 2026-05-29 | 文档：新增 §7「已解决问题与解决方案」 |
| 2026-05-29 | 修复 D1–D6（[taint-tracking-v2-defects.md](./taint-tracking-v2-defects.md)） |
| 2026-05-30 | 默认引擎切换为 `v2`（`application.properties`） |
