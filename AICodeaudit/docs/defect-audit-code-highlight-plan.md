# 缺陷审计代码高亮实施方案

本文档记录缺陷审计（Defect Audit）中代码高亮相关的**问题分析、已实施改动、待实施方案**，供后续开发与评审使用。

---

## 1. 背景与问题

### 1.1 源码加载类名错位（已修复）

**现象**：扫描结果定位在 `FileAdminController.doImport`，点击后在代码面板展示 `CmsWebFileAdminController` 类。

**根因**：

1. **类名解析误匹配**：`resolveEntryName` / `resolveEntryNameInZip` 使用简单类名后缀子串匹配（如 `endsWith("FileAdminController.java")`），`CmsWebFileAdminController` 会被误命中。
2. **继承场景**：Neo4j 调用图将方法挂在父类 `FileAdminController` 上，部署包内可能仅有子类 `.class`。

**已实施修复**（参见 `JarClassEntryMatcher`、`JarSubclassEntryFinder`）：

- 简单类名改为**路径段精确相等**，禁止子串碰撞。
- ZIP 简单名匹配改为收集候选并取最短路径，不再「首个命中即返回」。
- JAR 增加可选 `methodName` 参数，父类不在包内时尝试「直接子类 + 声明该方法」回退。
- 前端 `fetchSourceCode` 传递 `methodName` 供后端回退定位。

---

### 1.2 调用链双跳高亮（已实施）

**需求**：点击调用链第 N 跳时，同时高亮当前跳与下一跳。

**已实施行为**（`DefectAuditContent.tsx`）：

| 区域 | 行为 |
|------|------|
| 调用链面板 | 第 N 跳：黄色激活；第 N+1 跳：蓝色激活 |
| 代码面板 | 主高亮（黄）：当前跳；次高亮（蓝）：下一跳 |
| 同类 | 下一跳用行号或方法名定位 |
| 跨类 | 在当前类源码中搜索 `nextMethodName(` 作为调用点（启发式） |

**状态变量**：`highlightTargets[]`（`primary` / `secondary`）、`activeCallChainHop`、`pendingHighlights`（源码异步到达后解析方法名）。

---

### 1.3 污点（Sink）无法用正则定位（待实施）

**现象**：下一跳为「污点源」时，次高亮常失效或指错行。

**根因**：

| 阶段 | 匹配方式 | 粒度 |
|------|----------|------|
| SAST 扫描 | Neo4j：`z.logicalId =~ 规则 pattern`（JVM 签名） | 方法节点 |
| 污点追踪 | CPG + JavaParser：`DataFlowRelation.line` | **语句级**（`stmt.getBegin().line`） |
| 前端高亮 | `methodName(` 字符串搜索 | 不可靠 |

要点：

- 规则匹配的是 **`logicalId`**（如 `com.foo.Dao.query(Ljava/lang/String;)Ljava/sql/ResultSet;`），不是裸方法名。
- 危险代码通常在 **caller 的调用语句**（`stmt.execute(sql)`），而非 sink 类（JDK）内部。
- Neo4j `Method` 节点**未持久化行号**；callGraph JSON 中 `properties.line` 常为空。
- CPG 在扫描期能算出 `DataFlowRelation.line`，但**未持久化到 callGraph**，前端当前也用不上。

#### 1.3.1 CPG 行号是否「一定准确」？（开发前必读）

**结论：不能当作前端展示的绝对行号；只能当作「比正则更可靠的扫描期线索」。**

| 维度 | 是否保证 | 说明 |
|------|----------|------|
| 相对前端 `methodName(` 启发式 | ✅ 明显更准 | 基于 AST，不是字符串碰撞 |
| 相对扫描当时那份文本 | ⚠️ 多数情况对 | 前提是 JavaParser 解析成功 |
| 相对用户最终在代码面板看到的文本 | ❌ 不保证 | 扫描文本与展示文本可能不是同一份 |
| 精确到「某一个 `MethodCallExpr`」 | ❌ 不保证 | CPG 取的是**整条语句**起始行，不是调用表达式行 |

**CPG 行号的三类误差来源**（见 `DefaultCodeParser.processMethodCall` / `toRealLine`）：

1. **语句粒度，非调用表达式粒度**  
   `DataFlowRelation.line` 来自 `stmt.getBegin().line`，同一语句内多个调用、链式调用、多行语句共享同一行号。

2. **Dummy 包装换算**  
   数据流分析将 `method.getBody()`（AST `toString()` 重建体）塞进 Dummy 类再解析，用 `method.getStartLine()` 做偏移。格式与原始源码不完全一致时，行号可能漂移。

3. **扫描文本 ≠ 展示文本**  
   污点引擎对 `.class` 走反编译（`StainTrackingEngine`），前端 `jar-file-content` 也来自 JAR，但两次反编译/格式化路径未必完全一致（文档 4.4 已记录偏移风险）。

**因此第 3 节的定位策略必须是：**

- ❌ **不复用**扫描期 CPG `DataFlowRelation.line` 直接给前端（未持久化 + 语句粒度 + 文本可能不一致）。
- ✅ **在即将展示的同一份源码上**，用 `calleeLogicalId` 现场解析 `MethodCallExpr.getBegin().line`（表达式级，优于 CPG 语句级）。

---

## 2. 最后一跳如何展示

最后一跳标签为 **「污点源」**，语义上是链终点，**没有「下一跳」**。

| 策略 | 说明 |
|------|------|
| **A. 链终点（推荐默认）** | 代码区仅主高亮 sink 行/方法；调用链仅最后一跳激活；可加「链终点」提示 |
| **B. 反向双跳** | 主：最后一跳；次：上一跳（调用链侧栏双节点；代码仅同类时双行） |
| **C. 方法内双行** | 主：方法声明；次：Neo4j/CPG 给出的危险语句行 |

**当前实现**：采用策略 A——最后一跳无次高亮，与中间跳逻辑一致（`nextHop` 为空则不传 secondary）。

**注意**：不应在最后一跳去加载 JDK 内 sink 类并搜索方法名；有意义的高亮应在 **上一跳 caller 文件** 中的 sink **调用点**（见第 3 节待实施）。

---

## 3. 最小改动方案：调用点精准定位与高亮（待实施）

### 3.1 核心原则

```
扫描语义（CPG，已完成）：在 caller 方法体内建立 arg→sink 数据流，判断污点是否到达 sink
展示语义（待实施）：在 caller 的【同一份展示用源码】上，定位「调用 callee」的 MethodCallExpr 行号并高亮
```

**不在 sink 类文件里用正则搜方法名。不复用 CPG 扫描期行号直接展示。**

### 3.2 高亮语义（统一规则）

点击调用链第 **i** 跳时，在 **第 i 跳的类文件** 中展示：

| 角色 | 含义 | 定位方式 |
|------|------|----------|
| **主高亮（黄）** | 当前跳所在方法 | 有 `line` 用行号；否则方法声明行（现有逻辑） |
| **次高亮（蓝）** | 调用下一跳的那一行 | **`calleeLogicalId` + caller `methodName` → `callSiteLine`**（新增，表达式级） |

**`logicalId` 格式**（与 callGraph / Neo4j 一致，非裸 JVM 短名）：

```
{className}.{methodName}({JNI参数描述符}){返回类型描述符}
```

示例：

- 普通方法：`com.example.Service.handle(Ljava/lang/String;)V`
- 构造器：`java.io.FileReader.(Ljava/lang/String;)V`（方法名为空，`.` 后直接跟 `(`）
- JDK sink：`java.sql.PreparedStatement.execute(Ljava/lang/String;)Z`

### 3.3 改动范围（约 4 处）

```
前端 DefectAuditContent  ──传 calleeLogicalId──►  jar-file-content
                                                      │
                                                      ▼
                                              CallSiteLineLocator（新，~60 行）
                                                      │
前端 ◄── response: { content, callSiteLine } ─────────┘
      有次高亮用 callSiteLine，否则走现有 fallback
```

#### （1）后端：扩展 `jar-file-content`

```
GET /api/files/jar-file-content
  ?projectId=...
  &className=com.foo.Service          // caller 类
  &methodName=handle                  // 强烈建议传入，缩小到方法体
  &calleeLogicalId=com.foo.Dao.query(Ljava/lang/String;)Ljava/sql/ResultSet;
  &primaryLine=42                    // 可选，多候选时用于向后消歧
```

响应增加：

```json
{
  "content": "...",
  "callSiteLine": 87
}
```

#### （2）后端：新增 `CallSiteLineLocator`

在 `jar-file-content` **已拿到的同一份 `content` 字符串**上定位（保证展示文本与解析文本一致）：

**解析 `calleeLogicalId`**

1. 用最后一个 `.` 分割出类名前缀与方法段（构造器时方法段以 `(` 开头）。
2. 从方法段提取 `methodName`、JNI 参数列表、返回类型（用于重载消歧）。

**缩小搜索范围**

3. 若请求带 `methodName`，只在 caller 类中**同名方法**的方法体内搜索（按签名或声明名匹配，与 `JarSubclassEntryFinder` 回退后的展示方法一致）。
4. 未带 `methodName` 时退化为全类搜索（精度下降，仅作兜底）。

**匹配 `MethodCallExpr`（与 SAST logicalId 对齐）**

5. 比较调用名；构造器用 `ObjectCreationExpr` 或 `new Type(...)` 分支。
6. 比较 scope 解析后的类型与 `calleeLogicalId` 类名前缀（`import` / `java.lang` / 字段类型推断，复用 `DefaultCodeParser.resolveClassName` 思路）。
7. 比较实参个数与 JNI 描述符（至少匹配参数个数；完整描述符匹配用于重载消歧）。

**返回行号（表达式级，优于 CPG 语句级）**

8. 命中后返回 `methodCall.getBegin().map(p -> p.line)`，而非 `stmt.getBegin().line`。

**多候选消歧（按优先级）**

| 优先级 | 规则 |
|--------|------|
| 1 | JNI 参数描述符完全匹配的重载 |
| 2 | 实参个数一致且位于 `methodName` 方法体内的调用 |
| 3 | 行号 > 主高亮行（`primaryLine`）的最近一个调用（调用链向后传播） |
| 4 | 多候选仍无法区分 → 返回 `0`，走降级链 |

**不改**：Neo4j schema、`vulnerabilities` 表、SAST/污点扫描链路；**不读取** CPG Neo4j 节点行号。

#### （3）前端：传下一跳 `logicalId`

callGraph 节点 `properties.logicalId` 在点击第 i 跳时传入：

```ts
fetchSourceCode(
  projectId,
  currentHop.className,
  currentHop.methodName,
  nextHop?.logicalId   // 无下一跳则不传
);
```

#### （4）前端：优先使用 API 行号

```ts
if (data.callSiteLine > 0) {
  applyCodeHighlight(primaryLine, primaryMethod, {
    line: data.callSiteLine,
  });
} else {
  // 保持现有 methodName 搜索 fallback
}
```

### 3.4 场景对照

| 场景 | 主高亮 | 次高亮 |
|------|--------|--------|
| 中间跳 → 普通下一跳 | 当前方法 | `callSiteLine` |
| 中间跳 → 污点下一跳 | 当前方法 | `callSiteLine`（如 `stmt.execute(...)` 行） |
| 最后一跳 | sink 方法/行号 | 无 |
| 第一跳 | 当前方法 | 调第 2 跳的 `callSiteLine` |
| `callSiteLine` 解析失败 | 方法名 fallback | 无次高亮 |

### 3.5 明确不做（保持最小）

- 不改 SAST / 污点引擎 / Neo4j schema
- 不新增 DB 字段、不大改 `callGraph` JSON 结构
- 不单独新增 `locate-call-site` 接口（除非后续要缓存）
- 不在前端对 sink 做正则或 AST
- 最后一跳不去加载 JDK 内的 sink 类

### 3.6 降级链

```
1. API callSiteLine（展示用源码 + calleeLogicalId + caller methodName，表达式级；多候选按 3.3 消歧）
2. 节点 properties.line / methodName 搜索（现有启发式，重载/同行多调用不可靠）
3. 仅高亮调用链节点，代码区提示「无法定位调用行」
```

**各层准确度预期**：

| 层级 | 预期 | 典型失败场景 |
|------|------|--------------|
| L1 `callSiteLine` | 同源文本下高概率正确 | 重载描述符缺失、反编译改变调用形态、接口多实现 |
| L2 启发式 | 仅「大概在这一带」 | 同名方法多处调用、sink 为 JDK 内部类 |
| L3 无代码行 | 侧栏仍有链路边框高亮 | 无源码、解析失败 |

**自我纠正（开发前核对清单）**：

- [ ] `CallSiteLineLocator` 解析的是 `jar-file-content` 返回的 `content`，不是扫描期另读的文件
- [ ] 返回 `MethodCallExpr` 行号，不是 CPG 的 `stmt` 行号
- [ ] `calleeLogicalId` 用 callGraph 完整格式（含类名与返回类型），不是 SAST 规则 pattern 短名
- [ ] 必须传 caller `methodName`（与 1.1 子类回退后的展示方法一致）
- [ ] 解析失败返回 `0`，不猜测行号

---

## 4. 当前高亮逻辑摘要（已实现）

### 4.1 触发入口

1. **左侧漏洞列表点击**：`applyCodeHighlight(lineNumber, methodName)`，单跳。
2. **调用链节点点击**：当前跳 + 下一跳双高亮；`fetchSourceCode` 带 `methodName`。

### 4.2 行号来源

- `defect.lineNumber` / `location` 末尾 `:行号`
- callGraph 节点：`lineNumber` → `startLine` → `line`
- 兜底：`findMethodLineInCode` 搜索 `methodName(`

### 4.3 渲染

- `react-syntax-highlighter` 的 `lineProps`
- 主：黄底 + 橙色左边框；次：蓝底 + 蓝色左边框
- 滚动定位到主高亮行（150ms delay）

### 4.4 已知局限

1. 扫描行号与反编译行号可能偏移（见 1.3.1；CPG `DataFlowRelation.line` 亦受此约束）。
2. 方法名匹配粗糙，重载可能指错。
3. `lineNumber` 可能为字符串，严格相等或未归一化时高亮可能失效。
4. 右侧缺陷 Table 无点击高亮。
5. ~~下一跳为 AST 规则污点时，次高亮仍依赖启发式~~（已通过 `callSiteLine` 实施；解析失败仍走 methodName fallback）。
6. CPG 行号为语句级且未回传前端，**不能**作为展示期精准定位的单一数据源。

---

## 5. 相关代码路径

| 模块 | 路径 |
|------|------|
| 前端高亮与调用链 | `frontend/src/pages/DefectAuditContent.tsx` |
| 前端拉源码 | `frontend/src/pages/DefectAudit.tsx` |
| JAR 类名解析 | `backend/.../controller/FileUploadController.java` |
| 严格类名匹配 | `backend/.../utils/JarClassEntryMatcher.java` |
| 子类回退 | `backend/.../utils/JarSubclassEntryFinder.java` |
| SAST 规则匹配 | `backend/.../audit/SastRuleNeo4jEngine.java` |
| CPG 调用行号 | `backend/.../audit/parser/DefaultCodeParser.java` |
| 污点 sink 匹配 | `backend/.../audit/cpg/CPGFlowService.java` |
| 调用点行号定位 | `backend/.../utils/CallSiteLineLocator.java` |

---

## 6. 实施优先级

| 优先级 | 项 | 状态 |
|--------|-----|------|
| P0 | 类名解析 strict matching + 子类回退 | ✅ 已完成 |
| P0 | 调用链双跳高亮（UI + 启发式次行） | ✅ 已完成 |
| P1 | `calleeLogicalId` + `CallSiteLineLocator` + `callSiteLine`（展示期表达式级定位） | ✅ 已完成 |
| P2 | 最后一跳：加载上一跳 caller 文件并高亮 sink 调用点 | 可选 |
| P2 | 扫描期持久化 callSiteLine 到 callGraph | 不推荐优先（文本/粒度不一致，见 1.3.1） |

---

## 7. 修订记录

| 日期 | 说明 |
|------|------|
| 2026-06-11 | 初稿：汇总类名错位修复、双跳高亮、污点定位分析与最小改动待实施方案 |
| 2026-06-11 | 修订 1.3.1：澄清 CPG 行号精度边界；细化 3.3 `CallSiteLineLocator` 表达式级定位、消歧规则与开发前核对清单 |
| 2026-06-11 | 实施 P1：`CallSiteLineLocator`、`jar-file-content` 扩展、前端 `calleeLogicalId` 传参与 `callSiteLine` 高亮 |
