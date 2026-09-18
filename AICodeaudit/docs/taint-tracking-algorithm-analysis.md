# `CPGFlowService.buildFlowGraphFromDataFlow` 污点追踪算法分析

> **范围**：`CPGFlowService.buildFlowGraphFromDataFlow`（含 `collectTaintedArgIndices`）及其与 `StainTrackingEngine` 的跨跳接口；`DefaultCodeParser.analyzeDataFlow` 内部实现
>
> **目的**：理解算法工作原理、识别结构性与语义性不足，为后续改进提供依据

---

## 1. 算法概述

### 1.1 整体位置

```
POST /api/sast-rules/auto-audit
  └─ SastRuleNeo4jEngine.executeSastRulesQuery     # SAST 规则 + Neo4j 调用链匹配
        └─ StainTrackingEngine.parse               # 污点链式验证驱动
              └─ CPGFlowService.buildFlowGraphFromDataFlow   ← 本文分析核心
```

### 1.2 核心目标

给定一个**已解析的方法**（`ParseResult`）、当前跳的**方法签名过滤字符串**（`methodNameString`）、下一跳的**目标方法**（`nextEntryName`），以及来自上一跳的**已污染参数索引**（`incomingTaintedParamIndices`），判断：

> **污点是否能从当前方法的形参，经数据流传播，到达对 nextEntryName 所代表方法的调用？**

若是，设置 `CPGGraph.isContinue = true`，并（尽量）记录 `taintedArgIndices`（实参污点位置）供下一跳使用。

---

## 2. 算法步骤详解

### Step 0 — nextEntryName 解析

```java
// 从 nextEntryName 中提取 nextClass 和 nextMethod
// 格式要求：含 "." 且最好含 "("，否则仅按最后一个点切分
nextClass = nextEntryName.substring(0, lastDot);
nextMethod = nextEntryName.substring(lastDot+1, parenIdx);   // 有括号时去掉参数部分
```

用于后续 Sink 匹配。

---

### Step 1 — 方法筛选（methodNameString 过滤）

```
对 ParseResult 中每个 MethodInfo：
  生成 JNI 风格签名（className.methodName(参数JNI类型)）
  若 methodNameString != null 且签名前缀不匹配 → skip
  否则进入后续分析
```

确保只分析"当前跳对应的那一个方法"，排除同类中的其他方法。

---

### Step 2 — 初始污点源建立

```
pollutionSourceMap: Map<变量名, 类型>
pollutionMethod:    List<方法调用签名>

for (int i = 0; i < paramList.size(); i++) {
    // incomingTaintedParamIndices == null → 全部形参作为污点（首跳或兼容旧逻辑）
    // incomingTaintedParamIndices != null → 只放指定索引的形参
    if (incomingTaintedParamIndices == null || incomingTaintedParamIndices.contains(i))
        pollutionSourceMap.put(param.getName(), param.getType());
}

// 叠加 Web 输入源（@RequestParam、request.getParameter() 赋值目标等）
for (entry : parser.collectWebInputTaintSources(method, fullCode))
    pollutionSourceMap.putIfAbsent(entry.key, entry.value);
```

**关键决定**：首跳时 `incomingTaintedParamIndices = null`，等价于"所有参数都是污点源"（保守策略）。

---

### Step 3 — 数据流关系获取

```java
dataFlowRelations = parser.analyzeDataFlow(method, fullCode);
// 每条 DataFlowRelation: sourceVariable → targetVariable @ line
// "[method]" 前缀标记方法调用节点
```

该步骤完全依赖 `DefaultCodeParser.analyzeDataFlow` 的质量（本文档不展开其内部）。

---

### Step 4 — 前向污点传播（核心循环）

```
for each DataFlowRelation(source, target, line):

  ① 确定 sourceNodeType（variableNode / methodNode）
  ② 维护 variableClassMap（变量名 → 类型字符串，用于后续 FQN 推导）

  ③ 判断 sourceisTainted：
     variableNode: pollutionSourceMap.containsKey(varName)
     methodNode:   pollutionMethod.contains(sourceVar)

  ④ 若 sourceisTainted → targetisTainted = true

  ⑤ 若 sourceisTainted，传播污点到 target：
     target 是 variableNode → pollutionSourceMap.put(targetVarName, targetType)
     target 是 methodNode  → pollutionMethod.add(resolvedClassMethod)

  ⑥ 构建 CPGNode(source) 和 CPGNode(target)，添加 DataFlowEdge
```

**传播性质**：单次线性扫描，不迭代（无不动点求解），污染标记单向累积。

---

### Step 5 — Sink 匹配（isContinue 判定）

```
if (nextClass != null && nextMethod != null):
    for k in pollutionMethod:
        kClass  = k.substring(0, lastDot)
        kMethod = k.substring(lastDot+1)
        kClassSimple  = kClass 末段（去除包名前缀）
        nextClassSimple = ...

        if nextMethod == kMethod
           AND (nextClass == kClass OR nextClassSimple == kClassSimple):
            cpgGraph.setIsContinue(true)
            collectTaintedArgIndices(...)   // 尝试确定实参位置
```

---

### Step 6 — 实参污点索引收集（collectTaintedArgIndices）

```
// 在 dataFlowRelations 中查找 target 包含 sinkSimpleName 的关系
for relation in dataFlowRelations:
    if target.contains(sinkSimpleName):
        varName = source（去除类型声明）
        if varName in pollutionSourceMap or pollutionMethod:
            taintedArgIndices.add(0)   // ⚠️ 硬编码索引 0
```

---

### Step 7 — 回退策略

```java
// isContinue=true 但 taintedArgIndices 为空时，不追加任何索引
// → StainTrackingEngine 处：argIndices 为空 → currentTaintedParamIndices = null
// → 下一跳：null 表示全部参数污染（精度退化为首跳保守策略）
```

---

## 3. 数据结构与关键字段

| 结构 | 类型 | 用途 |
|------|------|------|
| `pollutionSourceMap` | `HashMap<String, String>` | 当前已污染的**变量名** → **类型** |
| `pollutionMethod` | `List<String>` | 当前已污染的**方法调用签名**（形如 `Class.method`） |
| `variableClassMap` | `HashMap<String, String>` | 变量名 → 推断类型（用于 FQN 构造，精度有限） |
| `CPGGraph.isContinue` | `Boolean` | 本跳是否判定污点到达目标调用 |
| `CPGGraph.taintedArgIndices` | `List<Integer>` | Sink 调用时哪些实参位置被污染（0-based） |

---

## 4. 与 StainTrackingEngine 的跨跳接口

```
StainTrackingEngine.parse（驱动循环）:
  currentTaintedParamIndices = null                         // 首跳：全参数污染
  for 相邻方法对 (sign, nextEntryName) in stainClassTrack:
    hopResult = cpgFlowService.buildAndSaveFlowGraphFull(
                    parseResult, projectId, fullCode,
                    sign, nextEntryName,
                    currentTaintedParamIndices)             // 传入上一跳索引
    isContinue = hopResult.getIsContinue()
    if isContinue:
        argIndices = hopResult.getTaintedArgIndices()
        currentTaintedParamIndices = argIndices.isEmpty()
                                       ? null              // 退化为全参数
                                       : new HashSet(argIndices)
        if !iterator.hasNext(): hit = true                 // 全链通过
    else:
        break                                               // 本跳断链
```

---

## 5. 算法局限性与不足分析

### 5.1 高严重度问题

#### D1 — 参数位置精度为零（`collectTaintedArgIndices`）

**位置**：`collectTaintedArgIndices` 方法，约第 378-383 行

**现象**：无论 Sink 调用究竟是哪个实参被污染，代码一律写死：
```java
// 目前无法精确知道是第几个参数，标记索引 0（保守估计）
taintedArgIndices.add(0);
```

**影响**：
- 跨跳传递时，下一跳只把第 0 个形参作为污点源；若真正的污点实际流入第 1、2... 个形参，下一跳会直接判定 `isContinue=false`，导致**整条链被错误地标记为未命中**（漏报）。
- 反之，当第 0 个形参其实是干净值，人为将其标记为污染又引入**误报**。

**根因**：`DataFlowRelation.targetVariable` 记录的是"方法调用表达式"，但未保留各实参在调用中的位置索引（第 0 个，第 1 个...）。

---

#### D2 — 缺少消毒（Sanitizer）建模

**现象**：算法没有任何"净化器"概念。变量一旦进入 `pollutionSourceMap`，无论经过什么转换：
- `HtmlUtils.htmlEscape(input)` → 结果仍视为污染
- `PreparedStatement.setString(1, input)` → 参数化查询后仍视为污染
- 正则/长度/类型校验 → 完全忽略

**影响**：经过合规输入校验的代码路径被**大量误报**为漏洞。这是 SAST 工具最常见的假阳性来源之一。

---

#### D3 — 无路径敏感性（Path Insensitivity）

**现象**：算法按 `DataFlowRelation` 列表**线性顺序**处理，不区分 if/else、try/catch、三元表达式等控制流分支。

```java
// 以下代码中，算法认为 x 无论走哪条分支都被污染
String x = condition ? tainted : "literal";   // 实际上 else 分支是干净的
doSink(x);
```

**影响**：同时带来假阳性（false branch 中的净值被认为污染）和假阴性（某些复杂条件链）。

---

#### D4 — `variableClassMap` 更新语义错误

**位置**：第 181 行、第 253 行

```java
// 第 181 行：裸变量名（无空格时）
variableClassMap.put(sourceVar.substring(sourceVar.lastIndexOf(".") + 1), sourceVar);
// 若 sourceVar = "userInput"（无点），则 put("userInput", "userInput")

// 第 253 行：target 无类型声明时
variableClassMap.put(targetVar, targetVar);   // key == value，存的是变量名自身
```

**影响**：后续用 `variableClassMap.get(objName)` 推导 FQN 得到变量名本身（而非类名），`signature` 字段构造错误，Sink 匹配时 `resolvedClass.method` 变成 `userInput.method`，导致**匹配失败（漏报）**或**错误匹配**。

---

### 5.2 中严重度问题

#### D5 — 节点 ID 碰撞导致图结构失真

**位置**：第 157 行、第 223 行

```java
String sourceNodeId = line + ":" + className + "." + methodName + "." + sourceVar;
```

同一行若出现同名变量的多条数据流关系（例如同一变量被多次读取），`sourceNodeId` 完全相同，但 `cpgGraph.addNode(sourceNode)` 不做去重，导致 `List<CPGNode>` 出现重复节点。

**影响**：CPG 图结构失真；`findNodeById` 返回第一个匹配节点，后续分析可能使用错误节点。

---

#### D6 — 变量作用域缺失（同名变量遮蔽）

**现象**：`pollutionSourceMap` 以变量名（String）为键，在整个方法分析过程中全局共享。若方法体内有局部变量与形参同名（遮蔽），局部变量会被错误地标记为污点。

```java
void process(String data) {           // data 是污点
    for (int data = 0; ...) {         // 内层 int data 遮蔽了形参，但仍被认为是污点
        sink(data);                   // 假阳性
    }
}
```

---

#### D7 — 跨跳精度退化（isContinue=true 但 taintedArgIndices 为空）

**位置**：第 347-350 行；StainTrackingEngine 约第 206-209 行

```java
// CPGFlowService
if (Boolean.TRUE.equals(cpgGraph.getIsContinue()) && cpgGraph.getTaintedArgIndices().isEmpty()) {
    log.debug("Sink 匹配成功但无法确定具体污染参数索引，回退为全部参数标记为污染");
    // 什么都不做...
}

// StainTrackingEngine
if (argIndices != null && !argIndices.isEmpty()) {
    currentTaintedParamIndices = new HashSet<>(argIndices);
} else {
    currentTaintedParamIndices = null;   // 退化为全参数污染
}
```

**影响**：D1 导致 `taintedArgIndices` 几乎永远为 `[0]` 或空，触发此回退，使跨跳精度实际上等效于"永远全参数污染"，精度提升设计形同虚设。

---

#### D8 — `pollutionMethod` 使用 `List`（O(n) 查找）

**位置**：第 103 行声明；第 202、313 行 `.contains()`

```java
List<String> pollutionMethod = new ArrayList<>();
...
if (pollutionMethod.contains(sourceVar)) { ... }       // O(n)
```

大方法体（数百条数据流关系）下，每条关系都需线性扫描 `pollutionMethod`，整体 O(n²)。应改为 `HashSet<String>`。

---

#### D9 — Sink 类名简单名匹配过宽

**位置**：第 332-333 行

```java
boolean classMatch = nextClass.equals(kClass)          // FQN 精确匹配
                  || nextClassSimple.equals(kClassSimple);   // simple name 模糊匹配
```

不同包下的同名类（`com.foo.Response` vs `com.bar.Response`）均能被 simple name 匹配命中，产生**跨包误报**。

---

#### D10 — `pollutionSourceMap` 值语义不一致

- 正常入参：`put(varName, paramType)` — value 是类型
- 字段赋值传播：`put(varName, classStr)` — value 是类名
- 裸变量传播：`put(targetVar, "")` — value 是空字符串

空字符串表示"已污染但类型未知"，但在 `containsKey` 判断时与"未污染"无法区分（只要 `containsKey` 返回 true 即可）——实际在当前代码中尚不影响功能，但破坏了后续可能基于类型的分析扩展可能性。

---

### 5.3 低严重度问题

#### D11 — 单函数范围：无后续被调用方的递归追踪

每跳只分析一个方法。若当前方法将污点传给**同类的另一私有方法**（不在调用链上），该私有方法内的传播不被追踪，可能导致漏报。

#### D12 — 循环体内传播不迭代

`DataFlowRelation` 列表以顺序方式处理，无不动点迭代。循环体内若存在"循环变量在下次迭代将污点累积"的语义，无法被捕获。

#### D13 — `nextEntryName` 解析对内部类/特殊签名支持不足

`Foo$Bar.method(...)` 格式、同一签名含多个 `(` 的情况，`substring(lastDot+1, indexOf("("))` 可能产生越界或错误截取。

#### D14 — 字段（Field）传播缺失

`this.field = taintedParam` 之类的字段赋值既不记录在 `pollutionSourceMap`，也不会通过后续读取 `this.field` 传播，跨字段的污点路径**完全无法检测**。

#### D15 — `CPGGraph` 使用 `List` 存储节点（O(n) 查找 + 去重缺失）

结合 D5，`findNodeById` 的 O(n) 遍历 + 重复节点共同降低图查询的正确性和性能。建议改为 `LinkedHashMap<String, CPGNode>`。

---

## 6. 不足汇总表

| # | 严重度 | 问题简述 | 主要影响 |
|---|--------|----------|----------|
| D1 | 🔴 高 | 参数位置精度为零，硬编码索引 0 | 漏报 / 误报（跨跳传递失效） |
| D2 | 🔴 高 | 无 Sanitizer 建模 | 误报（净化后仍报漏洞） |
| D3 | 🔴 高 | 无路径敏感性 | 假阳性 + 假阴性 |
| D4 | 🔴 高 | variableClassMap 值语义错误（变量名自身当类名） | 漏报（Sink 匹配失败） |
| D5 | 🟠 中 | 节点 ID 碰撞，CPG 图重复节点 | 图结构失真 |
| D6 | 🟠 中 | 变量作用域缺失（同名变量污点误继承） | 误报 |
| D7 | 🟠 中 | 跨跳精度退化（taintedArgIndices 空时全参数污染） | 精度提升设计失效 |
| D8 | 🟠 中 | pollutionMethod 用 List，O(n) 查找 | 性能退化 |
| D9 | 🟠 中 | Sink 类名简单名匹配过宽 | 误报（跨包同名类） |
| D10 | 🟠 中 | pollutionSourceMap 值语义不一致（空串） | 可扩展性差 |
| D11 | 🟡 低 | 不追踪同类私有辅助方法内的传播 | 漏报 |
| D12 | 🟡 低 | 循环传播不迭代 | 漏报 |
| D13 | 🟡 低 | 内部类签名解析异常 | 解析错误 |
| D14 | 🟡 低 | 字段赋值传播缺失 | 漏报 |
| D15 | 🟡 低 | CPGGraph 节点 List 存储，O(n) 查找 | 性能 + 正确性 |

---

## 7. `DefaultCodeParser.analyzeDataFlow` 内部实现深度分析

> 本节在阅读 `DefaultCodeParser.java`（2207 行）源码后补充，厘清数据流生成层对污点追踪准确性的根本影响。

---

### 7.1 数据流生成管道

```
analyzeDataFlow(method, fullCode)
  │
  ├── extractImportMap(fullCode)      // 从原始完整代码提取 import 映射
  ├── parseFields(fullCode, fields)   // 提取类字段（加入 variableTypes 初始表）
  │
  └── analyzeDataFlowWithAST(method, ..., importMap, fields)
        │
        ├── 构造 Dummy 包装类:
        │     "public class Dummy {
        │          public RetType methodName(params) { <body> }
        │     }"
        │
        ├── JavaParser.parse(dummyCode)
        └── 遍历 MethodDeclaration.body.statements
              └── processStatement(stmt, ...)
                    ├── VariableDeclarationExpr  → 变量声明+赋值
                    ├── AssignExpr               → 再赋值（仅 target.isNameExpr()）
                    ├── ReturnStmt               → 返回值
                    ├── IfStmt/ForStmt/WhileStmt/DoStmt/ForEach/Switch/Sync/Throw/Block
                    │     ← 所有分支合并到同一 dataFlowRelations（无路径区分）
                    └── MethodCallExpr           → processMethodCall(...)
```

---

### 7.2 关键发现：每条 DataFlowRelation 格式一览

`processMethodCall` 对 `scope.method(arg0, arg1)` 生成如下关系（变量声明赋值场景：`Type var = scope.method(arg0, arg1)`）：

| 序号 | source | target | 说明 |
|------|--------|--------|------|
| ① | `scope`（已解析为"varType varName" 或 FQN） | `[method]scope.method(arg0, arg1)` | scope→call，用 `methodCall.toString()` |
| ② | `[method]varName.method()` | `Type var`（targetVar） | call→result，用 `methodWithClass`（已剥去类型前缀） |
| ③ | `argType_0 arg0` | `[method]varName.method()`（methodWithClass） | arg0→call |
| ④ | `argType_0 arg0` | `Type var`（targetVar） | arg0→result（直通关系） |
| ⑤ | `argType_1 arg1` | `[method]varName.method()` | arg1→call |
| ⑥ | `argType_1 arg1` | `Type var` | arg1→result |

> **核心不对称点**：`target①` = `[method]methodCall.toString()` **含实参文本**；`target②③` = `[method]varName.method()` **不含实参**。两者是不同字符串，指向同一个逻辑方法调用。

对于**独立调用**（无赋值，`targetVar == null`），`methodWithClass` 不经过剥类型前缀处理，③⑤行的 target 变为带完整类型的字符串，如 `[method]javax.servlet.http.HttpServletResponse response.sendRedirect()`，导致下文 D-I 问题。

---

### 7.3 新发现的关键缺陷

---

#### D-I — 无返回值（void）Sink 调用的签名提取必然失败 🔴(高严重度，新发现)

**根因**：`processMethodCall` 在 `targetVar == null`（无赋值 / void 返回）时，**不执行** lines 1177-1184 的类型前缀剥离，导致 arg→method 关系的 `target` 格式为：

```
[method]javax.servlet.http.HttpServletResponse response.sendRedirect()
```

而非：

```
[method]response.sendRedirect()       ← 有赋值时的正确格式
```

在 `CPGFlowService` 提取 `pollu_Class_method` 时（lines 258-279）：
```java
String varPrefix = var2.substring(0, var2.indexOf("."));  // "javax"（而非 "response"）
String resolvedClass = variableClassMap.get("javax");      // null → 触发错误 fallback
// fallback: resolvedClass = var2.substring(0, var2.lastIndexOf("."))
//         = "javax.servlet.http.HttpServletResponse response"  （含空格！）
pollu_Class_method = "javax.servlet.http.HttpServletResponse response.sendRedirect"
```

在 Sink 匹配时 `kClassSimple = "HttpServletResponse response"` ≠ `nextClassSimple = "HttpServletResponse"` → **matchClass = false → 永远不匹配 → isContinue 恒为 false**。

**受影响的典型 Sink 类别**（全部为 void 方法 / 结果不被使用）：

| Sink | 漏洞类型 |
|------|---------|
| `response.sendRedirect(url)` | 开放重定向 |
| `response.sendError(code, msg)` | 信息泄露 |
| `out.println(html)` / `writer.write(html)` | XSS |
| `session.setAttribute(key, val)` | 会话污染 |
| `stmt.execute(sql)` (结果忽略) | SQL 注入 |
| `Runtime.getRuntime().exec(cmd)` 链式直接调用 | 命令注入 |

**影响等级**：这些是实际漏洞中最常见的 sink 形式，漏报率极高。

---

#### D-II — 行号为 Dummy 类相对行号，非真实源码行号 🟠(中严重度，新发现)

**原因**：`analyzeDataFlowWithAST` 将方法体包裹在 Dummy 类中（含 2 行前缀），JavaParser 返回的行号相对于 Dummy 类起始：

```
Line 1: public class Dummy {
Line 2:     public RetType methodName(params) {
Line 3:     [body starts here]  ← 原始第 startLine 行
Line 4:     [body line 2]       ← 原始第 startLine+1 行
```

存入 `DataFlowRelation.line` 的值为 Dummy 相对行（3, 4, 5...），**不是**真实源码行号。

**影响**：
1. `CPGNode.id = "dummyLine:className.methodName.varName"` → 节点 ID 中的行号错误
2. 使 D5（节点 ID 碰撞）更严重：同一方法的所有变量的 dummyLine 集中在 3～N（N 通常 <30），碰撞概率大
3. 调试时 id 中的行号与真实源码对不上，难以定位问题

**修正公式**：`realLine = dummyLine - 2 + method.getStartLine() - 1 = dummyLine + method.getStartLine() - 3`

---

#### D-III — `processExpression` 赋值目标仅处理 `NameExpr` 🟠(中严重度，新发现)

**位置**：`processExpression` 方法，第 1012 行

```java
if (assignExpr.getTarget().isNameExpr()) { ... }
// 以下目标类型全部被忽略：
// arr[i] = taintedVal         → ArrayAccessExpr
// obj.field = taintedVal      → FieldAccessExpr
// ((Type)cast) = taintedVal   → EnclosedExpr
```

**影响**：数组元素赋值、字段赋值场景的污点传播产生"死端"——污点无法写入目标容器，导致漏报。

---

#### D-IV — argIndex 实际可从关系生成顺序推导，但当前不记录 🟠(中严重度，根因分析)

**发现**：`processMethodCall` 对实参的处理（lines 1195-1262）遍历 `methodCall.getArguments()` **按索引顺序**生成关系。关键：

```java
for (Expression argExpr : methodCall.getArguments()) {  // 0, 1, 2... 顺序
    // 生成: argType_i argName_i → [method]call()
}
```

即：对同一个 sink 调用，所有 arg→method 关系的 source 按索引顺序出现在 `dataFlowRelations` 列表中。`collectTaintedArgIndices` 完全可以利用此顺序（或者添加一个 `argIndex` 字段）来精确知道是第几个参数，而**不是**硬写 `0`。

**最小改动方案**：在 `DataFlowRelation` 添加 `int argIndex = -1` 字段，`processMethodCall` 在生成 arg→method 关系时写入 `i`；`collectTaintedArgIndices` 读取 `relation.getArgIndex()` 代替硬编码。

---

#### D-V — `extractVariablesFromExpression(String)` 重复启动 JavaParser 🟡(低严重度，性能)

**位置**：第 1371-1420 行

对每个"其他类型"的表达式，该方法将其字符串包裹进 Dummy 类再 `new JavaParser().parse(...)`。对含有大量复杂表达式（三元运算、方法链）的方法，这会产生**每个表达式一次 JavaParser 全量解析**的 O(n)×parse 代价。

已有正确的 AST 版 `extractVariablesFromExpression(Expression expr)` 在前面，只需把 `processStatement` 中的 `else` 分支改调 AST 版即可消除此开销。

---

### 7.4 核心数据结构格式对照（修正版）

下表汇总了各阶段字符串格式，对理解跨层匹配至关重要：

| 阶段 | 字段 | 有赋值（targetVar != null） | 无赋值（void/忽略返回） |
|------|------|---------------------------|----------------------|
| **DataFlowRelation** | scope→call 关系的 target | `[method]scope.method(args)` | `[method]scope.method(args)` |
| **DataFlowRelation** | arg→method 关系的 target | `[method]varName.method()` | `[method]varType varName.method()` ← **含空格** |
| **DataFlowRelation** | call→result 关系的 source | `[method]varName.method()` | （此关系不存在） |
| **CPGFlowService** | `pollutionMethod` 中的项 | `ResolvedFQN.methodName`（有空格时错误） | `ResolvedFQN space varName.methodName` ← **Sink 匹配失败** |

---

### 7.5 对原有 D1-D15 的追加说明

| 原问题 | DefaultCodeParser 层根因 |
|--------|--------------------------|
| D1 (arg索引精度) | arg→method 关系已按索引顺序生成，缺的只是 `argIndex` 字段记录（D-IV） |
| D5 (节点ID碰撞) | Dummy class 行号集中在 3~30，碰撞概率远大于真实行号（D-II） |
| D14 (字段传播) | `processExpression` 只处理 `NameExpr` target，字段 target 被丢弃（D-III） |

**新增高优先级问题 D-I**（void sink 漏报）在原 15 项中未被覆盖，严重级别与 D1/D2 相当，属必须优先修复项。

---

## 8. 改进路线图（含 DefaultCodeParser 层，本期不开发）

### 阶段 A（高优先级，精度 & 正确性）

| 改进项 | 对应问题 | 关键修改点 |
|--------|----------|----------|
| **修复 void sink 漏报** | D-I（新） | `processMethodCall`：当 `targetVar == null` 时，同样剥去 `methodWithClass` 的类型前缀（在生成 arg→method 关系前执行与 lines 1177-1184 等价的逻辑） |
| **argIndex 精确追踪** | D1 / D-IV | `DataFlowRelation` 添加 `int argIndex = -1` 字段；`processMethodCall` 在 arg 循环中写入 `i`；`collectTaintedArgIndices` 读 `relation.getArgIndex()` 代替硬编码 `0` |
| **行号修正** | D-II | `processStatement` 中 `line` 计算改为 `dummyLine + method.getStartLine() - 3`；节点 ID 使用真实行号 |
| Sanitizer 净化器注册表 | D2 | 新增 `SanitizerRegistry`（支持配置），传播时检查 `methodNode.signature`，命中则从 `pollutionSourceMap` 移除目标变量 |
| `variableClassMap` 修正 | D4 | 无类型信息时存 `null` / 不存；后续解析 FQN 时显式处理 null |
| 节点 ID 唯一化 | D5 | ID 使用真实行号 + 计数后缀；Graph 改为 `LinkedHashMap<String, CPGNode>` |

### 阶段 B（中优先级，召回率 & 性能）

| 改进项 | 对应问题 | 关键修改点 |
|--------|----------|----------|
| `pollutionMethod` 改 Set | D8 | `List<String>` → `LinkedHashSet<String>` |
| FQN 严格匹配 + 降级警告 | D9 | FQN 完全匹配优先；simple name 作为 fallback 并写 warn 日志 |
| AssignExpr 目标扩展 | D-III / D14 | `processExpression` 中增加 `FieldAccessExpr`, `ArrayAccessExpr` 目标分支 |
| 消除重复 JavaParser 调用 | D-V | 将 `processStatement` 的 `else` 回退路径改调 `extractVariablesFromExpression(Expression)` AST 版本 |
| 跨私有方法追踪 | D11 | 在当前类的 `parseResult` 中递归展开被调私有方法的数据流 |

### 阶段 C（长期，精度架构升级）

| 改进项 | 对应问题 | 大方向 |
|--------|----------|--------|
| 路径敏感分析（基础） | D3 | 基于 CFG 的条件分支建模，至少区分 `if(cond) tainted else clean` |
| 不动点迭代（循环） | D12 | 循环体数据流关系重复处理直到 pollutionSourceMap 不再变化 |
| 变量作用域（SSA-like） | D6 | 按 block/scope 区分同名变量，每次新声明 shadow 旧变量 |

---

## 9. 相关源码索引

| 内容 | 文件 | 关键行 |
|------|------|--------|
| 核心污点传播主体 | `audit/cpg/CPGFlowService.java` | 48-354 |
| 实参索引收集（D1/D-IV） | `audit/cpg/CPGFlowService.java` | 361-388 |
| 跨跳驱动循环 | `audit/cpg/StainTrackingEngine.java` | 152-215 |
| 数据流关系定义（缺 argIndex） | `audit/parser/CodeParser.java` | 75-114 |
| **数据流生成入口** | `audit/parser/DefaultCodeParser.java` | 467-584 |
| **Dummy 类包装（行号偏移根源 D-II）** | `audit/parser/DefaultCodeParser.java` | 524-529 |
| **processMethodCall（含 void sink bug D-I）** | `audit/parser/DefaultCodeParser.java` | 1072-1263 |
| 赋值处理（target 仅 NameExpr，D-III） | `audit/parser/DefaultCodeParser.java` | 1010-1055 |
| 重复 JavaParser（D-V） | `audit/parser/DefaultCodeParser.java` | 1371-1420 |
| Web 输入污点源收集 | `audit/parser/WebFrameworkTaintSourceCollector.java` | 77-110 |
| CPG 图/节点 | `audit/cpg/CPGGraph.java` / `CPGNode.java` | — |
| 现有流程文档 | `audit/taint/startAutoAudit-and-StainTrackingEngine-parse.md` | — |
