# PHP SAST include 作用域内联设计方案（TODO-066）

> 状态：✅ 已实施（2026-09-23，切片 S1–S4 全部完成；验收见 §6）。
> 来源：2026-09-23 跨文件调用链缺口实测（TODO-065 收口后的登记项延伸）。
> 关联：`docs/php-sast-taint-precision-enhancement-design.md`（T 系列）、`docs/php-engine-open-issues.md` §4。

## 1. 问题定位

### 1.1 复现（实测 2026-09-23）

```php
// run.php
function render() { $cmd = $_GET['c']; include __DIR__ . '/tpl.php'; }
render();
// tpl.php
system('ls ' . $cmd);
```

真实 PHP：include 将 tpl.php 顶层语句并入 `render()` 局部作用域，`$cmd` 可见 → 命令注入。
引擎实测：**0 finding**（`/tmp/inc-test/func-include`，framework=none）。

### 1.2 根因锚点

| # | 位置 | 现状 |
|---|------|------|
| 1 | `src/Taint/TaintEngine.php:1549`（`Include_` 分支） | 只做动态路径 file-inclusion sink 检查，**不内联被包含文件代码** |
| 2 | `src/Ast/AstFactExtractor.php:343`（include 落档） | 仅 `targetExpr` 文本（如 `Expr_BinaryOp_Concat`），路径不求值、边不解析 |
| 3 | `src/Symbol/SymbolIndexer.php` `resolveCalleeTargets` | 无 `include` 分支（kind=include 恒 unresolved） |
| 4 | file-scope 模型 | 被包含文件顶层是独立 file-scope callable（params=[]），**看不到包含者的局部污点** |

已覆盖面（不重复修）：函数/类符号层——PHP 函数/类经 include 注册全局符号表，引擎全局符号索引（`resolveFunctionTarget`/`classesByFqcn`）已正确解析「包含后调用」（实测 `helper → php:B.php#helper` PROVEN）；动态变量路径 `include $tpl` 由 file-inclusion sink 兜底。

### 1.3 漏报语义精确刻画

缺的是「**局部污点经 include 边传入被包含文件顶层**」这一种传播：

- 函数内 include 共享函数局部作用域（变量双向可见）；
- 被包含文件顶层 `return` 的值成为 include 表达式的值（config 文件形态：`$cfg = include 'config.php';`）；
- 被包含文件顶层赋值写回包含者作用域（顺序语义）。

影响面：模板 include、手工 MVC 老项目、`$config = include ...` 配置注入。ThinkPHP 5 全栈框架项目影响小（渲染走框架引擎）。

## 2. 语义模型

| 层 | PHP 真实语义 | 引擎现状 | 本方案 |
|----|--------------|----------|--------|
| 函数/类声明 | include 时注册全局符号表 | ✅ 全局符号索引 | 不动 |
| 顶层可执行语句 | 在包含点作用域顺序执行 | ❌ 独立 file-scope | **内联** |
| 局部变量可见性 | 函数内 include 共享局部作用域 | ❌ | **内联共享 state** |
| 顶层 return 值 | 成为 include 表达式值 | ❌ | **v1 一并回收** |
| include 自身返回值 | 无 return 时 true/1 | — | 无污点语义，不建模 |

## 3. 架构决策（ADR）

### ADR-A 路径求值范围（保守白名单）

求值器只解析：字符串字面量、`__DIR__`（→ 当前文件目录）、`__FILE__`、`dirname(...)` 包裹、`.` 拼接、`/`/`\` 归一、`..` 段折叠、项目根内相对路径。**越界（解析结果在项目根外）与文件不存在 → null（诚实 unresolved）**。变量路径维持现状（file-inclusion sink 兜底）。`include_path` 流语义不做（超出 SAST 轻量定位；目标形态是模板/配置 include 的显式相对路径）。

### ADR-B finding 归属：物理位置 + 栈语义分离

- `file`/`line` = **被包含文件真实位置**（审计人员要看 tpl.php 那行代码，不是 include 行）；
- `logicalId` = **包含者 callable**（如 `php:run.php#render`）——栈语义是包含者的调用帧；图候选过滤（candidateSinkMethods 按 sink 方法名）与 entryReach 链天然指向 render()，与「AI php: 帧取码」机制兼容；
- trace 的 param 步自动携带包含者上下文。

### ADR-C 图侧不建 CALLS 边（档案化增强即可）

include 边解析成功后：`to` = 被包含文件相对路径 + 新字段 `resolvedIncludePath`；**不产 calleeLogicalId、不建 Neo4j CALLS 边**。理由：
1. 可达性无需求——file-scope 本就是入口（`applyReachability` 全部 `#file-scope` 视为入口）；
2. Neo4j CALLS 边两端须 Method 节点（`MethodRepository` MERGE 按 `Method.id` 匹配），file-scope 不是 extractor 符号——节点化将牵动 Java 投影/候选/快照一串消费方（费瑟斯影响面），收益为零；
3. Java 侧对 calls 行是松散 `Map` 读取，新增字段被忽略（`isEnum` 先例）——契约红线「可增不删」满足。

### ADR-D 内联复用闭包语义基座（与 T-02/TODO-065 批次 B 同风格）

- 内联 = 在**包含者 state 上直接 `walkStmts`（引用传递）**：被包含文件顶层赋值写回包含者（PHP 顺序语义；may-union 不恢复，与条件分支赋值同风格）；
- **声明语句跳过**（`Class_/Interface_/Trait_/Enum_/Function_`）——已在全局符号层，重复执行无意义；
- **环与重复防护**：同链已包含文件去重（include_once 语义天然成立；普通 include 重复执行在 may 语义下无新信息）+ 深度帽 `INCLUDE_INLINE_MAX_DEPTH = 4`；
- 条件 include（`if ($x) include 'a.php';`）：may 语义内联，不恢复——保守合并。

### ADR-E 求值器双侧共享

`IncludePathResolver` 为**纯函数**新类（AST 表达式 → 路径字符串，无状态、无流依赖），图侧（extractor 档案增强）与污点侧（内联触发）共用一个实现。与 TODO-065 ADR-2「闭包作用域不合并双侧实现」不矛盾：那是**流敏感状态**（合并有耦合代价），这是**纯函数**（共享零代价）。

## 4. 详细设计

### 4.1 `src/Ast/IncludePathResolver.php`（新类）

```
resolve(Node\Expr $pathExpr, string $currentFileRelative, string $projectRoot): ?string
  支持形态（递归求值）：
    Scalar\String_                      → 字面量
    Scalar\MagicConst\Dir               → dirname(currentFile)
    Scalar\MagicConst\File              → currentFile
    FuncCall dirname(<上述>)            → dirname 一次（嵌套套一层 dirname 允许）
    BinaryOp\Concat(左, 右)             → 左 . 右（两侧递归）
  后处理：'\'→'/'；段折叠（. 与 ..）；结果须满足
    is_file(projectRoot/结果) && 结果不出根（realpath 前缀校验）
  否则 null。
```

单测形态矩阵（≥12 用例）：字面量相对/子目录、`__DIR__` 拼接、`dirname(__FILE__)`、双 dirname、`..` 折叠、越界 `../../../etc/passwd` 拒绝、不存在文件 null、变量/函数调用 null、Concat 变量侧 null。

### 4.2 污点侧内联（`TaintEngine`）

1. `analyze()` 预构建 `$this->includeTopLevels: map<relativePath, list<Stmt>>`——复用 `collectCallables` 的顶层提取规则（剥 `Namespace_` 壳；**排除声明语句**：Class_/Trait_/Interface_/Enum_/Function_），来自 `context['asts']`（管线共享 AST，解析失败文件为空列表→自然跳过）。
2. `evalExpr` 的 `Include_` 分支（锚点 `TaintEngine.php:1549`）扩展：

```
$result = evalExpr(node->expr)                          // 原有
checkSinkKinds(file-inclusion, ...)                     // 原有：动态路径 sink 检查保留
$target = IncludePathResolver::resolve(node->expr, state.file, projectPath)
if ($target === null) return $result                    // 不可解析：现状不变
if (in_array($target, state.includeChain) || depth ≥ 4) return $result   // 环/帽
$stmts = this.includeTopLevels[$target] ?? null
if ($stmts === null) return $result                     // 路径存在但不在扫描面（vendor 排除等）：诚实跳过

savedReturnKinds = state.returnKinds; state.returnKinds = []
savedVarCalls   = state.varCallSources; state.varCallSources = []
state.includeChain[] = $target
savedFile = state.file; state.file = $target            // ADR-B：file/line 归属被包含文件
walkStmts($stmts, state)                                // 引用传递：作用域合并（ADR-D）
state.file = savedFile; array_pop(state.includeChain)
$returned = state.returnKinds
state.returnKinds = savedReturnKinds; state.varCallSources = savedVarCalls
$result.kinds ∪= $returned                              // config 顶层 return 流回包含者
return $result
```

3. `returnKinds`/`varCallSources` 现场保存恢复的原因：被包含文件的顶层 return 不属于包含者函数的返回值（只有 include 表达式值接收它）；不隔离会污染 `returnsTaint` fixpoint。
4. file-scope 独立入口分析**保留**（模板直接访问是独立攻击面）；同一 sink 双报由既有 `dedup`（ruleCode|file|line）收敛——内联与独立分析行号同源（同一份 AST），dedup 键天然一致。

### 4.3 图侧档案增强（`AstFactExtractor.php:343`）

```
include 行：resolver 命中 → to = 目标相对路径，extra += resolvedIncludePath
           未命中 → to = 'include' + targetExpr（现状不变）
```

### 4.4 缓存与契约

- calls 行新增 `resolvedIncludePath` 字段（可增不删）；
- facts 布局变化 ⇒ `ExtractCache::ENGINE_VERSION` **v4 → v5**，`ExtractCacheTest::testEngineVersionPinned` 同步（红线纪律：布局变必 bump）。

## 5. 切片与 DoD（可验证顺序）

| # | 切片 | 依赖 | 结束时可观察 |
|---|------|------|--------------|
| S1 | `IncludePathResolver` + 形态矩阵单测 | 无 | 新测试绿（纯函数） |
| S2 | 污点侧内联（4.2 全部） | S1 | fixture 红→绿：局部污点传入 PROVEN（file/line=tpl.php、logicalId=render）；config-return 流回；A↔B 环不死循环；动态路径行为不变 |
| S3 | extractor 档案增强 + 缓存 v5 | S1 | include 行带 resolvedIncludePath；全套 PHPUnit 绿 |
| S4 | DoD 三件套 + 真实项目抽查 | S2+S3 | 配对差分 100% 可解释；213 靶场零回退；项目 45（TP5 靶场）重扫 findings 增量人工真阳率 ≥ 90% |

## 6. 验收标准（可勾选）

- [ ] `vanilla/include-scope/func-include.php`（攻击者视角命名）：函数内 include 模板读局部污点 → PROVEN，`file/line` 为被包含文件真实行，`logicalId` 为包含者方法
- [ ] `vanilla/include-scope/config-return.php`：`$cfg = include 'config.php'`（顶层 return 污点数组）→ `$cfg` 污点传播至下游 sink
- [ ] `vanilla/include-scope/cycle-a.php`/`cycle-b.php`：A include B、B include A → 不死循环（去重/深度帽），无错误 finding
- [ ] `include $var` 动态路径：行为与现状逐字节一致（file-inclusion 兜底仍在）
- [ ] 越界/不存在字面量路径：不解析、无新误报
- [ ] 被包含文件含函数/类声明：声明语句跳过，符号仍来自全局索引（无重复定义副作用）
- [ ] 被包含文件独立 file-scope 分析保留（直接访问视角），双报由 dedup 收敛
- [ ] 全套 PHPUnit 绿（含 v5 版本钉死断言）
- [ ] 配对差分唯一新增 = 目标形态 PROVEN（100% 可解释）；213 靶场零回退；项目 45 增量真阳率 ≥ 90%

## 7. 风险与登记

| # | 风险 | 等级 | 应对 |
|---|------|------|------|
| 1 | 深层嵌套 include 性能（模板链） | 🟡 | 深度帽 4 + 同链去重；NFR：全量扫描 wall time 回归 ≤ +5% |
| 2 | 内联与 file-scope 独立分析双报 | 🟢 | dedup 键同源（同一 AST 行号），既有机制收敛 |
| 3 | returnKinds 隔离遗漏 → fixpoint 污染 | 🟡 | S2 专项用例：被包含文件顶层 return 不进包含者的 returnsTaint |
| 4 | 缓存漏 bump | 🟡 | `testEngineVersionPinned` 钉 v5（既有纪律） |

登记不做（独立缺口，另行立项）：`extract($data)` 变量展开建模（与本方案组合后可覆盖 `extract + include` 形态）；`include_path` 流语义；变量路径的图侧结构关系。

## 8. 影响面预判（费瑟斯口径）

- **Java 侧零改动**：calls 新字段松散解析忽略（isEnum 先例）；无 CALLS 边变化；新增 finding 的 logicalId 指向既有 Method 节点（包含者方法），候选过滤/可达性无新需求。
- **缓存**：v4→v5 目录隔离，升级后首扫重建一次性变慢（发布说明注明）。
- **消费方**：`resolvedIncludePath` 为后续「文件包含关系可视化」预留（本方案不消费）。
