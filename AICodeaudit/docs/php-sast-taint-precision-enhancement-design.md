# PHP 污点引擎与调用链精度增强设计方案（T 系列）

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP 污点引擎与调用链精度增强设计方案 |
| 适用系统 | php-analysis-worker（污点引擎）、backend-scan-orch（Neo4j 图/候选收窄）、frontend（调用链展示） |
| 编写日期 | 2026-09-21 |
| 状态 | ✅ 已实施（2026-09-21 批次一二三一次落地；台账 TODO-055~059，实施差异见 §11） |
| 来源 | PHP 扫描引擎污点追踪 + Neo4j 污点调用链解析能力分析（2026-09-21） |
| 关联文档 | `php-engine-open-issues.md`（现状与 backlog）<br>`php-sast-callchain-residual-closure-plan.md`（M-R 系列）<br>`php-sast-sota-neo4j-design.md`（分层铁律）<br>`php-facts-schema-v1.json`（输出契约） |

---

## 2. 问题清单（带证据锚点）

| # | 问题 | 证据锚点 | 影响 |
|---|---|---|---|
| P1 | 深度帽截断：默认 8、绝对帽 14；9 跳链漏检；显式请求在无图候选时被钳到 8 | `TaintEngine.php:32/35/105-110`；fixture `depth-chain/chain.php`；`MaxCallDepthAndDynamicFnTest.php:54-77` | 长链漏报（recall） |
| P2 | PROVEN 落库但 `entryReach=[]`（capped BFS 与 Phase B 污点证明深度不一致，静默为空） | `php-engine-open-issues.md` §4；`entryReachForSink`（`TaintEngine.php:483-538`） | 入口链缺失、不可区分「截断」与「孤立」 |
| P3 | 闭包形参视为无污点：调用点实参进不了闭包体；`array_map` 等高阶函数盲区；`__invoke` 弱 | `TaintEngine.php:1374-1408`（形参 unset 污点）；§4 backlog「`__invoke` 边角」 | 闭包管道整类漏报（recall） |
| P4 | 二阶动态弱：`call_user_func_array` 非字面量、Reflection 无 fixture、`$$var` 只能 CANDIDATE | `TaintEngine.php:2119-2125/1565-1583`；§3.6「仍缺」表 | M-R3 残余，未收口 |
| P5 | 框架 Source 遮蔽按**项目级**生效：任一文件定义 `input()` 全项目失去该 Source | `TaintEngine.php:1456-1461`；fixture `eval-gaps/param-shadow.php:3-4` 注释 | 其他文件的真实污点源被误杀（recall） |
| P6 | 返回值污点摘要是名字级：`returnsTaint[callee]` 在**每个**调用点无条件并入结果，干净实参调用方被污染 | `TaintEngine.php:1524-1527` | 透传/包装函数误报（precision） |
| P7 | 超全局重复读取无方法内记忆：`intval($_GET['id'])` 后再读 `$_GET['id']` 重新污点 | 超全局任意下标即污点（`TaintRules.php:18-19`）；槽位机制未覆盖超全局 | 长方法误报（precision） |
| P8 | Neo4j 读侧 hops 帽 8 与 Worker 深度 12/14 不一致，截断不可见 | `PhpGraphQueryService.java:24-28`；§3.6「Neo4j 读侧深度仍 1..8」 | 前端入口链展示与 Worker 证据口径不齐 |

## 3. 设计约束（不可逾越）

方案必须在 `php-engine-open-issues.md` §7 架构性非目标内设计：

| 非目标 | 对本方案的约束 |
|---|---|
| k-CFA / 上下文敏感（`capabilities.contextSensitive=false`） | 不引入调用串（call string）记忆；E5 只做污点档位域的摘要参数化，能力位保持 false 并在文档注明 |
| CALLS 边禁止承载值流（分层铁律） | 污点证据只存在于 finding 的 `trace`/`entryReach`；**不落 `TAINT_FLOW` 类边**（见 §6 否决项） |
| PHP 不接入 `SastRuleNeo4jEngine` | 图反哺仅限 `candidateSinkMethods` 结构收窄（`PhpGraphCandidateService`） |
| 正则仅降级兜底 | 本方案全部在 Worker 值流引擎内完成 |

另遵守既有工程纪律：fixtures 与 golden 测试锁定行为（行为变化必须翻转 fixture 并登记）、Facts schema 加性演进（`php-facts-v1` 不破坏 Java 侧 `PhpFactImportService` 容错读取）、findings 去重键 `ruleCode|file|line` 取最高档（`TaintEngine.php:2454-2459`）天然容纳多轮分析叠加。

---

## 4. 增强项总览

| 台账建议 | 增强项 | 治理问题 | 优先级 | 预估 | 主要触点 |
|---|---|---|---|---|---|
| TODO-055 / T-01 | 深度一致性闭环 | P1、P2、P8 | **P0** | 2~3 人日 | TaintEngine、PhpGraphQueryService、前端 |
| TODO-056 / T-02 | 闭包形参污点绑定 | P3 | **P0** | 3~4 人日 | TaintEngine 闭包段、resolveCallees |
| TODO-057 / T-03 | 二阶动态第二刀（吸收 M-R3 残余） | P4 | P1 | 2~3 人日 | TaintEngine、fixtures |
| TODO-058 / T-04 | Source 遮蔽文件级化 | P5 | P1 | 1~2 人日 | SymbolIndex、AstFactExtractor、fixtures |
| TODO-059 / T-05 | 档位敏感返回摘要 | P6 | P2 | 2~3 人日 | TaintEngine fixpoint 段 |
| （登记不排期）/ T-06 | 超全局槽位记忆 | P7 | P3 | 1 人日 | TaintEngine |
| （并入 T-01）/ T-07 | Neo4j 读侧诚实回显 | P8 | P2 | 0.5 人日 | PhpGraphQueryService |

依赖关系：T-02 独立；T-03 复用 T-02 建立的调用目标合成扩展点；其余独立。建议顺序 **T-01 → T-02 → T-03 → T-04 → T-05**，T-07 随 T-01 同批。

---

## 5. 详细设计

### 5.1 T-01 深度一致性闭环（TODO-055）

**问题**：三处不一致——① Phase B 队列在 `depth >= maxCallDepth` 时静默丢弃前沿（`TaintEngine.php:225-227`），9 跳链漏检；② 无图候选时显式 `--max-call-depth 12` 被钳到 8（`:105-110`，`min(DEFAULT, requested)`）；③ `entryReach` 用有帽 BFS，与 Phase B 证明深度不一致时 PROVEN 静默空链。

**设计**：

1. **显式请求解钳**：`resolveMaxCallDepth` 无候选分支改为 `min(ABSOLUTE_MAX_CALL_DEPTH, requested)`。默认仍 8；显式请求是 power-user 语义，允许到 14。CLI/HTTP 透传路径已存在，无需契约变更。
2. **Phase B 条件升档（escalation）**：外层包一轮循环——Phase B 结束后若 `truncatedFrontiers > 0`（丢弃前沿计数，新计数器）且开关开启且未达绝对帽，则 `maxCallDepth += 4` 重跑 Phase B（`visited` 重置；findings 跨轮叠加由既有 `dedup` 收敛）。开关 `depthEscalation`：CLI `--depth-escalation`、HTTP body 同名字段、Java `PhpStaticAnalysisEngine` 透传，**默认关**，`docker-compose.php-deep.yml` overlay 开。成本有界：状态去重签名 `callee|污点参数集`（`:258-262`）保证状态数不随轮次爆炸，最多两轮（8→12→14）。
3. **entryReach 三值状态**：finding 增加加性字段 `entryReachStatus ∈ {reachable, truncated, isolated}`——
   - capped BFS 有路径 → `reachable`（现状）；
   - capped 无路径但**无帽 BFS**（adjacency 内存图，visited 去重，复杂度 O(V+E)，与 MAX_ENTRY_REACH 输出帽无关）有路径 → `truncated`，并将该链照常输出（节点已可得），链上追加 `entryReachTruncated: true`；
   - 无帽 BFS 也无路径 → `isolated`（即现 NOT_REACHABLE 判据的同源信息，仅作为状态不再改写 verdict）。
   Java 侧 `UnifiedFinding` 已消费 `entryReachTruncated`（§3.6），`entryReachStatus` 为加性透传，schema 同步在 `php-facts-schema-v1.json` 声明为 optional 枚举。
4. **T-07 Neo4j 读侧诚实回显**：`PhpGraphQueryService` 响应 meta 增加 `hopsCap`（当前生效帽）与 `truncated`（请求 hops 被钳制时 true）；`Neo4jController` 各 PHP 端点透传。读侧帽**维持 8 不动**（§3.6 明示「防大图爆炸」，本方案不改）。前端 `CodeAuditPage` 入口链侧栏在 `truncated=true` 时展示「入口链可能超出 8 跳」。

**测试**：
- `MaxCallDepthAndDynamicFnTest`：升档开启时 `depth-chain/chain.php` hop9 检出为 PROVEN；关闭时维持现状（fixture 已锁定漏检语义，改为参数化两断言）。
- 新 fixture `eval-gaps/entry-status.php`：入口→sink 9 跳（无污点），断言 `entryReachStatus=truncated` 且链非空。
- 性能守门：复用 `eval/php-sast` 210 样例 strict 模式 + 新增状态数预算断言（单 callable 分析次数 ≤ N，防升档退化）。

**验收**：
- [ ] 显式 `--max-call-depth 12`（无候选）生效，回归：默认无请求仍 8
- [ ] 升档开启时 9 跳 PROVEN 检出；关闭时行为与现状逐字节一致
- [ ] PROVEN + 空 entryReach 只允许 `isolated` 语义，`truncated` 必带非空链
- [ ] 210 样例 strict PASS 且状态数预算不越界
- [ ] `php-engine-open-issues.md` §4「深度帽截断」行回填

### 5.2 T-02 闭包形参污点绑定（TODO-056）

**问题**：闭包内联近似（`TaintEngine.php:1374-1435`）中形参被显式 unset 污点（`:1404-1408`），调用点实参永远进不了闭包体；`$fn = function(){...}; $fn($tainted)` 落入「非字面量 → CANDIDATE code-execution」（`:1565-1583`）；`array_map($cb, $taintedArr)`、`$obj(...)`（`__invoke`）均盲。

**设计**（四件套，全部 Worker 内，无契约变更）：

1. **闭包注册表**：`evalExpr` 闭包分支为闭包分配确定性 ID：`closureId = <enclosingLogicalId>::closure@<startLine>`（文件内唯一）。闭包作为**右值**出现时记录 `state['closureOf'][$varKey] = closureId`（与 `stringLiterals` 同生命周期；`$f = fn..`、`$this->prop = fn..`（varKey 已支持属性槽）、数组元素 `$handlers['k'] = fn..`（槽位键已有）三种形态都登记）。
2. **调用点绑定**：`resolveCallees` FuncCall 动态名分支（`:2109-2116`）在字面量解析失败后查 `closureOf`：命中则返回合成 pseudo-callee `[closureId]`；`callables` 表按需注入合成 meta（params 取闭包头、body 指向闭包节点）。Phase B 机制原样复用：污点实参 → 形参映射、`param` trace 步、深度帽、状态去重全部自动生效（`:233-262`）。闭包体内对捕获变量/use-by-ref/箭头函数的既有语义不变（绑定只影响形参初值）。
3. **高阶函数表（HOF）**：`array_map/array_filter/array_walk/usort/uasort`（回调首参、数据次参）与 `array_reduce`（回调次参、数据首参）：回调实参是闭包字面量节点 → 直接以数据实参的槽位并集污点走一次绑定分析（内联调用，不进 Phase B，避免队列膨胀）；回调是 `'func'` 字符串 → `resolveFunctionTarget` 后按 Phase B 登记。回调不可解析 → 维持现状（不产出，因为 `$fn(...)` 的 CANDIDATE 分支只覆盖 FuncCall-with-Variable-name 形态，HOF 回调盲区维持并登记）。
4. **`__invoke`**：FuncCall 且 `name` 为非字符串表达式（`$node->name` 是 `Expr\Variable` 之外的复杂表达式，如 `$obj(...)`）→ `typeOfReceiver` 命中类且有 `__invoke` 方法 → 以 `resolveInstanceTargets($type, '__invoke')` 为 pseudo-callee 登记（复用 2 的合成 meta 通道）。

**降级语义**：注册表 miss（闭包经参数传入、动态拼接等）维持现状——形参干净 + `$fn(...)` CANDIDATE。fixture `closure/param-clean.php` 语义保留为「registry-miss 守卫」。

**测试**：
- 新 fixtures：`closure/param-bind.php`（`$fn($tainted)` → 闭包内 sink 报 PROVEN，trace 含 param 步）、`closure/array-map.php`、`closure/invoke-object.php`、`closure/prop-stored.php`（`$this->cb` 存闭包后调用）。
- 回归：既有 `closure/` 四 fixture 不动；`TaintEngineFactsTest` 跨文件链用例加闭包中继变体。
- 校准：`TaintConfidenceCalibrationTest` 样本集追加 2 例（绑定 PROVEN=1.0 / miss CANDIDATE=0.45）。

**验收**：
- [ ] 四个新 fixture 断言通过且 trace 步符合 `{kind:param, logicalId:调用方}` 契约
- [ ] dedup 下不出现同 sink 双报（`ruleCode|file|line` 去重回归）
- [ ] §4「`__invoke` 边角」行回填；M-Q2 精度叙事补「闭包形参绑定」

### 5.3 T-03 二阶动态第二刀（TODO-057，吸收 M-R3 残余）

**问题**：§3.6 残余表三行——`__invoke`（随 T-02 解决）、Reflection / `call_user_func_array` 缺 fixture、非字面量动态仍弱。

**设计**：

1. **数组目标合成**：`resolveCallableDispatch`（`:2119-2125` 入口）扩展：`call_user_func_array([$obj, 'm'], $args)` 与 `$pair = [$this,'m']; call_user_func_array($pair, ...)`——新增 `arrayLiterals` 追踪（两元素数组、元素之一为方法名字符串字面量），接收者经 `typeOfReceiver` 解析 `$obj` 类型后 `resolveInstanceTargets` 合成目标；`'Class::method'` 字符串字面量已有路径保持。
2. **Reflection 族**：`new ReflectionFunction('f')` / `new ReflectionMethod($obj|'C', 'm')` → 记录 `state['reflectionOf'][$varKey]`（字面量可解析时为目标 logicalId，否则 null）；`->invoke()/->invokeArgs()` 调用点：有目标 → 按常规调用边登记（数据实参从 invoke 的 args 起算）；无目标 → 沿用 M-R3 的 CANDIDATE 语义（`php-code-execution`）。Reflection 本身不新增规则码，避免 golden 规则集变更。
3. **`$$var` 可变变量**：维持 CANDIDATE（诚实上限），finding 增加加性字段 `dynamicDispatch: 'variable-variable'`（schema optional string），供 Java/前端噪声分诊过滤。
4. **Fixture 补齐**（M-R3 明示缺口）：`dynamic-fn/call-user-func-array-literal.php`（检出）、`dynamic-fn/reflection-invoke.php`（检出）、`dynamic-fn/reflection-dynamic.php`（CANDIDATE）、`dynamic-fn/variable-variable.php`（CANDIDATE + 元数据断言）。

**验收**：
- [ ] 四 fixture 断言通过；`MaxCallDepthAndDynamicFnTest` 扩容
- [ ] §3.6 残余表三行回填、M-R3 checklist「Reflection / `call_user_func_array` 缺测补齐」勾销
- [ ] `contracts`（capabilities 描述）同步：`dynamicDispatch` 字段说明

### 5.4 T-04 Source 遮蔽文件级化（TODO-058）

**问题**：`param-shadow.php:3-4` 注释锁定的「项目级遮蔽」——任一文件定义 `input()`，全项目 `input()` 不再是 Source（`TaintEngine.php:1456-1461`）。真实项目 helper 同名函数会整片误杀污点源。

**设计**：

1. **Facts 加性字段**：函数 symbol 增加 `namespace`（`AstFactExtractor` 抽取 `Stmt\Namespace_` 作用域；无命名空间记 `''`）。Java `PhpFactImportService` 只读已知键，加性字段安全。
2. **文件级解析**：`SymbolIndex` 新增 `resolveFunctionTargetFor(string $file, string $name)`，按 PHP 函数解析序：同命名空间用户定义 → 全局命名空间用户定义 → （皆无）内置/框架 Source。Source 判定点（`:1456-1461` 与 `:2074-2095` 的框架接收者判定不受影响，仅全局函数形态）改为：`resolveFunctionTargetFor(当前文件, 短名) !== null` → 用户函数，遮蔽；`null` → Source。
3. **行为变化显式登记**：`param-shadow.php` 翻转预期——本文件 `input('id')` 不产污点（同文件遮蔽）维持；新增 `param-shadow-cross.php`：A 文件定义 `input()`，B 文件 `input('id')` **仍为 Source**（检出）。fixture 注释改写为「遮蔽按文件级生效（T-04 起）」。

**验收**：
- [ ] 两 fixture 断言通过；`eval-gaps` 五缺口测试组更新注释与断言
- [ ] Laravel/ThinkPHP 框架 Source 判定回归（`thinkphp-param.php` 等）
- [ ] `php-facts-schema-v1.json` 声明 `symbols[].namespace` optional

### 5.5 T-05 档位敏感返回摘要（TODO-059）

**问题**：`returnsTaint[callee]` 名字级汇总在**所有**调用点无条件并入（`TaintEngine.php:1524-1527`）：`function id($x){return $x;}` 只要有任一调用方传污点，全项目 `id(...)` 返回值皆污点——干净调用方（`id(5)`）误报。

**设计**：

1. 摘要键从 `logicalId` 扩为 `logicalId|mask`（mask = 进入被调方时各污点形参的档位并集，5 bit）。fixpoint（`:176-201`）在 `analyzeCallable` 产出 `(callee, mask) → returnKinds` 表；被调方内部对形参的档位变换（ sanitizer 清档、透传）天然体现在不同 mask 的返回差异。
2. 调用点（`:1524-1527`）改为**条件并入**：以本调用点实参档位算 mask，取 `returnsTaint[callee|mask]`；mask 无命中时回退 `returnsTaint[callee|*]`（`*` = 任一 mask 汇总，保守档保留，防漏报）。状态数上界 = 每函数观测到的不同 mask 数（实践 1~3），fixpoint 迭代次数不变。
3. **能力位诚实**：这不是 k-CFA——不记忆调用串、不区分调用路径，仅是污点档位域上返回函数的参数化。`capabilities.contextSensitive` 保持 `false`，在 `contracts` 能力描述与 `php-sast-sota-neo4j-design.md` 注明「taint-mask summaries only」。

**测试**：新 fixture `return-propagation/mask-isolation.php`：`id()` 双调用方（污点/字面量），断言干净方 sink 不报、污点方报 PROVEN；校准集加 1 例。

**验收**：
- [ ] 误报 fixture 通过；既有 `return-propagation/` 三 fixture 回归（`internal_source_return/chained_return/arg_taint_return`）
- [ ] 210 样例 strict PASS（无漏报回退）
- [ ] 能力描述文档同步

### 5.6 T-06 超全局槽位记忆（登记，P3 不排期）

方法内 `state['superSlots']['$_get'][dimLiteral] = 净化后档位`：`intval($_GET['id'])` 之后同方法内再读 `$_GET['id']` 取净化档。读写路径复用 `readPathTaint` 的槽位机制（`:1760-1790`）。风险低、收益局部（长方法），与 T-05 同属 precision 批次，单独 1 人日可随时插入。

---

## 6. 明确否决的备选方案

| 备选 | 否决理由 |
|---|---|
| 污点链落图（`:TAINT_FLOW` 边或 finding 节点入 Neo4j） | 直接违反分层铁律（§7「CALLS 边承载值流禁止」）；污点证据已由 finding 的 `trace`/`entryReach`/`chains` 持有，落图破坏单一事实源且随重扫全量失效。需要时应走 ADR 修改铁律本身，而非本方案夹带 |
| 默认深度直接抬到 12/14 | 无截断前沿计数与状态预算的裸抬升有性能回退风险；改为条件升档（T-01）以证据驱动 |
| k-CFA / 调用串敏感 | 产品非目标（`capabilities.contextSensitive=false`）；T-05 的档位参数化覆盖主要 FP 源 |
| PHP 接入 `SastRuleNeo4jEngine` 统一污点管道 | 非目标；双引擎已由 confidence-scale-v1 契约对齐口径，且 Worker 引擎具备框架/超全局语义是 V2 引擎不具备的 |
| `$$var` 强行解析（污点引导扇出） | 候选扇出无上界会引入噪声爆炸；CANDIDATE + `dynamicDispatch` 元数据（T-03）是诚实上限 |

---

## 7. 落地顺序与台账

```text
T-01（深度闭环+读侧回显）──┐
T-02（闭包绑定）──────────┼──> T-03（二阶动态，复用 T-02 合成通道）
T-04（Source 文件级）──────┘
T-05（返回摘要）/ T-06（超全局槽位）：独立 precision 批次，随排期插入
```

| 批次 | 内容 | 前置 |
|---|---|---|
| 批次一（P0） | T-01 + T-02 | 无（升档默认关，不依赖 M-R1） |
| 批次二（P1） | T-03 + T-04 | T-02 合并 |
| 批次三（P2） | T-05（+T-06 可选） | 无 |
| 决策点 | 升档默认值是否全开 | M-R1 live Neo4j SLA 跑绿（与 `http-enabled` 全局默认同一决策链） |

台账建议：根 `TODO.md` 新增 `TODO-055~059`（TODO-054 已被跨引擎可信度方案占用；标题含 T-01~05 编号，风格对齐 J/E/M-R 系列）；`php-engine-open-issues.md` §3.6/§4 对应行在各项验收时回填。分支命名遵循 CONTRIBUTING：`feat/php-taint-depth-closure`（批次一）、`feat/php-dynamic-dispatch-precision`（批次二）、`feat/php-return-taint-mask`（批次三）。

---

## 8. 风险与回滚

| 风险 | 缓解 | 回滚 |
|---|---|---|
| 升档引入性能回退 | 默认关 + 状态数预算断言 + php-deep overlay 先行 | 开关回 false 即回到现状路径（关时行为与现状逐字节一致是验收项） |
| 闭包绑定产生重复/噪声 finding | `ruleCode|file|line` 去重已取最高档；HOF 内联不进队列 | 合成 meta 通道独立函数，单点禁用 |
| Source 文件级化引发框架判定回归 | 框架 Source 判定点（接收者形态）不动，仅全局函数形态改判；ThinkPHP/Laravel fixture 全量回归 | `resolveFunctionTargetFor` 回退项目级旧逻辑一行开关 |
| 返回摘要 mask 漏报 | `*` 汇总兜底档保守并入；210 样例 strict 门禁 | 键带回 `logicalId` 单键即回退 |
| 契约漂移 | 全部 finding/facts 新字段均为 optional 加性，`PhpFactImportService` 容错读取验证 | 删字段无消费者破坏 |

---

## 9. 总验收闸门（批次合并条件）

1. `php-analysis-worker` 全测试组绿（含翻转/新增 fixture）；
2. `backend-scan-orch` `WorkerContractConformanceTest` + PHP 图/落库测试绿；
3. `eval/php-sast` 210 样例 `--strict PASS`，且新增 fixture 计入样本集；
4. `php-engine-open-issues.md`、`php-facts-schema-v1.json`、`contracts` 能力描述三处同步回填；
5. 根 `TODO.md` 台账按仓库格式登记提交号。

---

## 10. 变更记录

| 日期 | 变更 |
|---|---|
| 2026-09-21 | 初版：T-01~T-07 七项设计、否决项、三批次落地顺序与验收闸门 |
| 2026-09-21 | 实施：批次一二三一次落地（worker/Java/前端），台账编号 054→055~059 顺延（054 被跨引擎可信度方案占用）；实施差异见 §11 |

---

## 11. 实施记录（2026-09-21，as-built）

### 11.1 与设计的差异

| 项 | 差异 | 理由 |
|---|---|---|
| T-05 实现形态 | 设计为「mask 键摘要 + '*' 回退」；落地为**参数档位返回摘要**：每形参单独全档污染分析得幸存档（惰性 memo + 递归环保守回退），调用点以 `实参档 ∩ 幸存档` 替代实参透传 | 实施前复核发现 §2 P6 归因不成立——`returnsTaint` 名字级汇总只含 Source 派生污点（上下文无关，无 FP）；真实缺口是**净化包装**（`return intval($x)`）因实参透传而误报。参数档位交集对透传保真、净化判净，无需 mask 字符串机制，成本更低 |
| T-04 粒度 | 「文件级」落地为**调用文件命名空间级**（PHP 函数解析序：同 ns → 全局）；全局命名空间用户定义仍遮蔽全项目全局调用 | 严格 PHP 语义（全局函数定义一次全局可见）；fixture `param-shadow.php` 改 App 命名空间、新增 `param-shadow-cross.php`（Web 命名空间不遮蔽） |
| T-02 增补 | `$this->cb($x)` 在语法上与方法调用同形（MethodCall，非 FuncCall）——MethodCall 解析未命中类方法时回退引擎级类属性闭包表 + state 槽位键 | 实施中实测发现（设计只覆盖 FuncCall 动态名形态）；`$handlers['run']($x)` ArrayDimFetch 形态一并支持 |
| T-02 登记 | 数组字面量内嵌闭包（`$arr = ['k' => fn...]` 整组赋值）不注册槽位绑定（Array_ 分支提前 return） | 边缘形态，登记为残余 |
| T-07 前端落点 | 钳制提示落在 `RelationGraphQuery.tsx`（PHP 图查询工作区，entry-chains/paths/neighborhood 消费方），非 CodeAuditPage | CodeAuditPage 入口链侧栏消费的是 Worker `entryReach`（自带 truncated 语义），Neo4j 查询页才是 hops 钳制消费方 |
| T-01 性能守门 | 设计为「状态数预算断言」；落地为**构造性有界**：升档最多两轮（8→12→14，`nextCap <= maxCallDepth` 即断）、T-05 摘要惰性 memo（每 callable 每形参至多一次，递归环回退） | 测试进程无法读取引擎内部计数器（CLI 子进程隔离）；eval 210 耗时与基线持平（worker 套件 1.46s→1.44s）即实证无退化 |
| 契约面 | 除 `php-facts-schema-v1.json` 外，`contracts/worker-v2/schema/analysis-request.schema.json` 加性声明 `depthEscalation`（optional）、`contracts/feature-flags.md` 登记 `analysis.php.worker.depth-escalation` | 设计 §5.3/§5.5 提及 contracts 同步，具体落点实施时明确 |
| 顺手修复 | `PhpStaticAnalysisEngineTest` 7 个存量红（mock 桩停留 5 参 `analyze`，引擎已调 6 参 ADR-3 形态）升级为 6 参 | HEAD 基线即红（worktree 对比确认非本方案引入）；阻塞验收闸门 2 |

### 11.2 落地清单

- **worker（php-analysis-worker）**：`TaintEngine`（深度解钳/条件升档/entryReachStatus、closureOf 注册表+pseudo-callee+HOF+__invoke+属性闭包、Reflection/callable 数组对/dynamicDispatch、参数档位返回摘要）、`TaintRules`（HOF_CALLBACKS）、`SymbolIndex`（fileNamespace + resolveFunctionTargetFor）、`SymbolIndexer`、`AnalysisPipeline`/`CliApplication`（--depth-escalation）/`ServerRouter`+`bin/php-run`（HTTP body）
- **Java（backend-scan-orch / backend）**：`AnalysisRequest.depthEscalation`（Jackson 自动入 HTTP body）、`PhpStaticAnalysisEngine`（部署开关 `analysis.php.worker.depth-escalation`，默认关）、`PhpAnalysisWorkerClient`（CLI --depth-escalation）、`Neo4jController` 三端点 meta 增 hopsCap/truncated
- **部署**：`docker-compose.php-deep.yml` backend 段 `ANALYSIS_PHP_WORKER_DEPTH_ESCALATION`（默认 true，php-deep 先行）
- **前端**：`RelationGraphQuery.tsx` 钳制提示
- **fixtures**：`vanilla/entry-status/`、`closure/{param-bind,array-map,invoke-object,prop-stored}.php`、`dynamic-fn/{call-user-func-array-literal,reflection-invoke,reflection-dynamic,variable-variable}.php`、`return-propagation/mask-isolation.php`、`eval-gaps/param-shadow-cross.php`（param-shadow.php 改命名空间形态）

### 11.3 验证证据

| 项 | 结果 |
|---|---|
| **落地提交** | feat `480ff01`（2026-09-21，35 文件 +1633/−204；台账回填见同日 docs 提交） |

| 闸门 | 结果 |
|---|---|
| worker 测试组 | 162 tests / 833 assertions 全绿（基线 146/747，新增 16 测试） |
| scan-orch PHP+契约 | 76 tests 全绿（含修复后 PhpStaticAnalysisEngineTest 10/10、WorkerContractConformanceTest 6/6） |
| backend Neo4j/PHP 图 | 88 tests 全绿（含 PhpGraphQueryServiceTest 16/16，1 skip 存量） |
| eval 210 样例 | `--strict` **PASS**：P0 召回 100%、HIGH 误报 0%、解析成功率 100% |
| 前端 | `tsc --noEmit` 通过 |
| 契约 | `php-facts-schema-v1.json` 声明 `entryReachStatus`/`dynamicDispatch`（v1.2 加性）与 `symbols[].namespace` 消费注记；JSON 校验通过 |
