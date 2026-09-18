# PHP SAST 扫描引擎二期开发执行计划

## 1. 文档信息

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP SAST 二期开发执行计划 |
| 上位文档 | `docs/php-commercial-grade-sast-execution-guide.md`（一期 §19 已于 2026-09-12 达成） |
| 代码基线 | 一期收口后：worker 75 用例 376 断言、13/13 规则、LARAVEL/THINKPHP 实机验证通过、`analysis.php.worker.enabled` 默认启用 |
| 编写日期 | 2026-09-12 |
| 修订日期 | 2026-09-13（§2 锚点回写；里程碑状态对齐 TODO） |
| 台账 | TODO-025 ～ TODO-029（均已 `[x]` 或并入 030/032/034） |
| 二期总目标 | 从「已建模形态全覆盖」（合成基准 P0 召回 100%）走向「真实项目高召回 + 工程化运营」：多态/动态语义、框架全集、增量与分片、规则外置 |

## 2. 现状锚点（2026-09-13 回写：二期引擎能力已交付）

> 本节原为立项时快照。下表为回写后实面；历史缺口描述勿再作排期依据。

| 能力 | 现状 | 锚点 | 剩余缺口 |
|---|---|---|---|
| 调用解析 | 接口/implements 闭包、多态 `alternateCallees`、`$obj->$m`/`call_user_func`/`__call`、构造注入三形态、`$$name`→CANDIDATE | `SymbolIndex` / `SymbolIndexer` / M-P1 ✅ | `$fn` 闭包赋值文档化跳过；扇出>20 截断（未做 `targets:n` 聚合边） |
| 路由 facts | Laravel + Symfony `#[Route]` + CI4 `$routes`；五框架入口可达 | `AstFactExtractor` / M-P2 ✅ | Symfony annotation、Yii URL 规则、CI3 路由配置（控制器入口兜底） |
| 框架语义 | LARAVEL/THINKPHP/SYMFONY/YII/CODEIGNITER + Blade/Twig 原样输出 + Doctrine/Yii createCommand 等 | `TaintRules` / M-P2 ✅ | ExpressionBuilder/ActiveQuery raw、ThinkPHP whereExp 等边角 |
| 增量 / 分片 | changedFiles 受影响闭包；facts v2 分片 + ExtractCache；增量按受影响文件替换 PHP 子图 | M-P3①② ✅ / TODO-030 分片 ✅ / M-G4 ✅ | 并发/常驻引擎→全局<30%（M-Q4）；真实 Neo4j 等价性与性能基线待补 |
| 规则形态 | 13 条种子 + **RulePack 外置** + 黄金样例 13/13 + 导出 API | TODO-030 / M-P4 ✅ | 规则**市场 UI**（M-Q3） |
| 闭包/魔述 | 闭包内联 + byref 回写；静态属性槽；`__call`/`__get`/`__set` | TODO-024/032 ✅ | `__invoke` 边角与二阶动态滚动 |
| 性能 | 10 万行约 8s；污点段增量 26.7%；分片可消费 | 基线脚本 | 全局增量 <30% 依赖常驻引擎（M-Q4） |

## 3. 里程碑总览

```text
M-P1 多态/接口与动态调用解析        （TODO-025）✅
M-P2 框架语义全集（Symfony/Yii/CI） （TODO-026）✅
M-P3 增量扫描与 facts v2 分片       （TODO-027①② ✅；③分片并入 TODO-030 ✅；④并发→M-Q4）
M-P4 规则外置与规则测试集           （TODO-028 → 并入 TODO-030）✅
M-P5 精度深化与误报治理             （TODO-029 → 并入 TODO-032）✅
```

依赖关系（历史）：M-P1 → M-P2；M-P3/M-P4 可并行；M-P5 滚动。**引擎侧二期已收口**；后续见三期与 M-G 系列。

## 4. M-P1：多态/接口与动态调用解析（TODO-025）

### 4.1 范围

1. **interface/implements 实现映射**：`SymbolIndex` 增加 `interfaces` 索引（类 → 直接接口集 + 传递闭包）与方法实现倒排（接口方法 → 具体实现列表，含 trait 方法并入使用类）。
2. **多态调用边（多目标）**：实例调用 receiver 静态类型为接口/抽象类时，CALLS 边指向**全部具体实现**（并集语义），`confidence=MEDIUM`、Neo4j 边属性标注 `polymorphic=true`；分层铁律不变（值流仍由 worker 证明，图只做候选收窄）。
3. **动态调用启发式**：
   - `$obj->$m(...)` / `$class::$m(...)`：`$m` 为字面量赋值（`$m = 'handle'`）时解析为精确目标；否则按 receiver 静态类型的**全公开方法**产出候选边（confidence=LOW，标注 `dynamic=true`）；
   - `call_user_func([$obj, 'm'])` / `call_user_func('Class::m')` 数组/字符串形态解析；
   - 可变函数 `$fn(...)`：沿赋值点解析闭包/函数名，命中则边指向该闭包 pseudo-callable（`php:file#closure@line`）；
   - `$$name` 可变变量（§6.5.1）：标记 dynamic，污点命中时降级 **CANDIDATE（不入 PROVEN/HIGH）**。
4. **魔术方法**：`__call`（未知方法调用兜底目标）、`__invoke`（对象当函数调用）入调用图；`__get/__set` 仅建属性槽污点，不建边。

### 4.2 设计要点

- 多目标边**不改变 worker 污点证明路径**：`resolveCallee` 返回列表，Phase B 参数传播按"任一目标方法形参污染"保守传播（may 语义，与 condDepth may-合并同风格）。
- Neo4j `CALLS` 边增加 `targets: n` 计数属性防图膨胀（多态扇出 >20 时收敛为单条聚合边）。
- `php-facts-schema` v1.2：calls 行新增可选 `alternateCallees`（多目标明细），向后兼容（v1 消费方忽略未知字段）。

### 4.3 验收

- fixtures：接口多实现（2 实现）/trait 方法经接口调用/`call_user_func` 数组形态/`$obj->$m` 字面量与未知两形态/`__invoke`——确定性目标召回 ≥90%，多目标 may-边不漏；
- 真实 Laravel 项目：`app/Contracts/*` 接口服务调用边数对比一期（基线记录于 TODO-025）；
- 门禁：多态 fixtures 进 `php-sast-gate.sh`；`$$name` CANDIDATE 降级进校准集。

## 5. M-P2：框架语义全集（TODO-026）

### 5.1 范围

1. **Symfony**：路由入口（`#[Route]` PHP attribute 优先，annotation 注释兼容）进 routes facts → 入口可达性；Doctrine ORM Sink（`createQuery` 拼接、`createNativeQuery`、`ExpressionBuilder` raw 片段）；Twig 模板 `{{ x|raw }}` Sink（模板文件按 §6.6 Blade 同口径扫描）。
2. **Yii**：`Yii::$app->request->get()/post()`（静态属性链 Source）、`Yii::$app->db->createCommand($sql)` Sink、`ActiveQuery::where(raw表达式)`、URL 规则配置解析入口。
3. **CodeIgniter**：`$this->input->post/get()`（CI3）/`$this->request->getPost()`（CI4）Source、`$this->db->query()` Sink、`Routes.php` 入口。
4. **Laravel/ThinkPHP 深化**：Facade 完整别名表（`Schema::raw`、`Validator` 等二级方法映射）；Blade 模板 `{!! !!}` 文件级扫描；ThinkPHP `whereExp/whereColumn` 补充。
5. **ProjectDetector**：symfony/yii/ci 信号规则补全（`bin/console`+`symfony.lock`、`yii.php`、`system/`）。

### 5.2 验收

- 每框架最小 demo 项目（composer create-project 官方骨架 + 注入漏洞矩阵）召回 ≥85%、HIGH 误报 ≤20%（§8.3 二期口径）；
- bag/facade/ORM fixtures 进门禁；路由提取对 NOT_REACHABLE 的影响用对照 fixture 锁定（同方法有/无路由入口两形态）。

## 6. M-P3：增量扫描与 facts v2 分片（TODO-027）

### 6.1 范围

1. **worker 增量消费**：`AnalysisRequest.changedFiles` 非空时按清单过滤解析范围；符号索引仍全量构建（类型解析需要全局信息），污点分析限定"变更文件 + 反向依赖闭包（变更方法的调用方链）"。
2. **findings 增量合并语义**：未变更文件的既有 findings 由 Java 侧 findingMerge 复用（复扫基线已有），worker 只产出受影响文件的新 findings——与平台 `regressed/linked` 合并口径对齐，文档化。
3. **php-facts v2 分片**（§13 铺垫）：输出契约支持 `facts[]` 数组分片（按文件组，每片 ≤N 文件），HTTP worker 增量回传；schema 版本协商走 capabilities。
4. **并发解析**：分片后按 CPU 并发（`pcntl` 不可用时走多进程池或保持串行档位），性能基线脚本补并发档。

### 6.2 验收

- 单文件变更复扫：引擎耗时 < 全量 30%，结果与全量一致（findings 集合等价，除被抑制项）；
- 10 万行项目分片输出可消费；性能基线更新入 `php-sast-perf-baseline.sh`。

## 7. M-P4：规则外置与规则测试集（TODO-028）

### 7.1 范围

1. **规则外置层**（分层铁律不破）：核心语言语义（Source/Sanitizer 档位/内置检测器）保留 worker 内置；**Sink 表外置**——worker 启动时接受可选规则包（JSON，字段对齐 `sast_rules` schema v2 `php_deep_sink_patterns` 语义：`{ruleCode, type, severity, targets[], argFilter?}`），额外目标与内置表合并（内置优先，防降级攻击）。
2. **下发链路**：平台侧"规则管理页 PHP tab"新增"导出规则包"（13 条种子 + 自定义 sink 行导出 JSON）；扫描请求 `analyzerOptions.phpRulePack` 携带（大小上限 64KB，超限拒绝——§14.6 ReDoS 同理做正则编译校验）。
3. **规则测试集**（规则市场基础）：每规则一个"黄金样例"目录（正/负例），`eval-runner` 增加 `--rule php-xxx` 单规则回归模式；规则包导入时强制跑对应黄金样例（失败拒绝导入）。

### 7.2 验收

- 新增自定义 sink（如企业内部框架 `MyDb::rawQuery`）零代码改动生效，全程 ≤5 分钟；
- 规则包黄金样例覆盖率 100%（13/13），导入校验拒绝用例锁定；门禁 `--full` 纳入规则包链路测试。

## 8. M-P5：精度深化与误报治理（TODO-029，滚动）

| 项 | 内容 | 依赖 |
|---|---|---|
| 路径敏感净化 | 分支条件内 sanitizer 对后续路径的定向清污（当前仅 may-合并） | — |
| 引用捕获回写 | 闭包 `use (&$x)` 内赋值回写外层污点状态 | — |
| 静态属性 | `self::$cache` / `ClassName::$x` 跨方法污点槽（§6.5.1） | — |
| NOT_REACHABLE 误报治理 | 入口集扩展：artisan 命令/队列 job/事件监听器/测试入口可选开关 | M-P2 路由 |
| u()` 噪声基线 | 真实项目 verdict 分布观测 → 校准集阈值年度复核 | 实机数据积累 |
| 增量 NOT_REACHABLE | 变更方法重算可达性时的入口缓存 | M-P1 |

## 9. 风险与应对

| 风险 | 应对 |
|---|---|
| 多目标边图膨胀（接口扇出大） | 边聚合（targets 计数）+ 扇出阈值收敛；Neo4j 写入批量与回滚已有 |
| 动态调用启发式误报 | may-边仅影响候选收窄与 NOT_REACHABLE，不直接产 finding；`$$name` 硬性 CANDIDATE 封顶 |
| 规则包下发被绕过/注入 | 内置表优先合并、正则编译校验、64KB 上限、导入强制黄金样例 |
| 增量与全量结果漂移 | "增量结果 ≡ 全量（除抑制项）"作为 CI 等价性测试长期锁定 |
| 框架版本碎片（CI3/CI4、Symfony 5/6/7） | 每框架锁定 1-2 主版本 demo，形态表按版本分档声明覆盖边界 |

## 10. 排期建议与启动条件

- 顺序：M-P1（调用图基石）→ M-P2（召回）→ M-P3 ∥ M-P4（可并行，不同人/会话）→ M-P5 滚动。
- 启动条件：一期成果合入主干（当前在 `feature/microservice-m0`，待合并）；真实项目持续供给（至少各框架一个可扫项目，用于 M-P2 验收与 M-P5 观测）。
- 每里程碑完成即回填台账（TODO-025～029），CI 门禁同步扩容，文档沿 §4-§8 章节落章。
