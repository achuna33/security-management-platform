# PHP SAST：SOTA 技术 × Neo4j 结合方案

| 项目 | 内容 |
|---|---|
| 文档名称 | PHP SAST SOTA + Neo4j 结合方案 |
| 适用系统 | AICodeaudit（PHP_SAST 引擎、php-analysis-worker、Neo4j CALLS、AI 缺陷审计） |
| 设计版本 | V1 |
| 编写日期 | 2026-09-11 |
| 状态 | 上位设计（分层铁律仍有效）；§2 为历史快照已加实面列（2026-09-13） |
| 关联文档 | `docs/php-commercial-grade-sast-execution-guide.md`（商业能力清单与里程碑）<br>`docs/php-facts-schema-v1.json`（现有 facts 契约）<br>`docs/go-deep-taint-tracking-v2-design.md`（污点五档 verdict 对标）<br>`docs/language-analysis-inspect-spi-design.md`（多语言 by-file SPI） |

---

## 1. 目标与原则

### 1.1 目标

在**不推翻**现有 `:Method` / `[:CALLS]` 多语言图模型的前提下，把 2022–2025 年 PHP 静态污点研究的核心能力工程化，形成：

1. **可解释**：调用链可在 Neo4j / 前端 by-file 查看；
2. **可证明**：Worker 内完成 Source→Sink 值流证明，产出与 Java/Go 同构的 `hit` / verdict / chains；
3. **可对标**：精度路线对齐 ZIPPER / TChecker / Artemis，而不是正则命中；
4. **可演进**：图层只存「关系索引」，分析精度迭代不强迫改 Neo4j 边类型。

### 1.2 分层铁律（必须遵守）

```text
Neo4j  = 方法级调用图索引 + 多跳候选收窄 + UI / AI 取码锚点
Worker = 对象/类型精化 + 值集 + 稀疏污点 + 路径剪枝 +（可选）LLM Source/Sink
AI     = 对 hit/CANDIDATE 做复核与利用合理性判断，不得替代污点证明
```

| 禁止 | 原因 |
|---|---|
| 把完整 DFG / 赋值边全部写入 Neo4j | Java 已验证 CALLS≠值流；图膨胀、难增量、难与 worker IR 同步 |
| 仅用 `CALLS*` 判定漏洞 | 无值流 → 高误报，对不上商业引擎与 ZIPPER |
| 仅用 LLM 扫 PHP | 不可证明、不可回归、与平台 SAST 纪律冲突 |
| 一期做完整堆 / 运行时模拟 | 成本过高；用值集 + 对象敏感近似（ZIPPER 路线） |

### 1.3 对标的 SOTA 能力映射

| SOTA 来源 | 关键技术 | 落点 |
|---|---|---|
| **TChecker** (CCS’22) | 对象建模 + 迭代类型精化 → 精确 call target | Worker 调用图构建；结果写入 Neo4j `CALLS` |
| **ZIPPER** (USENIX Sec’25) | 上下文/流敏感值集；对象+数组下标敏感；稀疏 DDG 按需污点 | Worker 污点引擎核心 |
| **Artemis** (OOPSLA’25) | 隐式调用（magic/可变方法）；LLM 挖第三方 Source/Sink；路径条件剪枝 | Worker 调用图增强 + 规则扩展 + 剪枝；LLM 可选插件 |
| **Yama** (2024) | Opcode 语义补洞 | 二期可选 IR；一期 AST 不够时局部兜底 |
| **Entropy Benchmark** (2025) | 分维度评测熵 | 自建 PHP 评测集与 CI 门禁 |

---

## 2. 现状差距（相对本方案）

> **历史锚点（立项时 2026-09-11 快照）——勿作现状依据。** 引擎写侧与 by-file 已交付；真缺口见执行方案 §1.2 与 `php-sast-neo4j-graph-iteration-plan.md`（M-G2～G5）。

| 能力 | 立项时现状（快照） | 本方案要求 | 2026-09-13 实面 |
|---|---|---|---|
| PHP → Neo4j | 未写图；`callGraph=false` | `PhpCallGraphPersistenceService` | ✅ Method/CALLS + 语义层 Php* |
| facts worker | php-facts-v1（symbols/routes/calls） | facts + taint 结果契约 | ✅ findings 在 facts；值流在 Worker |
| 污点 | 文件内正则 | Worker 跨方法值流 + 五档 verdict | ✅ Worker 主链路；正则仅降级 |
| by-file UI | 仅 go/java | `language=php` / `.php` | ✅ callGraph tab；AST/跳转仍关 |
| SAST 规则多跳 | PHP 不进入面向 Java/Go 的 `SastRuleNeo4jEngine` | 图候选 + Worker 验证（已落地） | `PhpGraphCandidateService` + `candidateSinkMethods` + `entryReach`（M-G3 ✅） |

---

## 3. 总体架构

```mermaid
flowchart TB
  subgraph ScanOrch["backend-scan-orch"]
    Eng["PhpStaticAnalysisEngine"]
    Persist["PhpCallGraphPersistenceService"]
    Gate["PhpFindingPersistence / UnifiedFinding 闸门"]
  end

  subgraph Worker["php-analysis-worker"]
    Parse["AST Parse nikic/php-parser"]
    Sym["符号表 + Composer PSR-4"]
    CG["调用图构建\nTChecker 对象/类型精化\nArtemis 隐式边"]
    VS["值集分析 ZIPPER"]
    SDG["稀疏数据依赖图"]
    Taint["按需污点 + 路径剪枝"]
    OptLLM["可选: LLM Source/Sink 目录"]
  end

  subgraph Neo4j["Neo4j"]
    M[":Method"]
    C["[:CALLS]"]
  end

  subgraph Downstream["既有平台"]
    UI["调用关系图 by-file"]
    Vuln["漏洞落库 + call_graph evidence"]
    AI["HitDefect AI 审计"]
  end

  Eng -->|invoke| Worker
  Worker -->|callGraph nodes/edges| Persist
  Persist --> M
  Persist --> C
  Worker -->|findings + chains| Gate
  Gate --> Vuln
  M --> UI
  C --> UI
  Vuln --> AI
  OptLLM -.-> Taint
  CG --> SDG
  VS --> Taint
  SDG --> Taint
```

### 3.1 端到端扫描流水线

```text
1. 识别 PHP 项目（PhpProjectDetector）+ 框架 profile
2. 解压产物 → 调用 php-analysis-worker
3. Worker:
   a. 解析 AST → 符号 / 路由
   b. 类型精化迭代（TChecker）→ 显式 + 隐式 CALLS
   c. 值集摘要（ZIPPER）→ 稀疏 DDG
   d. Sink 目录驱动按需污点查询
   e. 路径条件剪枝（Artemis 简化版）
   f. 输出: callGraph.json + findings.json（UnifiedFinding 同构）
4. Orch:
   a. PhpCallGraphPersistenceService → Neo4j（graphBuildId=php-sast:<runId>）
   b. Finding 闸门：verdict/confidence 与 Go v2 对齐后落库
5. 前端 / AI：读 CALLS 邻域 + finding.chains
```

**候选收窄（可选增强）**：对超大项目，Orch 可先用 Neo4j `CALLS*` 从入口 Method 收窄到距 Sink≤N 跳的方法集合，再喂回 Worker 做按需污点（ZIPPER on-demand 思想）。一期可全量 Worker 分析，二期再开「图引导切片」。

---

## 4. Neo4j 结合设计

### 4.1 复用模型（一期零新 Label）

与 Go 完全同构：

| 元素 | 约定 |
|---|---|
| 节点 | `:Method` |
| 边 | `[:CALLS]` |
| 存储 id | `MethodNeo4jIds.storageId(projectId, logicalId)` |
| 增量 | `graphBuildId` / pending / cleanup / rollback（复用 `MethodCallGraphService`） |

### 4.2 `logicalId` 规范

```text
方法:  php:{FQCN}::{method}
函数:  php:{Namespace}\{function}  或  php:\{function}
文件级伪节点（可选）: php:file:{relative/path}.php::__toplevel
```

示例：

```text
php:App\Http\Controllers\UserController::store
php:Illuminate\Support\Facades\DB::select
```

Facade / 助手函数通过**框架模型**解析到真实 callee 的 logicalId；解析失败则建低置信 `CALLS` 边到 Facade 符号本身，并在边属性标记 `syntheticReason=FRAMEWORK_FACADE`。

### 4.3 节点属性

| 属性 | 必填 | 说明 |
|---|---|---|
| `id` / `logicalId` / `name` / `signature` / `projectId` | 是 | 与现网一致 |
| `language` | 是 | 固定 `"php"`（小写，对齐 go/java） |
| `className` | 是 | FQCN 或空（函数） |
| `file` / `startLine` / `endLine` | 是 | by-file 查询依赖 |
| `framework` | 建议 | `LARAVEL` / `THINKPHP` / `NONE` …（若 MERGE 模板暂不支持，可先放 signature 旁或后续扩列） |

### 4.4 `CALLS` 边属性（对齐 Go，扩展 PHP 语义）

| 属性 | 来源 | 说明 |
|---|---|---|
| `sources` | 固定 | `["PHP_WORKER"]` |
| `line` | facts | 调用点行号 |
| `callExpr` | facts | 源码片段 / 表达式摘要 |
| `dispatchType` | kind 映射 | `FUNCTION` / `STATIC` / `INSTANCE` / `FACADE` / `MAGIC` / `DYNAMIC` / `INCLUDE` |
| `confidence` | 精化结果 | 数值或 `HIGH/MEDIUM/LOW`（与 Go 落库兼容时用数值 0–1） |
| `argMapping` | 可选 | 实参→形参污点位提示（字符串或 JSON） |
| `syntheticReason` | 可选 | `MAGIC_CALL` / `VARIABLE_METHOD` / `FRAMEWORK_ROUTE` / `TRAIT_USE` |

**隐式边（Artemis）一期最小集**：

1. `__call` / `__callStatic`：未解析到具体方法时连到 magic；
2. 路由 action → Controller 方法：`FRAMEWORK_ROUTE` 合成边；
3. `$this->method` 经 trait use 合并后的精确边。

### 4.5 查询契约

**候选链（规则引擎可选）**：

```cypher
MATCH (entry:Method)-[:CALLS*0..8]->(sink:Method)
WHERE entry.projectId = $projectId
  AND entry.language = 'php'
  AND sink.logicalId =~ $sinkPattern
RETURN entry, sink
LIMIT 500
```

**by-file（必须新增，对标 Go）**：

```cypher
MATCH (m:Method)-[r:CALLS]-(other:Method)
WHERE m.projectId = $projectId
  AND m.language = 'php'
  AND m.file = $file
RETURN m, r, other
```

改造点：`Neo4jController.resolveCallGraphLanguage` 增加 `.php` → `php`；前端 `isPhpSourceFile` 或走 inspect SPI `supportedTabs`。

### 4.6 明确不进 Neo4j 的内容

- 变量赋值、返回值、字段读写、数组下标（DFG）
- Sanitizer / 路径条件 AST
- 完整污点格子（lattice）
- LLM 原始对话

上述全部留在 Worker evidence / finding JSON。

---

## 5. Worker 分析引擎（SOTA 落地）

### 5.1 模块拆分

```text
php-analysis-worker/
  Ast/                 # 已有 AstFactExtractor → 扩展
  Symbol/              # Composer + 继承/trait 合并
  CallGraph/
    TypeRefiner.php    # TChecker 风格迭代类型精化
    ImplicitEdges.php  # magic / 可变方法 / 路由
  ValueSet/            # ZIPPER 风格值集摘要（过程内 + 函数摘要）
  Ddg/                 # 稀疏数据依赖（def-use）
  Taint/
    Catalog.php        # Source/Sink/Sanitizer 目录（YAML 可外置）
    OnDemandQuery.php  # 从 sink 危险参数位反查
    PathPruner.php     # 矛盾条件 / 恒假 / 安全字符串
    VerdictPolicy.php  # 对齐 Go v2 五档
  Framework/           # Laravel / ThinkPHP 一期
  Optional/
    LlmCatalog.php     # Artemis 风格第三方 API 挖掘（默认关）
```

### 5.2 调用图：TChecker + Artemis 隐式边

**迭代精化循环**（上限 K=3～5）：

1. 根据赋值 / `new` / 参数类型 / 返回类型注释，推断 `$obj` 的可能类型集合；
2. 解析 `$obj->foo()` 的 callee 集合；多目标时扇出多条 `CALLS`，`confidence` 按 |targets| 衰减；
3. 无法解析 → `DYNAMIC` + 可选连 `__call`；
4. 稳定或达上限结束，导出 nodes/edges（Go worker 同形 JSON）。

**路由边**：`routes/*.php` / ThinkPHP route → Controller::action，保证入口 Method 进图，便于从 Web 入口做候选收窄。

### 5.3 值集与稀疏污点：ZIPPER

一期实现「工程化子集」，不追求论文完整实现：

| 能力 | 一期 | 二期 |
|---|---|---|
| 流敏感过程内 def-use | ✅ | |
| 函数摘要（param/return/arg-taint） | ✅ | |
| 上下文敏感（调用栈有界 k=1～2） | ✅ 有界 | 加深 |
| 数组下标敏感（常量键） | ✅ | 符号化键 |
| 对象字段敏感（一层） | ✅ | 加深堆 |
| 输入校验模式识别（`is_numeric`/`in_array`/正则） | ✅ 常用 | 扩展 |
| 稀疏 DDG + 从 sink 按需反向/正向查询 | ✅ | |
| Opcode IR（Yama） | ❌ | 可选 |

**Sanitizer 必须上下文绑定**（与商业指南一致）：`htmlspecialchars` 只清 XSS；`intval` 只清数值 SQL/命令子集等。

### 5.4 路径剪枝：Artemis 简化版

在报告 `PROVEN` 前检查：

1. 路径上是否存在互斥条件（简单常量折叠 / 相同变量相反比较）；
2. Sink 字符串是否已是「安全常量拼接」（无污点片段）——防 over-taint；
3. SSRF：host 是否被白名单常量约束。

不做完整 SMT（OSTRICH）一期；二期可接轻量约束。

### 5.5 LLM 插件（默认关闭）

对齐 Artemis，但纪律更严：

- 仅用于**扩展 Source/Sink 候选目录**（第三方 Guzzle/Http 客户端等）；
- 产出必须经人工或黄金集回归后才能进默认 Catalog；
- 运行时可用「项目级开关」；关闭时零行为差异；
- **禁止** LLM 直接判定 `hit=true`。

### 5.6 Verdict / 置信度（对齐 Go v2）

| Verdict | 含义 |
|---|---|
| `PROVEN` | 值流证明 Source→危险参数位，且无有效上下文 Sanitizer |
| `CANDIDATE` | 流可疑（动态调用、类型集合过大、深度截断） |
| `SANITIZED` | 到达但已被正确上下文净化 |
| `NOT_REACHABLE` | 看见污点但未进入危险参数位 |
| `INCONCLUSIVE` | 引擎看不清（未解析调用、超时） |

落库字段与 Go `UnifiedFinding` 对齐：`proofStatus` / `confidenceScore` / `chains[]` / `scoreBreakdown` / `degradationReason`，保证前端徽章与 AI 审计零语言分支。

---

## 6. 契约设计

### 6.1 Worker → Orch：`callGraph`（对齐 Go）

```json
{
  "nodes": [
    {
      "logicalId": "php:App\\Http\\Controllers\\UserController::store",
      "name": "store",
      "className": "App\\Http\\Controllers\\UserController",
      "signature": "php:App\\Http\\Controllers\\UserController::store",
      "language": "php",
      "file": "app/Http/Controllers/UserController.php",
      "startLine": 20,
      "endLine": 48
    }
  ],
  "edges": [
    {
      "callerId": "php:App\\Http\\Controllers\\UserController::store",
      "calleeId": "php:App\\Services\\UserService::create",
      "line": 33,
      "dispatchType": "INSTANCE",
      "confidence": 0.9,
      "callExpr": "$this->users->create($data)",
      "argMapping": "0->0"
    }
  ]
}
```

### 6.2 Worker → Orch：finding evidence（节选）

```json
{
  "ruleCode": "php-sql-injection-raw-query",
  "proofStatus": "PROVEN",
  "confidenceScore": 0.92,
  "language": "php",
  "file": "app/Services/UserService.php",
  "line": 41,
  "sinkLogicalId": "php:Illuminate\\Support\\Facades\\DB::select",
  "chains": [
    {
      "steps": [
        {"kind": "SOURCE", "expr": "$_GET['id']", "file": "...", "line": 12},
        {"kind": "PROP", "expr": "$id", "file": "...", "line": 13},
        {"kind": "CALL", "from": "php:...::store", "to": "php:...::create", "arg": 0},
        {"kind": "SINK", "expr": "DB::select($sql)", "paramIndex": 0}
      ]
    }
  ]
}
```

`chains` 中的 Method logicalId **必须**能在本次写入的 Neo4j 图中定位，便于 AI / UI 跳转。

### 6.3 facts 契约演进

- 保留 `php-facts-v1` 作为轻量索引输出（兼容现网）。
- 新增并行产物：`php-callgraph-v1` + `php-findings-v1`（或单文件 `php-analysis-result-v1` 含三块）。
- `calls[].kind` 扩展：`facade` / `magic` / `dynamic`（向后兼容：未知 kind 降级为 `instance`）。

### 6.4 Orch 新组件（命名对标 Go）

| 类 | 职责 |
|---|---|
| `PhpCallGraphPersistenceService` | callGraph → `MethodCallGraphService.persistProjectCallGraph` |
| `PhpAnalysisWorkerClient` | 已有：接通引擎真正调用 |
| `PhpStaticAnalysisEngine` | `callGraph(true)`；submit 走 worker 而非仅 regex |
| `PhpTaintPatternDetector` | 降级兜底：worker 失败时 LOW/CANDIDATE，不写假 PROVEN |

---

## 7. 规则与框架目录

### 7.1 规则存放

- 平台：`sast_rules` + `skills/lang-php-rules.yml`（AI 话术 / Sink 枚举）
- Worker：内嵌 `catalogs/php-sinks.json` + 环境变量覆盖路径（对齐 Go SinkCatalog）

### 7.2 一期漏洞类型（必须污点命中才高危）

SQL 注入、命令执行、代码执行、文件包含、反序列化、路径穿越、XSS、SSRF。

### 7.3 框架一期

| 框架 | 入口 | Source | Sink 映射 |
|---|---|---|---|
| Laravel | routes → Controller | Request / `request()` | `DB::*` / Eloquent raw / Blade `{!! !!}` / Http:: |
| ThinkPHP | route → controller | `input()` / Request | `Db::` / template 原样 |

二期：Symfony、Yii、WordPress（插件生态单独评估）。

---

## 8. 与市面引擎的能力切分（本方案定位）

| 维度 | 本方案 | Sonar(RIPS)/Checkmarx | Psalm/Semgrep |
|---|---|---|---|
| 调用图可视化 + 多语言统一 | **强**（Neo4j） | 中 | 弱 |
| 深污点精度（成熟期） | 追 ZIPPER 子集 | 通常更强 | Psalm 中等；Semgrep 偏规则 |
| 审计闭环 + AI 复核 | **强** | 中（治理强） | 弱 |
| CI 轻量 | 弱 | 中 | **强** |
| 国产/定制框架 | **强（可控）** | 慢 | 靠规则 |

成功标准不是「全面超过 RIPS」，而是：**在 Laravel/ThinkPHP 主路径上达到可用的 PROVEN 污点 + 完整可解释链，并进入现有 AI 审计漏斗**。

---

## 9. 实施里程碑

### M0 — 接线与写图（5～8 人日）

- [ ] Engine 调用 `PhpAnalysisWorkerClient`
- [ ] `PhpCallGraphPersistenceService`（复制 Go 适配器模式）
- [ ] `capabilities.callGraph=true`，`language=php` 落库
- [ ] `Neo4jController` + 前端 by-file 支持 `.php`
- [ ] 验收：样例 Laravel 项目前端可见调用邻域

### M1 — 跨方法污点 MVP（10～15 人日）

- [ ] 函数摘要 + 过程内 def-use
- [ ] Source/Sink/Sanitizer 目录（P0 规则）
- [ ] 按需污点查询 + chains 落库
- [ ] Verdict 五档最小集（PROVEN/CANDIDATE/SANITIZED/INCONCLUSIVE）
- [ ] 验收：Controller→Service→`DB::select` 样例 `PROVEN`；经 `intval` 为 `SANITIZED`

### M2 — SOTA 增强（10～15 人日）

- [ ] 类型精化迭代 + magic/路由隐式边
- [ ] 数组常量下标 + 一层字段敏感
- [ ] 路径剪枝（恒假 / 安全常量）
- [ ] 与 `SastRuleNeo4jEngine` 或独立 PHP 规则包对齐
- [ ] 验收：公开 CVE 样例集召回 ≥ 目标阈值（自定，建议先 15～30 case）

### M3 — 评测与 LLM 可选（5～8 人日）

- [ ] Entropy 风格分维度评测集（过程内 / 过程间 / 动态特性 / 框架）
- [ ] CI 回归门禁
- [ ] LLM Catalog 插件（默认关）+ 人工晋升流程

---

## 10. 风险与缓解

| 风险 | 缓解 |
|---|---|
| 动态特性导致调用图不全 | 隐式边 + CANDIDATE，禁止假 PROVEN |
| 图与 evidence 不一致 | 同一次 `analysisRunId` 原子写图+finding；失败 rollback graphBuild |
| 性能 | 稀疏按需污点；大项目二期「Neo4j 候选切片」 |
| 与商业指南重复建设 | 本方案管「SOTA×Neo4j 怎么切」；商业指南管「产品能力与排期」——实施以本方案架构为准，清单以商业指南为准 |
| AI 误导 | 仅审计 `PROVEN`/`CANDIDATE`；模板强调「不得无链判真」 |

---

## 11. 验收总表（发布门禁）

| ID | 条件 |
|---|---|
| A1 | PHP 扫描后 Neo4j 存在 `language='php'` 的 Method/CALLS，且 projectId 隔离正确 |
| A2 | by-file 对 `.php` 返回与 Go 同构 JSON |
| A3 | 至少 1 条跨文件污点链 `proofStatus=PROVEN` 且 chains 可渲染 |
| A4 | Sanitizer 上下文样例不报高危 PROVEN |
| A5 | Worker 失败时降级 detector 不得写 PROVEN |
| A6 | AI 审计能拉取 PHP hit 缺陷（复用现网 hit-defects 闸门） |
| A7 | 评测集基线入库，后续改动不静默掉点 |

---

## 12. 建议落地顺序（给排期）

1. **先写图（M0）**：没有 Neo4j，SOTA 污点也无法进入现有审计/UI 主路径。  
2. **再做跨方法污点（M1）**：对标 ZIPPER 子集，立刻拉开与正则引擎差距。  
3. **再补隐式边与精化（M2）**：对标 TChecker/Artemis，降漏报。  
4. **最后评测与 LLM（M3）**：避免过早引入不可控变量。

---

## 附录 A：关键代码锚点

| 路径 | 用途 |
|---|---|
| `backend-scan-orch/.../analysis/GoDeepCallGraphPersistenceService.java` | PHP 落库模板 |
| `backend-scan-orch/.../analysis/PhpStaticAnalysisEngine.java` | 引擎接线 |
| `backend-scan-orch/.../analysis/worker/PhpAnalysisWorkerClient.java` | Worker 客户端 |
| `backend-scan-orch/.../audit/detector/PhpTaintPatternDetector.java` | 降级兜底 |
| `backend/.../controller/Neo4jController.java` | by-file 扩 php |
| `php-analysis-worker/` | SOTA 分析实现主战场 |
| `docs/php-facts-schema-v1.json` | facts 兼容层 |

## 附录 B：论文索引（实施参考）

1. TChecker — CCS 2022  
2. ZIPPER — USENIX Security 2025  
3. Artemis — OOPSLA 2025 / PACMPL  
4. Yama — arXiv:2410.12351  
5. Benchmarking Static Analysis for PHP Applications Security — Entropy 2025  
6. 合集：https://github.com/LioTree/php-sast-papers
