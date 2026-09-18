# Go 高精度引擎污点追踪 v2·开发设计（对齐 taint-v2.1）

- 日期：2026-09-06
- 状态：已实现（2026-09-06，worker + 后端闸门；前端零改动）
- 关联文档：`docs/go-deep-custom-rule-management-design.md`（前置）、`docs/taint-tracking-scheme-v2.md`（Java 标杆方案）、`docs/taint-tracking-v2-defects.md`、`docs/taint-tracking-current-issues-audit.md`、`docs/bug-taint-source-first-hop-only.md`、`docs/solution-taint-source-multi-hop.md`
- 涉及组件：`go-analysis-worker`（主要改造）、`backend`（落库闸门核查，预计小改）、`frontend`（零改动）

---

## 1. 背景与目标

### 1.1 现状与差距

Go 引擎（GO_DEEP worker）现有污点引擎（`analyzer.go`，`go-deep-ast-taint/1`）是"到达式"判定：

- **两档结论**：PROVEN(0.82) / CANDIDATE(0.72)，直接模式规则固定 CANDIDATE(0.68)；
- **无否定判定**：污点被净化 → 直接不出发现；污点没流进 sink 危险参数位 → 不出发现。用户无法区分"安全"与"没看见"；
- **无置信度体系**：0.82/0.72 是拍脑袋常数，与结论档位脱钩；
- **无多路径**：一个 sink 调用点若有多条污点来源路径，只报第一条（`firstTaintedSinkArgument` 取首个命中）；
- **无参数位目录**：危险参数位靠规则显式配置或"任一参数"兜底，`QueryContext` 的 SQL 文本在第 2 个参数这类知识没有沉淀；
- **无断因体系**：`maxCallDepth` 截断只打 PARTIAL 告警，传播链上的"为什么断"不可见。

Java 侧 taint-v2.1（`StainTrackingEngineV2` + `audit/cpg/taint/` 全家桶）已具备：五档 verdict（PROVEN/CANDIDATE/SANITIZED/NOT_REACHABLE/INCONCLUSIVE）、分层基础分 + 传播进度 + 断因补偿的置信度公式、钉死/封顶规则、多链强者合并与链快照、sink/sanitizer 目录、逐跳断因枚举。**本设计把这些能力按 Go 语言的语义移植到 worker，产出与 Java 同构的 verdict/confidence/chains/scoreBreakdown 契约**——前端 `enrichTaintPathStats` 与 `taintPathStatus` 徽章体系对 Go 发现零改动生效。

### 1.2 目标

1. 五档 verdict 判定，含真否定（SANITIZED/NOT_REACHABLE）与"证据不足"（INCONCLUSIVE）；
2. 与 Java 同构的置信度模型：分层基础分（sourceKind taxonomy）+ 传播进度 + 断因补偿 + 钉死/封顶；
3. 多路径聚合：一个 sink 调用点的全部污点来源路径都进 `chains`（≤10 条快照），scoreBreakdown 记录因子拆分；
4. Go 版 sink/sanitizer 目录（内嵌 JSON + 环境变量外部覆盖），危险参数位知识沉淀；
5. 断因枚举驱动降级：引擎局限断因 → INCONCLUSIVE 而非误否定。

### 1.3 非目标（本期不做）

- 路径敏感 / 分支敏感分析（保持顺序流敏感 + 分支合流的保守近似，与 Java 同一量级）；
- `go/types` 类型级校验（需全量类型检查，成本高，二期评估）；
- 接口方法/函数值调用的跨函数传播（调用解析覆盖面问题，现状归 UNRESOLVED_CALL 断因）；
- 字段敏感（结构体字段级污点，TT-09 同源问题）；
- Java 侧引擎的任何改动（本设计只动 Go 侧 + 落库闸门核查）。

---

## 2. 总体设计

### 2.1 设计原则（从 Java v2.1 的缺陷史直接继承）

1. **否定必须有真证据**：只有引擎"看见了污点但确实没流进危险参数位"（NOT_REACHABLE）或"污点经净化函数清洗"（SANITIZER）才产出否定；引擎看不清（深度截断、未解析调用）一律 INCONCLUSIVE。未知断因按引擎局限宽容处理。
2. **启发式不得产出权威判定**：assumed 源（无法归类的跨函数参数污点）封顶 CANDIDATE，永远不能 PROVEN，也不能 NOT_REACHABLE。
3. **verdict 与 confidence 层间一致**：贯通且源可信 → 钉死 1.0；sink 命中但非 PROVEN → 封顶 0.9；全部链否定 → 封顶 0.4。禁止"候选·100%"和"不可达·90%"。
4. **多链聚合取强者（正面证据优先）+ 平均进度**，不取最佳链。
5. **降级方向要保守**：源识别不全时回退到"参数污点即 assumed 源"（保召回、扣权威），而不是缩小识别面。

### 2.2 端到端数据流（改造后）

```
worker 分析（analyzer 拆分出的 taint 组件）
  ├─ collectTaintedSinkArguments：sink 调用点收集全部危险参数位上的 origin（多链）
  ├─ VerdictPolicy：逐链 verdict + 聚合 verdict（判定表见 §3.1）
  ├─ ConfidencePolicy：聚合置信度 + scoreBreakdown（公式见 §3.2）
  ├─ SinkCatalog / SanitizerRegistry：参数位与净化白名单（§3.4/§3.5）
  └─ UnifiedFinding{proofStatus, confidenceScore, degradationReason,
                    evidence[](kind 扩展), chains[]≤10, scoreBreakdown}   ← 契约扩展
  └─ 后端 GoDeepWorkerClient 反序列化 → backend UnifiedFinding（同名字段已存在）
  └─ GoDeepFindingPersistenceService.persist → finding_evidence.evidence_json
  └─ 前端 enrichTaintPathStats 读 finding.chains → 多路径徽章（零改动）
```

---

## 3. 核心模型

### 3.1 五档 Verdict 判定表

worker 侧 verdict 以字符串输出（`PROVEN` 等），与后端 `FindingVerdict` 枚举名一致，`resolve()` 直接兼容。判定发生在**每个 sink 调用点**（聚合键 = ruleCode + function.id + line，即现有 findingKey 的键）：

```
链（一条 origin→sink 危险参数位的路径）级判定：
  origin.isSanitizedFor(rule):
      → SANITIZED（污点到达参数位但已带本规则的净化标记）
  origin.assumedSource（跨函数参数污点且源头函数无法分类为可信源）:
      → CANDIDATE（assumed 源封顶，不得 PROVEN）
  else:
      → PROVEN

聚合判定（多链强者合并，强度序与 Java 2026-09-05 版一致）：
  PROVEN(5) > CANDIDATE(4) > INCONCLUSIVE(3) > SANITIZED(2) > NOT_REACHABLE(1)

未命中场景（sink 调用点存在但无任何链到达危险参数位）：
  本函数内存在污点变量（引擎看见了污点）:
      污点赋值路径上命中 sanitizer → SANITIZED
      sink 调用受 maxCallDepth 截断传播影响（该污点来自截断链）→ INCONCLUSIVE（断因 MAX_CALL_DEPTH）
      其余 → NOT_REACHABLE（污点确实没流进危险参数位）
  本函数内无任何污点 → 不产 finding（保持现状：避免源识别能力不足导致的误否定，
      这是对 Java TT-03 教训的 Go 侧取舍——Go 无"入口链"概念，没有污点就没有可判定的证据）
```

> 与 Java 的语义差异说明：Java 侧链从 Neo4j 调用链入口出发，"没跑起来"的链也存在；Go 侧链是"到达式"（origin 必须出现在 sink 参数位上才算链），因此 Go 的 NOT_REACHABLE 只在"污点就在 sink 所在函数里、却没进危险参数位"时产生——天然满足"否定必须有真证据"。

### 3.2 置信度模型

#### sourceKind 分类与基础分（Go 版 taxonomy）

| SourceKind | base% | 识别器（Go） |
|---|---|---|
| WEB_REQUEST | 50 | 当前函数签名含 `*http.Request` / gin `*gin.Context` / echo / fiber / chi 的 Context 形参，或源调用为 Web 输入（`FormValue/Query/PostForm/PathParam/Header.Get/Cookie/Bind/ShouldBind*` 等） |
| FILE_UPLOAD | 45 | `r.FormFile(...)` / multipart 文件名 |
| ENV_CONFIG | 40 | `os.Getenv` / `os.LookupEnv`（Go 特有档：环境变量/配置输入，可控性低于请求输入，高于 assumed） |
| ASSUMED_ALL_PARAMS | 30 | 跨函数参数污点且源头函数不可归类（`origin.role == PARAMETER` 且源头函数非上述入口） |
| UNKNOWN | 20 | 兜底（含引擎无法归类的源） |

分类发生在 origin 产生处（`isSourceCall` / `withPropagation`），随 `sourceOrigin` 携带；跨函数传播**继承源头的 sourceKind**（链首分类，防中间跳污染）。

#### 公式（Go 到达式链模型的适配版）

Go 的链要么贯通（origin 到达参数位）、要么整个调用点无链，因此单链进度恒为 1，传播进度因子退化为链覆盖率与断因补偿：

```
base   = 多链取最低 sourceKind base（保守，与 Java 一致）
ratio  = 命中链数 / 总链数（到达链 / (到达链 + 未到达的否定链)）
credit = 引擎局限断链的 gapCredit：仅 Web 入口（WEB_REQUEST/FILE_UPLOAD）× 0.5

score = min(1.0, (base + (100-base) × (ratio + credit)) / 100)

封顶与钉死（优先级从高到低）：
  1. 任一链 PROVEN                      → 钉死 1.0
  2. sink 命中但聚合非 PROVEN（CANDIDATE/INCONCLUSIVE）→ 封顶 0.9
  3. 全部链否定（SANITIZED/NOT_REACHABLE）            → 封顶 0.4

静态兜底（无链信息时全系统唯一映射，对齐 Java staticVerdictConfidence）：
  PROVEN 0.95 / CANDIDATE 0.45 / INCONCLUSIVE 0.30 / SANITIZED 0.40 / NOT_REACHABLE 0.40
  （直接模式规则 finding 一律走 CANDIDATE 0.45，替代现值 0.68）
```

#### scoreBreakdown 结构（与 Java 同构落库）

```json
{ "score": 0.9, "basePercent": 50, "propagationRatio": 1.0, "gapCreditRatio": 0.0,
  "sinkConfirmed": true, "totalChains": 2, "completedChains": 2, "sinkConfirmedChains": 1,
  "bindingCauseCounts": { "MAX_CALL_DEPTH": 1 },
  "formula": "base+(100-base)*链覆盖率; 引擎局限断链仅Web入口补剩余×0.5; PROVEN钉1.0; 非PROVEN命中封0.9; 全否定封0.4" }
```

### 3.3 断因枚举（Go 版 TaintBindingCause）

| 断因 | isEngineLimit | 语义 |
|---|---|---|
| NONE | - | 无 |
| MAX_CALL_DEPTH | ✅ | 传播被 `maxCallDepth` 截断（现状已有 `GO_MAX_CALL_DEPTH_REACHED` 告警，升级为链级断因） |
| UNRESOLVED_CALL | ✅ | 污点流经接口方法/函数值调用，跨函数传播不可达（Go 侧主要的能力缺口） |
| SANITIZER | ❌（安全证据） | 污点经净化函数清洗——"看见了确实没流过去"，不补偿不豁免 |
| NO_TAINT_AT_SINK | ❌ | 污点在 sink 所在函数内但未进入危险参数位（真否定） |
| SOURCE_UNCLASSIFIED | ❌ | 源无法归类（驱动 assumed/UNKNOWN 基础分，非断链原因） |

断因记录在链快照 `bindingCauses` 与 `degradationReason`（逗号连接，对齐 Java 的 `ASSUMED_SOURCE_ALL_PARAMS` 风格）。

### 3.4 Sink 目录（参数位知识沉淀）

**新文件** `go-analysis-worker/internal/analyzer/catalog/go-sink-catalog.json`（`//go:embed` 内嵌），结构对齐 Java sink-catalog（match = 调用文本小写子串、0-based、-1=receiver、首条命中生效）：

```json
{ "defaultArgs": [0],
  "sinks": [
    { "match": ".querycontext",  "args": [1], "note": "database/sql 上下文变体 SQL 文本在第 2 参" },
    { "match": ".queryrowcontext", "args": [1] },
    { "match": ".execcontext",   "args": [1] },
    { "match": ".queryrow",      "args": [0] },
    { "match": ".query",         "args": [0] },
    { "match": ".exec",          "args": [0] },
    { "match": "exec.commandcontext", "args": [0] },
    { "match": "exec.command",   "args": [0] },
    { "match": "http.newrequest", "args": [1], "note": "url 在第 2 参" },
    { "match": "http.get",       "args": [0] },
    { "match": "http.post",      "args": [0] },
    { "match": "os.readfile",    "args": [0] },
    { "match": "os.writefile",   "args": [0] },
    { "match": "os.open",        "args": [0] },
    { "match": "http.servefile", "args": [1], "note": "name 在第 2 参" },
    { "match": ".raw",           "args": [0], "note": "GORM raw SQL" },
    { "match": ".mustcompile",   "args": [0], "note": "正则注入" }
  ] }
```

- 匹配顺序：**条目按长度降序先排再匹配**（`.querycontext` 必须先于 `.query`）；
- 参数位优先级：**规则显式 `sinkArgumentIndices` > 目录 > defaultArgs > 任一污染参数**（现状语义保持为最后兜底）；
- 外部覆盖：环境变量 `GO_ANALYSIS_WORKER_SINK_CATALOG` 指向同格式 JSON（对齐 Java `AUDIT_TAINT_SINK_CATALOG` 契约；加载失败回退内嵌并告警）。

### 3.5 Sanitizer 目录（Go 版白名单）

**新文件** `catalog/go-sanitizer-catalog.json`（内嵌 + `GO_ANALYSIS_WORKER_SANITIZER_CATALOG` 外部覆盖——Java 侧 sanitizer catalog 声明了覆盖但未实现，Go 侧按声明契约真正实现）：

```json
{ "comment": "additional 追加方法简单名；excluded 剔除",
  "additional": [], "excluded": [] }
```

内置白名单（方法简单名精确匹配，Go 语义）：

- 编码/转义：`QuoteMeta`、`EscapeString`、`PathEscape`、`QueryEscape`、`URLEscape`、`HTMLEscape`、`HTMLEscapeString`、`JSEscapeString`、`HTMLEscaper`、`QueryUnescape`；
- 数值强转（类型改变即脱离字符串污点）：`Atoi`、`ParseInt`、`ParseUint`、`ParseFloat`、`ParseBool`；
- 平台化方法：`html.EscapeString` 等已含于上；**刻意不收** `template.HTMLEscape` 之外的 `text/template` 系列（上下文相关，不默认安全）。

完整口径与 Java 一致：`白名单 ∪ 规则 sanitizerPatterns 正则`；SANITIZED 的产生条件 = 污点流入净化调用后再次到达 sink 参数位（流事实，现状的 per-rule 标记机制保留）。

### 3.6 多路径聚合与 chains 契约

- `firstTaintedSinkArgument` 升级为 `collectTaintedSinkArguments`：按危险参数位收集**全部** origin（去重键 = 源 file:line + 传播路径节点序列），每个 origin 一条链；
- 链快照（ChainSnapshot，字段对齐前端 `TaintPathChain` 消费口径）：

```json
{ "verdict": "PROVEN", "sinkConfirmed": true, "fullyPropagated": true,
  "brokenHopIndex": null, "totalHops": 2, "propagatedHops": 2, "propagatedFraction": 1.0,
  "confidence": 1.0, "bindingCauses": [],
  "entryNode": "audit.Handler", "sinkNode": "audit.runQuery" }
```

  `totalHops`/`propagatedHops` 直接复用现有 `origin.depth`（源在当前函数=1，跨函数每跳 +1）；`entryNode`/`sinkNode` 用 `packagePath.方法名` 压缩名（对齐前端 `simpleClass.method` 风格）；
- 聚合键：ruleCode + function.id + line（与现有 findingKey 相同），替换现在的"取首条"；
- `chains` 最多保留 10 条快照（优先保留 PROVEN > CANDIDATE > 其余，同档按 hop 数短者优先——短链证据更直接）。

### 3.7 证据链扩展（EvidenceStep）

kind 增加 `TAINT_BREAK`（污点中断/净化处）与 `SANITIZER_HEURISTIC`；attributes 语义对齐 Java：

- SOURCE 步：`sourceKind`、`sourceProvenance`（`METHOD_LOCAL_SOURCE` / `CROSS_FUNCTION_PARAM`）；
- SINK 步：`sinkPattern`、`dangerousArgumentPolicy`（`RULE_EXPLICIT` / `CATALOG_MATCH` / `ANY_ARGUMENT`）、`dangerousArgumentIndices`；
- TAINT_BREAK 步：`sanitizerPattern`、`bindingCause`；
- description 中文化（对齐 Java 的"入口/Source: …"、“污点在 sanitizer 处中断: …”）。

### 3.8 数据契约与 worker 模型变更

`model.UnifiedFinding` 增加两个字段（后端 `UnifiedFinding` 已有同名字段，Jackson 反序列化无缝）：

```go
Chains         []map[string]any `json:"chains,omitempty"`
ScoreBreakdown map[string]any   `json:"scoreBreakdown,omitempty"`
```

`algorithmVersion`：污点类发现升级为 `go-deep-ast-taint/2`；直接模式类维持 `go-deep-ast-pattern/1`（但 confidence 改走静态兜底 CANDIDATE 0.45）。

---

## 4. 实施改造清单

### 4.1 worker（`go-analysis-worker`）

`internal/analyzer` 包内新增文件（保持单包，便于访问 `analysisState` 内部结构）：

| 文件 | 内容 |
|---|---|
| `verdict.go` | verdict 常量、逐链/聚合判定表、强度序合并、`resolveFinal` Go 版 |
| `confidence.go` | sourceKind taxonomy、基础分表、公式与封顶/钉死、scoreBreakdown 构建、静态兜底映射 |
| `cause.go` | TaintBindingCause Go 版枚举 + isEngineLimit |
| `sinkcatalog.go` | 目录加载（embed + 环境变量覆盖）、`dangerousArgumentIndices(callText, rule)` |
| `sanitizercatalog.go` | 净化白名单加载与合并（白名单 ∪ 规则正则） |
| `chains.go` | origin 收集去重、链快照构建、有界列表 |
| `catalog/go-sink-catalog.json` / `catalog/go-sanitizer-catalog.json` | 内嵌目录 |

`analyzer.go` 改造点：

1. `sourceOrigin` 结构扩展：`sourceKind`、`assumedSource`、`bindingCauses`（随传播继承）；
2. `expressionOrigin`：源产生处做 sourceKind 分类；跨函数参数污点且源头不可归类 → assumed 标记；
3. `inspectCallEffects`：sink 命中后调用 `collectTaintedSinkArguments`（多 origin），替代 `firstTaintedSinkArgument`；
4. `newTaintFinding` → `newTaintFindingV2`：聚合 verdict/confidence/chains/scoreBreakdown/evidence（kind 扩展）；
5. 未命中但函数内有污点的 sink 调用点：按 §3.1 未命中场景产出否定/INCONCLUSIVE finding（新增逻辑，受开关保护，见 §6 兼容）；
6. `maxCallDepth` 截断：从"只打 PARTIAL 告警"升级为给受影响 origin 打 `MAX_CALL_DEPTH` 断因；
7. 未解析调用上的污点实参：打 `UNRESOLVED_CALL` 断因（不改变传播行为，只改变记账）。

### 4.2 后端（小改，实施检查点）

1. **落库闸门核查**（实施时确认 `GoDeepFindingPersistenceService`）：对齐 Java 的 SQL 注入精度闸门（非 PROVEN 的 SQL 注入只落证据不落漏洞行）；**否定判定（SANITIZED/NOT_REACHABLE）只落证据不落漏洞行**——否则"已净化"会以漏洞形式出现在列表里制造噪音（Java 侧即此行为）；
2. 若 worker 输出的 `confidenceScore`/`proofStatus` 在引擎侧有二次覆盖（`normalizeRemoteResult`），确认不吞字段。

### 4.3 前端

**零改动**。`verdictDisplay`（五档色标）、`enrichTaintPathStats`（读 `finding.chains` → pathChains）、`taintPathStatus` 徽章（已净化切断/断于第 N 跳/不可达等文案）均为通用实现，Go 发现自动获得同款展示。

---

## 5. 测试计划

### 5.1 校准样本（表驱动，`analyzer_test.go` 或独立 `confidence_test.go`）

按 Java `taint-confidence-calibration/v2` 的做法建立 Go 样本集，逐 case 断言 verdict + score：

| 场景 | 期望 |
|---|---|
| Web 源 → 同函数 sink（贯通） | PROVEN / 1.0 |
| Web 源 → 跨 2 函数 → sink | PROVEN / 1.0，chains=1，totalHops=2 |
| 跨函数参数污点（源头函数非 Web 入口） | CANDIDATE / ≤0.9，degradationReason 含 SOURCE_UNCLASSIFIED |
| 两条路径（一可信源一 assumed） | 聚合 PROVEN / 1.0（强者 + 钉死），chains=2 |
| 全部路径经 sanitizer | SANITIZED / 0.4，evidence 含 TAINT_BREAK 步，不落漏洞行 |
| 函数内有污点但未进危险参数位 | NOT_REACHABLE / 0.4 |
| QueryContext：污染在第 0 参、目录危险位 [1] | NOT_REACHABLE（目录生效）；规则显式 indices=[0] 时 PROVEN（规则覆盖目录） |
| maxCallDepth=1 截断链上的 sink | INCONCLUSIVE，bindingCauses=[MAX_CALL_DEPTH]，Web 入口 gapCredit 生效 |
| http.NewRequest：污染 url(第1参) vs method(第0参) | 前者 PROVEN，后者 NOT_REACHABLE |
| 直接模式规则（弱加密等） | CANDIDATE / 0.45（静态兜底） |

### 5.2 回归

现有 15 个 analyzer 测试全部更新期望（PROVEN 0.82 → 新模型值；`TestAnalyzeIgnoresTaintedSqlBindArguments` 升级为 NOT_REACHABLE 断言；`TestCustomSanitizerSuppressesOnlyItsRule` 升级为 SANITIZED finding 断言而非"不报"）。worker `go test ./...` 全绿；后端相关测试（GoDeepRulePackService/Preview 等）复跑。

---

## 6. 兼容性与开关

1. **结果口径变化**：confidence 从 0.82/0.72 常数变为模型值，verdict 可能出现新档位（SANITIZED/NOT_REACHABLE/INCONCLUSIVE）。历史数据不受影响（落库后静态），增量扫描的新发现按新口径；
2. **否定/INCONCLUSIVE finding 的落库闸门**默认开启（只落证据），配置项 `go-deep.evidence-only-verdicts`（可回退为不产否定 finding，即现状行为）；
3. `rulePack` 契约不变；规则管理界面（上一期交付）不受影响；
4. 部署顺序：worker 先行（老后端消费新 finding 无兼容问题——新字段 omitempty，老后端 UnifiedFinding 反序列化忽略未知字段或已有同名字段）；后端闸门小改随后；前端无依赖。

---

## 7. 分期与工作量

| 阶段 | 内容 | 预估 |
|---|---|---|
| T1 | 断因枚举 + sourceKind 分类 + verdict/confidence 单链判定 + 两个目录（含测试） | 1.5 人日 |
| T2 | 多路径聚合 + chains/scoreBreakdown 契约 + evidence kind 扩展 + 否定 finding 与闸门 | 1 人日 |
| T3 | 校准样本矩阵 + 存量测试回归 + 落库链路核查 + 文档 | 1 人日 |
| 合计 | | **约 3.5 人日** |

---

## 8. 风险与对策

| 风险 | 等级 | 对策 |
|---|---|---|
| NOT_REACHABLE 误否定（源识别不全时把可达判成不可达） | 高 | 三重防护：仅"函数内确有污点"才允许否定；UNRESOLVED_CALL/MAX_CALL_DEPTH 断因归 INCONCLUSIVE；闸门默认只落证据不落漏洞行 |
| 目录参数位错误（如 http.ServeFile 第 2 参）造成漏判 | 中 | 目录条目带 note 说明 + 校准样本覆盖 + 环境变量外部覆盖可热修 |
| 多 origin 去重策略不当导致 chains 膨胀 | 低 | 去重键=源位置+路径节点序列，快照上限 10，同档短链优先 |
| sanitizer 白名单过宽（把部分净化当全净化）→ SANITIZED 误否定 | 中 | 白名单只收"类型改变/强编码"类；text/template 上下文相关净化刻意不收；规则正则可收紧 |
| assumed 源判定过严导致大量 CANDIDATE（可读性下降） | 低 | sourceKind taxonomy 分层已缓解（ENV_CONFIG/FILE_UPLOAD 独立档）；监控 CANDIDATE 占比 |
| worker 单包膨胀 | 低 | 按文件拆分（§4.1），组件无环依赖 |

---

## 9. 附录：判定速查表

```
链级：  sanitized(rule) → SANITIZED
        assumedSource  → CANDIDATE
        else           → PROVEN
聚合：  PROVEN > CANDIDATE > INCONCLUSIVE > SANITIZED > NOT_REACHABLE（取强者）
未命中： 函数内有污点 → {sanitizer 命中→SANITIZED; 截断影响→INCONCLUSIVE; else→NOT_REACHABLE}
        函数内无污点 → 不产 finding

置信度：base = min(链 sourceKind base)   [WEB 50/FILE 45/ENV 40/ASSUMED 30/UNKNOWN 20]
        score = min(1, (base + (100-base)×(链覆盖率 + Web入口×引擎局限×0.5)) / 100)
        封顶：任一链 PROVEN→1.0；命中非 PROVEN→≤0.9；全否定→≤0.4
        静态：PROVEN .95 / CANDIDATE .45 / INCONCLUSIVE .30 / SANITIZED .40 / NOT_REACHABLE .40

参数位：规则 sinkArgumentIndices > sink 目录 > defaultArgs[0] > 任一污染参数
净化：  目录白名单（简单名） ∪ 规则 sanitizerPatterns；流事实拦截 + 链级 SANITIZED 判定两层解耦
```

---

## 10. 实施记录（2026-09-06）

已实现并通过测试（worker `go test ./...` 全绿；后端相关 43 个测试全绿）。实施中的具体决策：

1. **配置键落位**：后端闸门配置落位为 `analysis.go-deep.evidence-only-verdicts`（默认 true），
   归并入既有 `analysis.go-deep.*` 配置族（docker 环境变量 `GO_DEEP_EVIDENCE_ONLY_VERDICTS`）；
   worker 侧开关为 analyzerOptions `options.emitNegativeVerdicts`（默认 true，置 false 回退为不产否定 finding）。
2. **可行 sink 位护栏（viableSinkSite）**：危险参数位全部越界的调用（如无参的 `r.URL.Query()`
   名字命中 `.query`）不产任何判定——否则名称级 sink 匹配会制造大量无意义 NOT_REACHABLE。
3. **到达链不携带引擎局限记账**：UNRESOLVED_CALL/MAX_CALL_DEPTH 标记只服务于未命中场景降级；
   到达链本身是贯通证据，chains/degradationReason 只保留 SANITIZER、SOURCE_UNCLASSIFIED。
   已命中 sink 的未解析调用不再打 UNRESOLVED_CALL（sink 匹配本身即"已判定"）。
4. **全否定封顶为可叠加**：sink 命中非 PROVEN 封顶 0.9 与全链否定封顶 0.4 依序叠加
   （全否定最终 0.4，与静态兜底一致）。
5. **PathEscape 入白名单的口径变化**：`url.PathEscape` 净化后 path traversal 判定为 SANITIZED
   （只落证据）。原 `TestAnalyzeReportsEscapedPathInputWithoutPathAllowlist` 的"仍报漏洞"断言
   升级为 SANITIZED 断言（白名单只收强编码/类型改变类，PathEscape 会转义 `/` 属强编码）。
6. **Web 入口签名兜底的推论**：签名含 `*http.Request` 等形参的函数内，不可归类源归为
   WEB_REQUEST；assumed 源只可能来自非 Web 入口函数的跨函数参数污点（校准样本场景 3/4 按此构造）。
7. **文件落位**：`internal/analyzer/{verdict,confidence,cause,sinkcatalog,sanitizercatalog,chains}.go`
   + `catalog/go-{sink,sanitizer}-catalog.json`；校准矩阵在 `taint_v2_test.go`（10 个场景）。
