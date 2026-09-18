# Go 高精度引擎规则管理升级·开发设计（自定义污点规则）

- 日期：2026-09-06
- 状态：已实施（P1-P4 全部落地；worker `go test` 全绿、后端 33 项相关单测全绿、前端 tsc + vite build 通过）
- 实施备注：`isCustomGoRule` 跳过判据在实现中收紧为 `ruleSchemaVersion == 2`（比设计稿更严格），避免存量 v1 非内置键规则失去 initialize-go 的自动修复能力。2026-09-06 增补：内置检测器的引擎默认 Sink 正则统一收敛到 `GoDeepRuleCatalog.defaultSinkPatterns`，管理列表通过 `SastRule.defaultSinkPattern`（瞬态字段）返回并在前端展示（污点类显示默认正则，模式类显示"AST 结构检测"）；列表启停开关经 `findEnabledByLanguages`（数据库层 `enabled=true` 过滤）控制规则包组装，即控制 GO_DEEP 扫描。
- 关联文档：`docs/go-language-support-design.md`、`docs/taint-tracking-scheme-v2.md`
- 涉及组件：`go-analysis-worker`（Go 引擎）、`backend`（规则管理/规则下发/试跑）、`frontend`（SastRules 页面）

---

## 1. 背景与目标

### 1.1 背景

Java 侧规则管理（`/sast-rules` 页面"规则管理（Java）"标签页）已支持按漏洞类型分组的规则台账：规则名称、严重程度、自由编写的 **Method Sink 正则**、Source/Sanitizer 正则、描述、启用开关、增删改查与分页。

Go 高精度引擎（GO_DEEP）的规则管理目前被锁死：

- `SastRuleServiceImpl.normalizeGoRule` 强制 Go 规则的 `pattern` 只能是 10 个内置检测器键，否则抛 `"Go规则键必须使用后端检测器规则键"`；
- 前端 Go 标签页只暴露"规则键下拉"，正则输入框对 Go 隐藏（`SastRules.tsx` 中 `ruleFormLanguage !== 'go'` 条件渲染）；
- Go 标签页为平铺表格，未按漏洞类型分组。

而引擎侧（`go-analysis-worker`）与下发侧（`GoDeepRulePackService`）对自定义正则规则的支持**已经完整**：

- worker `rule` 结构体消费 `sourcePatterns/sinkPatterns/sanitizerPatterns` 正则数组 + `options.sinkArgumentIndices`（`analyzer.go:139`）；
- `matchesSink` 配置了 sinkPatterns 即走通用正则路径，规则键硬编码分支仅为无配置时的兜底（`analyzer.go:1323`）；
- `GoDeepRulePackService.toSpec` 读取 `methodSinkPattern/sourcePattern/sanitizerPattern`，空则回退默认（`GoDeepRulePackService.java:60`）。

前置结论（已评审）：**引擎算法本身支持"Java 同款"的规则管理形态，差距集中在管理端（后端校验锁死 + 前端 UI 隐藏）与引擎的子串门控副作用。**

### 1.2 目标

1. Go 规则支持**自定义污点规则**：用户可自由编写 Method Sink / Source / Sanitizer 正则，与 Java 规则管理体验对齐（分组展示、正则编辑、启停、增删改查）。
2. 引擎侧消除**规则码子串门控副作用**：自定义规则码不再意外触发内置检测器（如规则码含 `auth` 触发鉴权绕过扫描）。
3. 提供 **Go 规则试跑**（单规则 + 样例代码 → 命中结果），对齐 JavaDeep 的试跑体验。
4. 存量 10 条内置 Go 规则行为完全不变。

### 1.3 非目标（本期不做）

- 包别名规范化匹配（`import f "net/http"` 后 `f.Get(` 仍按源文本匹配，二期增强）；
- Go 侧污点判定对齐 taint-v2.1 的多档 verdict（SANITIZED/NOT_REACHABLE 等）与多路径聚合；
- Go 规则 schema 迁移工具（存量 v1 内置规则无需迁移）；
- PHP/JS 规则管理对齐。

---

## 2. 总体设计

### 2.1 规则双模式模型

Go 规则（`sast_rules.language='go'`）分为两种模式，以 `pattern` 字段（即下发到 worker 的 `ruleCode`）是否属于内置键集合区分：

| 维度 | 内置检测器模式（现状，保留） | 自定义污点规则模式（新增） |
|---|---|---|
| `pattern` | 10 个内置键之一（`go-sql-injection` 等） | 自定义规则码，`^[a-z][a-z0-9-]{2,63}$`，不得与内置键重名 |
| `ruleSchemaVersion` | 1 | 2 |
| `methodSinkPattern` | 可空（空则用引擎默认 sink） | **必填**，RE2 合法正则，支持换行/逗号/JSON 数组分隔多条 |
| `sourcePattern` | 可空（用平台默认 web 输入源） | 可空（同左），可自定义收窄/扩充（进入全局 source 并集） |
| `sanitizerPattern` | 可空 | 可空；空表示该规则不识别任何净化器 |
| `javaDeepOptionsJson` | 强制清空 | **保留**，承载 `sinkArgumentIndices` 等高级选项（复用 `GoDeepRulePackService.parseOptions` 既有链路，零数据库迁移） |
| `callChainLimit` | 强制清空 | 继续清空（worker 未消费该选项，避免假承诺） |
| 引擎消费路径 | `matchesSink` 兜底分支 + 直接模式检测器 | 纯通用路径：`matchesAnyPattern`（sink）+ 配置型 source/sanitizer |
| 前端形态 | 规则键下拉（只读），仅可改名称/严重程度/描述/启停 | 正则表单全量开放 + 试跑 |

> **设计决策 A（规则码承载）**：自定义规则的规则码沿用 `sast_rules.pattern` 字段，不新增列。理由：`GoDeepRulePackService.toSpec` 已以 `pattern` 作为 `ruleCode` 下发，worker 的发现去重键、证据链、告警均以 ruleCode 组织，沿用即零改动打通。前端新建自定义规则时默认填 `go-custom-` 前缀并做格式校验。
>
> **设计决策 B（RE2 正则校验）**：worker 使用 Go `regexp`（RE2 语义），Java `Pattern` 是超集（支持 lookahead/lookbehind/反向引用，RE2 不支持）。若仅用 Java `Pattern.compile` 校验，用户写入 `(?=...)` 会在后端通过、在 worker 侧被 `GO_RULE_PATTERN_INVALID` 告警跳过，规则"合法但哑掉"。因此后端校验引入 **re2j**（`com.google.re2j:re2j:1.7`，纯 Java 的 RE2 实现，与 Go regexp 语法一致）做编译校验。若评审不接受新依赖，降级方案为构造黑名单（拒绝 `(?= (?! (?<= (?<! \1`-\`9`），覆盖 95% 场景但非完备。
>
> **设计决策 C（匹配语义声明）**：Go 规则正则匹配的是**调用点源码文本**（如 `db.Query(`、`http.Get(`，大小写不敏感 + 去空格变体双匹配），不是 Java 侧的 Method.logicalId 签名。UI 文案与本文档附录 B 均需明确此语义，并给出示例。

### 2.2 端到端数据流（改造后）

```
sast_rules(language=go, schema v1 内置 / v2 自定义)
  └─ GoDeepRulePackService.buildEnabledRulePack()          [微调]
       ruleCode=pattern, sink/source/sanitizer=configuredOrDefault,
       options=javaDeepOptionsJson 解析合并
  └─ GoDeepStaticAnalysisEngine.attachRulePack()           [不变]
  └─ go-analysis-worker rulesFromRequest()                 [不变，已支持]
       ├─ readRulePatterns: 正则编译校验 + GO_RULE_PATTERN_INVALID 告警
       ├─ [新增] 不可执行规则告警 GO_RULE_NOT_EXECUTABLE
       ├─ taintFindings: 不动点污点 + matchesSink(配置优先)   [门控调整]
       └─ directPatternFindings: 内置检测器                    [精确键门控]
  └─ 发现 → UnifiedFinding(ruleCode/标题/描述/严重度/证据链) → 持久化/展示 [不变]
```

试跑链路（新增，镜像 JavaDeep）：

```
前端 Go 规则弹窗"试跑"
  └─ POST /api/sast-rules/go-deep/preview
  └─ GoDeepRulePreviewService
       ├─ GoDeepRuleFieldValidator 校验（落库同款校验）
       ├─ GoDeepRulePackService.buildPreviewRulePack(rule)  [新增方法]
       ├─ GoDeepWorkerClient.preview()                      [新增方法]
       │    worker: analyzerOptions.inlineTextArtifacts     [worker 新增支持]
       └─ GoDeepRulePreviewResponse（findings/warnings/metrics）
```

---

## 3. 改造一：Go Worker 引擎侧

文件：`go-analysis-worker/internal/analyzer/analyzer.go`、`analyzer_test.go`

### 3.1 内置规则键精确门控（前置必改）

**现状问题**：6 个模式检测器与 4 个 taint 兜底分支均以规则码**子串**触发。放开自定义规则码后：
- 规则码 `go-oauth-redirect` 含 `auth` → 意外触发 `authMiddlewareBypassLine` 鉴权绕过扫描；
- 规则码含 `jwt`+`auth` → 意外触发 JWT 检测；
- `kind` 含 `sql` 的自定义规则 → 意外继承 `sinkArgumentIndexes` 的 SQL 硬编码参数位。

**改法**：新增内置键集合与判断函数，所有硬编码分支从"子串匹配"改为"精确匹配"：

```go
// analyzer.go 新增
var builtinRuleCodes = map[string]bool{
    "go-sql-injection": true, "go-command-injection": true,
    "go-path-traversal": true, "go-ssrf": true,
    "go-insecure-tls": true, "go-hardcoded-credential": true,
    "go-weak-crypto": true, "go-weak-random": true,
    "go-jwt-auth-bypass": true, "go-auth-middleware-bypass": true,
}

func isBuiltinRule(code string) bool {
    return builtinRuleCodes[strings.ToLower(strings.TrimSpace(code))]
}
```

逐函数修改清单（当前行为 → 新行为）：

| 函数（行号） | 现状（子串） | 改为（精确） |
|---|---|---|
| `matchesSink` 兜底分支（L1329） | `strings.Contains(code, "sql"/"command"/"path"/"ssrf")` | `switch code` 仅匹配 4 个内置 taint 键；非内置且未配置 sinkPatterns → `false` |
| `isTaintRule`（L1316） | `sinkPatternsConfigured \|\| len(sinkPatterns)>0 \|\| code 含 sql/command/path/ssrf` | `sinkPatternsConfigured \|\| len(sinkPatterns)>0 \|\| isBuiltinTaintRule(code)`（4 个内置 taint 键） |
| `sinkArgumentIndexes` SQL 默认参数位（L1374，`isSQLRule` 为 code/kind 子串） | kind 含 `sql` 即继承 Query→arg0/QueryContext→arg1 | 仅 `code == "go-sql-injection"` 继承；自定义规则一律走 `options.sinkArgumentIndices` 或"任一污染参数"默认 |
| `directRuleMatches`（L1484/L1498） | code 含 `insecure-tls` / `hardcoded` | 精确等于 `go-insecure-tls` / `go-hardcoded-credential` |
| `callPatternRuleMatches`（L1524-1535） | code 含 `jwt`+`auth` / `weak-crypto` / `weak-random` | 精确等于 `go-jwt-auth-bypass` / `go-weak-crypto` / `go-weak-random` |
| `authMiddlewareBypassLine`（L1541） | code 含 `auth` 且不含 `jwt` | 精确等于 `go-auth-middleware-bypass` |
| `compositePatternRuleMatches`（L1610） | code 含 `insecure-tls` | 精确等于 `go-insecure-tls` |
| `recommendationFor`（L1627） | code 子串给建议文案 | 内置键维持现状；自定义规则走 default 文案（行为不变，可选：优先返回规则描述） |

**行为兼容性论证**：经 rulePack 下发的 10 条内置规则 `sinkPatterns` 恒非空（`GoDeepRulePackService` 兜底填充），`matchesSink`/`isTaintRule` 均先走配置路径，精确门控不影响；worker 无 pack 时的 10 条默认规则码即内置键本体，精确匹配等价于原子串匹配。**本项改造对存量行为零变更**（`sinkArgumentIndexes` 的 kind 子串收窄仅影响"自定义规则 + kind 含 sql"这一新增场景）。

### 3.2 不可执行规则告警

防御性告警：`rulesFromRequest` 组装每条规则后，若 `!sinkPatternsConfigured && !isBuiltinRule(code)`，追加告警：

```
code: GO_RULE_NOT_EXECUTABLE
message: rule <code> has no sink patterns and is not a builtin detector; it cannot produce findings
stage: RULE_PACK, severity: WARNING
```

将"静默哑规则"变成可见告警（后端 pack 恒填 sink，此告警主要保护直接调 worker 的 API 用户与 pack 组装缺陷）。

### 3.3 内联试跑工件 `inlineTextArtifacts`

**现状**：`Analyze` 强制 `artifactPath` 为目录或 zip（L156-158、L255-267），JavaDeep 试跑用的 `analyzerOptions.inlineTextArtifacts`（`[{path, content}]`）不被识别。

**改法**（`Analyze` 入口、`loadSourceFiles` 之前）：

```go
inline := parseInlineArtifacts(request.AnalyzerOptions["inlineTextArtifacts"])
if len(inline) > 0 {
    // 复用 normalizeZipEntryName 做路径安全校验；文件数/单文件大小套用现有限额
    files = inline
} else {
    // 现有 artifactPath 逻辑不变
}
```

- `artifactPath` 为空但存在内联工件时不再报错；
- 内联路径仅允许 `.go` 文件（`wantedFile` 复用）；
- 缺 `go.mod` 时走 `fallbackModulePath` + `GO_MODULE_NOT_FOUND` 告警（试跑场景可接受，响应 completeness=PARTIAL 不影响 findings 消费）。

### 3.4 版本号

`analyzerVersion` 升级为 `go-deep-ast/0.2.0`（发现记录中 engineVersion 可追溯本次门控变更）。

### 3.5 worker 测试（`analyzer_test.go` 新增）

| 用例 | 断言 |
|---|---|
| TestCustomRuleCodeDoesNotTriggerBuiltinDetectors | rulePack 中自定义规则码 `go-oauth-redirect`（无 sink 配置）+ 含 `c.Next()` 的鉴权代码 → **无** AUTH_BYPASS 发现，仅 `GO_RULE_NOT_EXECUTABLE` 告警 |
| TestCustomSinkRuleEndToEnd | 自定义规则码 `go-custom-gorm-raw`，sinkPatterns=`\.Raw\s*\(`，样例：`FormValue` → 拼接 → `db.Raw(query)` → 1 条 PROVEN 发现，ruleCode/severity/标题来自规则元数据 |
| TestCustomRuleWithSinkArgumentIndices | options.sinkArgumentIndices=[1] → 仅第 1 参污染时报发现，第 0 参污染不报 |
| TestCustomSanitizerSuppressesOnlyItsRule | 规则 A 配置 sanitizer `sanitizeX\(`，规则 B（不同码、同 sink）不配置 → 净化后 A 不报、B 仍报（按规则码隔离语义回归） |
| TestBuiltinRulesUnchangedAfterExactGating | 10 条默认规则在带内置检测场景（SQL/JWT/TLS/弱加密/硬编码）的存量测试全绿（既有用例即回归集） |
| TestInlineTextArtifacts | `inlineTextArtifacts` 传样例代码（无 artifactPath）→ 正常产出发现；非法路径（`../x.go`）被拒 |
| TestGoRuleNotExecutableWarning | 无 sink 配置的非内置规则 → `GO_RULE_NOT_EXECUTABLE` 告警存在 |

---

## 4. 改造二：后端

### 4.1 `normalizeGoRule` 双模式（`SastRuleServiceImpl.java:312`）

```java
private void normalizeGoRule(SastRule rule) {
    if (rule == null || !"go".equals(normalizeLanguage(rule.getLanguage()))) return;
    rule.setLanguage("go");
    String pattern = trimToNull(rule.getPattern());
    if (pattern != null && GO_RULES_BY_PATTERN.containsKey(pattern)) {
        normalizeBuiltinGoRule(rule, GO_RULES_BY_PATTERN.get(pattern)); // 现逻辑原样：键修复/类型回填/清空 javaDeep 字段/schema=1
        return;
    }
    normalizeCustomGoRule(rule, pattern); // 新：自定义模式
}

private void normalizeCustomGoRule(SastRule rule, String pattern) {
    // 1) 规则码：非空、格式 ^[a-z][a-z0-9-]{2,63}$、不与内置键重名；为空时由前端必填约束，后端抛错
    // 2) 保留 methodSinkPattern/sourcePattern/sanitizerPattern/sourceCodePattern（trim）
    // 3) 保留 javaDeepOptionsJson（trim）；callChainLimit/javaDeepSourcePatterns/SinkPatterns/SanitizerPatterns 清空
    // 4) ruleSchemaVersion = 2
}
```

关键点：
- **内置模式判据从"找不到就抛错"改为"命中内置键走内置，否则走自定义"**——现有异常分支 `"Go规则键必须使用后端检测器规则键"` 删除，由 `GoDeepRuleFieldValidator` 的自定义校验取代。
- 原有"按 ruleType 自动修复规则键"的逻辑（L320-327）仅保留在内置模式入口前（pattern 为空但 ruleType 命中内置类型时仍自动修复，兼容旧客户端提交）。
- `ruleSchemaVersion=2` 在 `sastRuleSchemaValidator.prepareForWrite` 之前设置：`prepareForWrite` 对非 Java 可执行规则仅在 version 为 null 时补 1（`SastRuleSchemaValidator.java:30`），不会覆盖 2。

### 4.2 新增 `GoDeepRuleFieldValidator`（`analysis/rule/`）

镜像 `JavaDeepRuleFieldValidator`，仅对 `language=go` 生效，在 `createRule/updateRule/toggleRuleStatus` 中于 `normalizeGoRule` 之后调用：

```java
public void validate(SastRule rule) {
    if (rule == null || !"go".equals(LanguageCodes.normalize(rule.getLanguage()))) return;
    if (isBuiltinPattern(rule.getPattern())) return;          // 内置键：字段已被 normalize 收敛，无需校验
    // 自定义模式：
    // 1) 规则码格式 ^[a-z][a-z0-9-]{2,63}$ 且 ∉ 内置键集合
    // 2) methodSinkPattern 必填：parsePatternList（JSON 数组/换行/逗号，与 GoDeepRulePackService 同规则）
    //    至少一条，且每条 RE2Compiler.compile 通过（re2j；降级方案：Pattern.compile + 构造黑名单）
    // 3) sourcePattern / sanitizerPattern 可选，非空则逐条 RE2 校验
    // 4) javaDeepOptionsJson 可选，须为 JSON 对象；若含 sinkArgumentIndices 须为非负整数数组
    // 5) 启用状态（enabled=true）时 sink 必填校验同步生效
}
```

### 4.3 `JavaDeepRuleFieldValidator` 增加 go 跳过

现状 `validate` 不区分语言，Go 自定义规则保留的 `javaDeepOptionsJson` 会进入 `JavaDeepLegacyPatternAdapter.adapt` 的 Java 语义校验（`JavaDeepRuleFieldValidator.java:27-33`）。在方法开头增加：

```java
if ("go".equals(LanguageCodes.normalize(rule.getLanguage()))) return;
```

### 4.4 `initializeDefaultGoRules` 修复环跳过自定义规则（`SastRuleServiceImpl.java:236-257`）

现状修复环对**所有** go 规则执行 `normalizeGoRule`，自定义规则会被新的双模式逻辑改写 schema/字段，更早版本则直接抛错跳过。改为：

```java
for (SastRule existing : sastRuleRepository.findByLanguageIgnoreCase("go")) {
    if (isCustomGoRule(existing)) {   // pattern 非内置键 → 自定义规则，跳过修复
        log.info("跳过自定义Go规则: ruleName={}, pattern={}", existing.getRuleName(), existing.getPattern());
        continue;
    }
    ... // 原修复逻辑
}
```

`upsertGoRule`（内置规则 upsert）不变——它按 ruleName 精确查找，不会覆盖自定义规则。

### 4.5 试跑链路（5 个新文件/方法 + 1 个端点）

| 组件 | 位置 | 说明 |
|---|---|---|
| `buildPreviewRulePack(SastRule)` | `GoDeepRulePackService`（新增公开方法） | 抽取私有 `buildPack(List<SastRule>, source)` 复用，`source="preview"`；调用 `toSpec`（自定义规则走 configuredOrDefault 全链路） |
| `GoDeepWorkerClient.preview(request)` | `analysis/worker/GoDeepWorkerClient.java` | 镜像 `JavaDeepWorkerClient.preview()`（L91）：`submit` + `collectBlocking`，runId 形如 `preview:GO_DEEP:<ts>`；worker 不可用时抛 `IllegalStateException("GO_DEEP Worker 未启用…")` |
| `GoDeepRulePreviewService` | `analysis/rule/`（新增） | 镜像 `JavaDeepRulePreviewService`：validateRequest（sampleCode 必填、≤200k 字符）→ `GoDeepRuleFieldValidator.validate` → `buildPreviewRulePack` → 构造 `AnalysisRequest`（`analyzerOptions.rulePack` + `inlineTextArtifacts=[{path: "Preview.go", content}]`，不设 artifactPath）→ `workerClient.preview` → 组装响应。**差异点**：Go worker 返回 UnifiedFinding 列表而非 legacyRuleResults，`toResponse` 直接映射 `result.getFindings()`（ruleCode/title/severity/file/line/proofStatus/confidenceScore/evidence 摘要）+ warnings + metrics |
| `GoDeepRulePreviewRequest/Response` | `dto/`（新增两个） | Request 字段：ruleName/ruleDescription/severity/ruleType/pattern(规则码)/methodSinkPattern/sourcePattern/sanitizerPattern/javaDeepOptionsJson/samplePath/sampleCode；Response 字段对齐 `JavaDeepRulePreviewResponse`（success/message/rulePackVersion/findingCount/provenFindingCount/candidateFindingCount/findings/metrics/warnings） |
| `POST /api/sast-rules/go-deep/preview` | `SastRuleController`（新增端点） | 镜像 `/java-deep/preview` 的异常映射（400 参数错 / 500 内部错） |

样例代码要求：必须是带 `package` 子句的完整 `.go` 文件内容（前端 placeholder 提供模板：`package main` + gin/net-http handler 骨架）。

### 4.6 后端测试

| 用例 | 断言 |
|---|---|
| `normalizeGoRule` 内置规则回归 | pattern=go-ssrf → 类型/严重度回填、javaDeep 字段清空、schema=1（不变） |
| `normalizeGoRule` 自定义规则 | pattern=go-custom-gorm-raw + methodSinkPattern 非空 → schema=2、javaDeepOptionsJson 保留、sink/source/sanitizer 保留 |
| `normalizeGoRule` 非法自定义 | 缺 methodSinkPattern / 规则码大写或含下划线 / 规则码=内置键 → 抛 IllegalArgumentException，文案可指导用户 |
| `GoDeepRuleFieldValidator` RE2 拦截 | sink=`(?=select)`（lookahead）→ 拒绝；sink=`(?s)\.(Query\|Exec)\s*\(` → 通过 |
| `GoDeepRuleFieldValidator` options | `{"sinkArgumentIndices":[1]}` 通过；`{"sinkArgumentIndices":[-1]}` / `{"sinkArgumentIndices":"1"}` 拒绝 |
| `initializeDefaultGoRules` 跳过自定义 | 库中 1 条自定义 + 1 条损坏内置 → 仅内置被修复，自定义原样保留 |
| `GoDeepRulePackService` 自定义规则透传 | buildEnabledRulePack 含自定义规则：ruleCode=pattern、sink=methodSinkPattern 解析、options 含 sinkArgumentIndices |
| `GoDeepRulePreviewService` | mock worker → 单规则 pack、inlineTextArtifacts 正确构造；worker 不可用 → 500/IllegalStateException |

---

## 5. 改造三：前端（`frontend/src/pages/SastRules.tsx`）

### 5.1 Go 标签页按漏洞类型分组

镜像 Java 标签页的 `groupedSastRules` 模式：

- `goGroupedRules = groupBy(goRules, 'ruleType')`，`Collapse` 手风琴 + 每组一个 `Table`（pageSize 10、showSizeChanger、组内计数徽标）；
- 分组标题标签：`ruleType` 先查 `GO_RULE_KEYS[].typeLabel`（内置类型 `SQL_INJECTION` → `SQL注入`），查不到（自定义类型的中文命名）直接显示原文；
- 顶部工具栏不变（刷新 / 添加 Go 规则 / 初始化默认Go规则）。

### 5.2 列定义（`goColumns`）

| 列 | 说明 |
|---|---|
| 规则名称 | 不变 |
| 规则来源 | **新增**：`pattern ∈ GO_RULE_KEYS` → Tag「内置」，否则 Tag「自定义」（blue） |
| 严重程度 | 不变（色点映射） |
| Method Sink 正则 | **新增**：`methodSinkPattern`（Typography.Text ellipsis + Tooltip 全文）；内置规则未配置时显示"—（引擎默认）" |
| 描述 | 不变 |
| 状态 | Switch + `PUT /{id}/status`，不变 |
| 操作 | 编辑/删除，不变 |

### 5.3 编辑弹窗双模式

`ruleModalScope === 'builtin' && ruleFormLanguage === 'go'` 分支重写：

```
规则模式 Radio：○ 内置检测器  ○ 自定义污点规则
├─ 内置检测器（现有控件保留）
│    └─ Go规则键 Select（10 键，联动回填类型/严重度/描述）
└─ 自定义污点规则（新增）
     ├─ 规则代码 Input（必填，placeholder: go-custom-ldap-injection；
     │    校验 ^[a-z][a-z0-9-]{2,63}$ 且非内置键；说明文案"用于扫描结果归组与展示"）
     ├─ Method Sink 正则 TextArea（必填，rows=3；
     │    extra: "匹配调用点文本，如 \.Raw\s*\( 或 \bexec\.Command\s*\(；多个正则换行分隔"）
     ├─ Source 正则 TextArea（可选；extra: "留空使用平台默认 Web 输入源"）
     ├─ Sanitizer 正则 TextArea（可选；extra: "命中后该规则的发现将被抑制；留空表示不识别净化器"）
     ├─ Sink 参数位 Input（可选，逗号分隔整数，如 "1"；提交时序列化为
     │    javaDeepOptionsJson={"sinkArgumentIndices":[1]}；留空=任一污染参数命中即报）
     └─ 试跑区（见 5.4）
```

- 编辑回显：`pattern ∈ GO_RULE_KEYS` → 内置模式；否则自定义模式。
- 客户端正则即时校验：`new RegExp(p)` try/catch（best-effort，**以服务端 RE2 校验为准**，错误信息原样透传展示）。
- 提交 payload：自定义模式额外携带 `ruleSchemaVersion: 2`；规则类型 Select 复用现有 `GO_RULE_TYPES`，并允许从漏洞类型列表（`vulnerabilityTypes`）选择以兼容中文分组（与 Java 标签页一致的下拉数据源）。

### 5.4 试跑交互（自定义模式内）

- 样例代码 TextArea（rows=8，placeholder 提供 `package main` + handler 模板）+ 「试跑」按钮；
- 调 `POST /api/sast-rules/go-deep/preview`，结果区内联展示：命中数（PROVEN/CANDIDATE 分列）+ 每条命中（file:line、severity、proofStatus、规则码）+ warnings（含 `GO_RULE_PATTERN_INVALID`、`GO_RULE_NOT_EXECUTABLE`）；
- 未命中时提示"试跑完成，未命中样例代码"，引导调整正则（对齐 JavaDeep 试跑文案）。

### 5.5 文案与维护说明更新

「Go规则维护说明」卡片改写：

- Go 规则分内置检测器与自定义污点规则两类；
- 自定义规则正则匹配**调用点源码文本**（非解析后方法签名），注意包别名（`import f "net/http"` 时 `f.Get(` 不会被 `\bhttp\.` 命中）；
- Source 为全局并集语义：某规则配置的 Source 会进入所有规则的污点入口集；
- 示例：`\.Raw\s*\(`、`\bexec\.Command(Context)?\s*\(`、`\.(MustCompile|Compile)\s*\(`。

---

## 6. 兼容性与部署

### 6.1 数据兼容

- 存量 10 条 v1 内置规则：`pattern` 命中内置键 → 走原逻辑，字段收敛与 schema 均不变；
- 规则导入导出（`/export`、`/import`）：`SastRule` 字段透传，自定义 Go 规则经 `createRule/updateRule` 自动走新校验，无需改造；
- 漏洞展示链路：发现携带 ruleCode/标题/严重度/描述等完整元数据，**实施检查点**——验证漏洞列表/详情/导出对未知 ruleCode 的渲染（重点确认是否存在按内置规则码硬编码的映射表）。

### 6.2 部署顺序（严格）

1. **先发 worker**（go-deep-ast/0.2.0）：对 10 内置键行为不变，新旧 backend 均兼容；
2. **再发 backend**：若 backend 先行而 worker 未升级，自定义规则码含 `auth`/`jwt` 等子串时会被旧 worker 误触发内置检测器（误报），且 lookahead 正则无 RE2 拦截；
3. **最后发 frontend**（仅交互层，无顺序硬依赖，随 backend 同发即可）。

### 6.3 回滚

- worker：回滚二进制即可（规则 pack 契约未变）；
- backend：自定义规则数据保留在库中不影响回滚（回滚后 `initializeDefaultGoRules` 修复环会对自定义规则抛错并跳过，日志可见，不阻塞内置规则初始化）；
- frontend：独立回滚无依赖。

---

## 7. 分期与工作量

| 阶段 | 内容 | 交付物 | 预估 |
|---|---|---|---|
| P1 引擎门控 | §3.1 + §3.2 + §3.5 测试 + 版本号 | worker 0.2.0，存量行为零变更 | 1 人日 |
| P2 后端双模式 | §4.1-4.4 + §4.6 测试 | 自定义规则可落库/下发/初始化免疫 | 1 人日 |
| P3 前端 | §5.1-5.3 + §5.5 | 分组台账 + 双模式表单 | 1 人日 |
| P4 试跑 | §3.3 + §4.5 + §5.4 | 规则试跑闭环 | 1 人日 |
| 合计 | | | **约 4 人日** |

P1-P3 为最小可用版本（自定义规则全链路），P4 独立可后置。

---

## 8. 风险与对策

| 风险 | 等级 | 对策 |
|---|---|---|
| 宽松 sink 正则（如 `\.(Get|Post)\(`）命中任意对象方法导致误报上升 | 中 | 污点门控（必须污染参数到达）天然限流；UI 文案引导精确锚定（`\bhttp\.`）；试跑帮助验证；发现带 PROVEN/CANDIDATE 分层 |
| RE2 与 Java 正则语义差导致"后端过、worker 哑" | 中 | re2j 服务端校验为主 + worker `GO_RULE_PATTERN_INVALID` 告警兜底（双保险） |
| 自定义规则码在展示/导出链路渲染异常 | 低 | §6.1 实施检查点专项验证 |
| 修复环/初始化误伤自定义规则 | 低 | §4.4 跳过逻辑 + 单测覆盖 |
| 用户预期"和 Java 完全一样"（签名匹配/长链路/多档置信度） | 中 | 文档与 UI 明示差异（附录 A）；二期路线（别名规范化、verdict 对齐）单独立项 |
| 前端 RegExp 与 RE2 校验结果不一致 | 低 | 前端仅 best-effort，以服务端报错为准并在 UI 透传 |

---

## 9. 附录

### 附录 A：与 Java 规则管理的已知差异（对用户可见）

1. 正则匹配调用点源码文本（`db.Query(`），非 Method.logicalId 签名；包别名不受理解（二期）。
2. Source 是全局并集：任一规则配置的 Source 供所有规则使用，不能按规则收窄（与 Java SourceClassifier 全局语义一致）。
3. 跨函数污点仅覆盖同包可解析调用，接口方法/函数值调用不传播（sink 命中不受影响，链路深度受限）。
4. 置信度模型为 PROVEN(0.82)/CANDIDATE(0.72) 两档，无 SANITIZED/NOT_REACHABLE 判定与多路径聚合。
5. 模式类检测（不安全 TLS、硬编码凭证、弱加密、弱随机、JWT、鉴权绕过）不可用正则表达，仅以内置检测器形态提供。

### 附录 B：自定义规则正则书写指引（随 UI 文案输出）

- Sink 示例：GORM 原生查询 `\.Raw\s*\(`；os/exec `\bexec\.(Command|CommandContext)\s*\(`；正则注入 `\.(MustCompile|Compile)\s*\(`。
- 多个 API 合并：单条内 `(?:A|B)` 或多条换行分隔，语义等价。
- 匹配大小写不敏感，且同时尝试去空格变体（`db.Query (` 亦可命中 `db.Query\s*\(`）。
- `(?s)` 可用于跨行调用文本；不支持 lookahead（`(?=`）、lookbehind（`(?<=`）与反向引用（`\1`）。

### 附录 C：文件变更清单

**修改**

| 文件 | 变更 |
|---|---|
| `go-analysis-worker/internal/analyzer/analyzer.go` | §3.1 精确门控、§3.2 告警、§3.3 内联工件、版本号 |
| `go-analysis-worker/internal/analyzer/analyzer_test.go` | §3.5 新增用例 |
| `backend/.../service/impl/SastRuleServiceImpl.java` | §4.1 双模式、§4.4 修复环跳过 |
| `backend/.../analysis/rule/JavaDeepRuleFieldValidator.java` | §4.3 go 跳过守卫 |
| `backend/.../analysis/rule/GoDeepRulePackService.java` | §4.5 `buildPreviewRulePack` |
| `backend/.../analysis/worker/GoDeepWorkerClient.java` | §4.5 `preview()` |
| `backend/.../controller/SastRuleController.java` | §4.5 `/go-deep/preview` 端点 |
| `backend/pom.xml` | re2j 依赖（决策 B） |
| `frontend/src/pages/SastRules.tsx` | §5 全部 |

**新增**

| 文件 | 内容 |
|---|---|
| `backend/.../analysis/rule/GoDeepRuleFieldValidator.java` | Go 自定义规则校验器 |
| `backend/.../analysis/rule/GoDeepRulePreviewService.java` | 试跑服务 |
| `backend/.../dto/GoDeepRulePreviewRequest.java` / `GoDeepRulePreviewResponse.java` | 试跑 DTO |
| `docs/go-deep-custom-rule-management-design.md` | 本文档 |
